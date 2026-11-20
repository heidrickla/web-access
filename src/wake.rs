//! Wake-on-LAN. A server with a MAC address is probed on its RDP port; when nothing answers, it is
//! sent the magic packet, a UDP broadcast carrying its MAC address, and probed until it answers or
//! the wait runs out.
//!
//! The packet is a layer-2 broadcast: it reaches the server only from an interface in its subnet,
//! or through a router that forwards directed broadcasts to that subnet.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{sleep, timeout, timeout_at, Instant};

/// A MAC address, shown as `aa:bb:cc:dd:ee:ff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac([u8; 6]);

impl Mac {
    /// `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or twelve hex digits, in either case.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let refused = || {
            format!("{text:?} is not a MAC address (aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff or 12 hex digits)")
        };
        let b = text.as_bytes();
        let digits: Vec<u8> = match b.len() {
            12 => b.to_vec(),
            17 if matches!(b[2], b':' | b'-') => {
                // One separator, the same one, between every pair.
                if b.chunks(3).any(|c| c.len() == 3 && c[2] != b[2]) {
                    return Err(refused());
                }
                b.chunks(3).flat_map(|c| c[..2].iter().copied()).collect()
            }
            _ => return Err(refused()),
        };
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(refused());
        }
        let mut mac = [0; 6];
        for (byte, pair) in mac.iter_mut().zip(digits.chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| refused())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| refused())?;
        }
        Ok(Self(mac))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// How a server is woken: its MAC address, and where the packet goes. With no address, the packet
/// goes to 255.255.255.255, which stays on the subnets the proxy has an interface in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wake {
    pub mac: Mac,
    pub address: Option<Ipv4Addr>,
}

impl Wake {
    /// Both empty is no wake. An address needs a MAC address; it must be IPv4 and not multicast.
    pub fn parse(mac: &str, address: &str) -> Result<Option<Self>, String> {
        let (mac, address) = (mac.trim(), address.trim());
        if mac.is_empty() {
            return if address.is_empty() {
                Ok(None)
            } else {
                Err("a wake address needs a MAC address".into())
            };
        }
        let mac = Mac::parse(mac)?;
        let address = match address {
            "" => None,
            a => {
                let ip: Ipv4Addr = a
                    .parse()
                    .map_err(|_| format!("wake address {a:?} is not an IPv4 address"))?;
                if ip.is_multicast() {
                    return Err(format!("wake address {a} is a multicast address"));
                }
                Some(ip)
            }
        };
        Ok(Some(Self { mac, address }))
    }

    pub fn destination(&self, port: u16) -> SocketAddr {
        SocketAddr::from((self.address.unwrap_or(Ipv4Addr::BROADCAST), port))
    }
}

/// Six bytes of 0xFF, then the MAC address sixteen times.
pub fn magic_packet(mac: &Mac) -> [u8; 102] {
    let mut packet = [0xff; 102];
    for copy in packet[6..].as_chunks_mut::<6>().0 {
        *copy = mac.0;
    }
    packet
}

/// How a wake runs. `PLAN` serves; tests shorten it and point the packets at a socket of their own.
#[derive(Debug, Clone, Copy)]
pub struct Plan {
    /// How long one probe of the server's port may take, name resolution included.
    pub probe_timeout: Duration,
    pub probe_every: Duration,
    /// From the first probe; the answer comes well within the request deadline.
    pub give_up: Duration,
    pub packets: u32,
    pub packet_every: Duration,
    /// The UDP port the packet is sent to: 9, discard, by convention.
    pub port: u16,
}

pub const PLAN: Plan = Plan {
    probe_timeout: Duration::from_millis(1500),
    probe_every: Duration::from_secs(2),
    give_up: Duration::from_secs(90),
    packets: 3,
    packet_every: Duration::from_secs(1),
    port: 9,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Answered the first probe; no packet was sent.
    Awake,
    Woke(Duration),
    NoAnswer(Duration),
}

impl Outcome {
    pub fn state(&self) -> &'static str {
        match self {
            Self::Awake => "awake",
            Self::Woke(_) => "woke",
            Self::NoAnswer(_) => "no_answer",
        }
    }

    pub fn secs(&self) -> u64 {
        match self {
            Self::Awake => 0,
            Self::Woke(d) | Self::NoAnswer(d) => d.as_secs(),
        }
    }

    pub fn sent_packets(&self) -> bool {
        !matches!(self, Self::Awake)
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Awake => write!(f, "awake"),
            Self::Woke(d) => write!(f, "woke after {} s", d.as_secs()),
            Self::NoAnswer(d) => write!(f, "did not answer after {} s", d.as_secs()),
        }
    }
}

/// What a wake reaches: the server's RDP host and port for the probes, and its wake setting.
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub wake: Wake,
}

/// The server's port takes a connection. The name is resolved as the relay resolves it, to one
/// address or none.
async fn answers(target: &Target, plan: &Plan) -> bool {
    let reach = async {
        let addr = crate::resolve::resolve_one(&target.host, target.port)
            .await
            .ok()?;
        crate::socket::connect(addr).await.ok()
    };
    matches!(timeout(plan.probe_timeout, reach).await, Ok(Some(_)))
}

/// Probe; if nothing answers, send the packets and probe until the server answers or the plan's
/// wait runs out. An error when not even the first packet could be sent.
pub async fn wake(target: &Target, plan: &Plan) -> Result<Outcome, String> {
    let start = Instant::now();
    if answers(target, plan).await {
        return Ok(Outcome::Awake);
    }
    let to = target.wake.destination(plan.port);
    let unsent = |e: std::io::Error| format!("the wake packet to {to} could not be sent: {e}");
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(unsent)?;
    crate::socket::limit_send_buffer(
        &socket2::SockRef::from(&socket),
        crate::socket::SOCKET_SEND_BUFFER_BYTES,
    )
    .map_err(unsent)?;
    socket.set_broadcast(true).map_err(unsent)?;
    let packet = magic_packet(&target.wake.mac);
    socket.send_to(&packet, to).await.map_err(unsent)?;
    let resend = async {
        for _ in 1..plan.packets {
            sleep(plan.packet_every).await;
            if let Err(e) = socket.send_to(&packet, to).await {
                tracing::warn!(%to, error = %e, "a wake packet was not sent");
            }
        }
    };
    let watch = async {
        loop {
            sleep(plan.probe_every).await;
            if answers(target, plan).await {
                return start.elapsed();
            }
        }
    };
    let (_, answered) = tokio::join!(resend, timeout_at(start + plan.give_up, watch));
    Ok(match answered {
        Ok(after) => Outcome::Woke(after),
        Err(_) => Outcome::NoAnswer(plan.give_up),
    })
}

pub type WakeResult = Result<Outcome, String>;
/// A database generation and a server id: ids name rows only within one database.
pub type FlightKey = (u64, i64);
type Flights = Arc<Mutex<HashMap<FlightKey, watch::Receiver<Option<WakeResult>>>>>;

/// Wakes in flight, one per server. A request for a server already being woken waits for that wake
/// instead of sending again.
pub struct Wakes {
    plan: Plan,
    flights: Flights,
}

/// Takes a finished, failed or abandoned flight off the table, however its task ends.
struct Landing {
    flights: Flights,
    key: FlightKey,
}

impl Drop for Landing {
    fn drop(&mut self) {
        self.flights
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.key);
    }
}

impl Wakes {
    pub fn new(plan: Plan) -> Self {
        Self {
            plan,
            flights: Arc::default(),
        }
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Join the flight for `key`, or start `work` as it. The work runs in a task of its own, so a
    /// request that goes away ends nothing for the requests that joined it. A joiner's `work` is
    /// dropped unrun.
    pub async fn join_or_start<F>(&self, key: FlightKey, work: F) -> WakeResult
    where
        F: Future<Output = WakeResult> + Send + 'static,
    {
        let mut answer = {
            let mut flights = self.flights.lock().unwrap_or_else(|p| p.into_inner());
            match flights.get(&key) {
                Some(rx) => rx.clone(),
                None => {
                    let (tx, rx) = watch::channel(None);
                    flights.insert(key, rx.clone());
                    let landing = Landing {
                        flights: Arc::clone(&self.flights),
                        key,
                    };
                    tokio::spawn(async move {
                        let result = work.await;
                        drop(landing);
                        let _ = tx.send(Some(result));
                    });
                    rx
                }
            }
        };
        let landed = answer.wait_for(Option::is_some).await;
        match landed.as_deref() {
            Ok(Some(result)) => result.clone(),
            _ => Err("the wake ended without an answer".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mac_address_is_read_in_three_spellings_and_kept_in_one() {
        for text in [
            "AA:bb:0c:Dd:ee:01",
            "aa-BB-0c-dd-EE-01",
            "aabb0cddee01",
            " AABB0CDDEE01 ",
        ] {
            assert_eq!(
                Mac::parse(text).map(|m| m.to_string()),
                Ok("aa:bb:0c:dd:ee:01".to_owned()),
                "{text}"
            );
        }
    }

    #[test]
    fn anything_else_is_not_a_mac_address() {
        for text in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "aa:bb-cc:dd:ee:ff",
            "aa.bb.cc.dd.ee.ff",
            "aabb.ccdd.eeff",
            "aa:bb:cc:dd:ee:fg",
            "aabbccddeefg",
            "+abbccddeeff",
            "aa:+b:cc:dd:ee:ff",
            "aabbccddeeé",
            "é:é:é:é:é:é",
        ] {
            assert!(Mac::parse(text).is_err(), "{text:?} was taken");
        }
    }

    #[test]
    fn a_wake_address_needs_a_mac_and_must_be_ipv4_and_not_multicast() {
        assert_eq!(Wake::parse("", ""), Ok(None));
        let w = Wake::parse("aabbccddeeff", "").unwrap().unwrap();
        assert_eq!(w.address, None);
        assert_eq!(w.destination(9).to_string(), "255.255.255.255:9");
        let w = Wake::parse("aabbccddeeff", " 192.0.2.255 ")
            .unwrap()
            .unwrap();
        assert_eq!(w.destination(9).to_string(), "192.0.2.255:9");
        assert!(Wake::parse("", "192.0.2.255").is_err());
        for refused in [
            "224.0.0.1",
            "239.255.255.250",
            "fe80::1",
            "::ffff:10.0.0.1",
            "host.example",
            "192.0.2",
        ] {
            assert!(
                Wake::parse("aabbccddeeff", refused).is_err(),
                "{refused} was taken"
            );
        }
        assert!(Wake::parse("aabbccddeef", "192.0.2.255").is_err());
    }

    #[test]
    fn the_magic_packet_is_six_ff_then_the_mac_sixteen_times() {
        let mac = Mac::parse("01:23:45:67:89:ab").unwrap();
        let packet = magic_packet(&mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(packet[..6], [0xff; 6]);
        for copy in packet[6..].chunks(6) {
            assert_eq!(copy, [0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
        }
    }

    #[test]
    fn the_served_wait_is_well_inside_the_request_deadline() {
        let longest = PLAN.give_up + PLAN.probe_timeout;
        assert!(longest + Duration::from_secs(20) < crate::web::REQUEST_DEADLINE);
    }

    #[tokio::test]
    async fn a_flight_runs_its_work_once_for_every_request_that_joins_it() {
        let wakes = Arc::new(Wakes::new(PLAN));
        let runs = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let work = |runs: Arc<std::sync::atomic::AtomicU32>| async move {
            runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Outcome::Awake)
        };
        let first = {
            let (wakes, runs) = (Arc::clone(&wakes), Arc::clone(&runs));
            tokio::spawn(async move {
                wakes
                    .join_or_start((0, 1), async move {
                        let _ = released.await;
                        work(runs).await
                    })
                    .await
            })
        };
        tokio::task::yield_now().await;
        while wakes.flights.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        let second = {
            let (wakes, runs) = (Arc::clone(&wakes), Arc::clone(&runs));
            tokio::spawn(async move { wakes.join_or_start((0, 1), work(runs)).await })
        };
        tokio::task::yield_now().await;
        release.send(()).unwrap();
        assert_eq!(first.await.unwrap(), Ok(Outcome::Awake));
        assert_eq!(second.await.unwrap(), Ok(Outcome::Awake));
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(wakes.flights.lock().unwrap().is_empty());
        // Landed, the next request starts a wake of its own.
        assert_eq!(
            wakes.join_or_start((0, 1), work(Arc::clone(&runs))).await,
            Ok(Outcome::Awake)
        );
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
