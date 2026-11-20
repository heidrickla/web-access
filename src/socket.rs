//! Send-buffer limits for the proxy's sockets, before they carry application data.

use socket2::{SockRef, TcpKeepalive};
use std::io;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

/// The largest send buffer the kernel may report for a proxy socket.
pub const SOCKET_SEND_BUFFER_BYTES: usize = 256 * 1024;

pub fn limit_send_buffer(socket: &socket2::Socket, limit: usize) -> io::Result<()> {
    // Linux reserves and reports twice what is set. Its host limit may lower the result.
    let requested = if cfg!(target_os = "linux") {
        limit / 2
    } else {
        limit
    };
    socket.set_send_buffer_size(requested)?;
    let actual = socket.send_buffer_size()?;
    let valid = if cfg!(target_os = "linux") {
        (1..=limit).contains(&actual)
    } else {
        actual == limit
    };
    if !valid {
        return Err(io::Error::other(format!(
            "kernel send buffer is {actual} bytes after setting a {limit}-byte limit"
        )));
    }
    Ok(())
}

pub async fn listen(addr: impl ToSocketAddrs) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(addr).await?;
    limit_send_buffer(&SockRef::from(&listener), SOCKET_SEND_BUFFER_BYTES)?;
    Ok(listener)
}

pub async fn connect(addr: impl ToSocketAddrs) -> io::Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    limit_send_buffer(&SockRef::from(&stream), SOCKET_SEND_BUFFER_BYTES)?;
    Ok(stream)
}

/// Ending an outbound session drops any payload the peer has yet to take.
pub fn abortive_close(stream: &TcpStream) -> io::Result<()> {
    SockRef::from(stream).set_linger(Some(Duration::ZERO))
}

/// Both ends of a relay and accepted HTTP connections send promptly and probe absent peers.
pub fn tune_tcp(stream: &TcpStream) {
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));
    if let Err(error) = stream
        .set_nodelay(true)
        .and_then(|()| SockRef::from(stream).set_tcp_keepalive(&keepalive))
    {
        tracing::debug!(%error, "could not set TCP options");
    }
}
