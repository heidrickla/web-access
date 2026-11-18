//! Prints, one line per case, what the browser client's crates do with certificates and RSA keys,
//! so two builds (rsa 0.10.0-rc.18 and 0.10.0) can be compared line by line by run.sh.
//!
//! cert: the parse ironrdp-web does on the RDCleanPath certificate (x509-cert, then the
//! subjectPublicKey BIT STRING it hands to CredSSP), the same certificate through picky, and every
//! truncation and single-byte corruption of it.
//! rsa: the RSA operations the linked crates can perform (picky's PKCS#1 v1.5 signing and
//! verification, certificate building and chain verification, PKCS#1 v1.5 and OAEP encryption and
//! decryption, and the raw private operation winscard's emulated card signs with), on fixed keys,
//! fixed messages and a seeded generator.
#![allow(deprecated)] // RsaPrivateKey and RsaPublicKey are the names both rsa versions accept.

use std::fmt::Write as _;
use std::path::Path;

use picky::hash::HashAlgorithm;
use picky::key::{PrivateKey, PublicKey};
use picky::pem::Pem;
use picky::signature::SignatureAlgorithm;
use picky::x509::Cert;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::DirectoryName;
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::traits::PublicKeyParts as _;
use rsa::{BoxedUint, Oaep, Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use sha2::Digest as _;
use x509_cert::der::{Decode as _, Encode as _};

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn result<T, E: std::fmt::Display>(r: Result<T, E>, ok: impl FnOnce(T) -> String) -> String {
    match r {
        Ok(v) => format!("ok {}", ok(v)),
        Err(e) => format!("err {e}"),
    }
}

/// SHA-256 in counter mode over a label: the same bytes for both builds, whatever they ask for.
struct Seeded {
    label: Vec<u8>,
    counter: u64,
    pool: Vec<u8>,
}

impl Seeded {
    fn new(label: &str) -> Self {
        Self {
            label: label.as_bytes().to_vec(),
            counter: 0,
            pool: Vec::new(),
        }
    }
}

impl TryRng for Seeded {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for d in dst {
            if self.pool.is_empty() {
                let mut h = sha2::Sha256::new();
                h.update(&self.label);
                h.update(self.counter.to_le_bytes());
                self.counter += 1;
                self.pool = h.finalize().to_vec();
            }
            *d = self.pool.remove(0);
        }
        Ok(())
    }
}

impl TryCryptoRng for Seeded {}

fn certs(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .expect("certificate directory")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "der"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&p).unwrap(),
            )
        })
        .collect();
    for (name, pem) in [
        ("picky-root-ca", picky_test_data::ROOT_CA),
        ("picky-intermediate-ca", picky_test_data::INTERMEDIATE_CA),
        ("psdiag-root", picky_test_data::PSDIAG_ROOT),
        ("psdiag-inter", picky_test_data::PSDIAG_INTER),
        ("psdiag-leaf", picky_test_data::PSDIAG_LEAF),
    ] {
        out.push((name.to_owned(), pem.parse::<Pem>().unwrap().data().to_vec()));
    }
    out.sort();
    out
}

/// What ironrdp-web does with the first certificate of the RDCleanPath chain.
fn client_public_key(der: &[u8]) -> String {
    let cert = match x509_cert::Certificate::from_der(der) {
        Ok(c) => c,
        Err(e) => return format!("err {e}"),
    };
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes();
    let reencoded = cert.to_der().map(|d| d == der);
    format!(
        "ok spki={} reencodes={:?}",
        spki.map(hex).unwrap_or_else(|| "unaligned".to_owned()),
        reencoded
    )
}

fn picky_view(der: &[u8]) -> String {
    let asn1 = result(
        picky_asn1_der::from_bytes::<picky_asn1_x509::Certificate>(der),
        |c| {
            format!(
                "reencodes={}",
                picky_asn1_der::to_vec(&c)
                    .map(|d| d == der)
                    .unwrap_or(false)
            )
        },
    );
    let cert = result(Cert::from_der(der), |c| {
        let key = c.public_key();
        let rsa = result(RsaPublicKey::try_from(key), |k| {
            format!(
                "n={} e={}",
                hex(&k.n().to_be_bytes()),
                hex(&k.e().to_be_bytes())
            )
        });
        format!(
            "public_key={} rsa=[{rsa}]",
            result(key.to_der(), |d| hex(&d))
        )
    });
    format!("asn1=[{asn1}] cert=[{cert}]")
}

fn cert_section(dir: &Path) {
    for (name, der) in certs(dir) {
        println!("cert {name} client {}", client_public_key(&der));
        println!("cert {name} picky {}", picky_view(&der));
        for len in 0..der.len() {
            println!(
                "cert {name} truncated {len} {}",
                client_public_key(&der[..len])
            );
        }
        for at in 0..der.len() {
            let mut bad = der.clone();
            bad[at] ^= 0x01;
            println!("cert {name} flipped {at} {}", client_public_key(&bad));
        }
    }
}

fn rsa_keys() -> Vec<(&'static str, PrivateKey)> {
    [
        ("rsa-2048-1", picky_test_data::RSA_2048_PK_1),
        ("rsa-2048-2", picky_test_data::RSA_2048_PK_2),
        ("rsa-2048-3", picky_test_data::RSA_2048_PK_3),
        ("rsa-2048-4", picky_test_data::RSA_2048_PK_4),
        ("rsa-2048-5", picky_test_data::RSA_2048_PK_5),
        ("rsa-2048-6", picky_test_data::RSA_2048_PK_6),
        ("rsa-2048-7", picky_test_data::RSA_2048_PK_7),
        ("rsa-4096-1", picky_test_data::RSA_4096_PK_1),
        ("rsa-4096-2", picky_test_data::RSA_4096_PK_2),
        ("rsa-4096-3", picky_test_data::RSA_4096_PK_3),
    ]
    .into_iter()
    .map(|(n, pem)| (n, PrivateKey::from_pem_str(pem).unwrap()))
    .collect()
}

const HASHES: [(&str, HashAlgorithm); 4] = [
    ("sha1", HashAlgorithm::SHA1),
    ("sha256", HashAlgorithm::SHA2_256),
    ("sha384", HashAlgorithm::SHA2_384),
    ("sha512", HashAlgorithm::SHA2_512),
];

fn sign_section(name: &str, key: &PrivateKey, public: &PublicKey) {
    for (hash_name, hash) in HASHES {
        let algo = SignatureAlgorithm::RsaPkcs1v15(hash);
        // 300 messages per hash: enough for signatures with a leading zero byte to turn up.
        for i in 0..300u32 {
            let msg = format!("client-rsa message {i}");
            let sig = match algo.sign(msg.as_bytes(), key) {
                Ok(s) => s,
                Err(e) => {
                    println!("rsa {name} sign {hash_name} {i} err {e}");
                    continue;
                }
            };
            let verify = |m: &[u8], s: &[u8]| result(algo.verify(public, m, s), |()| String::new());
            let mut flipped = sig.clone();
            flipped[sig.len() / 2] ^= 0x80;
            let mut stripped = sig.as_slice();
            while stripped.first() == Some(&0) {
                stripped = &stripped[1..];
            }
            let padded = [&[0u8][..], &sig].concat();
            println!(
                "rsa {name} sign {hash_name} {i} sig={} verify=[{}] other-msg=[{}] flipped=[{}] stripped({})=[{}] padded=[{}]",
                hex(&sig),
                verify(msg.as_bytes(), &sig),
                verify(b"another message", &sig),
                verify(msg.as_bytes(), &flipped),
                sig.len() - stripped.len(),
                verify(msg.as_bytes(), stripped),
                verify(msg.as_bytes(), &padded),
            );
        }
    }
}

fn certificate_section(name: &str, key: &PrivateKey) {
    let from = UtcDate::ymd(2026, 1, 1).unwrap();
    let to = UtcDate::ymd(2036, 1, 1).unwrap();
    let root = CertificateBuilder::new()
        .validity(from.clone(), to.clone())
        .self_signed(DirectoryName::new_common_name(format!("{name} root")), key)
        .ca(true)
        .serial_number(vec![1, 2, 3, 4])
        .build();
    let root = match root {
        Ok(c) => c,
        Err(e) => return println!("rsa {name} certificate err {e}"),
    };
    let der = root.to_der().unwrap();
    println!("rsa {name} certificate {}", hex(&der));
    println!("rsa {name} certificate client {}", client_public_key(&der));
    let at = UtcDate::ymd(2030, 6, 1).unwrap();
    let chain: [Cert; 0] = [];
    println!(
        "rsa {name} certificate verify {}",
        result(
            root.verifier().exact_date(&at).chain(chain.iter()).verify(),
            |()| String::new()
        )
    );
    let mut bad = der.clone();
    let n = bad.len();
    bad[n - 8] ^= 0x01; // inside the signature
    println!(
        "rsa {name} certificate verify-flipped {}",
        result(Cert::from_der(&bad).map_err(|e| e.to_string()), |c| {
            result(
                c.verifier().exact_date(&at).chain(chain.iter()).verify(),
                |()| String::new(),
            )
        })
    );
}

fn crypt_section(name: &str, key: &PrivateKey, public: &PublicKey, wrong: &RsaPrivateKey) {
    let private = RsaPrivateKey::try_from(key).unwrap();
    let public = RsaPublicKey::try_from(public).unwrap();
    for i in 0..20u32 {
        let msg = format!("client-rsa secret {i}");
        let mut rng = Seeded::new(&format!("{name} {i}"));
        let cases: [(&str, Result<Vec<u8>, rsa::Error>); 3] = [
            (
                "pkcs1v15",
                public.encrypt(&mut rng, Pkcs1v15Encrypt, msg.as_bytes()),
            ),
            (
                "oaep-sha1",
                public.encrypt(&mut rng, Oaep::<sha1::Sha1>::new(), msg.as_bytes()),
            ),
            (
                "oaep-sha256",
                public.encrypt(&mut rng, Oaep::<sha2::Sha256>::new(), msg.as_bytes()),
            ),
        ];
        for (scheme, ct) in cases {
            let ct = match ct {
                Ok(c) => c,
                Err(e) => {
                    println!("rsa {name} encrypt {scheme} {i} err {e}");
                    continue;
                }
            };
            let pt = |k: &RsaPrivateKey, c: &[u8]| {
                let r = match scheme {
                    "pkcs1v15" => k.decrypt(Pkcs1v15Encrypt, c),
                    "oaep-sha1" => k.decrypt(Oaep::<sha1::Sha1>::new(), c),
                    _ => k.decrypt(Oaep::<sha2::Sha256>::new(), c),
                };
                result(r, |p| hex(&p))
            };
            let mut flipped = ct.clone();
            flipped[ct.len() / 2] ^= 0x01;
            println!(
                "rsa {name} encrypt {scheme} {i} ct={} decrypt=[{}] flipped=[{}] wrong-key=[{}]",
                hex(&ct),
                pt(&private, &ct),
                pt(&private, &flipped),
                pt(wrong, &ct),
            );
        }
    }
    // The raw private operation winscard's emulated card signs a padded digest with.
    for i in 0..20u32 {
        let mut rng = Seeded::new(&format!("{name} raw {i}"));
        let mut input = vec![0u8; private.size()];
        rng.try_fill_bytes(&mut input[1..]).unwrap();
        let c = BoxedUint::from_be_slice_vartime(&input);
        let out = rsa::hazmat::rsa_decrypt_and_check(&private, None::<&mut Seeded>, &c);
        println!(
            "rsa {name} raw {i} {}",
            result(out, |m| hex(&m.to_be_bytes_trimmed_vartime()))
        );
    }
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .expect("usage: client-rsa-diff <certificate directory>");
    cert_section(Path::new(&dir));
    let keys = rsa_keys();
    let wrong = RsaPrivateKey::try_from(&keys[1].1).unwrap();
    for (name, key) in &keys {
        let public = key.to_public_key().unwrap();
        println!("rsa {name} public {}", result(public.to_der(), |d| hex(&d)));
        println!(
            "rsa {name} private-pem-roundtrip {}",
            key.to_pem_str()
                .map(|p| PrivateKey::from_pem_str(&p).is_ok())
                .unwrap_or(false)
        );
        sign_section(name, key, &public);
        certificate_section(name, key);
        crypt_section(name, key, &public, &wrong);
    }
}
