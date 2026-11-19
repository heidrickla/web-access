//! Prints, one line per case, what the browser client's crates do with certificates and RSA keys,
//! so two builds (rsa 0.10.0-rc.18 and 0.10.0) can be compared line by line by run.sh.
//!
//! cert: the parse ironrdp-web does on the RDCleanPath certificate (x509-cert, then the
//! subjectPublicKey BIT STRING it hands to CredSSP), the same certificate through picky, and every
//! truncation and single-byte corruption of it.
//! rsa: picky's PKCS#1 v1.5 signing and verification, certificate building and chain verification,
//! rsa's PKCS#1 v1.5 and OAEP encryption and decryption, and the raw private operation winscard's
//! emulated card signs with (called here through rsa's hazmat API, as winscard calls it), on fixed
//! keys, fixed messages and a seeded generator.
//! picky: the two code paths patches/picky edits, key generation and the SSH private-key encoder.
//! unbalanced: a private key whose primes are 768 and 1280 bits, imported as winscard imports a
//! card key; rsa 0.10.0 refuses it, rsa 0.10.0-rc.18 took it.
#![allow(deprecated)] // RsaPrivateKey and RsaPublicKey are the names both rsa versions accept.

use std::fmt::Write as _;
use std::path::Path;

use picky::hash::HashAlgorithm;
use picky::key::{PrivateKey, PublicKey};
use picky::pem::Pem;
use picky::signature::SignatureAlgorithm;
use picky::ssh::private_key::SshPrivateKey;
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

/// The OpenSSH encoding of a key, on one line, and whether it decodes back to the same key.
fn ssh_view(key: &PrivateKey) -> String {
    result(SshPrivateKey::try_from(key.clone()), |k| {
        result(k.to_string(), |text| {
            let back = SshPrivateKey::from_pem_str(&text, None).is_ok_and(|b| b == k);
            format!("roundtrip={back} {}", text.replace(['\r', '\n'], "|"))
        })
    })
}

/// picky's edits for rsa 0.10.0: PrivateKey::generate_rsa (src/key/mod.rs, the primes copied out
/// of `Odd<BoxedUint>`) and the RSA arm of the SSH private-key encoder (src/ssh/encode.rs). The
/// generated keys are random, so their lines record properties, not bytes.
fn picky_edit_section(keys: &[(&'static str, PrivateKey)]) {
    for (name, key) in keys {
        println!("picky ssh-encode {name} {}", ssh_view(key));
    }
    for i in 0..3u32 {
        let line = result(PrivateKey::generate_rsa(2048), |key| {
            let public = key.to_public_key().unwrap();
            let bits = result(RsaPrivateKey::try_from(&key), |k| k.size().to_string());
            let algo = SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256);
            let verify = result(algo.sign(b"generated", &key), |sig| {
                result(algo.verify(&public, b"generated", &sig), |()| String::new())
            });
            // The encoding itself is random with the key; keep its status and the round trip.
            let ssh = ssh_view(&key);
            let ssh = ssh.split(' ').take(3).collect::<Vec<_>>().join(" ");
            format!("bytes=[{bits}] sign-verify=[{verify}] ssh=[{ssh}]")
        });
        println!("picky generate-rsa 2048 {i} {line}");
    }
}

fn big(hex: &str) -> BoxedUint {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    BoxedUint::from_be_slice_vartime(&bytes)
}

// A 2048-bit key with 768- and 1280-bit primes, made once from a fixed seed (e = 65537).
const UNBALANCED_N: &str = "b5a3a07f449481cfb04927d6e776812a72496635e597c2edf548641b3c768efec57318c72a4f340188b9f5eb5beb1166aa206c9dd2a453089f07a10236415cb24fc1e0b9e8328c15bb69c0388ce426482bc15fafd0a2fbd6200931b7bc4d3d1a4fbf03d64adc2904e284c4aa078e656cca70ea3bc0d092c7b412d6c8fe1e5b0b528aadd16c813aa3cb4760fa40ce537c1697f4aa5d170cbcbdfcadc1ba52c0e99a7e62a8f81eb31f086a176539228ada58b55980c938cead68b012d5da221f9068210afb5ba4f141e66d71e4377dfefdf6c694d5fee3c1fb0ab7b0dc8997384850652f9982ba80359dfddf84ee72d2bf0837541d8dfe193259d93fdbae8a7c01";
const UNBALANCED_D: &str = "1d6de3ccdb0008c1980eb24817d1292a5c6c0205ccd6383cb5176e88c47f72645afa19534e4a98e2d569492becafa5c3c6e00c03ccce2d048ce7aa86f6381987167468d9c0d7a26a1efc5faadf40fe918642b02331f59b975cdcc07e6ecc40e5ad2f324d9e7da5031a388cd94d0ea318b367c5786c2d6be4ac52be145ec4d91861e4a453bd80dc7c40044d4f44d7c1fbb4159ff4e51fef77d7d11d931869081858dcbdf414759751a974aab85ee5106407c31b8bf6dab209e463f11384372943b5651bb19e1b25605325e2ca0a5e539d791b06e8098cb8e12983ec917fa7b36d3bd440d0e5b1a8f9980ed74ac9f9cce5958608454fcece05c9014e0eb75867d5";
const UNBALANCED_P: &str = "c4e5ae72db9ae66aaac728a120abaa009c142f1e485efbd67111d24f746a5ba563f13b14a23d0cc00cf3c3a2539f2ee8f1bafd9cc3de5f9fb00390734f03ee8e343f4ccb5c761ef7367d51554904c097dc113c08ad3e7d507fb073c52cdcd6f7";
const UNBALANCED_Q: &str = "ec29762cf43cb6b2fae8d3f3f98eec4283e2d37c5592921a4df3eff3d494c477e926ce1d8029d7632d5db442dfe2daf5a32cb98faa29d10a433738fd9768f64949d751f2462adfbea8663ab9ac6fba20f9d8fec0db741e07c3168fdfa06c6fbb4ff76f3ce3315eb6b34e283009959e17a783720db7ebb6ad7e36e6b30bc227868cd8d346797674678cc9e7433b8727d791d5b3e63b90b0396883a5bac6f92ec7";

/// The one behavior change for smart-card keys: rsa 0.10.0's from_components wants each of two
/// primes to fit in half the modulus, so a card key with unbalanced primes no longer imports, and
/// every operation on it (picky signing, winscard's raw private operation) fails at the import.
fn unbalanced_section() {
    let name = "rsa unbalanced-768-1280";
    let (n, e, d) = (
        big(UNBALANCED_N),
        BoxedUint::from(65537u32),
        big(UNBALANCED_D),
    );
    let primes = vec![big(UNBALANCED_P), big(UNBALANCED_Q)];
    let key = match PrivateKey::from_rsa_components(&n, &e, &d, &primes) {
        Ok(k) => k,
        Err(e) => return println!("{name} picky-key err {e}"),
    };
    println!(
        "{name} picky-key {}",
        result(key.to_pem_str(), |p| p.replace('\n', "|"))
    );
    println!(
        "{name} from-components {}",
        result(RsaPrivateKey::from_components(n, e, d, primes), |k| k
            .size()
            .to_string())
    );
    // winscard: RsaPrivateKey::try_from(&auth_pk), then rsa_decrypt_and_check on the padded digest.
    let import = RsaPrivateKey::try_from(&key);
    println!(
        "{name} import {}",
        result(import.as_ref().map_err(ToString::to_string), |k| k
            .size()
            .to_string())
    );
    if let Ok(private) = &import {
        let mut rng = Seeded::new("unbalanced raw");
        let mut input = vec![0u8; private.size()];
        rng.try_fill_bytes(&mut input[1..]).unwrap();
        let c = BoxedUint::from_be_slice_vartime(&input);
        let out = rsa::hazmat::rsa_decrypt_and_check(private, None::<&mut Seeded>, &c);
        println!(
            "{name} raw {}",
            result(out, |m| hex(&m.to_be_bytes_trimmed_vartime()))
        );
    }
    let public = key.to_public_key().unwrap();
    let algo = SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256);
    println!(
        "{name} sign {}",
        result(algo.sign(b"card", &key), |sig| format!(
            "{} verify=[{}]",
            hex(&sig),
            result(algo.verify(&public, b"card", &sig), |()| String::new())
        ))
    );
    println!("{name} ssh-encode {}", ssh_view(&key));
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
    picky_edit_section(&keys);
    unbalanced_section();
}
