//! The HTTPS certificate setup makes or takes from a PFX, as the PEM files `[https]` names.

use super::Result;
use base64::Engine;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::net::IpAddr;
use std::time::Duration;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoRef};
use x509_cert::TbsCertificate;

/// The longest life every current browser accepts in a certificate a person chose to trust.
const SELF_SIGNED_DAYS: u64 = 825;

/// A certificate with its chain, server certificate first, and its private key, both PEM.
pub struct Pair {
    pub cert: String,
    pub key: String,
    /// The server certificate, DER.
    pub leaf: Vec<u8>,
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

struct SelfSigned {
    subject: Name,
    names: GeneralNames,
}

impl BuilderProfile for SelfSigned {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _: SubjectPublicKeyInfoRef<'_>,
        _: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
        let basic = BasicConstraints {
            ca: false,
            path_len_constraint: None,
        };
        let subject = tbs.subject();
        Ok(vec![
            basic.to_extension(subject, &[])?,
            KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(subject, &[])?,
            ExtendedKeyUsage(vec![SERVER_AUTH
                .parse()
                .map_err(x509_cert::der::Error::from)?])
            .to_extension(subject, &[])?,
            SubjectAltName(self.names.clone()).to_extension(subject, &[])?,
        ])
    }
}

/// A new key and a certificate for `names`, signed by that key.
pub fn self_signed(names: &[String]) -> Result<Pair> {
    let failed = |e: &dyn std::fmt::Display| format!("making a certificate failed: {e}");
    let random = ring::rand::SystemRandom::new();
    let key = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &random,
    )
    .map_err(|e| failed(&e))?;
    let signer =
        <p256::ecdsa::SigningKey as p256::pkcs8::DecodePrivateKey>::from_pkcs8_der(key.as_ref())
            .map_err(|e| failed(&e))?;
    let mut serial = [0u8; 16];
    ring::rand::SecureRandom::fill(&random, &mut serial).map_err(|e| failed(&e))?;
    // A serial number is a positive integer that starts with no zero byte.
    serial[0] = serial[0] & 0x7f | 0x40;

    let alternatives = names
        .iter()
        .map(|n| match n.parse::<IpAddr>() {
            Ok(ip) => Ok(GeneralName::from(ip)),
            Err(_) => x509_cert::der::asn1::Ia5String::new(n).map(GeneralName::DnsName),
        })
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| failed(&e))?;
    let first = names.first().map_or("web-access", String::as_str);
    // A common name holds 64 characters; browsers read the alternative names alone.
    let common: String = first.chars().take(64).collect();
    let profile = SelfSigned {
        subject: format!("CN={common}").parse().map_err(|e| failed(&e))?,
        names: alternatives,
    };
    let validity =
        x509_cert::time::Validity::from_now(Duration::from_secs(SELF_SIGNED_DAYS * 86_400))
            .map_err(|e| failed(&e))?;
    let public = SubjectPublicKeyInfo::from_key(signer.verifying_key()).map_err(|e| failed(&e))?;
    let serial = x509_cert::serial_number::SerialNumber::new(&serial).map_err(|e| failed(&e))?;
    let cert = CertificateBuilder::new(profile, serial, validity, public)
        .and_then(|b| b.build::<_, p256::ecdsa::DerSignature>(&signer))
        .map_err(|e| failed(&e))?;
    let leaf = x509_cert::der::Encode::to_der(&cert).map_err(|e| failed(&e))?;
    Ok(Pair {
        cert: pem("CERTIFICATE", &leaf),
        key: pem("PRIVATE KEY", key.as_ref()),
        leaf,
    })
}

/// The certificate, its chain and its key from a PFX.
pub fn from_pfx(data: &[u8], password: &str) -> Result<Pair> {
    let contents = bergshamra_pkcs12::parse_pkcs12(data, password).map_err(|e| {
        let e = e.to_string();
        if e.contains("MAC") {
            "The password does not open that PFX.".to_owned()
        } else {
            format!("That PFX cannot be read ({e}). Export it again with AES256-SHA256 encryption, or give PEM files instead.")
        }
    })?;
    let [key] = contents.private_keys.as_slice() else {
        return Err(format!(
            "That PFX holds {} private keys; it must hold the certificate with its one private key.",
            contents.private_keys.len()
        ));
    };
    let mut certs = contents.certificates;
    let provider = crate::tls::provider();
    let leaf = certs
        .iter()
        .position(|c| {
            let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.to_vec()));
            rustls::sign::CertifiedKey::from_der(
                vec![CertificateDer::from(c.clone())],
                key,
                &provider,
            )
            .is_ok()
        })
        .ok_or("No certificate in that PFX belongs to its private key.")?;
    let mut chain = vec![certs.remove(leaf)];
    // Issuers in order, as TLS sends them. A self-signed root is left out: browsers have it.
    while let Some(next) = issuer_of(&chain[chain.len() - 1], &certs) {
        chain.push(certs.remove(next));
    }
    Ok(Pair {
        cert: chain.iter().map(|c| pem("CERTIFICATE", c)).collect(),
        key: pem("PRIVATE KEY", key),
        leaf: chain.swap_remove(0),
    })
}

fn issuer_of(cert: &[u8], among: &[Vec<u8>]) -> Option<usize> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert).ok()?;
    among.iter().position(|c| {
        x509_parser::parse_x509_certificate(c).is_ok_and(|(_, c)| {
            c.subject().as_raw() == cert.issuer().as_raw()
                && c.subject().as_raw() != c.issuer().as_raw()
        })
    })
}

/// Whether browsers accept this certificate for `address`, as far as names go.
pub fn covers(leaf: &[u8], address: &str) -> bool {
    let leaf = CertificateDer::from(leaf);
    let (Ok(cert), Ok(name)) = (
        rustls::server::ParsedCertificate::try_from(&leaf),
        ServerName::try_from(address),
    ) else {
        return false;
    };
    rustls::client::verify_server_name(&cert, &name).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;

    #[test]
    fn a_self_signed_certificate_serves_its_names_and_no_others() {
        let names = ["access.corp.test".to_owned(), "10.0.0.5".to_owned()];
        let pair = self_signed(&names).unwrap();
        for name in &names {
            assert!(covers(&pair.leaf, name), "{name}");
        }
        assert!(!covers(&pair.leaf, "other.corp.test"));
        let s = crate::certs::summary(&pair.leaf);
        assert_eq!(s["self_signed"], true);
        assert!(crate::certs::usable(&pair.leaf));
        // The key belongs to the certificate, and no two are alike.
        rustls::sign::CertifiedKey::from_der(
            vec![CertificateDer::from_pem_slice(pair.cert.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(pair.key.as_bytes()).unwrap(),
            &crate::tls::provider(),
        )
        .unwrap();
        assert_ne!(self_signed(&names).unwrap().key, pair.key);
    }

    /// `tests/fixtures/chain.pfx`, written by OpenSSL 3: a server certificate, the root, then the
    /// intermediate between them. Its password is `fixture`.
    #[test]
    fn a_pfx_gives_its_chain_in_order_without_the_root() {
        let data = include_bytes!("../../tests/fixtures/chain.pfx");
        let pair = from_pfx(data, "fixture").unwrap();
        assert!(covers(&pair.leaf, "access.corp.test"));
        let certs: Vec<_> = CertificateDer::pem_slice_iter(pair.cert.as_bytes())
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].as_ref(), pair.leaf);
        PrivateKeyDer::from_pem_slice(pair.key.as_bytes()).unwrap();
        for (data, password) in [
            (&data[..], "wrong"),
            (&data[..], ""),
            (&b"text"[..], "fixture"),
        ] {
            assert!(from_pfx(data, password).is_err());
        }
        assert!(from_pfx(data, "wrong").err().unwrap().contains("password"));
    }
}
