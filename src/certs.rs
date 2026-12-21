//! RDP server certificates an administrator trusts for one server: what is shown before trusting
//! one, and how one is named.
//!
//! A server whose certificate the CA bundle does not vouch for (a self-signed one, one from a CA
//! the proxy was not given, one for another name) is refused, and the certificate it presented is
//! kept. An administrator who reads its details can trust exactly that certificate, by its SHA-256,
//! for that server alone. A later connection that meets a different certificate is refused again and
//! asks again.

use serde_json::{json, Value};

/// The SHA-256 of a certificate's DER.
pub fn sha256(der: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, der);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// A SHA-256 as people compare it: upper-case hex pairs joined by colons.
pub fn fingerprint(sha: &[u8; 32]) -> String {
    sha.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// A SHA-256 given as 64 hex digits, with or without colons or spaces between the pairs.
pub fn parse_fingerprint(s: &str) -> Option<[u8; 32]> {
    let hex: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect();
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Whether a refused certificate can be trusted by its digest: the handshake's signature is still
/// checked against its key, which needs an X.509 v3 certificate the TLS library can read.
pub fn usable(der: &[u8]) -> bool {
    use x509_parser::prelude::FromDer;
    matches!(
        x509_parser::certificate::X509Certificate::from_der(der),
        Ok((rest, cert)) if rest.is_empty() && cert.version() == x509_parser::x509::X509Version::V3
    )
}

/// What an administrator reads before trusting a certificate: its subject, issuer, validity (Unix
/// seconds), names and SHA-256. A certificate that does not parse is named by its digest alone.
pub fn summary(der: &[u8]) -> Value {
    use x509_parser::prelude::FromDer;
    let sha = fingerprint(&sha256(der));
    let Ok((_, cert)) = x509_parser::certificate::X509Certificate::from_der(der) else {
        return json!({ "sha256": sha, "readable": false });
    };
    let names: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .map(|n| match n {
                    x509_parser::extensions::GeneralName::DNSName(d) => (*d).to_owned(),
                    x509_parser::extensions::GeneralName::IPAddress(ip) => ip_text(ip),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    json!({
        "sha256": sha,
        "readable": true,
        "subject": subject,
        "issuer": issuer,
        "self_signed": subject == issuer,
        "names": names,
        "not_before": cert.validity().not_before.timestamp(),
        "not_after": cert.validity().not_after.timestamp(),
        "serial": cert.raw_serial_as_string(),
    })
}

fn ip_text(raw: &[u8]) -> String {
    match raw.len() {
        4 => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(raw).unwrap_or_default()).to_string(),
        16 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(raw).unwrap_or_default()).to_string(),
        _ => format!("{raw:02x?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::CertificateDer;

    fn fixture() -> Vec<u8> {
        CertificateDer::pem_slice_iter(include_bytes!("../tests/fixtures/server-cert.pem"))
            .next()
            .unwrap()
            .unwrap()
            .as_ref()
            .to_vec()
    }

    #[test]
    fn a_fingerprint_reads_back_in_any_common_spelling() {
        let sha = sha256(&fixture());
        let shown = fingerprint(&sha);
        assert_eq!(shown.len(), 95);
        assert_eq!(parse_fingerprint(&shown), Some(sha));
        assert_eq!(
            parse_fingerprint(&shown.replace(':', "").to_lowercase()),
            Some(sha)
        );
        assert_eq!(parse_fingerprint(&shown[3..]), None);
        assert_eq!(parse_fingerprint(&"zz".repeat(32)), None);
        assert_eq!(parse_fingerprint(&"é".repeat(32)), None);
    }

    #[test]
    fn a_self_signed_server_certificate_is_summarized_and_usable() {
        let der = fixture();
        assert!(usable(&der));
        let s = summary(&der);
        assert_eq!(s["readable"], true);
        assert_eq!(s["self_signed"], true);
        assert_eq!(s["sha256"], fingerprint(&sha256(&der)));
        assert!(s["not_after"].as_i64().unwrap() > s["not_before"].as_i64().unwrap());
        assert!(s["subject"].as_str().unwrap().contains("CN="));
    }

    #[test]
    fn bytes_that_are_not_a_certificate_are_named_by_their_digest_only() {
        assert!(!usable(b"not a certificate"));
        let s = summary(b"not a certificate");
        assert_eq!(s["readable"], false);
        assert_eq!(s["sha256"], fingerprint(&sha256(b"not a certificate")));
    }
}
