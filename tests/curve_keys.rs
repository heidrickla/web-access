//! Synthetic checks for the key adapters used by XML signatures.
use bergshamra_dsig::{sign::sign, verify::verify, DsigContext};
use bergshamra_keys::{loader, KeysManager};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn private_der(seed: &[u8; 32]) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(seed);
    der
}

fn context(key: bergshamra_keys::Key) -> DsigContext {
    let mut keys = KeysManager::new();
    keys.add_key(key);
    DsigContext::new(keys)
}

fn template(payload: &str) -> String {
    format!(
        r##"<Root ID="fixture"><Data>{payload}</Data><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519"/><ds:Reference URI="#fixture"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature></Root>"##
    )
}

#[test]
fn ed25519_imports_sign_and_verify_the_same_xml() {
    for seed_byte in 0..16 {
        let der = private_der(&[seed_byte; 32]);
        let private = loader::load_ed25519_private_pkcs8_der(&der).unwrap();
        let public_der = private.to_spki_der().unwrap();
        let public = loader::load_ed25519_public_spki_der(&public_der).unwrap();
        let signer = context(private);
        let verifier = context(public);
        let wrong = context(
            loader::load_ed25519_private_pkcs8_der(&private_der(&[seed_byte + 32; 32])).unwrap(),
        );
        for len in [0, 1, 2, 31, 32, 255, 1024, 4096] {
            let signed = sign(&signer, &template(&"x".repeat(len))).unwrap();
            assert!(verify(&verifier, &signed).unwrap().is_valid());
            assert!(!verify(&wrong, &signed).unwrap().is_valid());
            let changed = signed.replace("<Data>", "<Data>changed");
            assert!(!verify(&verifier, &changed).unwrap().is_valid());
            println!(
                "XML-DIFF {seed_byte:02}-{len:04} {}",
                hex(ring::digest::digest(&ring::digest::SHA256, signed.as_bytes()).as_ref())
            );
        }
    }
}

#[test]
fn ed25519_key_import_preserves_rfc8032_public_bytes_and_refuses_truncation() {
    let seed = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let der = private_der(&seed);
    let key = loader::load_ed25519_private_pkcs8_der(&der).unwrap();
    let public = key.to_spki_der().unwrap();
    assert_eq!(
        hex(&public[12..]),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    assert_eq!(
        loader::load_pem_auto(
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &der)
            )
            .as_bytes(),
            None,
        )
        .unwrap()
        .to_spki_der()
        .unwrap(),
        public
    );
    assert_eq!(
        loader::load_spki_der(&public)
            .unwrap()
            .to_spki_der()
            .unwrap(),
        public
    );
    for end in 0..der.len() {
        assert!(loader::load_ed25519_private_pkcs8_der(&der[..end]).is_err());
    }
    for end in 0..public.len() {
        assert!(loader::load_ed25519_public_spki_der(&public[..end]).is_err());
    }
}

#[test]
fn x25519_key_imports_preserve_public_components_and_refuse_wrong_lengths() {
    for seed_byte in 0..32 {
        let key = loader::load_x25519_private_raw(&[seed_byte; 32]).unwrap();
        let public_der = key.data.export_public().unwrap();
        let public = &public_der[public_der.len() - 32..];
        let public_key = loader::load_x25519_public_raw(public).unwrap();
        assert_eq!(public_key.data.export_public().unwrap(), public_der);
        println!("X-DIFF {seed_byte:02} {}", hex(public));
    }
    for len in [0, 1, 31, 33, 64] {
        assert!(loader::load_x25519_private_raw(&vec![0; len]).is_err());
        assert!(loader::load_x25519_public_raw(&vec![0; len]).is_err());
    }
}
