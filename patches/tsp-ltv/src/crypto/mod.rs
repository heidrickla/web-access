//! Cryptographic primitives for certificate and signature verification.
//!
//! Provides digest algorithms, signature verification, and OID mappings
//! used by the TSP, OCSP, CRL, and trust store modules.

pub mod algorithm;
pub mod verify;

#[cfg(test)]
pub(crate) mod test_support {
    use der::asn1::{BitString, Null};
    use rsa::pkcs1v15::{Signature, SigningKey};
    use rsa::pkcs8::EncodePublicKey as _;
    use rsa::signature::{SignatureEncoding, Signer as _};
    use rsa::{PrivateKey, PublicKey};
    use sha2::Sha256;
    use spki::{AlgorithmIdentifier, SignatureAlgorithmIdentifier, SignatureBitStringEncoding};

    // Adapt rsa's signing types to the x509-cert 0.2 fixture builder.
    pub(crate) struct CertificateSigner(SigningKey<Sha256>);

    impl CertificateSigner {
        pub(crate) fn new(key: PrivateKey) -> Self {
            Self(SigningKey::new(key))
        }

        pub(crate) fn sign(&self, message: &[u8]) -> Signature {
            self.0.sign(message)
        }

        pub(crate) fn public_key_info(
            key: &PrivateKey,
        ) -> spki::Result<spki::SubjectPublicKeyInfoOwned> {
            spki::SubjectPublicKeyInfoOwned::from_key(CertificatePublicKey(PublicKey::from(key)))
        }
    }

    #[derive(Clone)]
    pub(crate) struct CertificatePublicKey(PublicKey);

    impl spki::EncodePublicKey for CertificatePublicKey {
        fn to_public_key_der(&self) -> spki::Result<der::Document> {
            let encoded = self
                .0
                .to_public_key_der()
                .map_err(|_| spki::Error::KeyMalformed)?;
            der::Document::try_from(encoded.as_bytes()).map_err(Into::into)
        }
    }

    impl signature::Keypair for CertificateSigner {
        type VerifyingKey = CertificatePublicKey;

        fn verifying_key(&self) -> Self::VerifyingKey {
            CertificatePublicKey(PublicKey::from(self.0.as_ref()))
        }
    }

    impl SignatureAlgorithmIdentifier for CertificateSigner {
        type Params = Null;

        const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Null> = AlgorithmIdentifier {
            oid: const_oid::db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
            parameters: Some(Null),
        };
    }

    pub(crate) struct CertificateSignature(Signature);

    impl signature::Signer<CertificateSignature> for CertificateSigner {
        fn try_sign(&self, message: &[u8]) -> Result<CertificateSignature, signature::Error> {
            self.0
                .try_sign(message)
                .map(CertificateSignature)
                .map_err(|_| signature::Error::new())
        }
    }

    impl SignatureBitStringEncoding for CertificateSignature {
        fn to_bitstring(&self) -> der::Result<BitString> {
            BitString::from_bytes(&self.0.to_bytes())
        }
    }
}
