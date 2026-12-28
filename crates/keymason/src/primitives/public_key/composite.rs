// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Request for Comments (RFC) 10073 assigns object identifier (OID)
//! 1.3.6.1.5.5.7.6.46 to `id-MLDSA65-ECDSA-P384-SHA512`. For the
//! Module-Lattice-Based Digital Signature Algorithm (ML-DSA) component
//! we use ML-DSA-65. Its public key precedes the uncompressed P-384 point.
//!
//! The Public-Key Cryptography Standards (PKCS) #8 encoding uses RFC 5958
//! `OneAsymmetricKey` version 2. It stores the 32-byte ML-DSA-65 seed and
//! an RFC 5915 `ECPrivateKey` without its public key. Section 5.3 of
//! RFC 10073 requires the composite public key. Import checks that both
//! private components reproduce it.
//!
//! Both signatures must verify over `Prefix || Label || 0x00 || SHA-512(M)`.
//! Pure ML-DSA-65 uses the label as its context. The Elliptic Curve Digital
//! Signature Algorithm (ECDSA) uses SHA-384 and DER encoding. Both operations
//! use the provider selected by `context`.

use super::{hybrid, key, signature};
use crate::primitives::{Context, SecretHex, ServiceResult, digest};
use openssl::pkey::PKey;
use pkcs8::der::pem::LineEnding;
use zeroize::Zeroizing;

/// RFC 10073 §2.2: the prefix of every composite message representative.
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 §6: the label of `id-MLDSA65-ECDSA-P384-SHA512`.
pub(crate) const LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";
/// An ML-DSA-65 signature, in bytes (FIPS 204 Table 2).
pub(crate) const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
const SEED_BYTES: usize = 32;
const SCALAR_BYTES: usize = 48;
/// The composite AlgorithmIdentifier: OID 1.3.6.1.5.5.7.6.46, without
/// parameters.
const ALGORITHM: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2e,
];
/// The composite private key before its 96 key bytes: an RFC 5958
/// OneAsymmetricKey of version 2, [`ALGORITHM`] and the OCTET STRING header.
const PRIVATE_KEY_PREFIX: [u8; 21] = [
    0x30, 0x82, 0x08, 0x77, 0x02, 0x01, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05,
    0x07, 0x06, 0x2e, 0x04, 0x60,
];
/// An RFC 5915 P-384 ECPrivateKey without its public key, before its scalar.
const EC_PRIVATE_KEY_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
/// The named curve secp384r1 that ends that ECPrivateKey.
const EC_PRIVATE_KEY_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// The seed and the ECPrivateKey, in bytes.
const KEY_BYTES: usize =
    SEED_BYTES + EC_PRIVATE_KEY_PREFIX.len() + SCALAR_BYTES + EC_PRIVATE_KEY_SUFFIX.len();
/// The `publicKey [1]` header after the key bytes: a BIT STRING of the
/// composite public key, no unused bits.
const PUBLIC_KEY_HEADER: [u8; 5] = [0x81, 0x82, 0x08, 0x02, 0x00];
/// The composite public key: the ML-DSA-65 key, then the uncompressed point.
const PUBLIC_KEY_BYTES: usize = ML_DSA_65_PUBLIC_KEY_BYTES + P384_POINT_BYTES;
/// A PKCS #8 ML-DSA-65 private key in its seed form (RFC 9881), before the seed.
const ML_DSA_65_SEED_PKCS8_PREFIX: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x12, 0x04, 0x22, 0x80, 0x20,
];
/// A PKCS #8 P-384 private key (RFC 5915, RFC 5480), before its ECPrivateKey.
const P384_PKCS8_PREFIX: [u8; 25] = [
    0x30, 0x57, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x40,
];

/// DER SubjectPublicKeyInfo of an ML-DSA-65 key (RFC 9881) before its 1952 key bytes.
const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
/// The length of an ML-DSA-65 public key, in bytes (FIPS 204 Table 2).
const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
/// DER SubjectPublicKeyInfo of a P-384 key (RFC 5480) before its uncompressed point.
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];
/// The length of an uncompressed P-384 point, 0x04 first, in bytes.
const P384_POINT_BYTES: usize = 97;
/// DER SubjectPublicKeyInfo of an RFC 10073 `id-MLDSA65-ECDSA-P384-SHA512`
/// key, before its key. The OID is 1.3.6.1.5.5.7.6.46, without parameters.
/// The key is the ML-DSA-65 public key, then the uncompressed P-384 point.
const HYBRID_SPKI_PREFIX: [u8; 21] = [
    0x30, 0x82, 0x08, 0x12, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2e,
    0x03, 0x82, 0x08, 0x02, 0x00,
];
/// The first byte of an uncompressed elliptic curve point, as section 2.3.3
/// of Standards for Efficient Cryptography (SEC) 1 defines.
/// The hybrid forms 0x06 and 0x07 would give one key a second fingerprint.
pub(super) const UNCOMPRESSED_POINT: u8 = 0x04;

/// Split a composite key into ML-DSA-65 and P-384 `SubjectPublicKeyInfo`
/// values in that order. Return `None` for other key types.
pub(crate) fn hybrid_parts(public_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let key = public_der.strip_prefix(HYBRID_SPKI_PREFIX.as_slice())?;
    if key.len() != ML_DSA_65_PUBLIC_KEY_BYTES + P384_POINT_BYTES {
        return None;
    }
    let (ml_dsa, point) = key.split_at(ML_DSA_65_PUBLIC_KEY_BYTES);
    if point[0] != UNCOMPRESSED_POINT {
        return None;
    }
    Some((
        [ML_DSA_65_SPKI_PREFIX.as_slice(), ml_dsa].concat(),
        [P384_SPKI_PREFIX.as_slice(), point].concat(),
    ))
}

/// Fails unless both parts of the composite public key `public_der` decode
/// in `context`'s provider, and pass its public-key checks. One such check is
/// that the P-384 point is on the curve. Any 1952 bytes encode an ML-DSA-65
/// public key, so that part has only its length to check.
pub(crate) fn check_public_key(context: &Context, public_der: &[u8]) -> Result<(), crate::Error> {
    let (ml_dsa, ecdsa) = hybrid_parts(public_der).ok_or("Not a hybrid public key.")?;
    for (algorithm, part) in [("ML-DSA-65", ml_dsa), ("EC", ecdsa)] {
        let pem = super::pkcs8::public_key_pem(&part)?;
        key::public(context, &pem, algorithm, false).map_err(|error| {
            format!("A part of the composite public key is not a valid key: {error}")
        })?;
    }
    Ok(())
}

/// Combine the ML-DSA-65 and P-384 public keys. Return `None` if either has
/// the wrong type.
pub(crate) fn hybrid_public_key(ml_dsa: &[u8], ecdsa: &[u8]) -> Option<Vec<u8>> {
    let ml_dsa = ml_dsa
        .strip_prefix(ML_DSA_65_SPKI_PREFIX.as_slice())
        .filter(|key| key.len() == ML_DSA_65_PUBLIC_KEY_BYTES)?;
    let point = ecdsa
        .strip_prefix(P384_SPKI_PREFIX.as_slice())
        .filter(|point| point.len() == P384_POINT_BYTES && point[0] == UNCOMPRESSED_POINT)?;
    Some([HYBRID_SPKI_PREFIX.as_slice(), ml_dsa, point].concat())
}

/// One part of a hybrid key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Part {
    /// Pure ML-DSA-65 with an empty context.
    MlDsa65,
    /// ECDSA P-384 with SHA-384, a DER signature.
    EcdsaP384,
}

/// Keep each component in the unencrypted PKCS #8 PEM format the signing
/// service accepts, alongside the composite public key.
pub(crate) struct HybridKey {
    ml_dsa_pem: Zeroizing<String>,
    ecdsa_pem: Zeroizing<String>,
    public_der: Vec<u8>,
}

fn pem(der: &[u8], label: &'static str) -> Result<Zeroizing<String>, crate::Error> {
    pkcs8::SecretDocument::try_from(der.to_vec())
        .and_then(|document| document.to_pem(label, LineEnding::LF))
        .map_err(|_| "Cannot encode a hybrid key part.".into())
}

/// The public key of one part, which the FIPS provider derives from the
/// private key.
fn public_der_of(private_pem: &str, algorithm: &str) -> Result<Vec<u8>, crate::Error> {
    key::private(&Context::new(true)?, private_pem, algorithm)?
        .public_key_to_der()
        .map_err(|_| "The provider rejected a hybrid key part.".into())
}

impl HybridKey {
    /// Generates both parts in `context`'s provider and returns the
    /// composite private key as unencrypted PKCS #8 PEM.
    pub(crate) fn generate(context: &Context) -> Result<Zeroizing<String>, crate::Error> {
        let ml_dsa = hybrid::generate_part(context, "ML-DSA-65", None)?;
        let ecdsa = hybrid::generate_part(context, "EC", Some("secp384r1"))?;
        let seed = hybrid::octets(&ml_dsa, c"seed", SEED_BYTES)?;
        let scalar = hybrid::scalar(&ecdsa, SCALAR_BYTES)?;
        let generated = hybrid_public_key(
            &ml_dsa
                .public_key_to_der()
                .map_err(|error| error.to_string())?,
            &ecdsa
                .public_key_to_der()
                .map_err(|error| error.to_string())?,
        )
        .ok_or("The generated parts are not a hybrid key.")?;
        let der = Zeroizing::new(
            [
                PRIVATE_KEY_PREFIX.as_slice(),
                &seed.expose()[..],
                &EC_PRIVATE_KEY_PREFIX,
                &scalar.expose()[..],
                &EC_PRIVATE_KEY_SUFFIX,
                &PUBLIC_KEY_HEADER,
                &generated[HYBRID_SPKI_PREFIX.len()..],
            ]
            .concat(),
        );
        let pem = pem(&der, "PRIVATE KEY")?;
        // Reconstruct both keys from the stored seed and scalar to check that
        // they reproduce the original public key.
        Self::from_pem(&pem)?.ok_or("The hybrid key does not read back.")?;
        Ok(pem)
    }

    /// Reads an unencrypted composite PKCS #8 private key from PEM. Returns
    /// `None` for other key types. Both components must match the public key.
    pub(crate) fn from_pem(private_pem: &str) -> Result<Option<Self>, crate::Error> {
        let Ok((label, document)) = pkcs8::SecretDocument::from_pem(private_pem) else {
            return Ok(None);
        };
        let der = document.as_bytes();
        // The AlgorithmIdentifier follows the version, after a SEQUENCE header
        // of two or four bytes.
        let composite = [5, 7]
            .into_iter()
            .any(|at| der.get(at..at + ALGORITHM.len()) == Some(ALGORITHM.as_slice()));
        if label != "PRIVATE KEY" || !composite {
            return Ok(None);
        }
        let Some(rest) = der.strip_prefix(PRIVATE_KEY_PREFIX.as_slice()) else {
            return Err("The hybrid private key must hold its public key (RFC 5958 version 2) so that its key pair is checked before it signs.".into());
        };
        let malformed = || crate::Error::from("The hybrid private key is malformed.");
        if rest.len() != KEY_BYTES + PUBLIC_KEY_HEADER.len() + PUBLIC_KEY_BYTES {
            return Err(malformed());
        }
        let (key, stored) = rest.split_at(KEY_BYTES);
        let stored = stored
            .strip_prefix(PUBLIC_KEY_HEADER.as_slice())
            .ok_or_else(malformed)?;
        let (seed, ec_private_key) = key.split_at(SEED_BYTES);
        if !ec_private_key.starts_with(&EC_PRIVATE_KEY_PREFIX)
            || !ec_private_key.ends_with(&EC_PRIVATE_KEY_SUFFIX)
        {
            return Err(malformed());
        }
        let ml_dsa_pem = pem(
            &Zeroizing::new([ML_DSA_65_SEED_PKCS8_PREFIX.as_slice(), seed].concat()),
            "PRIVATE KEY",
        )?;
        let ecdsa_pem = pem(
            &Zeroizing::new([P384_PKCS8_PREFIX.as_slice(), ec_private_key].concat()),
            "PRIVATE KEY",
        )?;
        let public_der = hybrid_public_key(
            &public_der_of(&ml_dsa_pem, "ML-DSA-65")?,
            &public_der_of(&ecdsa_pem, "EC")?,
        )
        .ok_or_else(malformed)?;
        if public_der[HYBRID_SPKI_PREFIX.len()..] != *stored {
            return Err("The hybrid private key does not match its public key; the key file was altered or damaged.".into());
        }
        Ok(Some(Self {
            ml_dsa_pem,
            ecdsa_pem,
            public_der,
        }))
    }

    /// The composite DER SubjectPublicKeyInfo.
    pub(crate) fn public_der(&self) -> &[u8] {
        &self.public_der
    }

    /// The RFC 10073 composite signature of `message`.
    pub(crate) fn sign(&self, context: &Context, message: &[u8]) -> Result<Vec<u8>, crate::Error> {
        let representative = representative(context, message)?;
        let ml_dsa = run(
            context,
            "ML-DSA-65",
            &self.ml_dsa_pem,
            &representative,
            None,
            Some(LABEL),
        )?;
        let ecdsa = run(
            context,
            "ECDSA",
            &self.ecdsa_pem,
            &representative,
            None,
            None,
        )?;
        let (ServiceResult::Bytes { data_hex: ml_dsa }, ServiceResult::Bytes { data_hex: ecdsa }) =
            (ml_dsa, ecdsa)
        else {
            return Err("The signature service returned an unexpected result.".into());
        };
        let ml_dsa = ml_dsa.decode(ML_DSA_65_SIGNATURE_BYTES)?;
        let ecdsa = ecdsa.decode(signature::MAX_P384_SIGNATURE_BYTES)?;
        Ok([&ml_dsa.expose()[..], &ecdsa.expose()[..]].concat())
    }
}

/// An RFC 10073 signature is valid only if both components verify the same
/// message.
pub(crate) fn verify(
    context: &Context,
    public_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, crate::Error> {
    let (ml_dsa, ecdsa) = hybrid_parts(public_der).ok_or("Not a hybrid public key.")?;
    if !(ML_DSA_65_SIGNATURE_BYTES + 1
        ..=ML_DSA_65_SIGNATURE_BYTES + signature::MAX_P384_SIGNATURE_BYTES)
        .contains(&signature.len())
    {
        return Ok(false);
    }
    let (ml_dsa_signature, ecdsa_signature) = signature.split_at(ML_DSA_65_SIGNATURE_BYTES);
    let representative = representative(context, message)?;
    Ok(check(
        context,
        Part::MlDsa65,
        &ml_dsa,
        &representative,
        ml_dsa_signature,
        Some(LABEL),
    )? && check(
        context,
        Part::EcdsaP384,
        &ecdsa,
        &representative,
        ecdsa_signature,
        None,
    )?)
}

fn check(
    context: &Context,
    part: Part,
    part_der: &[u8],
    message: &[u8],
    signature: &[u8],
    label: Option<&[u8]>,
) -> Result<bool, crate::Error> {
    let algorithm = match part {
        Part::MlDsa65 => "ML-DSA-65",
        Part::EcdsaP384 => "ECDSA",
    };
    let public = PKey::public_key_from_der(part_der)
        .and_then(|key| key.public_key_to_pem())
        .map_err(|_| "A hybrid public key part is not valid DER.".to_string())?;
    let public = String::from_utf8(public).map_err(|_| "Public PEM is not UTF-8.".to_string())?;
    match run(
        context,
        algorithm,
        &Zeroizing::new(public),
        message,
        Some(signature),
        label,
    )? {
        ServiceResult::Verification { valid } => Ok(valid),
        _ => Err("The signature service returned an unexpected result.".into()),
    }
}

/// RFC 10073 §2.2 M' with an empty application context: the prefix, the
/// label, a zero length byte and SHA-512 of the message.
pub(crate) fn representative(context: &Context, message: &[u8]) -> Result<Vec<u8>, crate::Error> {
    let request = digest::Request {
        algorithm: "SHA2-512".into(),
        data_hex: SecretHex::encode(message),
        output_bytes: None,
    };
    let ServiceResult::Bytes { data_hex } = digest::execute(&request, context)? else {
        return Err("The digest service returned an unexpected result.".into());
    };
    Ok([PREFIX, LABEL, &[0], &data_hex.decode(64)?.expose()[..]].concat())
}

fn run(
    context: &Context,
    algorithm: &str,
    key_pem: &Zeroizing<String>,
    data: &[u8],
    signature: Option<&[u8]>,
    label: Option<&[u8]>,
) -> Result<ServiceResult, crate::Error> {
    let ecdsa = algorithm == "ECDSA";
    signature::execute(
        &signature::Request {
            algorithm: algorithm.into(),
            action: if signature.is_some() {
                signature::Action::Verify
            } else {
                signature::Action::Sign
            },
            key_pem: key_pem.clone(),
            data_hex: SecretHex::encode(data),
            signature_hex: signature.map(SecretHex::encode),
            digest: ecdsa.then(|| "SHA2-384".into()),
            padding: None,
            salt_bytes: None,
            prehashed: false,
            ffc_validation: None,
            context_hex: label.map(SecretHex::encode),
        },
        context,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::test_utils::context;

    fn approved_only() -> Context {
        crate::provider::init::ensure_test_fips_initialized();
        Context::new(true).unwrap()
    }

    #[test]
    fn a_hybrid_key_signs_under_fips_and_needs_both_parts_to_verify() {
        let context = approved_only();
        let pem = HybridKey::generate(&context).unwrap();
        let key = HybridKey::from_pem(&pem).unwrap().unwrap();
        assert!(hybrid_parts(key.public_der()).is_some());
        let signed = key.sign(&context, b"message").unwrap();
        assert!(verify(&context, key.public_der(), b"message", &signed).unwrap());
        assert!(!verify(&context, key.public_der(), b"messagf", &signed).unwrap());
        // Either part changed, or the ECDSA part missing, fails the whole signature.
        for position in [0, ML_DSA_65_SIGNATURE_BYTES + 8] {
            let mut changed = signed.clone();
            changed[position] ^= 1;
            assert!(!verify(&context, key.public_der(), b"message", &changed).unwrap());
        }
        let ml_dsa_only = &signed[..ML_DSA_65_SIGNATURE_BYTES];
        assert!(!verify(&context, key.public_der(), b"message", ml_dsa_only).unwrap());
        // An ECDSA part longer than any P-384 signature is invalid.
        let long = [signed.as_slice(), &[0; signature::MAX_P384_SIGNATURE_BYTES]].concat();
        assert!(!verify(&context, key.public_der(), b"message", &long).unwrap());
        // Splice in another key's ECDSA signature.
        let other = HybridKey::from_pem(&HybridKey::generate(&context).unwrap())
            .unwrap()
            .unwrap();
        let other_signed = other.sign(&context, b"message").unwrap();
        let spliced = [
            &signed[..ML_DSA_65_SIGNATURE_BYTES],
            &other_signed[ML_DSA_65_SIGNATURE_BYTES..],
        ]
        .concat();
        assert!(!verify(&context, key.public_der(), b"message", &spliced).unwrap());
    }

    /// The DER of an unencrypted PKCS #8 PEM.
    fn der_of(pem: &str) -> Vec<u8> {
        pkcs8::SecretDocument::from_pem(pem)
            .unwrap()
            .1
            .as_bytes()
            .to_vec()
    }

    #[test]
    fn a_hybrid_private_key_holds_its_public_key_and_must_match_it() {
        let context = approved_only();
        let pem = HybridKey::generate(&context).unwrap();
        let key = HybridKey::from_pem(&pem).unwrap().unwrap();
        let der = der_of(&pem);
        // RFC 5958 version 2, ending with the composite public key (RFC 10073 §5.3).
        assert_eq!(der[4..7], [0x02, 0x01, 0x01]);
        let public = &key.public_der()[key.public_der().len() - 2049..];
        assert!(der.ends_with(public));
        // Another key's public key, as a tampered file would hold it, is rejected.
        let other = HybridKey::from_pem(&HybridKey::generate(&context).unwrap())
            .unwrap()
            .unwrap();
        let mut mismatched = der.clone();
        let start = mismatched.len() - 2049;
        mismatched[start..].copy_from_slice(&other.public_der()[other.public_der().len() - 2049..]);
        let error = HybridKey::from_pem(&pem_of(&mismatched)).err().unwrap();
        assert!(
            error.message().contains("does not match its public key"),
            "{error}"
        );
        // Reject a changed scalar even if the public key is intact.
        let mut changed = der.clone();
        changed[21 + SEED_BYTES + EC_PRIVATE_KEY_PREFIX.len() + 20] ^= 1;
        let error = HybridKey::from_pem(&pem_of(&changed)).err().unwrap();
        assert!(
            error.message().contains("does not match its public key"),
            "{error}"
        );
        // A composite key without its public key cannot be checked, so it is rejected.
        let without = [
            &[0x30, 0x71, 0x02, 0x01, 0x00][..],
            &der[7..19],
            &[0x04, 0x60],
            &der[21..21 + 96],
        ]
        .concat();
        let error = HybridKey::from_pem(&pem_of(&without)).err().unwrap();
        assert!(error.message().contains("its public key"), "{error}");
    }

    fn pem_of(der: &[u8]) -> String {
        pem(der, "PRIVATE KEY").unwrap().to_string()
    }

    #[test]
    fn other_private_keys_are_not_read_as_hybrid_keys() {
        let context = approved_only();
        let request = key::Request {
            algorithm: "ML-DSA-65".into(),
            action: key::Action::Generate,
            key_pem: None,
            key_hex: None,
            bits: None,
            subgroup_bits: None,
            group: None,
            ffc_validation: None,
        };
        let ServiceResult::KeyPair {
            private_key_pem, ..
        } = key::execute(&request, &context).unwrap()
        else {
            panic!("a key pair");
        };
        assert!(HybridKey::from_pem(&private_key_pem).unwrap().is_none());
    }

    #[test]
    fn verifies_the_published_rfc_10073_vector() {
        crate::provider::init::ensure_test_fips_initialized();
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/published-composite-mldsa65-p384.json"
        ))
        .unwrap();
        let field =
            |name: &str| openssl::base64::decode_block(vector[name].as_str().unwrap()).unwrap();
        let public = field("pk");
        let (ml_dsa, point) = public.split_at(ML_DSA_65_PUBLIC_KEY_BYTES);
        let key = crate::VerifyingKey::from_hybrid_parts(
            &[ML_DSA_65_SPKI_PREFIX.as_slice(), ml_dsa].concat(),
            &[P384_SPKI_PREFIX.as_slice(), point].concat(),
        )
        .unwrap();
        let message = field("m");
        assert!(key.verify(&message, &field("s")).unwrap());
        assert!(!key.verify(b"another message", &field("s")).unwrap());
        // Keymason signs and verifies with an empty application context.
        assert!(!key.verify(&message, &field("sWithContext")).unwrap());
    }

    #[test]
    fn the_fips_provider_offers_both_hybrid_signature_parts_under_fips_yes() {
        let approved_only = context(true);
        let inventory =
            serde_json::to_value(crate::provider::capabilities::inventory(&approved_only).unwrap())
                .unwrap();
        let offered = |service: &str, name: &str| {
            inventory.as_array().unwrap().iter().any(|entry| {
                entry["service"] == service
                    && entry["names"].as_array().unwrap().iter().any(|alias| {
                        alias
                            .as_str()
                            .is_some_and(|alias| alias.eq_ignore_ascii_case(name))
                    })
                    && entry["provider_properties"]
                        .as_str()
                        .unwrap()
                        .split(',')
                        .any(|property| property.trim() == "fips=yes")
            })
        };
        for (service, name) in [
            ("signature", "ML-DSA-65"),
            ("key-management", "ML-DSA-65"),
            ("signature", "ECDSA"),
            ("key-management", "EC"),
        ] {
            assert!(offered(service, name), "{service} {name}");
        }
    }
}
