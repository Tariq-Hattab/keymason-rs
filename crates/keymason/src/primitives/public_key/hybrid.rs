// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keys, ciphertexts and shared secrets must match OpenSSL's component order.
//! The Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM) comes first
//! for X25519 and X448. The elliptic curve (EC) Diffie-Hellman (ECDH) part
//! comes first for P-256 and P-384.
//!
//! OpenSSL 3.5.9 cannot import or export P-256 or P-384 hybrid private keys.
//! For those groups we generate and validate keys, export public keys and
//! decapsulate through the provider's separate services. Encapsulation and
//! all X25519 and X448 operations use the provider's hybrid service.

use super::{kem, key, key_exchange};
use crate::primitives::parameters::Parameters;
use crate::primitives::{Context, SecretHex, ServiceResult};
use crate::util::secret_memory::SecretBytes;
use foreign_types::ForeignTypeRef;
use openssl::pkey::{PKey, PKeyRef, Private, Public};
use std::ffi::CStr;
use std::ptr::{self, NonNull};

pub(crate) struct Hybrid {
    name: &'static str,
    ml_kem: &'static str,
    ml_kem_sizes: kem::MlKemSizes,
    /// Key type of the classical part.
    classical: &'static str,
    /// Named group of an EC part.
    group: Option<&'static str>,
    /// Public key bytes of the classical part: an uncompressed EC point or a
    /// raw X25519 or X448 key. A ciphertext carries an ephemeral one.
    classical_public: usize,
    /// Private key and shared secret bytes of the classical part.
    classical_secret: usize,
    /// Whether Keymason allows this group under its approved-only policy.
    approved: bool,
}

const HYBRIDS: [Hybrid; 4] = [
    Hybrid {
        name: "X25519MLKEM768",
        ml_kem: "ML-KEM-768",
        ml_kem_sizes: kem::ML_KEM_768,
        classical: "X25519",
        group: None,
        classical_public: 32,
        classical_secret: 32,
        approved: true,
    },
    Hybrid {
        name: "X448MLKEM1024",
        ml_kem: "ML-KEM-1024",
        ml_kem_sizes: kem::ML_KEM_1024,
        classical: "X448",
        group: None,
        classical_public: 56,
        classical_secret: 56,
        approved: false,
    },
    Hybrid {
        name: "SecP256r1MLKEM768",
        ml_kem: "ML-KEM-768",
        ml_kem_sizes: kem::ML_KEM_768,
        classical: "EC",
        group: Some("prime256v1"),
        classical_public: 65,
        classical_secret: 32,
        approved: true,
    },
    Hybrid {
        name: "SecP384r1MLKEM1024",
        ml_kem: "ML-KEM-1024",
        ml_kem_sizes: kem::ML_KEM_1024,
        classical: "EC",
        group: Some("secp384r1"),
        classical_public: 97,
        classical_secret: 48,
        approved: true,
    },
];

pub(crate) fn find(name: &str) -> Option<&'static Hybrid> {
    HYBRIDS
        .iter()
        .find(|hybrid| hybrid.name.eq_ignore_ascii_case(name))
}

impl Hybrid {
    pub(crate) fn name(&self) -> &'static str {
        self.name
    }

    pub(crate) fn public_bytes(&self) -> usize {
        self.ml_kem_sizes.public + self.classical_public
    }

    pub(crate) fn private_bytes(&self) -> usize {
        self.ml_kem_sizes.private + self.classical_secret
    }

    pub(crate) fn ciphertext_bytes(&self) -> usize {
        self.ml_kem_sizes.ciphertext + self.classical_public
    }

    fn secret_bytes(&self) -> usize {
        kem::ML_KEM_SECRET_BYTES + self.classical_secret
    }

    fn ml_kem_first(&self) -> bool {
        self.group.is_none()
    }

    /// Apply the library's group restriction before invoking the provider.
    pub(crate) fn check_policy(&self, context: &Context) -> Result<(), crate::Error> {
        if context.approved_only && !self.approved {
            return Err(format!(
                "{} is unavailable in approved-only mode under Keymason's group policy.",
                self.name
            )
            .into());
        }
        Ok(())
    }

    /// Return the ML-KEM component first regardless of the order in the
    /// encoded input.
    fn split<'a>(
        &self,
        joined: &'a [u8],
        ml_kem: usize,
        classical: usize,
    ) -> Result<(&'a [u8], &'a [u8]), crate::Error> {
        if joined.len() != ml_kem + classical {
            return Err(format!(
                "{} input must be exactly {} bytes.",
                self.name,
                ml_kem + classical
            )
            .into());
        }
        Ok(if self.ml_kem_first() {
            joined.split_at(ml_kem)
        } else {
            let (classical, ml_kem) = joined.split_at(classical);
            (ml_kem, classical)
        })
    }

    fn join(&self, ml_kem: &[u8], classical: &[u8]) -> Result<SecretBytes, crate::Error> {
        let (first, second) = if self.ml_kem_first() {
            (ml_kem, classical)
        } else {
            (classical, ml_kem)
        };
        let mut joined = SecretBytes::zeroed(first.len() + second.len())?;
        {
            let mut view = joined.expose_mut();
            view[..first.len()].copy_from_slice(first);
            view[first.len()..].copy_from_slice(second);
        }
        Ok(joined)
    }
}

/// Reads an octet-string key parameter of exactly `length` bytes.
pub(super) fn octets<T>(
    key: &PKeyRef<T>,
    name: &CStr,
    length: usize,
) -> Result<SecretBytes, crate::Error> {
    let mut value = SecretBytes::zeroed(length)?;
    let mut written = 0;
    let read = unsafe {
        openssl_sys::EVP_PKEY_get_octet_string_param(
            key.as_ptr(),
            name.as_ptr(),
            value.expose_mut().as_mut_ptr(),
            length,
            &mut written,
        )
    };
    if read != 1 || written != length {
        let _ = openssl::error::ErrorStack::get();
        return Err("The provider did not export a key part of the expected size.".into());
    }
    Ok(value)
}

/// The private scalar of an EC key as `length` big-endian bytes.
pub(super) fn scalar(key: &PKeyRef<Private>, length: usize) -> Result<SecretBytes, crate::Error> {
    struct SecretNumber(NonNull<openssl_sys::BIGNUM>);
    impl Drop for SecretNumber {
        fn drop(&mut self) {
            unsafe { openssl_sys::BN_clear_free(self.0.as_ptr()) };
        }
    }
    let mut raw = ptr::null_mut();
    if unsafe { openssl_sys::EVP_PKEY_get_bn_param(key.as_ptr(), c"priv".as_ptr(), &mut raw) } != 1
    {
        return Err("The provider did not export the EC private scalar.".into());
    }
    let number = SecretNumber(NonNull::new(raw).ok_or("The EC private scalar is missing.")?);
    let mut value = SecretBytes::zeroed(length)?;
    let size = i32::try_from(length).map_err(|_| "EC scalar size is too large.")?;
    if unsafe {
        openssl_sys::BN_bn2binpad(number.0.as_ptr(), value.expose_mut().as_mut_ptr(), size)
    } != size
    {
        return Err("The EC private scalar exceeds its group size.".into());
    }
    Ok(value)
}

pub(super) fn generate_part(
    context: &Context,
    algorithm: &str,
    group: Option<&str>,
) -> Result<PKey<Private>, crate::Error> {
    let mut generator = key::generation(context, algorithm)?;
    generator.keygen_init().map_err(|error| error.to_string())?;
    key::check_operation(context, &generator)?;
    if let Some(group) = group {
        let mut parameters = Parameters::default();
        parameters.text(c"group", group)?;
        key::set_parameters(&mut generator, &mut parameters)?;
    }
    let part = generator.keygen().map_err(|error| error.to_string())?;
    key::check(context, &part, algorithm, false)?;
    Ok(part)
}

/// Generate the components separately because OpenSSL cannot export this
/// hybrid private key.
fn generate_parts(
    context: &Context,
    hybrid: &Hybrid,
    group: &str,
) -> Result<(SecretBytes, SecretBytes), crate::Error> {
    let sizes = hybrid.ml_kem_sizes;
    let ml_kem = generate_part(context, hybrid.ml_kem, None)?;
    let ec = generate_part(context, hybrid.classical, Some(group))?;
    let private = hybrid.join(
        &octets(&ml_kem, c"priv", sizes.private)?.expose(),
        &scalar(&ec, hybrid.classical_secret)?.expose(),
    )?;
    let public = hybrid.join(
        &octets(&ml_kem, c"encoded-pub-key", sizes.public)?.expose(),
        &octets(&ec, c"encoded-pub-key", hybrid.classical_public)?.expose(),
    )?;
    Ok((private, public))
}

fn public_part(
    context: &Context,
    algorithm: &str,
    group: Option<&str>,
    bytes: &[u8],
) -> Result<PKey<Public>, crate::Error> {
    if group.is_some() && bytes.first() != Some(&super::composite::UNCOMPRESSED_POINT) {
        return Err("The EC part must be an uncompressed point.".into());
    }
    let mut parameters = Parameters::default();
    parameters.bytes(c"pub", bytes)?;
    if let Some(group) = group {
        parameters.text(c"group", group)?;
    }
    let part = key::from_data(
        context,
        algorithm,
        openssl_sys::EVP_PKEY_PUBLIC_KEY,
        &mut parameters,
    )?;
    key::check(context, &part, algorithm, false)?;
    Ok(part)
}

/// An EC part holds only its scalar, so it has no public or pairwise check.
fn private_part(
    context: &Context,
    algorithm: &str,
    group: Option<&str>,
    bytes: &[u8],
) -> Result<PKey<Private>, crate::Error> {
    let mut parameters = Parameters::default();
    if let Some(group) = group {
        parameters.text(c"group", group)?;
        parameters.big_endian(c"priv", bytes)?;
    } else {
        parameters.bytes(c"priv", bytes)?;
    }
    let part = key::from_data(
        context,
        algorithm,
        openssl_sys::EVP_PKEY_KEYPAIR,
        &mut parameters,
    )?;
    key::validate_private(context, &part, algorithm, group.is_none())?;
    Ok(part)
}

/// Validates the ML-KEM part and an EC part, then imports the key into the
/// provider's hybrid service. The hybrid has the size of its ML-KEM part.
/// Every X25519 or X448 public key of the right size is valid, as Request for
/// Comments (RFC) 7748 states. The provider rejects one of small order when it
/// derives an all-zero secret.
fn import_public(
    context: &Context,
    hybrid: &Hybrid,
    public: &[u8],
) -> Result<PKey<Public>, crate::Error> {
    let sizes = hybrid.ml_kem_sizes;
    let (ml_kem, classical) = hybrid.split(public, sizes.public, hybrid.classical_public)?;
    let ml_kem = public_part(context, hybrid.ml_kem, None, ml_kem)?;
    key::check_bits(context, &ml_kem)?;
    if let Some(group) = hybrid.group {
        public_part(context, hybrid.classical, Some(group), classical)?;
    }
    let mut parameters = Parameters::default();
    parameters.bytes(c"pub", public)?;
    key::from_data(
        context,
        hybrid.name,
        openssl_sys::EVP_PKEY_PUBLIC_KEY,
        &mut parameters,
    )
}

/// Validates the ML-KEM part of an X25519 or X448 hybrid private key. Then it
/// imports the key into the provider's hybrid service, which derives its
/// public key.
fn import_private(
    context: &Context,
    hybrid: &Hybrid,
    private: &[u8],
) -> Result<PKey<Private>, crate::Error> {
    let sizes = hybrid.ml_kem_sizes;
    let (ml_kem, _) = hybrid.split(private, sizes.private, hybrid.classical_secret)?;
    let ml_kem = private_part(context, hybrid.ml_kem, None, ml_kem)?;
    key::check_bits(context, &ml_kem)?;
    let mut parameters = Parameters::default();
    parameters.bytes(c"priv", private)?;
    key::from_data(
        context,
        hybrid.name,
        openssl_sys::EVP_PKEY_KEYPAIR,
        &mut parameters,
    )
}

/// ECDH with the curve generator yields only the x-coordinate of the public
/// point. Two points share that coordinate. Use the pairwise check to select
/// the one that matches the private scalar.
fn ec_public(
    context: &Context,
    group: &str,
    scalar: &[u8],
    length: usize,
) -> Result<SecretBytes, crate::Error> {
    let private = private_part(context, "EC", Some(group), scalar)?;
    let generator = octets(&private, c"generator", length)?;
    let generator = public_part(context, "EC", Some(group), &generator.expose())?;
    let x = key_exchange::derive(context, &private, &generator, "EC", None)?;
    for prefix in [0x02, 0x03] {
        let mut parameters = Parameters::default();
        parameters.text(c"group", group)?;
        parameters.text(c"point-format", "uncompressed")?;
        parameters.big_endian(c"priv", scalar)?;
        parameters.bytes(c"pub", &[&[prefix][..], &x.expose()[..]].concat())?;
        let pair: PKey<Private> = key::from_data(
            context,
            "EC",
            openssl_sys::EVP_PKEY_KEYPAIR,
            &mut parameters,
        )?;
        if key::validate_private(context, &pair, "EC", true).is_ok() {
            return octets(&pair, c"encoded-pub-key", length);
        }
        let _ = openssl::error::ErrorStack::get();
    }
    Err("The EC private scalar has no public point.".into())
}

/// Checks a public key with each part's checks and the provider's hybrid import.
pub(crate) fn validate_public(
    context: &Context,
    hybrid: &Hybrid,
    public: &[u8],
) -> Result<ServiceResult, crate::Error> {
    hybrid.check_policy(context)?;
    let key = import_public(context, hybrid, public)?;
    Ok(ServiceResult::KeyValidation {
        valid: true,
        key_bits: key.bits(),
    })
}

/// Validate both components and return the public key. OpenSSL reports the
/// ML-KEM component's size in bits for the entire hybrid.
pub(crate) fn public_from_private(
    context: &Context,
    hybrid: &Hybrid,
    private: &[u8],
) -> Result<(SecretBytes, u32), crate::Error> {
    hybrid.check_policy(context)?;
    let public = match hybrid.group {
        Some(group) => {
            let sizes = hybrid.ml_kem_sizes;
            let (ml_kem_private, ec_private) =
                hybrid.split(private, sizes.private, hybrid.classical_secret)?;
            let ml_kem = private_part(context, hybrid.ml_kem, None, ml_kem_private)?;
            key::check_bits(context, &ml_kem)?;
            hybrid.join(
                &octets(&ml_kem, c"encoded-pub-key", sizes.public)?.expose(),
                &ec_public(context, group, ec_private, hybrid.classical_public)?.expose(),
            )?
        }
        None => {
            let key = import_private(context, hybrid, private)?;
            octets(&key, c"encoded-pub-key", hybrid.public_bytes())?
        }
    };
    let key = import_public(context, hybrid, &public.expose())?;
    Ok((public, key.bits()))
}

pub(crate) fn generate(context: &Context, hybrid: &Hybrid) -> Result<ServiceResult, crate::Error> {
    hybrid.check_policy(context)?;
    let (private, public) = match hybrid.group {
        Some(group) => generate_parts(context, hybrid, group)?,
        None => {
            let mut generator = key::generation(context, hybrid.name)?;
            generator.keygen_init().map_err(|error| error.to_string())?;
            key::check_operation(context, &generator)?;
            let key = generator.keygen().map_err(|error| error.to_string())?;
            (
                octets(&key, c"priv", hybrid.private_bytes())?,
                octets(&key, c"encoded-pub-key", hybrid.public_bytes())?,
            )
        }
    };
    import_public(context, hybrid, &public.expose())?;
    Ok(ServiceResult::RawKeyPair {
        private_key_hex: SecretHex::encode_secret(&private.expose())?,
        public_key_hex: hex::encode(&*public.expose()),
    })
}

pub(crate) fn encapsulate(
    context: &Context,
    hybrid: &Hybrid,
    public: &[u8],
) -> Result<ServiceResult, crate::Error> {
    hybrid.check_policy(context)?;
    let key = import_public(context, hybrid, public)?;
    kem::encapsulate_with(
        context,
        &key,
        None,
        hybrid.ciphertext_bytes(),
        hybrid.secret_bytes(),
    )
}

pub(crate) fn decapsulate(
    context: &Context,
    hybrid: &Hybrid,
    private: &[u8],
    ciphertext: &[u8],
) -> Result<ServiceResult, crate::Error> {
    hybrid.check_policy(context)?;
    if hybrid.group.is_none() {
        let key = import_private(context, hybrid, private)?;
        let secret = kem::decapsulate_with(context, &key, None, ciphertext, hybrid.secret_bytes())?;
        return Ok(ServiceResult::Bytes {
            data_hex: SecretHex::encode_secret(&secret)?,
        });
    }
    let sizes = hybrid.ml_kem_sizes;
    let (ml_kem_private, classical_private) =
        hybrid.split(private, sizes.private, hybrid.classical_secret)?;
    let (ml_kem_ciphertext, peer) =
        hybrid.split(ciphertext, sizes.ciphertext, hybrid.classical_public)?;
    let ml_kem = private_part(context, hybrid.ml_kem, None, ml_kem_private)?;
    key::check_bits(context, &ml_kem)?;
    let classical = private_part(context, hybrid.classical, hybrid.group, classical_private)?;
    let peer = public_part(context, hybrid.classical, hybrid.group, peer)?;
    let ml_kem_secret = kem::decapsulate_with(
        context,
        &ml_kem,
        None,
        ml_kem_ciphertext,
        kem::ML_KEM_SECRET_BYTES,
    )?;
    let classical_secret =
        key_exchange::derive(context, &classical, &peer, hybrid.classical, None)?;
    if classical_secret.len() != hybrid.classical_secret {
        return Err("The key exchange returned an unexpected secret size.".into());
    }
    let secret = hybrid.join(&ml_kem_secret, &classical_secret.expose())?;
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode_secret(&secret.expose())?,
    })
}

#[cfg(test)]
mod tests {
    use crate::primitives::ServiceResult;
    use crate::primitives::public_key::{kem, key};
    use crate::primitives::test_utils::{bytes, context, encapsulation, key_pair, request};
    use serde_json::{Value, json};

    /// The draft (`draft-ietf-tls-ecdhe-mlkem-05`) supplies no test vectors.
    /// These cases check generated keys only.
    #[test]
    fn hybrid_kems_round_trip_and_reject_damaged_keys() {
        // Public key, private key, ciphertext and secret bytes of each hybrid, and
        // where its ML-KEM ciphertext part starts.
        let sizes = |algorithm: &str| match algorithm {
            "X25519MLKEM768" => (1216, 2432, 1120, 64, 0),
            "SecP256r1MLKEM768" => (1249, 2432, 1153, 64, 65),
            "X448MLKEM1024" => (1624, 3224, 1624, 88, 0),
            "SecP384r1MLKEM1024" => (1665, 3216, 1665, 80, 97),
            other => panic!("{other}"),
        };
        let unrestricted = context(false);
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let kem = |value: Value| kem::execute(&request(value), &provider);
            let generate = |algorithm: &str| {
                key::execute(
                    &request(json!({"algorithm":algorithm,"action":"generate"})),
                    &provider,
                )
            };
            for algorithm in [
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "X448MLKEM1024",
                "SecP384r1MLKEM1024",
            ] {
                let decapsulate = |private: &str, ciphertext: &str| {
                    kem(
                        json!({"algorithm":algorithm,"action":"decapsulate","key_hex":private,
                        "ciphertext_hex":ciphertext,"purpose":"key-establishment"}),
                    )
                };
                let key_action = |action: &str, key: &str| {
                    key::execute(
                        &request(json!({"algorithm":algorithm,"action":action,"key_hex":key})),
                        &provider,
                    )
                };
                // Only the unrestricted library accepts this group.
                if approved_only && algorithm == "X448MLKEM1024" {
                    // A key pair and a ciphertext made in unrestricted mode.
                    let ServiceResult::RawKeyPair {
                        private_key_hex,
                        public_key_hex,
                    } = key::execute(
                        &request(json!({"algorithm":algorithm,"action":"generate"})),
                        &unrestricted,
                    )
                    .unwrap()
                    else {
                        panic!("Expected a raw key pair")
                    };
                    let private = private_key_hex.0.to_string();
                    let (ciphertext, _) = encapsulation(kem::execute(
                        &request(json!({"algorithm":algorithm,"action":"encapsulate",
                            "key_hex":public_key_hex,"purpose":"key-establishment"})),
                        &unrestricted,
                    ));
                    let error = decapsulate(&private, &ciphertext).err().unwrap();
                    assert!(
                        error
                            .message()
                            .contains("unavailable in approved-only mode"),
                        "{error}"
                    );
                    assert!(generate(algorithm).is_err(), "{algorithm}");
                    let error = key_action("export-public", &private).err().unwrap();
                    assert!(
                        error
                            .message()
                            .contains("unavailable in approved-only mode"),
                        "{error}"
                    );
                    continue;
                }
                let (public_bytes, private_bytes, ciphertext_bytes, secret_bytes, ml_kem_offset) =
                    sizes(algorithm);

                let ServiceResult::RawKeyPair {
                    private_key_hex,
                    public_key_hex,
                } = generate(&algorithm.to_ascii_lowercase()).unwrap()
                else {
                    panic!("Expected a raw key pair")
                };
                let private = private_key_hex.0.to_string();
                assert_eq!(
                    (public_key_hex.len(), private.len()),
                    (2 * public_bytes, 2 * private_bytes),
                    "{algorithm}"
                );
                // The provider reports the hybrid's size as its ML-KEM part's.
                let ml_kem = if algorithm.ends_with("768") {
                    "ML-KEM-768"
                } else {
                    "ML-KEM-1024"
                };
                let (_, ml_kem_public) = key_pair(&provider, ml_kem, None, None);
                let ml_kem_bits = match key::execute(
                    &request(
                        json!({"algorithm":ml_kem,"action":"validate-public","key_pem":ml_kem_public}),
                    ),
                    &provider,
                )
                .unwrap()
                {
                    ServiceResult::KeyValidation { key_bits, .. } => key_bits,
                    _ => panic!("Expected a key validation"),
                };
                for (action, key) in [
                    ("validate-public", public_key_hex.as_str()),
                    ("validate-private", private.as_str()),
                ] {
                    let validation = key_action(action, key).unwrap();
                    assert!(
                        matches!(validation, ServiceResult::KeyValidation { valid: true, key_bits }
                            if key_bits == ml_kem_bits),
                        "{algorithm} {action}"
                    );
                }
                let ServiceResult::RawPublicKey {
                    public_key_hex: exported,
                } = key_action("export-public", &private).unwrap()
                else {
                    panic!("Expected a raw public key")
                };
                assert_eq!(exported, public_key_hex, "{algorithm}");
                // These are rejected: an ML-KEM coefficient of at least q, as
                // the modulus check of FIPS 203 finds, and a short key. For an
                // EC part, a point off the curve and a zero scalar are rejected.
                let public = hex::decode(&public_key_hex).unwrap();
                let mut large_coefficient = public.clone();
                large_coefficient[ml_kem_offset] = 0xff;
                large_coefficient[ml_kem_offset + 1] |= 0x0f;
                let mut rejected = vec![
                    ("validate-public", hex::encode(&large_coefficient)),
                    ("validate-public", public_key_hex[2..].to_string()),
                    ("validate-private", private[2..].to_string()),
                    ("export-public", private[2..].to_string()),
                ];
                if ml_kem_offset != 0 {
                    let mut off_curve = public;
                    off_curve[1] ^= 1;
                    let mut zero_scalar = hex::decode(&private).unwrap();
                    zero_scalar[..(ml_kem_offset - 1) / 2].fill(0);
                    rejected.push(("validate-public", hex::encode(&off_curve)));
                    rejected.push(("validate-private", hex::encode(&zero_scalar)));
                    rejected.push(("export-public", hex::encode(&zero_scalar)));
                }
                for (action, key) in rejected {
                    assert!(key_action(action, &key).is_err(), "{algorithm} {action}");
                }
                let (ciphertext, secret) = encapsulation(kem(json!({"algorithm":algorithm,
                    "action":"encapsulate","key_hex":public_key_hex,"purpose":"key-establishment"})));
                assert_eq!(
                    (ciphertext.len(), secret.len()),
                    (2 * ciphertext_bytes, 2 * secret_bytes),
                    "{algorithm}"
                );
                assert_eq!(
                    hex::encode(&*bytes(decapsulate(&private, &ciphertext).unwrap()).expose()),
                    secret,
                    "{algorithm}"
                );
                if ml_kem_offset != 0 {
                    for prefix in ["06", "07"] {
                        let other = format!("{prefix}{}", &public_key_hex[2..]);
                        assert!(key_action("validate-public", &other).is_err());
                        assert!(
                            kem(json!({"algorithm":algorithm, "action":"encapsulate",
                            "key_hex":other,"purpose":"key-establishment"}))
                            .is_err()
                        );
                        let other = format!("{prefix}{}", &ciphertext[2..]);
                        assert!(decapsulate(&private, &other).is_err());
                    }
                }
                // A changed ML-KEM ciphertext part gives the implicit-rejection secret.
                let mut altered = hex::decode(&ciphertext).unwrap();
                altered[ml_kem_offset] ^= 1;
                assert_ne!(
                    hex::encode(
                        &*bytes(decapsulate(&private, &hex::encode(&altered)).unwrap()).expose()
                    ),
                    secret,
                    "{algorithm}"
                );
                for value in [
                    json!({"algorithm":algorithm,"action":"encapsulate",
                        "key_hex":&public_key_hex[2..],"purpose":"key-establishment"}),
                    json!({"algorithm":algorithm,"action":"encapsulate",
                        "key_pem":"-----BEGIN PUBLIC KEY-----","purpose":"key-establishment"}),
                    json!({"algorithm":algorithm,"action":"encapsulate",
                        "purpose":"key-establishment"}),
                    json!({"algorithm":algorithm,"action":"decapsulate","key_hex":private,
                        "ciphertext_hex":&ciphertext[2..],"purpose":"key-establishment"}),
                ] {
                    assert!(kem(value.clone()).is_err(), "{value}");
                }
                for value in [
                    json!({"algorithm":algorithm,"action":"validate-public","key_pem":"x"}),
                    json!({"algorithm":algorithm,"action":"generate","group":"prime256v1"}),
                    json!({"algorithm":algorithm,"action":"generate","key_hex":&public_key_hex}),
                    json!({"algorithm":algorithm,"action":"export-public"}),
                    json!({"algorithm":algorithm,"action":"validate-parameters",
                        "key_hex":&public_key_hex}),
                    json!({"algorithm":"ML-KEM-768","action":"validate-public",
                        "key_hex":&public_key_hex}),
                ] {
                    assert!(
                        key::execute(&request(value.clone()), &provider).is_err(),
                        "{value}"
                    );
                }
            }
        }
    }
}
