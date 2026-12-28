// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use foreign_types::ForeignTypeRef;
use openssl::pkey::{HasPublic, PKeyRef, Private};
use openssl::pkey_ctx::PkeyCtx;
use serde::Deserialize;
use std::ptr;
use zeroize::Zeroizing;

use super::cipher::check_rsa_service_size;
use super::{hybrid, key};
use crate::error::openssl_error;
use crate::primitives::parameters::Parameters;
use crate::primitives::{Context, SecretHex, ServiceResult};

/// Key and ciphertext lengths in bytes for each Module-Lattice-Based
/// Key-Encapsulation Mechanism (ML-KEM) parameter set in FIPS 203 Table 3.
#[derive(Clone, Copy)]
pub(super) struct MlKemSizes {
    pub(super) public: usize,
    pub(super) private: usize,
    pub(super) ciphertext: usize,
}

/// FIPS 203 Table 3: every ML-KEM parameter set shares a 32-byte secret.
pub(super) const ML_KEM_SECRET_BYTES: usize = 32;

const ML_KEM_512: MlKemSizes = MlKemSizes {
    public: 800,
    private: 1632,
    ciphertext: 768,
};
pub(super) const ML_KEM_768: MlKemSizes = MlKemSizes {
    public: 1184,
    private: 2400,
    ciphertext: 1088,
};
pub(super) const ML_KEM_1024: MlKemSizes = MlKemSizes {
    public: 1568,
    private: 3168,
    ciphertext: 1568,
};

const ML_KEM: [(&str, MlKemSizes); 3] = [
    ("ML-KEM-512", ML_KEM_512),
    ("ML-KEM-768", ML_KEM_768),
    ("ML-KEM-1024", ML_KEM_1024),
];

pub(super) fn ml_kem_sizes(name: &str) -> Option<MlKemSizes> {
    ML_KEM
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, sizes)| *sizes)
}

/// Match names case-insensitively and return the provider's spelling.
pub(crate) fn canonical(name: &str) -> Result<&'static str, crate::Error> {
    if name.eq_ignore_ascii_case("RSA-RSASVE") {
        return Ok("RSA-RSASVE");
    }
    ML_KEM
        .iter()
        .map(|(known, _)| *known)
        .find(|known| known.eq_ignore_ascii_case(name))
        .or_else(|| hybrid::find(name).map(hybrid::Hybrid::name))
        .ok_or_else(|| "Unsupported KEM algorithm.".into())
}

/// The direction of a key encapsulation operation.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Generate a shared secret and a ciphertext for the recipient's public
    /// key.
    #[default]
    Encapsulate,
    /// Recover the sender's shared secret with the private key.
    Decapsulate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) action: Action,
    /// A PEM key: public to encapsulate, private to decapsulate.
    pub(crate) key_pem: Option<Zeroizing<String>>,
    /// A raw hybrid key in the provider's layout: public to encapsulate,
    /// private to decapsulate.
    pub(crate) key_hex: Option<SecretHex>,
    pub(crate) ciphertext_hex: Option<SecretHex>,
    pub(crate) purpose: Option<String>,
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    let algorithm = canonical(&request.algorithm)?;
    let hybrid = hybrid::find(algorithm);
    if let Some(hybrid) = hybrid {
        hybrid.check_policy(context)?;
    }
    if context.approved_only && request.purpose.as_deref() != Some("key-establishment") {
        return Err(
            "Approved-only key encapsulation requires purpose key-establishment (a Keymason rule)."
                .into(),
        );
    }
    if (request.action == Action::Decapsulate) != request.ciphertext_hex.is_some() {
        return Err("Decapsulate requires ciphertext_hex; encapsulate does not accept it.".into());
    }
    if let Some(hybrid) = hybrid {
        if request.key_pem.is_some() {
            return Err("Hybrid keys have no PEM form; supply key_hex.".into());
        }
        let key = request
            .key_hex
            .as_ref()
            .ok_or("Hybrid key encapsulation requires key_hex.")?;
        return if request.action == Action::Encapsulate {
            let public = key.decode(hybrid.public_bytes())?;
            hybrid::encapsulate(context, hybrid, &public.expose())
        } else {
            let private = key.decode(hybrid.private_bytes())?;
            let ciphertext = request
                .ciphertext_hex
                .as_ref()
                .ok_or("Missing ciphertext.")?
                .decode(hybrid.ciphertext_bytes())?;
            hybrid::decapsulate(context, hybrid, &private.expose(), &ciphertext.expose())
        };
    }
    if request.key_hex.is_some() {
        return Err("key_hex applies only to hybrid KEMs; supply key_pem.".into());
    }
    let pem = request
        .key_pem
        .as_ref()
        .ok_or("This KEM requires key_pem.")?;
    let key_type = if algorithm == "RSA-RSASVE" {
        "RSA"
    } else {
        algorithm
    };
    if request.action == Action::Encapsulate {
        // OpenSSL requires `EVP_PKEY_public_check` before encapsulation. Keep
        // the validation in `key::public` (Common Vulnerabilities and
        // Exposures (CVE) entry CVE-2026-31790).
        let key = key::public(context, pem, key_type, false)?;
        let (operation, ciphertext_bytes, secret_bytes) = kem_shape(context, &key, algorithm)?;
        encapsulate_with(context, &key, operation, ciphertext_bytes, secret_bytes)
    } else {
        let key = key::private(context, pem, key_type)?;
        let (operation, ciphertext_bytes, secret_bytes) = kem_shape(context, &key, algorithm)?;
        let ciphertext = request
            .ciphertext_hex
            .as_ref()
            .ok_or("Missing ciphertext.")?
            .decode(ciphertext_bytes)?;
        if ciphertext.len() != ciphertext_bytes {
            return Err(format!(
                "{algorithm} decapsulation requires a {ciphertext_bytes}-byte ciphertext."
            )
            .into());
        }
        let secret =
            decapsulate_with(context, &key, operation, &ciphertext.expose(), secret_bytes)?;
        Ok(ServiceResult::Bytes {
            data_hex: SecretHex::encode_secret(&secret)?,
        })
    }
}

/// RSA secret-value encapsulation (RSA-SVE) uses the modulus width for
/// both outputs. ML-KEM uses the lengths for its parameter set.
fn kem_shape<T: HasPublic>(
    context: &Context,
    key: &PKeyRef<T>,
    algorithm: &str,
) -> Result<(Option<&'static str>, usize, usize), crate::Error> {
    if algorithm == "RSA-RSASVE" {
        check_rsa_service_size(context, key, false)?;
        return Ok((Some("RSASVE"), key.size(), key.size()));
    }
    let sizes = ml_kem_sizes(algorithm).ok_or("Unsupported KEM algorithm.")?;
    Ok((None, sizes.ciphertext, ML_KEM_SECRET_BYTES))
}

fn kem_operation<T>(
    context: &Context,
    key: &PKeyRef<T>,
    encapsulate: bool,
    operation: Option<&str>,
) -> Result<PkeyCtx<T>, crate::Error> {
    let mut kem = key::operation(context, key)?;
    let initialized = unsafe {
        if encapsulate {
            openssl_sys::EVP_PKEY_encapsulate_init(kem.as_ptr(), ptr::null())
        } else {
            openssl_sys::EVP_PKEY_decapsulate_init(kem.as_ptr(), ptr::null())
        }
    };
    if initialized != 1 {
        return Err(openssl_error("KEM initialization"));
    }
    key::check_operation(context, &kem)?;
    if let Some(operation) = operation {
        let mut parameters = Parameters::default();
        parameters.text(c"operation", operation)?;
        key::set_parameters(&mut kem, &mut parameters)?;
    }
    Ok(kem)
}

/// Encapsulates to a validated public key. The output must have exactly the
/// parameter set's sizes.
pub(super) fn encapsulate_with<T: HasPublic>(
    context: &Context,
    key: &PKeyRef<T>,
    operation: Option<&str>,
    ciphertext_bytes: usize,
    secret_bytes: usize,
) -> Result<ServiceResult, crate::Error> {
    let kem = kem_operation(context, key, true, operation)?;
    let mut ciphertext = vec![0; ciphertext_bytes];
    let mut ciphertext_length = ciphertext.len();
    let mut secret = Zeroizing::new(vec![0; secret_bytes]);
    let mut secret_length = secret.len();
    if unsafe {
        openssl_sys::EVP_PKEY_encapsulate(
            kem.as_ptr(),
            ciphertext.as_mut_ptr(),
            &mut ciphertext_length,
            secret.as_mut_ptr(),
            &mut secret_length,
        )
    } != 1
        || ciphertext_length != ciphertext_bytes
        || secret_length != secret_bytes
    {
        let _ = openssl::error::ErrorStack::get();
        return Err("Encapsulation failed; output was withheld.".into());
    }
    Ok(ServiceResult::Encapsulation {
        ciphertext_hex: hex::encode(&ciphertext),
        shared_secret_hex: SecretHex::encode_secret(&secret)?,
    })
}

/// Decapsulates a ciphertext of exactly the parameter set's size.
pub(super) fn decapsulate_with(
    context: &Context,
    key: &PKeyRef<Private>,
    operation: Option<&str>,
    ciphertext: &[u8],
    secret_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    let kem = kem_operation(context, key, false, operation)?;
    let mut secret = Zeroizing::new(vec![0; secret_bytes]);
    let mut secret_length = secret.len();
    if unsafe {
        openssl_sys::EVP_PKEY_decapsulate(
            kem.as_ptr(),
            secret.as_mut_ptr(),
            &mut secret_length,
            ciphertext.as_ptr(),
            ciphertext.len(),
        )
    } != 1
        || secret_length != secret_bytes
    {
        let _ = openssl::error::ErrorStack::get();
        return Err("Decapsulation failed; output was withheld.".into());
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use crate::primitives::ServiceResult;
    use crate::primitives::public_key::{kem, key};
    use crate::primitives::test_utils::{
        bytes, context, encapsulation, key_pair, post_quantum_vectors, raw_private_pem, request,
        text,
    };
    use serde_json::{Value, json};

    #[test]
    fn ml_kem_decapsulates_published_cases_and_round_trips_in_both_profiles() {
        let vectors = post_quantum_vectors();
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let kem = |value: Value| kem::execute(&request(value), &provider);
            // Decapsulation cases of the Automated Cryptographic Validation
            // Protocol (ACVP), valid and modified (implicit rejection).
            for case in &vectors.ml_kem_decapsulation {
                let algorithm = text(case, "algorithm");
                let private = raw_private_pem(&provider, algorithm, text(case, "private_key_hex"));
                let secret = bytes(
                    kem(
                        json!({"algorithm":algorithm,"action":"decapsulate","key_pem":private,
                        "ciphertext_hex":text(case, "ciphertext_hex"),"purpose":"key-establishment"}),
                    )
                    .unwrap(),
                );
                assert_eq!(
                    hex::encode(&*secret.expose()),
                    text(case, "shared_secret_hex"),
                    "{algorithm} {}",
                    text(case, "case")
                );
            }
            // FIPS 203 Table 3 ciphertext sizes. Every set has a 32-byte secret.
            for (algorithm, ciphertext_bytes) in [
                ("ML-KEM-512", 768),
                ("ML-KEM-768", 1088),
                ("ML-KEM-1024", 1568),
            ] {
                let (private, public) = key_pair(&provider, algorithm, None, None);
                for (pem, action) in [
                    (&*private, "validate-private"),
                    (&public, "validate-public"),
                ] {
                    let result = key::execute(
                        &request(json!({"algorithm":algorithm,"action":action,"key_pem":pem})),
                        &provider,
                    )
                    .unwrap();
                    assert!(
                        matches!(result, ServiceResult::KeyValidation { valid: true, .. }),
                        "{algorithm} {action}"
                    );
                }
                let (ciphertext, secret) = encapsulation(kem(json!({"algorithm":algorithm,
                    "action":"encapsulate","key_pem":public,"purpose":"key-establishment"})));
                assert_eq!(
                    (ciphertext.len(), secret.len()),
                    (2 * ciphertext_bytes, 64),
                    "{algorithm}"
                );
                let decapsulate = |ciphertext: &str| {
                    kem(
                        json!({"algorithm":algorithm,"action":"decapsulate","key_pem":&*private,
                        "ciphertext_hex":ciphertext,"purpose":"key-establishment"}),
                    )
                };
                assert_eq!(
                    hex::encode(&*bytes(decapsulate(&ciphertext).unwrap()).expose()),
                    secret,
                    "{algorithm}"
                );
                let short = decapsulate(&ciphertext[2..]).err().unwrap();
                assert!(short.message().contains("byte ciphertext"), "{short}");
                assert!(decapsulate(&format!("{ciphertext}00")).is_err());
                for value in [
                    json!({"algorithm":algorithm,"action":"encapsulate","key_hex":"00",
                        "purpose":"key-establishment"}),
                    json!({"algorithm":algorithm,"action":"encapsulate","key_pem":public,
                        "ciphertext_hex":ciphertext,"purpose":"key-establishment"}),
                ] {
                    assert!(kem(value.clone()).is_err(), "{value}");
                }
                let unpurposed = kem(json!({"algorithm":algorithm,"action":"encapsulate",
                    "key_pem":public}));
                assert_eq!(unpurposed.is_err(), approved_only, "{algorithm}");
            }
        }
    }
}
