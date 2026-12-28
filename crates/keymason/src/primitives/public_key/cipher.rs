// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use foreign_types::ForeignTypeRef;
use openssl::pkey::{HasPublic, PKeyRef};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::Padding;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::key;
use crate::primitives::parameters::{OSSL_PARAM_construct_int, Parameters};
use crate::primitives::{Context, SecretHex, ServiceResult, digest, maximum_input};
/// The direction of an RSA encryption operation.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Encrypts with the public key.
    #[default]
    Encrypt,
    /// Decrypts with the private key.
    Decrypt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) action: Action,
    pub(crate) key_pem: Zeroizing<String>,
    pub(crate) data_hex: SecretHex,
    pub(crate) padding: String,
    pub(crate) digest: Option<String>,
    pub(crate) label_hex: Option<SecretHex>,
    pub(crate) purpose: Option<String>,
}

fn configure_cipher<T: HasPublic>(
    request: &Request,
    context: &Context,
    operation: &mut PkeyCtx<T>,
) -> Result<(), crate::Error> {
    key::check_operation(context, operation)?;
    if context.approved_only
        && (request.padding != "oaep" || request.purpose.as_deref() != Some("key-transport"))
    {
        return Err("Approved-only RSA encryption requires OAEP padding and purpose key-transport (NIST SP 800-56B Rev. 2).".into());
    }
    let expected = match request.padding.as_str() {
        "oaep" => {
            operation
                .set_rsa_padding(Padding::PKCS1_OAEP)
                .map_err(|error| error.to_string())?;
            let name = digest::canonical(
                request
                    .digest
                    .as_deref()
                    .ok_or("OAEP requires an explicit digest.")?,
            )?;
            if name.starts_with("SHAKE") || name.starts_with("KECCAK") {
                return Err("OAEP requires a fixed-length digest.".into());
            }
            let digest = digest::fetch(context, name)?;
            operation
                .set_rsa_oaep_md(&digest)
                .map_err(|error| error.to_string())?;
            operation
                .set_rsa_mgf1_md(&digest)
                .map_err(|error| error.to_string())?;
            if let Some(label) = &request.label_hex {
                // `set_rsa_oaep_label` leaks the label buffer under OpenSSL 3.
                let mut parameters = Parameters::default();
                parameters.bytes(c"oaep-label", &label.decode(maximum_input()?)?.expose())?;
                key::set_parameters(operation, &mut parameters)?;
            }
            Padding::PKCS1_OAEP
        }
        "pkcs1" | "none" if !context.approved_only => {
            if request.digest.is_some() || request.label_hex.is_some() {
                return Err("Digest and label apply only to OAEP.".into());
            }
            let padding = if request.padding == "pkcs1" {
                Padding::PKCS1
            } else {
                Padding::NONE
            };
            operation
                .set_rsa_padding(padding)
                .map_err(|error| error.to_string())?;
            padding
        }
        _ => return Err("Unsupported RSA encryption padding.".into()),
    };
    let mut actual = 0;
    let mut query = unsafe {
        [
            OSSL_PARAM_construct_int(c"pad-mode".as_ptr(), &mut actual),
            openssl_sys::OSSL_PARAM_construct_end(),
        ]
    };
    if unsafe { openssl_sys::EVP_PKEY_CTX_get_params(operation.as_ptr(), query.as_mut_ptr()) } != 1
        || actual != expected.as_raw()
    {
        return Err("RSA service did not select the requested padding.".into());
    }
    Ok(())
}

pub(super) fn check_rsa_service_size<T: HasPublic>(
    context: &Context,
    key: &PKeyRef<T>,
    transport: bool,
) -> Result<(), crate::Error> {
    // Key import alone cannot enforce the size limit. Table 5 of the
    // OpenSSL security policy for certificate #5586 allows 8192 bits
    // for RSA key agreement and caps key transport at 6144 bits.
    // https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf#page=14
    let (operation, allowed): (&str, &[u32]) = if transport {
        ("RSA key transport", &[2048, 3072, 4096, 6144])
    } else {
        ("RSA key agreement", &[2048, 3072, 4096, 6144, 8192])
    };
    if context.approved_only && !allowed.contains(&key.bits()) {
        let sizes = allowed
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "Keymason's approved-only policy rejects {}-bit keys for {operation}. \
             Supported key sizes are {sizes} bits.",
            key.bits()
        )
        .into());
    }
    Ok(())
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    if !request.algorithm.eq_ignore_ascii_case("RSA") {
        return Err("The public-key cipher supports RSA only.".into());
    }
    let input = request.data_hex.decode_bulk(maximum_input()?)?;
    let (mut output, length) = if request.action == Action::Encrypt {
        let key = key::public(context, &request.key_pem, "RSA", false)?;
        check_rsa_service_size(context, &key, true)?;
        let mut operation = key::operation(context, &key)?;
        operation
            .encrypt_init()
            .map_err(|error| error.to_string())?;
        configure_cipher(request, context, &mut operation)?;
        let mut output = Zeroizing::new(vec![0; key.size()]);
        let length = operation
            .encrypt(&input.expose(), Some(&mut output))
            .map_err(|_| "RSA encryption failed.")?;
        (output, length)
    } else {
        let key = key::private(context, &request.key_pem, "RSA")?;
        check_rsa_service_size(context, &key, true)?;
        let mut operation = key::operation(context, &key)?;
        operation
            .decrypt_init()
            .map_err(|error| error.to_string())?;
        configure_cipher(request, context, &mut operation)?;
        let mut output = Zeroizing::new(vec![0; key.size()]);
        let length = operation
            .decrypt(&input.expose(), Some(&mut output))
            .map_err(|_| "RSA decryption failed.")?;
        (output, length)
    };
    if length > output.len() {
        return Err("RSA service returned an invalid output length.".into());
    }
    output.truncate(length);
    // A decrypted transport key is secret. A ciphertext is not.
    let data_hex = match request.action {
        Action::Encrypt => SecretHex::encode(&output),
        Action::Decrypt => SecretHex::encode_secret(&output)?,
    };
    Ok(ServiceResult::Bytes { data_hex })
}

#[cfg(test)]
mod tests {
    use crate::primitives::public_key::{cipher, kem, signature};
    use crate::primitives::test_utils::{bytes, context, key_pair, request};
    use crate::primitives::{SecretHex, ServiceResult, public_key};
    use serde_json::json;
    use std::collections::BTreeSet;
    use zeroize::Zeroizing;

    #[test]
    fn rsa_pss_oaep_and_rsasve_use_generated_keys_in_both_contexts() {
        let unrestricted = context(false);
        for approved_only in [false, true] {
            let context = context(approved_only);
            let (private, public) = key_pair(&context, "RSA", None, Some(2048));
            let mut signing = signature::Request {
                algorithm: "RSA".into(),
                action: signature::Action::Sign,
                key_pem: private.clone(),
                data_hex: SecretHex::encode(b"provider RSA round trip"),
                signature_hex: None,
                digest: Some("SHA256".into()),
                padding: Some("pss".into()),
                salt_bytes: Some(32),
                prehashed: false,
                ffc_validation: None,
                context_hex: None,
            };
            for padding in ["pss", "pkcs1", "x931"] {
                signing.action = signature::Action::Sign;
                signing.key_pem = private.clone();
                signing.signature_hex = None;
                signing.padding = Some(padding.into());
                signing.salt_bytes = (padding == "pss").then_some(32);
                // Approved-only mode verifies X9.31 signatures but only
                // unrestricted mode creates them.
                let signer = if approved_only && padding == "x931" {
                    let error = signature::execute(&signing, &context).err().unwrap();
                    assert!(error.message().contains("FIPS 186-5"), "{error}");
                    &unrestricted
                } else {
                    &context
                };
                let signature = bytes(
                    signature::execute(&signing, signer)
                        .unwrap_or_else(|error| panic!("{padding} signing: {error}")),
                );
                signing.action = signature::Action::Verify;
                signing.key_pem = Zeroizing::new(public.clone());
                signing.signature_hex = Some(SecretHex::encode(&signature.expose()));
                assert!(matches!(
                    signature::execute(&signing, &context).unwrap(),
                    ServiceResult::Verification { valid: true }
                ));
                let mut damaged = signature;
                damaged.expose_mut()[0] ^= 1;
                signing.signature_hex = Some(SecretHex::encode(&damaged.expose()));
                assert!(matches!(
                    signature::execute(&signing, &context).unwrap(),
                    ServiceResult::Verification { valid: false }
                ));
            }
            let mut transport = public_key::cipher::Request {
                algorithm: "RSA".into(),
                action: public_key::cipher::Action::Encrypt,
                key_pem: Zeroizing::new(public.clone()),
                data_hex: SecretHex::encode(&[7; 32]),
                padding: "oaep".into(),
                digest: Some("SHA256".into()),
                label_hex: None,
                purpose: Some("key-transport".into()),
            };
            let ciphertext = bytes(public_key::cipher::execute(&transport, &context).unwrap());
            transport.action = public_key::cipher::Action::Decrypt;
            transport.key_pem = private.clone();
            transport.data_hex = SecretHex::encode(&ciphertext.expose());
            assert_eq!(
                &*bytes(public_key::cipher::execute(&transport, &context).unwrap()).expose(),
                &[7; 32]
            );
            let mut kem = public_key::kem::Request {
                algorithm: "RSA-RSASVE".into(),
                action: public_key::kem::Action::Encapsulate,
                key_pem: Some(Zeroizing::new(public)),
                key_hex: None,
                ciphertext_hex: None,
                purpose: Some("key-establishment".into()),
            };
            let ServiceResult::Encapsulation {
                ciphertext_hex,
                shared_secret_hex,
            } = public_key::kem::execute(&kem, &context).unwrap()
            else {
                panic!("Expected encapsulation")
            };
            kem.action = public_key::kem::Action::Decapsulate;
            kem.key_pem = Some(private);
            kem.ciphertext_hex = Some(SecretHex(ciphertext_hex.into()));
            assert_eq!(
                &*bytes(public_key::kem::execute(&kem, &context).unwrap()).expose(),
                &*shared_secret_hex.decode(256).unwrap().expose()
            );
        }
    }

    #[test]
    fn oaep_and_rsasve_failures_are_uniform_and_bounded() {
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let (private, public) = key_pair(&provider, "RSA", None, Some(2048));
            let encrypt = |data: &[u8], label: Option<&str>, digest: &str| {
                let mut value = json!({"algorithm":"RSA","action":"encrypt","key_pem":public,
                    "data_hex":hex::encode(data),"padding":"oaep","digest":digest,"purpose":"key-transport"});
                if let Some(label) = label {
                    value["label_hex"] = json!(label);
                }
                cipher::execute(&request(value), &provider)
            };
            let decrypt = |ciphertext: &[u8], label: Option<&str>, digest: &str| {
                let mut value = json!({"algorithm":"RSA","action":"decrypt","key_pem":&*private,
                    "data_hex":hex::encode(ciphertext),"padding":"oaep","digest":digest,"purpose":"key-transport"});
                if let Some(label) = label {
                    value["label_hex"] = json!(label);
                }
                cipher::execute(&request(value), &provider)
            };
            let ciphertext = bytes(encrypt(&[9; 32], Some("6c6162656c"), "SHA256").unwrap());
            assert_eq!(
                &*bytes(decrypt(&ciphertext.expose(), Some("6c6162656c"), "SHA256").unwrap())
                    .expose(),
                &[9; 32]
            );
            let mut damaged = ciphertext.expose().to_vec();
            damaged[10] ^= 1;
            let mut errors = BTreeSet::new();
            for outcome in [
                decrypt(&ciphertext.expose(), Some("6f74686572"), "SHA256"),
                decrypt(&ciphertext.expose(), None, "SHA256"),
                decrypt(&ciphertext.expose(), Some("6c6162656c"), "SHA384"),
                decrypt(&damaged, Some("6c6162656c"), "SHA256"),
                decrypt(&[0xff; 256], Some("6c6162656c"), "SHA256"),
            ] {
                errors.insert(
                    outcome
                        .err()
                        .expect("OAEP decryption must fail")
                        .to_string(),
                );
            }
            assert_eq!(
                errors.into_iter().collect::<Vec<_>>(),
                ["RSA decryption failed."]
            );
            // Optimal asymmetric encryption padding (OAEP) with SHA-256 carries
            // at most k - 2*hLen - 2 = 190 message bytes.
            assert!(encrypt(&[1; 190], None, "SHA256").is_ok());
            assert_eq!(
                encrypt(&[1; 191], None, "SHA256").err().unwrap().message(),
                "RSA encryption failed."
            );

            // Raw RSA needs a full-width input below the modulus.
            for (padding, data) in [
                ("pkcs1", "00".to_string()),
                ("none", format!("00{}", "01".repeat(255))),
            ] {
                let outcome = cipher::execute(
                    &request(
                        json!({"algorithm":"RSA","action":"encrypt","key_pem":public,
                        "data_hex":data,"padding":padding}),
                    ),
                    &provider,
                );
                assert_eq!(outcome.is_err(), approved_only, "{padding}");
            }
            let unpurposed = cipher::execute(
                &request(
                    json!({"algorithm":"RSA","action":"encrypt","key_pem":public,
                    "data_hex":"00","padding":"oaep","digest":"SHA256"}),
                ),
                &provider,
            );
            assert_eq!(unpurposed.is_err(), approved_only);

            let kem = |action: &str, ciphertext: Option<String>| {
                let mut value = json!({"algorithm":"RSA-RSASVE","action":action,
                    "key_pem": if action == "encapsulate" { public.clone() } else { private.to_string() },
                    "purpose":"key-establishment"});
                if let Some(ciphertext) = ciphertext {
                    value["ciphertext_hex"] = json!(ciphertext);
                }
                kem::execute(&request(value), &provider)
            };
            let ServiceResult::Encapsulation {
                ciphertext_hex,
                shared_secret_hex,
            } = kem("encapsulate", None).unwrap()
            else {
                panic!("encapsulation")
            };
            assert_eq!(
                (ciphertext_hex.len(), shared_secret_hex.0.len()),
                (512, 512)
            );
            for invalid in [
                ciphertext_hex[..510].to_string(),
                format!("{ciphertext_hex}00"),
                "ff".repeat(256),
            ] {
                assert!(kem("decapsulate", Some(invalid)).is_err());
            }
            assert!(kem("encapsulate", Some(ciphertext_hex)).is_err());
        }
    }
}
