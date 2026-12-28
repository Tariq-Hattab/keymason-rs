// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! OpenSSL processes a whole TLS record in one call. For TLS 1.0 the next
//! record needs the initialization vector (IV) returned by the previous one.

use super::cipher::{self, EVP_CIPHER_CTX_set_params, EVP_CIPHER_CTX_settable_params};
use super::{Context, SecretHex, ServiceResult, maximum_input, maximum_secret};
use crate::error::openssl_error;
use foreign_types::ForeignTypeRef;
use openssl::cipher_ctx::CipherCtx;
use serde::Deserialize;
use zeroize::Zeroizing;

pub(super) const ALGORITHMS: &[&str] = &[
    "AES-128-CBC-HMAC-SHA1",
    "AES-256-CBC-HMAC-SHA1",
    "AES-128-CBC-HMAC-SHA256",
    "AES-256-CBC-HMAC-SHA256",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Parameters {
    pub(crate) mac_key_hex: SecretHex,
    /// The 13-byte TLS record header: sequence number, content type, version
    /// and input length. To encrypt, the input includes the explicit IV that
    /// TLS 1.1 and 1.2 put first. To decrypt, the input is the whole
    /// encrypted record fragment.
    pub(crate) aad_hex: SecretHex,
}

unsafe extern "C" {
    fn EVP_CIPHER_CTX_get_params(
        ctx: *mut openssl_sys::EVP_CIPHER_CTX,
        params: *mut openssl_sys::OSSL_PARAM,
    ) -> std::ffi::c_int;
    fn EVP_CIPHER_CTX_get_updated_iv(
        ctx: *mut openssl_sys::EVP_CIPHER_CTX,
        iv: *mut std::ffi::c_void,
        length: usize,
    ) -> std::ffi::c_int;
}

pub(super) fn execute(
    request: &cipher::Request,
    context: &Context,
    algorithm: &str,
) -> Result<ServiceResult, crate::Error> {
    if request.derivation_id.is_some() {
        return Err("AES-CBC-HMAC does not accept derivation_id.".into());
    }
    if request.aad_hex.is_some()
        || request.tag_hex.is_some()
        || request.tag_bytes.is_some()
        || request.padding.is_some()
        || request.cts_mode.is_some()
        || request.purpose.is_some()
        || request.allow_unauthenticated
    {
        return Err("AES-CBC-HMAC takes its record header from tls.aad_hex and adds its own padding and HMAC. It rejects the other cipher fields.".into());
    }
    let tls = request
        .tls
        .as_ref()
        .ok_or("AES-CBC-HMAC requires tls parameters.")?;
    let key = request
        .key_hex
        .as_ref()
        .ok_or("AES-CBC-HMAC requires key_hex.")?
        .decode(maximum_secret()?)?;
    let mac_key = tls.mac_key_hex.decode(maximum_secret()?)?;
    if mac_key.is_empty() || (context.approved_only && mac_key.len() < 14) {
        return Err("The HMAC key must be nonempty, and at least 112 bits in approved-only mode (NIST SP 800-131A Rev. 2).".into());
    }
    let iv = request
        .iv_hex
        .as_ref()
        .ok_or("AES-CBC-HMAC requires a 16-byte IV.")?
        .decode(16)?;
    if iv.len() != 16 {
        return Err("AES-CBC-HMAC requires a 16-byte IV.".into());
    }
    let aad = tls.aad_hex.decode(13)?;
    if aad.len() != 13 {
        return Err("The TLS record header in tls.aad_hex must hold exactly 13 bytes.".into());
    }
    let aad = aad.expose();
    let version = u16::from_be_bytes([aad[9], aad[10]]);
    if !(0x0301..=0x0303).contains(&version) || (context.approved_only && version != 0x0303) {
        return Err("AES-CBC-HMAC accepts TLS 1.0 through 1.2. Approved-only mode requires TLS 1.2 (NIST SP 800-52 Rev. 2).".into());
    }
    let explicit_iv = if version >= 0x0302 { 16 } else { 0 };
    let encrypt = request.action == cipher::Action::Encrypt;
    // Request for Comments (RFC) 5246 allows at most 2^14 plaintext bytes and
    // 2^14+2048 ciphertext bytes. TLS compression is unsupported.
    let bound = if encrypt {
        (1 << 14) + explicit_iv
    } else {
        (1 << 14) + 2048
    };
    let mut input = request.data_hex.decode_bulk(maximum_input()?.min(bound))?;
    if usize::from(u16::from_be_bytes([aad[11], aad[12]])) != input.len()
        || input.len() < explicit_iv
        || (!encrypt && (input.is_empty() || !input.len().is_multiple_of(16)))
    {
        return Err("The length in the TLS record header must match the input, and a ciphertext must hold whole AES blocks.".into());
    }
    let cipher = cipher::fetch(context, algorithm)?;
    if key.len() != cipher.key_length() {
        return Err("The key length does not match the AES-CBC-HMAC cipher.".into());
    }
    let mut operation = CipherCtx::new().map_err(|error| error.to_string())?;
    if encrypt {
        operation.encrypt_init(Some(&cipher), Some(&key.expose()), Some(&iv.expose()))
    } else {
        operation.decrypt_init(Some(&cipher), Some(&key.expose()), Some(&iv.expose()))
    }
    .map_err(|error| error.to_string())?;
    let mut parameters = super::parameters::Parameters::default();
    parameters.bytes(c"mackey", &mac_key.expose())?;
    parameters.bytes(c"tlsaad", &aad)?;
    drop(aad);
    parameters.validate_supported(unsafe { EVP_CIPHER_CTX_settable_params(operation.as_ptr()) })?;
    if parameters
        .with(|values| unsafe { EVP_CIPHER_CTX_set_params(operation.as_ptr(), values.as_ptr()) })
        != 1
    {
        return Err(openssl_error("HMAC key and TLS record header setup"));
    }
    // Both pinned OpenSSL sources take this public parameter but leave it out
    // of their list of settable parameters. Their evp_test.c sets it too. It
    // makes OpenSSL remove the padding and the HMAC itself. This file parses
    // no padding.
    let mut version_parameter = super::parameters::Parameters::default();
    version_parameter.unsigned(c"tls-version", u32::from(version));
    if version_parameter
        .with(|values| unsafe { EVP_CIPHER_CTX_set_params(operation.as_ptr(), values.as_ptr()) })
        != 1
    {
        return Err(openssl_error("TLS record version selection"));
    }
    if encrypt {
        let mut padding = 0usize;
        let mut query = unsafe {
            [
                super::parameters::OSSL_PARAM_construct_size_t(c"tlsaadpad".as_ptr(), &mut padding),
                openssl_sys::OSSL_PARAM_construct_end(),
            ]
        };
        if unsafe { EVP_CIPHER_CTX_get_params(operation.as_ptr(), query.as_mut_ptr()) } != 1
            || !(1..=48).contains(&padding)
        {
            return Err(
                "The provider returned an invalid padding and HMAC length for the record.".into(),
            );
        }
        // OpenSSL writes the padding and the HMAC into exactly this space.
        let record_length = input.len() + padding;
        let mut padded = crate::util::secret_memory::SecretBytes::zeroed(record_length)?;
        padded.expose_mut()[..input.len()].copy_from_slice(&input.expose());
        input = padded;
    }
    let mut output = Zeroizing::new(vec![0; input.len() + 32]);
    let written = operation
        .cipher_update(&input.expose(), Some(&mut output))
        .map_err(
            |_| "The TLS record failed its HMAC check or its encryption. No output was released.",
        )?;
    let finalized = operation
        .cipher_final(&mut output[written..])
        .map_err(|_| "The TLS record finalization failed. No output was released.")?;
    let length = written + finalized;
    let offset = if encrypt { 0 } else { explicit_iv };
    if length > input.len() || offset + length > output.len() {
        return Err("The provider returned an invalid record length.".into());
    }
    let mut next_iv = [0; 16];
    if unsafe {
        EVP_CIPHER_CTX_get_updated_iv(
            operation.as_ptr(),
            next_iv.as_mut_ptr().cast(),
            next_iv.len(),
        )
    } != 1
    {
        return Err(openssl_error("next IV retrieval"));
    }
    Ok(ServiceResult::Cipher {
        data_hex: SecretHex::encode(&output[offset..offset + length]),
        iv_hex: Some(hex::encode(next_iv)),
        tag_hex: None,
        derivation_id: None,
    })
}

#[cfg(test)]
mod tests {
    use crate::primitives::test_utils::{context, request};
    use crate::primitives::{Context, SecretHex, ServiceResult, cbc_hmac, cipher};
    use serde_json::{Value, json};

    fn cbc_hmac_vectors(context: &Context) {
        #[derive(serde::Deserialize)]
        struct Vector {
            source_line: usize,
            request: cipher::Request,
            ciphertext_hex: String,
            payload_hex: String,
            next_iv_hex: String,
        }
        #[derive(serde::Deserialize)]
        struct Vectors {
            vectors: Vec<Vector>,
        }
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../tests/vectors/openssl-cbc-hmac-services.json"
        ))
        .unwrap();
        for vector in vectors.vectors {
            let mut value = vector.request;
            let ServiceResult::Cipher {
                data_hex, iv_hex, ..
            } = cipher::execute(&value, context).unwrap_or_else(|error| {
                panic!("TLS vector {} encrypt: {error}", vector.source_line)
            })
            else {
                panic!("Expected ciphertext")
            };
            assert_eq!(
                &*data_hex.0, &vector.ciphertext_hex,
                "TLS vector {}",
                vector.source_line
            );
            assert_eq!(iv_hex.as_deref(), Some(vector.next_iv_hex.as_str()));
            value.action = cipher::Action::Decrypt;
            value.data_hex = data_hex;
            let tls = value.tls.as_mut().unwrap();
            let mut aad = tls.aad_hex.decode(13).unwrap();
            aad.expose_mut()[11..]
                .copy_from_slice(&(vector.ciphertext_hex.len() as u16 / 2).to_be_bytes());
            tls.aad_hex = SecretHex::encode(&aad.expose());
            let ServiceResult::Cipher { data_hex, .. } = cipher::execute(&value, context)
                .unwrap_or_else(|error| {
                    panic!("TLS vector {} decrypt: {error}", vector.source_line)
                })
            else {
                panic!("Expected plaintext")
            };
            assert_eq!(
                &*data_hex.0, &vector.payload_hex,
                "TLS vector {} plaintext",
                vector.source_line
            );
            let mut damaged = value.data_hex.decode(20000).unwrap();
            let final_byte = damaged.len() - 1;
            damaged.expose_mut()[final_byte] ^= 1;
            value.data_hex = SecretHex::encode(&damaged.expose());
            assert!(
                cipher::execute(&value, context).is_err(),
                "TLS vector {} tamper",
                vector.source_line
            );
        }
    }

    /// OpenSSL registers the stitched ciphers only on x86-64 processors that
    /// report the AES instructions (`AES-NI`). Availability must match the
    /// processor, so a missing registration fails the test.
    fn cbc_hmac_available(context: &Context) -> bool {
        #[cfg(target_arch = "x86_64")]
        let expected = std::arch::is_x86_feature_detected!("aes");
        #[cfg(not(target_arch = "x86_64"))]
        let expected = false;
        for algorithm in cbc_hmac::ALGORITHMS {
            assert_eq!(
                cipher::fetch(context, algorithm).is_ok(),
                expected,
                "{algorithm} registration differs from the processor's AES-NI support"
            );
        }
        expected
    }

    #[test]
    fn unrestricted_cbc_hmac_all_four_services_upstream_records_and_tamper() {
        let unrestricted = context(false);
        if !cbc_hmac_available(&unrestricted) {
            eprintln!("not applicable: this processor has no AES-NI stitched ciphers");
            return;
        }
        cbc_hmac_vectors(&unrestricted);
    }

    #[test]
    fn approved_only_tls12_records_match_unrestricted_and_reject_older_versions() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/openssl-cbc-hmac-services.json"
        ))
        .unwrap();
        let approved_only = context(true);
        let unrestricted = context(false);
        if !cbc_hmac_available(&approved_only) || !cbc_hmac_available(&unrestricted) {
            eprintln!("not applicable: this processor has no AES-NI stitched ciphers");
            return;
        }
        for vector in vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .skip(2)
            .step_by(3)
        {
            let mut value: cipher::Request = request(vector["request"].clone());
            assert!(cipher::execute(&value, &approved_only).is_err());
            let tls = value.tls.as_mut().unwrap();
            let mut aad = tls.aad_hex.decode(13).unwrap();
            aad.expose_mut()[9..11].copy_from_slice(&[3, 3]);
            tls.aad_hex = SecretHex::encode(&aad.expose());
            let ServiceResult::Cipher {
                data_hex: expected, ..
            } = cipher::execute(&value, &unrestricted).unwrap()
            else {
                panic!("ciphertext")
            };
            let ServiceResult::Cipher { data_hex, .. } =
                cipher::execute(&value, &approved_only).unwrap()
            else {
                panic!("ciphertext")
            };
            assert_eq!(&*data_hex.0, &*expected.0);
            aad.expose_mut()[11..13]
                .copy_from_slice(&((data_hex.0.len() / 2) as u16).to_be_bytes());
            value.tls.as_mut().unwrap().aad_hex = SecretHex::encode(&aad.expose());
            value.action = cipher::Action::Decrypt;
            value.data_hex = data_hex;
            let ServiceResult::Cipher { data_hex, .. } =
                cipher::execute(&value, &approved_only).unwrap()
            else {
                panic!("plaintext")
            };
            assert_eq!(&*data_hex.0, vector["payload_hex"].as_str().unwrap());
            aad.expose_mut()[0] ^= 1;
            value.tls.as_mut().unwrap().aad_hex = SecretHex::encode(&aad.expose());
            assert!(cipher::execute(&value, &approved_only).is_err());
        }
    }

    #[test]
    fn cbc_hmac_rejects_a_derivation_id_in_both_profiles() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../tests/vectors/openssl-cbc-hmac-services.json"
        ))
        .expect("published TLS records");
        for approved_only in [false, true] {
            let provider = context(approved_only);
            for action in ["encrypt", "decrypt"] {
                let mut value_request = vectors["vectors"][0]["request"].clone();
                value_request["action"] = json!(action);
                value_request["derivation_id"] = json!("00".repeat(16));
                let error = cipher::execute(&request(value_request), &provider)
                    .err()
                    .expect("derivation_id");
                assert!(
                    error.message().contains("does not accept derivation_id"),
                    "{action}, approved_only={approved_only}: {error}"
                );
            }
        }
    }
}
