// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::{
    Context, SecretHex, ServiceResult, aead, maximum_input, maximum_secret, parameters::Parameters,
};
use crate::error::openssl_error;
use crate::util::secret_memory::SecretBytes;
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::cipher::{Cipher, CipherRef};
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use serde::Deserialize;
use std::ffi::{CStr, CString};
use zeroize::Zeroizing;

pub(super) fn algorithms() -> Vec<String> {
    let mut names = Vec::new();
    for bits in [128, 192, 256] {
        for mode in [
            "ECB",
            "CBC",
            "CBC-CTS",
            "OFB",
            "CFB",
            "CFB1",
            "CFB8",
            "CTR",
            "GCM",
            "CCM",
            "WRAP",
            "WRAP-PAD",
            "WRAP-INV",
            "WRAP-PAD-INV",
        ] {
            names.push(format!("AES-{bits}-{mode}"));
        }
    }
    names.extend(
        [
            "AES-128-XTS",
            "AES-256-XTS",
            "DES-EDE3-ECB",
            "DES-EDE3-CBC",
            "DES-EDE3-OFB",
            "DES-EDE3-CFB",
            "DES-EDE3-CFB1",
            "DES-EDE3-CFB8",
            "DES3-WRAP",
        ]
        .into_iter()
        .map(str::to_string),
    );
    names.extend(
        super::cbc_hmac::ALGORITHMS
            .iter()
            .map(|name| name.to_string()),
    );
    names
}

pub(crate) fn canonical(name: &str) -> Result<String, crate::Error> {
    let name = name.to_ascii_uppercase().replace("-CFB128", "-CFB");
    if algorithms().contains(&name) {
        Ok(name)
    } else {
        Err("Unsupported provider cipher name.".into())
    }
}

fn validate_aes_wrap_input(
    algorithm: &str,
    encrypt: bool,
    length: usize,
) -> Result<(), crate::Error> {
    let padded = algorithm.contains("WRAP-PAD");
    if encrypt {
        if padded {
            if length == 0 {
                return Err("AES-KWP requires at least one input byte.".into());
            }
        } else if length < 16 || !length.is_multiple_of(8) {
            return Err(
                "AES-KW input must contain at least 16 bytes and be a multiple of 8 bytes.".into(),
            );
        }
    } else if !length.is_multiple_of(8) || length < if padded { 16 } else { 24 } {
        return Err(if padded {
            "AES-KWP ciphertext must contain at least 16 bytes and be a multiple of 8 bytes.".into()
        } else {
            "AES-KW ciphertext must contain at least 24 bytes and be a multiple of 8 bytes.".into()
        });
    }
    Ok(())
}

fn padded_wrap_length(length: usize) -> Result<usize, crate::Error> {
    let blocks = length
        .checked_add(7)
        .ok_or("AES-KWP output length overflow.")?
        / 8;
    blocks
        .max(1)
        .checked_mul(8)
        .and_then(|length| length.checked_add(8))
        .ok_or_else(|| "AES-KWP output length overflow.".into())
}

fn validate_aes_wrap_output(
    algorithm: &str,
    encrypt: bool,
    input_length: usize,
    output_length: usize,
) -> Result<(), crate::Error> {
    let expected = if encrypt {
        if algorithm.contains("WRAP-PAD") {
            padded_wrap_length(input_length)?
        } else {
            input_length
                .checked_add(8)
                .ok_or("AES-KW output length overflow.")?
        }
    } else if algorithm.contains("WRAP-PAD") {
        if output_length == 0 || output_length > input_length.saturating_sub(8) {
            return Err(
                "AES-KWP returned an invalid decoded length; no output was released.".into(),
            );
        }
        let encoded = padded_wrap_length(output_length)?;
        if encoded != input_length {
            return Err(
                "AES-KWP returned an inconsistent decoded length; no output was released.".into(),
            );
        }
        output_length
    } else {
        input_length - 8
    };
    if output_length != expected {
        return Err(
            "AES key wrap returned an unexpected output length; no output was released.".into(),
        );
    }
    Ok(())
}

pub(super) fn fetch(context: &Context, algorithm: &str) -> Result<Cipher, crate::Error> {
    let cipher = Cipher::fetch(
        Some(context.lib_ctx()),
        algorithm,
        Some(context.property_query()),
    )
    .map_err(|error| format!("Cannot fetch the requested cipher: {error}"))?;
    check(context, &cipher, algorithm)?;
    Ok(cipher)
}

pub(super) fn check(
    context: &Context,
    cipher: &CipherRef,
    algorithm: &str,
) -> Result<(), crate::Error> {
    let name = CString::new(algorithm).map_err(|_| "Cipher name contains a NUL byte.")?;
    unsafe {
        let observed = EVP_CIPHER_get0_name(cipher.as_ptr());
        if observed.is_null()
            || CStr::from_ptr(observed).to_bytes().is_empty()
            || EVP_CIPHER_get0_provider(cipher.as_ptr()) != context.provider_ptr()
            || EVP_CIPHER_is_a(cipher.as_ptr(), name.as_ptr()) != 1
        {
            return Err("Cipher selected an unexpected algorithm or provider.".into());
        }
    }
    Ok(())
}

/// Checks that `operation` holds `algorithm` from the provider of `context`.
pub(super) fn check_operation(
    context: &Context,
    operation: &CipherCtx,
    algorithm: &str,
) -> Result<(), crate::Error> {
    let actual = unsafe { openssl_sys::EVP_CIPHER_CTX_get0_cipher(operation.as_ptr()) };
    if actual.is_null() {
        return Err("Cipher context has no algorithm.".into());
    }
    check(
        context,
        unsafe { CipherRef::from_ptr(actual.cast_mut()) },
        algorithm,
    )
}

unsafe extern "C" {
    pub(crate) fn EVP_CIPHER_get0_provider(
        cipher: *const openssl_sys::EVP_CIPHER,
    ) -> *const openssl_sys::OSSL_PROVIDER;
    pub(crate) fn EVP_CIPHER_get0_name(
        cipher: *const openssl_sys::EVP_CIPHER,
    ) -> *const std::os::raw::c_char;
    pub(crate) fn EVP_CIPHER_is_a(
        cipher: *const openssl_sys::EVP_CIPHER,
        name: *const std::os::raw::c_char,
    ) -> std::os::raw::c_int;
    pub(super) fn EVP_CIPHER_CTX_settable_params(
        context: *mut openssl_sys::EVP_CIPHER_CTX,
    ) -> *const openssl_sys::OSSL_PARAM;
    pub(super) fn EVP_CIPHER_CTX_set_params(
        context: *mut openssl_sys::EVP_CIPHER_CTX,
        parameters: *const openssl_sys::OSSL_PARAM,
    ) -> std::os::raw::c_int;
}

/// Selects how to interpret the input bytes.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Accept plaintext and return ciphertext.
    #[default]
    Encrypt,
    /// Accept ciphertext and return plaintext.
    Decrypt,
}

/// The declared use of an `XTS` or key-wrap cipher.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    /// Confidentiality on a storage device, the one approved use of `XTS`.
    StorageDevice,
    /// Key wrapping.
    KeyWrap,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) action: Action,
    pub(crate) key_hex: Option<SecretHex>,
    pub(crate) derivation_id: Option<String>,
    pub(crate) data_hex: SecretHex,
    pub(crate) iv_hex: Option<SecretHex>,
    pub(crate) aad_hex: Option<SecretHex>,
    pub(crate) tag_hex: Option<SecretHex>,
    pub(crate) tag_bytes: Option<usize>,
    pub(crate) padding: Option<bool>,
    pub(crate) cts_mode: Option<String>,
    pub(crate) purpose: Option<Purpose>,
    #[serde(default)]
    pub(crate) allow_unauthenticated: bool,
    pub(crate) tls: Option<super::cbc_hmac::Parameters>,
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    let algorithm = canonical(&request.algorithm)?;
    if super::cbc_hmac::ALGORITHMS.contains(&algorithm.as_str()) {
        return super::cbc_hmac::execute(request, context, &algorithm);
    }
    if request.tls.is_some() {
        return Err("tls parameters apply only to the AES-CBC-HMAC ciphers of TLS records.".into());
    }
    let encrypt = request.action == Action::Encrypt;
    let aead_mode = aead::Mode::of(&algorithm);
    let xts = algorithm.ends_with("-XTS");
    let cts = algorithm.ends_with("-CTS");
    let wrap = algorithm.contains("WRAP");
    let block_padding = algorithm.ends_with("-CBC") || algorithm.ends_with("-ECB");
    if context.approved_only && algorithm.starts_with("DES") {
        return Err("Triple-DES is unavailable in approved-only mode (NIST SP 800-131A Rev. 2 and a Keymason rule).".into());
    }
    if aead_mode.is_none() && !wrap && !request.allow_unauthenticated {
        return Err("This cipher requires allow_unauthenticated=true because it provides encryption without authentication.".into());
    }
    if context.approved_only && xts && request.purpose != Some(Purpose::StorageDevice) {
        return Err("Approved-only XTS requires purpose storage-device (NIST SP 800-38E).".into());
    }
    if xts && request.purpose.is_some() && request.purpose != Some(Purpose::StorageDevice) {
        return Err("XTS accepts only purpose=storage-device.".into());
    }
    if context.approved_only && wrap && request.purpose != Some(Purpose::KeyWrap) {
        return Err(
            "Approved-only key wrapping requires purpose key-wrap (a Keymason rule).".into(),
        );
    }
    if wrap && request.purpose.is_some() && request.purpose != Some(Purpose::KeyWrap) {
        return Err("Wrapping accepts only purpose=key-wrap.".into());
    }
    if wrap && request.allow_unauthenticated {
        return Err("Key wrapping does not accept allow_unauthenticated.".into());
    }
    if request.purpose.is_some() && !xts && !wrap {
        return Err("The purpose field is only used by XTS and key-wrap ciphers.".into());
    }
    if block_padding != request.padding.is_some() {
        return Err(
            "ECB/CBC require an explicit padding boolean; other modes do not accept it.".into(),
        );
    }
    if cts != request.cts_mode.is_some() {
        return Err(
            "CBC-CTS requires cts_mode=CS1, CS2 or CS3; other modes do not accept it.".into(),
        );
    }
    if let Some(mode) = aead_mode {
        return aead::execute(request, context, &algorithm, mode);
    }
    if request.aad_hex.is_some() || request.tag_hex.is_some() || request.tag_bytes.is_some() {
        return Err("AAD and tags are only accepted by GCM/CCM.".into());
    }
    if request.derivation_id.is_some() {
        return Err(
            "derivation_id applies only to AES-GCM and AES-CCM in an approved-only library.".into(),
        );
    }
    // Lengths and parameters are checked before the payload is decoded.
    let input_length = request.data_hex.decoded_length(maximum_input()?)?;
    if input_length > i32::MAX as usize {
        return Err("Cipher input exceeds the OpenSSL update length limit.".into());
    }
    if xts && !(16..=16 * (1 << 20)).contains(&input_length) {
        return Err("An XTS data unit must contain 16 bytes through 2^20 AES blocks.".into());
    }
    if cts && input_length < 16 {
        return Err("CBC-CTS requires at least one AES block.".into());
    }
    let aes_wrap = wrap && algorithm.starts_with("AES-");
    if aes_wrap {
        validate_aes_wrap_input(&algorithm, encrypt, input_length)?;
    } else if algorithm == "DES3-WRAP"
        && (!input_length.is_multiple_of(8) || input_length < if encrypt { 8 } else { 24 })
    {
        return Err(
            "DES3-WRAP input must be a nonempty multiple of 8 bytes with room for its integrity fields."
                .into(),
        );
    }
    let iv = request
        .iv_hex
        .as_ref()
        .map(|value| value.decode(1024))
        .transpose()?;
    if context.approved_only && wrap && iv.is_some() {
        return Err(
            "Approved-only key wrapping uses the fixed IV of NIST SP 800-38F. Omit iv_hex.".into(),
        );
    }
    let cipher = fetch(context, &algorithm)?;
    let iv_length = iv.as_ref().map(SecretBytes::len);
    if !wrap {
        if cipher.iv_length() == 0 && iv.is_some() {
            return Err("ECB does not accept an IV.".into());
        }
        if cipher.iv_length() != 0 && iv_length != Some(cipher.iv_length()) {
            return Err("An IV of the selected cipher's exact length is required.".into());
        }
    } else if iv_length.is_some_and(|length| length != cipher.iv_length()) {
        return Err("Wrapping IV length does not match the selected cipher.".into());
    }
    let key = request
        .key_hex
        .as_ref()
        .ok_or("Cipher requires key_hex.")?
        .decode(maximum_secret()?)?;
    if key.len() != cipher.key_length() {
        return Err("Cipher key length does not match the selected algorithm.".into());
    }
    let input = request.data_hex.decode_bulk(maximum_input()?)?;
    let mut operation = CipherCtx::new().map_err(|error| error.to_string())?;
    if wrap {
        operation.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    }
    if encrypt {
        operation.encrypt_init(Some(&cipher), None, None)
    } else {
        operation.decrypt_init(Some(&cipher), None, None)
    }
    .map_err(|error| error.to_string())?;
    if let Some(mode) = &request.cts_mode {
        if !["CS1", "CS2", "CS3"].contains(&mode.as_str()) {
            return Err("CTS mode must be CS1, CS2 or CS3.".into());
        }
        let mut parameters = Parameters::default();
        parameters.text(c"cts_mode", mode)?;
        parameters
            .validate_supported(unsafe { EVP_CIPHER_CTX_settable_params(operation.as_ptr()) })?;
        if parameters.with(|parameters| unsafe {
            EVP_CIPHER_CTX_set_params(operation.as_ptr(), parameters.as_ptr())
        }) != 1
        {
            return Err(openssl_error("CTS mode selection"));
        }
    }
    let key_view = key.expose();
    let iv_view = iv.as_ref().map(|value| value.expose());
    let iv_slice = iv_view.as_deref();
    if encrypt {
        operation.encrypt_init(None, Some(&key_view), iv_slice)
    } else {
        operation.decrypt_init(None, Some(&key_view), iv_slice)
    }
    .map_err(|error| error.to_string())?;
    drop(key_view);
    if let Some(padding) = request.padding {
        operation.set_padding(padding);
    }
    check_operation(context, &operation, &algorithm)?;
    let allocation = input
        .len()
        .checked_add(cipher.block_size().max(16) * 2)
        .ok_or("Cipher output size overflow.")?;
    let mut result = Zeroizing::new(vec![0u8; allocation]);
    let mut written = operation
        .cipher_update(&input.expose(), Some(&mut result))
        .map_err(|_| "Cipher operation failed; no output was released.")?;
    written += operation
        .cipher_final(&mut result[written..])
        .map_err(|_| "Cipher finalization or authentication failed; no output was released.")?;
    result.truncate(written);
    if aes_wrap {
        validate_aes_wrap_output(&algorithm, encrypt, input.len(), result.len())?;
    } else if algorithm == "DES3-WRAP" {
        let expected = if encrypt {
            input
                .len()
                .checked_add(16)
                .ok_or("DES3-WRAP output length overflow.")?
        } else {
            input.len() - 16
        };
        if result.len() != expected {
            return Err(
                "DES3-WRAP returned an unexpected output length; no output was released.".into(),
            );
        }
    }
    Ok(ServiceResult::Cipher {
        data_hex: SecretHex::encode(&result),
        iv_hex: iv.as_ref().map(|value| hex::encode(&*value.expose())),
        tag_hex: None,
        derivation_id: None,
    })
}

#[cfg(test)]
mod tests {
    use crate::primitives::test_utils::{bytes, context, request};
    use crate::primitives::{Context, ServiceResult, cipher, random};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;

    #[test]
    fn unrestricted_cipher_modes_roundtrip_provider_generated_random_keys() {
        cipher_modes_roundtrip(&context(false));
    }

    #[test]
    fn approved_only_cipher_modes_roundtrip_and_tdea_rejection() {
        cipher_modes_roundtrip(&context(true));
    }

    fn cipher_modes_roundtrip(context: &Context) {
        // The provider's deterministic random bit generator (DRBG) gives new
        // test keys and initialization vectors.
        let material = bytes(random::execute(&request(json!({"algorithm":"CTR-DRBG","cipher":"AES-256-CTR","output_bytes":80,"strength_bits":256,"reseed":true,"reseed_additional_input_hex":hex::encode(b"provider adapter test")})), context).unwrap());
        // Use the same FIPS 197 Appendix C input for each cipher mode.
        let plaintext = "00112233445566778899aabbccddeeff";
        // The `AES-CBC-HMAC` ciphers have their own record vectors below.
        for algorithm in cipher::algorithms()
            .into_iter()
            .filter(|name| !name.contains("-HMAC-"))
        {
            if context.approved_only && algorithm.starts_with("DES") {
                let value = request(
                    json!({"algorithm":algorithm,"action":"encrypt","key_hex":hex::encode(&material.expose()[..24]),"data_hex":plaintext,"allow_unauthenticated":true}),
                );
                assert!(
                    cipher::execute(&value, context)
                        .err()
                        .unwrap()
                        .message()
                        .contains("Triple-DES")
                );
                continue;
            }
            let method = cipher::fetch(context, &algorithm).unwrap();
            let wrapped = algorithm.contains("WRAP");
            let authenticated = algorithm.ends_with("-GCM") || algorithm.ends_with("-CCM");
            let input = if algorithm == "DES3-WRAP" {
                "00112233445566778899aabbccddeeff0001020304050607"
            } else {
                plaintext
            };
            let mut value = json!({"algorithm":algorithm,"action":"encrypt","key_hex":hex::encode(&material.expose()[..method.key_length()]),"data_hex":input});
            if !wrapped && !authenticated {
                value["allow_unauthenticated"] = json!(true);
            }
            if method.iv_length() != 0
                && !wrapped
                && !(context.approved_only && algorithm.ends_with("-GCM"))
            {
                value["iv_hex"] =
                    json!(hex::encode(&material.expose()[64..64 + method.iv_length()]));
            }
            if wrapped {
                value["purpose"] = json!("key-wrap");
            } else if algorithm.ends_with("-XTS") {
                value["purpose"] = json!("storage-device");
            }
            if algorithm.ends_with("-CBC") || algorithm.ends_with("-ECB") {
                value["padding"] = json!(false);
            }
            if algorithm.ends_with("-CTS") {
                value["cts_mode"] = json!("CS3");
            }
            if authenticated {
                value["tag_bytes"] = json!(16);
                value["aad_hex"] = json!("616263");
            }
            let encrypted = cipher::execute(&request(value.clone()), context)
                .unwrap_or_else(|error| panic!("{algorithm} encrypt: {error}"));
            let ServiceResult::Cipher {
                data_hex,
                iv_hex,
                tag_hex,
                derivation_id,
                ..
            } = encrypted
            else {
                panic!("Expected cipher result");
            };
            value["action"] = json!("decrypt");
            value["data_hex"] = json!(&*data_hex.0);
            if let Some(iv) = iv_hex {
                value["iv_hex"] = json!(iv);
            }
            if let Some(tag) = tag_hex {
                value["tag_hex"] = json!(tag);
            }
            if let Some(derivation_id) = derivation_id {
                value["derivation_id"] = json!(derivation_id);
            }
            let decrypted = cipher::execute(&request(value), context)
                .unwrap_or_else(|error| panic!("{algorithm} decrypt: {error}"));
            let ServiceResult::Cipher { data_hex, .. } = decrypted else {
                panic!("Expected cipher result");
            };
            assert_eq!(&*data_hex.0, input, "{algorithm}");
        }
    }

    #[derive(Deserialize)]
    struct Source {
        id: String,
        url: String,
        sha256: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vector {
        source_id: String,
        source_line: Option<usize>,
        source_case: Option<String>,
        algorithm: String,
        direction: String,
        key_hex: String,
        iv_hex: Option<String>,
        aad_hex: Option<String>,
        tag_hex: Option<String>,
        cts_mode: Option<String>,
        plaintext_hex: String,
        ciphertext_hex: String,
        upstream_result: Option<String>,
        upstream_available_in: Option<String>,
    }

    impl Vector {
        fn name(&self) -> String {
            match (&self.source_line, &self.source_case) {
                (Some(line), _) => format!("{}:{line} {}", self.source_id, self.algorithm),
                (None, Some(case)) => format!("{} {case}", self.source_id),
                _ => panic!("vector has no source location"),
            }
        }

        /// Some OpenSSL cases deliberately vary capitalization. Normalize the
        /// name before comparing it.
        fn upper(&self) -> String {
            self.algorithm.to_ascii_uppercase()
        }

        fn authenticated(&self) -> bool {
            let algorithm = self.upper();
            algorithm.ends_with("-GCM") || algorithm.ends_with("-CCM")
        }

        fn request(&self, encrypt: bool) -> Value {
            let algorithm = self.upper();
            let mut value = json!({
                "algorithm": self.algorithm,
                "action": if encrypt { "encrypt" } else { "decrypt" },
                "key_hex": self.key_hex,
                "data_hex": if encrypt { &self.plaintext_hex } else { &self.ciphertext_hex },
            });
            if let Some(iv) = &self.iv_hex {
                value["iv_hex"] = json!(iv);
            }
            if self.authenticated() {
                if let Some(aad) = &self.aad_hex {
                    value["aad_hex"] = json!(aad);
                }
                let tag = self.tag_hex.as_deref().expect("AEAD vectors carry a tag");
                value["tag_bytes"] = json!(tag.len() / 2);
                if !encrypt {
                    value["tag_hex"] = json!(tag);
                }
            } else {
                value["allow_unauthenticated"] = json!(true);
            }
            if algorithm.ends_with("-ECB") || algorithm.ends_with("-CBC") {
                // `evp_test` disables padding for every published cipher case.
                value["padding"] = json!(false);
            }
            if algorithm.ends_with("-CTS") {
                // OpenSSL's cases without `CTSMode` use its default, `CS1`.
                value["cts_mode"] = json!(self.cts_mode.as_deref().unwrap_or("CS1"));
            }
            if algorithm.ends_with("-XTS") {
                value["purpose"] = json!("storage-device");
            }
            value
        }

        /// The approved-only check that rejects this case before OpenSSL runs.
        fn approved_only_rejection(&self, encrypt: bool) -> Option<&'static str> {
            let algorithm = self.upper();
            let gcm = algorithm.ends_with("-GCM");
            let tag_bytes = self.tag_hex.as_ref().map_or(0, |tag| tag.len() / 2);
            let iv_bytes = self.iv_hex.as_ref().map_or(0, |iv| iv.len() / 2);
            if algorithm.starts_with("DES") {
                Some("Triple-DES is unavailable in approved-only mode")
            } else if gcm && encrypt {
                Some("the provider generates the IV")
            } else if gcm && iv_bytes != 12 {
                Some("Approved-only AES-GCM requires a 96-bit IV")
            } else if self.authenticated() && tag_bytes != 16 {
                Some("full 128-bit authentication tag")
            } else if self.authenticated() && !encrypt {
                Some("require derivation_id")
            } else {
                None
            }
        }
    }

    #[derive(Deserialize)]
    struct Vectors {
        sources: Vec<Source>,
        vectors: Vec<Vector>,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../tests/vectors/published-cipher-services.json"
        ))
        .expect("published cipher vectors")
    }

    fn run(value: Value, provider: &Context) -> Result<(String, Option<String>), crate::Error> {
        match cipher::execute(&request(value), provider)? {
            ServiceResult::Cipher {
                data_hex, tag_hex, ..
            } => Ok((data_hex.0.to_string(), tag_hex)),
            _ => Err("Cipher returned an unexpected result kind.".into()),
        }
    }

    #[test]
    fn published_cipher_vectors_cover_every_exposed_mode_in_both_profiles() {
        let vectors = vectors();
        let expected_sources = [
            (
                "openssl-3.1.2-aes-common",
                "b930185f5ff02f2f5f5885d6be483203120c5d0912520e9ae5ea0094c1146f6e",
            ),
            (
                "openssl-3.1.2-aes-cts",
                "7e50b0cb01a41f89d9f5dace4081f6f4c9e7e39cd7d68329d6756a75a38b268b",
            ),
            (
                "openssl-3.1.2-aes-ccm-cavs",
                "01062605e44d468c5ba4993c4303aaa4662ae32f0df6d0bcd14c08af9f59f499",
            ),
            (
                "openssl-3.1.2-des3-common",
                "15cdad4f5a5a052deb2df496a7929a2d8882921b6b64b63b0970d33ea327bb8d",
            ),
            (
                "nist-sp800-38a-appendix-f3",
                "66821162de1e7130c5fb5eedb22140d8d6d013ec51af4550bb095c2a9481a00e",
            ),
            // The multi-block message tests of `Triple-DES` from the
            // Cryptographic Algorithm Validation Program (CAVP). They cover the
            // feedback modes that the OpenSSL files here lack. Each SHA-256 is
            // that of one `.rsp` file inside `tdesmmt.zip`.
            (
                "nist-cavp-tdes-mmt-ofb-2-key",
                "4554f5fb8a3bb314c9083df0a425dda06084573431f7d181c3d5d28d128436d2",
            ),
            (
                "nist-cavp-tdes-mmt-ofb-3-key",
                "668d95dd74bf1cc36fc83bb32d173f2d2ad717016a0297a9d0253b3f36cc3eb5",
            ),
            (
                "nist-cavp-tdes-mmt-cfb-2-key",
                "a16375bea2af702b1151ab85b487079b4ab0d6c26d4117e4f2df3d572551ceeb",
            ),
            (
                "nist-cavp-tdes-mmt-cfb-3-key",
                "ca64da5348208ce259fd55e711436c55f1604e8c569527121dbfe7c2adc1fb87",
            ),
            (
                "nist-cavp-tdes-mmt-cfb8-2-key",
                "a7d904343b597e19d23068432c5dd9a45c56149f694db49c4eaa956df5e3b30d",
            ),
            (
                "nist-cavp-tdes-mmt-cfb8-3-key",
                "5375f8984526cd459e47102585776e166d153b570ce456910dbad016c541744c",
            ),
            (
                "nist-cavp-tdes-mmt-cfb1-2-key",
                "c59a67d0ce5748fbe1d9a59530bef449ffe5ab0d94c3bf317ce710dc6460a785",
            ),
            (
                "nist-cavp-tdes-mmt-cfb1-3-key",
                "947f9c9c90fbe13a1bfaf5c3b1577a548d135f60f4ccf139f55e570db50cbaff",
            ),
        ];
        assert_eq!(vectors.sources.len(), expected_sources.len());
        for (source, (id, sha256)) in vectors.sources.iter().zip(expected_sources) {
            assert_eq!((source.id.as_str(), source.sha256.as_str()), (id, sha256));
            assert!(source.url.starts_with("https://"));
        }
        assert_eq!(
            vectors.vectors.len(),
            595,
            "published cipher corpus changed"
        );

        let unrestricted = context(false);
        let approved_only = context(true);
        let mut covered = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut approved_only_passes = 0;
        let mut unrestricted_failures = 0;
        for vector in &vectors.vectors {
            let name = vector.name();
            assert!(names.insert(name.clone()), "duplicate vector {name}");
            assert!(
                expected_sources
                    .iter()
                    .any(|(id, _)| *id == vector.source_id)
            );
            let directions: &[bool] = match vector.direction.as_str() {
                "encrypt" => &[true],
                "decrypt" => &[false],
                "both" if vector.upstream_result.is_some() => &[true],
                "both" => &[true, false],
                other => panic!("{name}: unknown direction {other}"),
            };
            // Upstream calls the providers "default" (unrestricted) and "fips"
            // (approved-only).
            for (provider, upstream) in [(&unrestricted, "default"), (&approved_only, "fips")] {
                if vector
                    .upstream_available_in
                    .as_deref()
                    .is_some_and(|only| only != upstream)
                {
                    continue;
                }
                for &encrypt in directions {
                    if provider.approved_only
                        && let Some(reason) = vector.approved_only_rejection(encrypt)
                    {
                        let error = run(vector.request(encrypt), provider).expect_err(&name);
                        assert!(error.message().contains(reason), "{name}: {error}");
                        continue;
                    }
                    if provider.approved_only && vector.authenticated() {
                        assert_eq!(
                            approved_only_round_trip(vector, provider),
                            vector.plaintext_hex,
                            "{name}"
                        );
                        approved_only_passes += 1;
                        continue;
                    }
                    let outcome = run(vector.request(encrypt), provider);
                    if vector.upstream_result.is_some() {
                        let error = outcome.expect_err(&name);
                        assert!(
                            vector.plaintext_hex.is_empty()
                                || !error.message().contains(&vector.plaintext_hex),
                            "{name}: {error}"
                        );
                        if !provider.approved_only {
                            unrestricted_failures += 1;
                        }
                        continue;
                    }
                    let (data, tag) = outcome.unwrap_or_else(|error| panic!("{name}: {error}"));
                    if encrypt {
                        assert_eq!(data, vector.ciphertext_hex, "{name}");
                        assert_eq!(
                            tag,
                            vector.tag_hex.clone().filter(|_| vector.authenticated())
                        );
                    } else {
                        assert_eq!(data, vector.plaintext_hex, "{name}");
                        assert_eq!(tag, None, "{name}");
                    }
                    if provider.approved_only {
                        approved_only_passes += 1;
                    } else {
                        covered.insert(vector.upper());
                    }
                }
            }
        }
        assert!(
            approved_only_passes > 400,
            "approved-only policy ran {approved_only_passes} vectors"
        );
        let published_failures = vectors
            .vectors
            .iter()
            .filter(|vector| {
                vector.upstream_result.is_some()
                    && vector.upstream_available_in.as_deref() != Some("fips")
            })
            .count();
        assert_eq!(
            unrestricted_failures, published_failures,
            "expected failures ran"
        );

        let exposed = cipher::algorithms()
            .into_iter()
            .filter(|name| !name.contains("WRAP") && !name.contains("-HMAC-"))
            .collect::<BTreeSet<_>>();
        let without_published_vectors = exposed.difference(&covered).cloned().collect::<Vec<_>>();
        assert!(
            without_published_vectors.is_empty(),
            "every exposed cipher mode has published vectors; missing: {without_published_vectors:?}"
        );
    }

    /// Approved-only `AES-CCM` derives a new key for each message. The
    /// published ciphertext uses a different key, so verify decryption with
    /// the returned derivation ID.
    fn approved_only_round_trip(vector: &Vector, provider: &Context) -> String {
        let name = vector.name();
        let ServiceResult::Cipher {
            data_hex,
            tag_hex,
            derivation_id,
            ..
        } = cipher::execute(&request(vector.request(true)), provider)
            .unwrap_or_else(|error| panic!("{name}: {error}"))
        else {
            panic!("{name}: a cipher result");
        };
        let mut decryption = vector.request(false);
        decryption["data_hex"] = json!(data_hex.0.as_str());
        decryption["tag_hex"] = json!(tag_hex);
        decryption["derivation_id"] = json!(derivation_id.expect("a derivation_id"));
        run(decryption, provider)
            .unwrap_or_else(|error| panic!("{name}: {error}"))
            .0
    }

    fn first<'a>(vectors: &'a Vectors, algorithm: &str) -> &'a Vector {
        vectors
            .vectors
            .iter()
            .find(|vector| {
                vector.algorithm.eq_ignore_ascii_case(algorithm)
                    && vector.upstream_result.is_none()
                    && vector.direction == "both"
                    && !vector.plaintext_hex.is_empty()
                    && vector.aad_hex.as_ref().is_some_and(|aad| !aad.is_empty())
                    && vector.tag_hex.as_ref().is_some_and(|tag| tag.len() == 32)
                    && vector
                        .iv_hex
                        .as_ref()
                        .is_some_and(|iv| algorithm.ends_with("CCM") || iv.len() == 24)
            })
            .expect("published AEAD case with payload, AAD, 96-bit IV and full tag")
    }

    #[test]
    fn aead_tampering_of_ciphertext_aad_iv_or_tag_withholds_plaintext_in_both_profiles() {
        let vectors = vectors();
        for algorithm in ["AES-256-GCM", "AES-128-CCM"] {
            let vector = first(&vectors, algorithm);
            for approved_only in [false, true] {
                let provider = context(approved_only);
                if approved_only {
                    let mut encryption = vector.request(true);
                    if algorithm.ends_with("-GCM") {
                        encryption["iv_hex"] = Value::Null;
                    }
                    let ServiceResult::Cipher {
                        data_hex,
                        iv_hex,
                        tag_hex,
                        derivation_id,
                        ..
                    } = cipher::execute(&request(encryption), &provider)
                        .expect("approved-only encryption")
                    else {
                        panic!("approved-only encryption returned an unexpected result");
                    };
                    let valid = json!({
                        "algorithm":algorithm, "action":"decrypt", "key_hex":vector.key_hex,
                        "data_hex":data_hex.0.as_str(), "aad_hex":vector.aad_hex,
                        "iv_hex":iv_hex, "tag_hex":tag_hex, "derivation_id":derivation_id,
                    });
                    let (plaintext, _) =
                        run(valid.clone(), &provider).expect("authentic approved-only decryption");
                    assert_eq!(plaintext, vector.plaintext_hex);
                    for field in ["data_hex", "aad_hex", "iv_hex", "tag_hex", "derivation_id"] {
                        let mut damaged = valid.clone();
                        let mut bytes = hex::decode(damaged[field].as_str().unwrap()).unwrap();
                        let last = bytes.len() - 1;
                        bytes[last] ^= 0x80;
                        damaged[field] = json!(hex::encode(bytes));
                        let error = run(damaged, &provider).expect_err(field);
                        assert!(
                            error.message().contains("no output was released"),
                            "{algorithm} {field}: {error}"
                        );
                        assert!(!error.message().contains(&vector.plaintext_hex));
                    }
                    continue;
                }
                let valid = vector.request(false);
                let (plaintext, _) = run(valid.clone(), &provider).expect("authentic decryption");
                assert_eq!(plaintext, vector.plaintext_hex);
                for field in ["data_hex", "aad_hex", "iv_hex", "tag_hex"] {
                    let mut damaged = valid.clone();
                    let mut bytes = hex::decode(damaged[field].as_str().unwrap()).unwrap();
                    let last = bytes.len() - 1;
                    bytes[last] ^= 0x80;
                    damaged[field] = json!(hex::encode(bytes));
                    let error = run(damaged, &provider).expect_err(field);
                    assert!(
                        error.message().contains("no output was released"),
                        "{algorithm} {field}: {error}"
                    );
                    assert!(!error.message().contains(&vector.plaintext_hex));
                }
            }
        }
    }

    #[test]
    fn xts_key_halves_data_unit_bounds_and_purpose() {
        let distinct = format!("{}{}", "01".repeat(16), "02".repeat(16));
        let duplicated = "03".repeat(32);
        let request = |action: &str, key: &str, data: usize, purpose: Option<&str>| {
            let mut value = json!({
                "algorithm": "AES-128-XTS", "action": action, "key_hex": key,
                "iv_hex": "00".repeat(16), "data_hex": "44".repeat(data),
                "allow_unauthenticated": true,
            });
            if let Some(purpose) = purpose {
                value["purpose"] = json!(purpose);
            }
            value
        };
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let purpose = Some("storage-device");
            assert!(run(request("encrypt", &distinct, 16, purpose), &provider).is_ok());
            assert!(run(request("encrypt", &duplicated, 16, purpose), &provider).is_err());
            // OpenSSL's default provider still decrypts data written with equal
            // halves. The FIPS provider rejects both directions.
            assert_eq!(
                run(request("decrypt", &duplicated, 16, purpose), &provider).is_ok(),
                !approved_only
            );
            assert!(
                run(request("encrypt", &distinct, 15, purpose), &provider)
                    .unwrap_err()
                    .message()
                    .contains("XTS data unit")
            );
            assert!(
                run(
                    request("encrypt", &distinct, 16, Some("key-wrap")),
                    &provider
                )
                .is_err()
            );
            let missing = run(request("encrypt", &distinct, 16, None), &provider);
            assert_eq!(missing.is_ok(), !approved_only);
        }
        let mut unacknowledged = request("encrypt", &distinct, 16, None);
        unacknowledged["allow_unauthenticated"] = json!(false);
        assert!(
            run(unacknowledged, &context(false))
                .unwrap_err()
                .message()
                .contains("allow_unauthenticated")
        );
    }

    #[test]
    fn cbc_padding_failures_are_uniform_and_release_no_output() {
        let key = "5c".repeat(32);
        let iv = "a1".repeat(16);
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let mut errors = BTreeSet::new();
            // Final blocks that decrypt to invalid `PKCS#7` padding in different
            // ways.
            for last_block in [
                "00".repeat(16),
                "11".repeat(16),
                format!("{}0302", "00".repeat(14)),
                format!("{}0203", "00".repeat(14)),
            ] {
                let (ciphertext, _) = run(
                    json!({"algorithm":"AES-256-CBC","action":"encrypt","key_hex":key,"iv_hex":iv,
                        "data_hex":format!("{}{last_block}", "7e".repeat(16)),"padding":false,
                        "allow_unauthenticated":true}),
                    &provider,
                )
                .unwrap();
                let error = run(
                    json!({"algorithm":"AES-256-CBC","action":"decrypt","key_hex":key,"iv_hex":iv,
                        "data_hex":ciphertext,"padding":true,"allow_unauthenticated":true}),
                    &provider,
                )
                .unwrap_err();
                errors.insert(error.to_string());
            }
            assert_eq!(
                errors.into_iter().collect::<Vec<_>>(),
                ["Cipher finalization or authentication failed; no output was released."]
            );
        }
    }

    #[test]
    fn mode_controls_are_rejected_rather_than_ignored_and_lengths_are_exact() {
        let unrestricted = context(false);
        let base = |algorithm: &str, key_bytes: usize, iv: Option<usize>| {
            let mut value = json!({
                "algorithm": algorithm, "action": "encrypt", "key_hex": "6d".repeat(key_bytes),
                "data_hex": "9a".repeat(31), "allow_unauthenticated": true,
            });
            if let Some(iv) = iv {
                value["iv_hex"] = json!("b2".repeat(iv));
            }
            if algorithm.ends_with("-CBC") || algorithm.ends_with("-ECB") {
                value["padding"] = json!(false);
            }
            value
        };
        for (mut value, field, setting, reason) in [
            (
                base("AES-128-CBC", 16, Some(16)),
                "cts_mode",
                json!("CS1"),
                "CBC-CTS requires",
            ),
            (
                base("AES-128-CTR", 16, Some(16)),
                "padding",
                json!(false),
                "explicit padding",
            ),
            (
                base("AES-128-OFB", 16, Some(16)),
                "aad_hex",
                json!("00"),
                "only accepted by GCM/CCM",
            ),
            (
                base("AES-128-CFB8", 16, Some(16)),
                "tag_bytes",
                json!(16),
                "only accepted by GCM/CCM",
            ),
            (
                base("AES-128-CBC-CTS", 16, Some(16)),
                "cts_mode",
                json!("CS4"),
                "CS1, CS2 or CS3",
            ),
            (
                base("AES-128-CTR", 16, Some(16)),
                "purpose",
                json!("storage-device"),
                "only used by XTS",
            ),
            (
                base("AES-128-ECB", 16, Some(16)),
                "padding",
                json!(false),
                "ECB does not accept an IV",
            ),
            (
                base("AES-128-CBC", 16, Some(8)),
                "padding",
                json!(false),
                "exact length",
            ),
            (
                base("AES-128-CFB1", 16, None),
                "tag_hex",
                json!("00"),
                "only accepted by GCM/CCM",
            ),
            (
                base("AES-128-CTR", 16, Some(16)),
                "tls",
                json!({"mac_key_hex":"00","aad_hex":"00"}),
                "only to the AES-CBC-HMAC",
            ),
        ] {
            value[field] = setting;
            let error = run(value, &unrestricted).unwrap_err();
            assert!(error.message().contains(reason), "{field}: {error}");
        }
        // Stream-like modes and `CTS` keep the exact input length. Each mode
        // stays as requested.
        for (algorithm, extra) in [
            ("AES-128-CFB1", None),
            ("AES-128-CFB8", None),
            ("AES-128-CFB", None),
            ("AES-128-OFB", None),
            ("AES-128-CTR", None),
            ("AES-128-CBC-CTS", Some("CS1")),
            ("AES-128-CBC-CTS", Some("CS2")),
            ("AES-128-CBC-CTS", Some("CS3")),
        ] {
            for length in [17, 31, 32] {
                let mut value = base(algorithm, 16, Some(16));
                value["data_hex"] = json!("9a".repeat(length));
                if let Some(mode) = extra {
                    value["cts_mode"] = json!(mode);
                }
                let (ciphertext, _) = run(value.clone(), &unrestricted).unwrap();
                assert_eq!(ciphertext.len() / 2, length, "{algorithm} {extra:?}");
                value["action"] = json!("decrypt");
                value["data_hex"] = json!(ciphertext);
                assert_eq!(run(value, &unrestricted).unwrap().0, "9a".repeat(length));
            }
        }
    }

    #[test]
    fn parameters_are_checked_before_the_payload_is_decoded() {
        let unrestricted = context(false);
        let request = |key_bytes: usize| {
            json!({
                "algorithm": "AES-128-CTR", "action": "encrypt", "key_hex": "6d".repeat(key_bytes),
                "iv_hex": "b2".repeat(16), "data_hex": "zz".repeat(16), "allow_unauthenticated": true,
            })
        };
        // Invalid payload hex is reported only once the key is known to fit.
        let wrong_key = run(request(15), &unrestricted).unwrap_err();
        assert!(wrong_key.message().contains("key length"), "{wrong_key}");
        let bad_payload = run(request(16), &unrestricted).unwrap_err();
        assert!(
            bad_payload.message().contains("invalid hexadecimal"),
            "{bad_payload}"
        );
    }

    #[derive(Deserialize)]
    struct WrapSource {
        id: String,
        url: String,
    }

    #[derive(Deserialize)]
    struct WrapVector {
        source_id: String,
        source_case: String,
        request: Value,
        expected_data_hex: String,
    }

    #[derive(Deserialize)]
    struct WrapVectors {
        sources: Vec<WrapSource>,
        vectors: Vec<WrapVector>,
    }

    fn wrap_vectors() -> WrapVectors {
        serde_json::from_str(include_str!("../../tests/vectors/published-key-wrap.json"))
            .expect("published key-wrap vectors")
    }

    fn output(value: Value, provider: &Context) -> Result<String, crate::Error> {
        match cipher::execute(&request(value), provider)? {
            ServiceResult::Cipher {
                data_hex,
                tag_hex: None,
                ..
            } => Ok(data_hex.0.to_string()),
            _ => Err("Key wrap returned unexpected metadata or result kind.".into()),
        }
    }

    #[test]
    fn published_aes_kw_kwp_vectors_cover_key_sizes_directions_and_inverse_modes() {
        let wrap_vectors = wrap_vectors();
        assert_eq!(wrap_vectors.vectors.len(), 23);
        let source_ids = wrap_vectors
            .sources
            .iter()
            .map(|source| {
                assert!(source.url.starts_with("https://"));
                if source.id == "openssl-3.1.2-evpciph-aes-wrap" {
                    let file = "openssl-3.1.2/test/recipes/30-test_evp_data/evpciph_aes_wrap.txt";
                    assert!(source.url.ends_with(file), "{}", source.url);
                }
                source.id.as_str()
            })
            .collect::<BTreeSet<_>>();
        let mut algorithms = BTreeSet::new();
        let mut cases = BTreeSet::new();

        for vector in wrap_vectors.vectors {
            assert!(source_ids.contains(vector.source_id.as_str()));
            assert!(cases.insert((vector.source_id.clone(), vector.source_case.clone())));
            let algorithm = vector.request["algorithm"].as_str().expect("algorithm");
            algorithms.insert(algorithm.to_string());
            let key = vector.request["key_hex"].as_str().expect("KEK");
            let expected_key_bytes: usize = algorithm
                .split('-')
                .nth(1)
                .expect("AES key size")
                .parse::<usize>()
                .expect("numeric AES key size")
                / 8;
            assert_eq!(key.len() / 2, expected_key_bytes, "{}", vector.source_case);

            for approved_only in [false, true] {
                let provider = context(approved_only);
                let actual = output(vector.request.clone(), &provider)
                    .unwrap_or_else(|error| panic!("{}: {error}", vector.source_case));
                assert_eq!(actual, vector.expected_data_hex, "{}", vector.source_case);

                let encrypt = vector.request["action"].as_str() == Some("encrypt");
                if encrypt {
                    assert_eq!(
                        output(vector.request.clone(), &provider).expect("repeat published wrap"),
                        actual,
                        "AES key wrapping must be deterministic"
                    );
                }
                let mut reverse = vector.request.clone();
                reverse["action"] = json!(if encrypt { "decrypt" } else { "encrypt" });
                reverse["data_hex"] = json!(vector.expected_data_hex.as_str());
                let reversed =
                    output(reverse.clone(), &provider).expect("published inverse direction");
                assert_eq!(
                    reversed,
                    vector.request["data_hex"]
                        .as_str()
                        .expect("published input"),
                    "{}",
                    vector.source_case
                );
                let unwrap = if encrypt {
                    reverse.clone()
                } else {
                    vector.request.clone()
                };
                let plaintext = if encrypt {
                    vector.request["data_hex"]
                        .as_str()
                        .expect("published input")
                } else {
                    vector.expected_data_hex.as_str()
                };
                for field in ["key_hex", "data_hex"] {
                    let mut damaged = unwrap.clone();
                    let mut bytes = hex::decode(damaged[field].as_str().unwrap()).unwrap();
                    bytes[0] ^= 1;
                    damaged[field] = json!(hex::encode(bytes));
                    let error = output(damaged, &provider).expect_err("damaged unwrap input");
                    assert!(!error.message().contains(plaintext), "{field}: {error}");
                }
                if !encrypt {
                    assert_eq!(
                        output(reverse, &provider).expect("repeat inverse wrapping direction"),
                        reversed,
                        "AES key wrapping must be deterministic"
                    );
                }
            }
        }

        let expected = [128, 192, 256]
            .into_iter()
            .flat_map(|bits| {
                ["WRAP", "WRAP-PAD", "WRAP-INV", "WRAP-PAD-INV"]
                    .map(move |mode| format!("AES-{bits}-{mode}"))
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(algorithms, expected);
    }

    #[test]
    fn kwp_roundtrips_boundary_lengths_without_padding_or_trailing_bytes() {
        for approved_only in [false, true] {
            let provider = context(approved_only);
            for bits in [128, 192, 256] {
                for suffix in ["WRAP-PAD", "WRAP-PAD-INV"] {
                    let algorithm = format!("AES-{bits}-{suffix}");
                    for length in [1_usize, 7, 8, 9, 15, 16, 17] {
                        let plaintext = (0..length)
                            .map(|value| (value as u8).wrapping_mul(29).wrapping_add(7))
                            .collect::<Vec<_>>();
                        let value = json!({
                            "algorithm":algorithm, "action":"encrypt",
                            "key_hex":"a5".repeat(bits / 8), "data_hex":hex::encode(&plaintext),
                            "purpose":"key-wrap"
                        });
                        let wrapped = output(value.clone(), &provider).expect("KWP boundary wrap");
                        let expected_length = if length <= 8 {
                            16
                        } else {
                            length.div_ceil(8) * 8 + 8
                        };
                        assert_eq!(
                            wrapped.len() / 2,
                            expected_length,
                            "{algorithm} length {length}"
                        );
                        assert_eq!(
                            output(value, &provider).expect("repeat KWP boundary wrap"),
                            wrapped,
                            "{algorithm} length {length}"
                        );
                        let unwrapped = output(
                            json!({
                                "algorithm":algorithm, "action":"decrypt",
                                "key_hex":"a5".repeat(bits / 8), "data_hex":wrapped,
                                "purpose":"key-wrap"
                            }),
                            &provider,
                        )
                        .expect("KWP boundary unwrap");
                        assert_eq!(
                            unwrapped,
                            hex::encode(plaintext),
                            "{algorithm} length {length}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn aes_wrap_rejects_integrity_length_padding_and_irrelevant_fields() {
        let kw_key = "000102030405060708090a0b0c0d0e0f";
        let kw_plaintext = "00112233445566778899aabbccddeeff";
        let kw_ciphertext = "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5";
        let kwp_key = "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8";
        let kwp_plaintext = "466f7250617369";
        let kwp_ciphertext = "afbeb0f07dfbf5419200f2ccb50bb24f";

        for approved_only in [false, true] {
            let provider = context(approved_only);
            for (algorithm, key, plaintext, ciphertext) in [
                ("AES-128-WRAP", kw_key, kw_plaintext, kw_ciphertext),
                ("AES-192-WRAP-PAD", kwp_key, kwp_plaintext, kwp_ciphertext),
            ] {
                let base = json!({
                    "algorithm":algorithm, "action":"decrypt", "key_hex":key,
                    "data_hex":ciphertext, "purpose":"key-wrap"
                });
                let mut wrong_key = base.clone();
                let mut key_bytes = hex::decode(key).unwrap();
                key_bytes[0] ^= 1;
                wrong_key["key_hex"] = json!(hex::encode(key_bytes));
                let error = output(wrong_key, &provider).expect_err("wrong KEK");
                assert!(!error.message().contains(plaintext));

                for mutation in ["bit", "last-bit", "truncate", "append"] {
                    let mut changed = base.clone();
                    let mut bytes = hex::decode(ciphertext).unwrap();
                    match mutation {
                        "bit" => bytes[0] ^= 1,
                        "last-bit" => *bytes.last_mut().unwrap() ^= 1,
                        "truncate" => {
                            bytes.pop();
                        }
                        "append" => bytes.extend_from_slice(&[0; 8]),
                        _ => unreachable!(),
                    }
                    changed["data_hex"] = json!(hex::encode(bytes));
                    let error = output(changed, &provider).expect_err("malformed wrapped value");
                    assert!(!error.message().contains(plaintext));
                }
            }

            for (algorithm, invalid_lengths) in [
                ("AES-128-WRAP", vec![0, 1, 8, 15, 17]),
                ("AES-128-WRAP-PAD", vec![0]),
            ] {
                for length in invalid_lengths {
                    assert!(
                        output(
                            json!({
                                "algorithm":algorithm, "action":"encrypt", "key_hex":"00".repeat(16),
                                "data_hex":"00".repeat(length), "purpose":"key-wrap"
                            }),
                            &provider,
                        )
                        .is_err()
                    );
                }
            }
            for (algorithm, length) in [("AES-128-WRAP", 16), ("AES-128-WRAP-PAD", 8)] {
                assert!(
                    output(
                        json!({
                            "algorithm":algorithm, "action":"decrypt", "key_hex":"00".repeat(16),
                            "data_hex":"00".repeat(length), "purpose":"key-wrap"
                        }),
                        &provider,
                    )
                    .is_err()
                );
            }
            assert!(
                output(
                    json!({
                        "algorithm":"AES-128-WRAP", "action":"encrypt",
                        "key_hex":"00".repeat(15), "data_hex":kw_plaintext,
                        "purpose":"key-wrap"
                    }),
                    &provider,
                )
                .is_err()
            );
        }

        let unrestricted_kw = json!({
            "algorithm":"AES-128-WRAP", "action":"encrypt", "key_hex":kw_key,
            "data_hex":kw_plaintext, "purpose":"key-wrap"
        });
        let unrestricted_kwp = json!({
            "algorithm":"AES-192-WRAP-PAD", "action":"encrypt", "key_hex":kwp_key,
            "data_hex":kwp_plaintext, "purpose":"key-wrap"
        });
        let unrestricted = context(false);
        let approved_only = context(true);
        for (base, standard_iv, invalid_iv, expected) in [
            (
                &unrestricted_kw,
                "a6a6a6a6a6a6a6a6",
                "a6a6a6a6a6a6a6",
                kw_ciphertext,
            ),
            (&unrestricted_kwp, "a65959a6", "a65959", kwp_ciphertext),
        ] {
            let mut with_standard_iv = base.clone();
            with_standard_iv["iv_hex"] = json!(standard_iv);
            assert_eq!(
                output(with_standard_iv.clone(), &unrestricted).unwrap(),
                expected
            );
            assert!(output(with_standard_iv, &approved_only).is_err());
            let mut malformed_iv = base.clone();
            malformed_iv["iv_hex"] = json!(invalid_iv);
            assert!(output(malformed_iv, &unrestricted).is_err());
        }

        for (field, value) in [
            ("aad_hex", json!("")),
            ("tag_hex", json!("00".repeat(16))),
            ("tag_bytes", json!(16)),
            ("padding", json!(false)),
            ("cts_mode", json!("CS3")),
            ("allow_unauthenticated", json!(true)),
            ("purpose", json!("storage-device")),
        ] {
            let mut changed = unrestricted_kw.clone();
            changed[field] = value;
            assert!(
                output(changed, &unrestricted).is_err(),
                "accepted irrelevant {field}"
            );
        }
        let mut without_purpose = unrestricted_kw;
        without_purpose.as_object_mut().unwrap().remove("purpose");
        assert_eq!(
            output(without_purpose.clone(), &unrestricted).unwrap(),
            kw_ciphertext
        );
        assert!(output(without_purpose, &approved_only).is_err());
    }

    #[test]
    fn kwp_rejects_independently_malformed_aiv_mli_and_padding() {
        let payload = [0x46, 0x6f, 0x72, 0x50, 0x61, 0x73, 0x69];
        for approved_only in [false, true] {
            let provider = context(approved_only);
            for bits in [128, 192, 256] {
                let key = "3c".repeat(bits / 8);
                for inverse in [false, true] {
                    let suffix = if inverse { "WRAP-PAD-INV" } else { "WRAP-PAD" };
                    let algorithm = format!("AES-{bits}-{suffix}");
                    let transform = |prefix: [u8; 4], mli: u32, padding: u8| {
                        let mut block = Vec::with_capacity(16);
                        block.extend_from_slice(&prefix);
                        block.extend_from_slice(&mli.to_be_bytes());
                        block.extend_from_slice(&payload);
                        block.push(padding);
                        output(
                            json!({
                                "algorithm":format!("AES-{bits}-ECB"),
                                "action":if inverse { "decrypt" } else { "encrypt" },
                                "key_hex":key, "data_hex":hex::encode(block),
                                "padding":false, "allow_unauthenticated":true
                            }),
                            &provider,
                        )
                        .expect("provider AES transform for one-block KWP case")
                    };
                    let unwrap = |ciphertext: String| {
                        output(
                            json!({
                                "algorithm":algorithm, "action":"decrypt", "key_hex":key,
                                "data_hex":ciphertext, "purpose":"key-wrap"
                            }),
                            &provider,
                        )
                    };

                    assert_eq!(
                        unwrap(transform([0xa6, 0x59, 0x59, 0xa6], 7, 0))
                            .expect("valid one-block KWP construction"),
                        hex::encode(payload)
                    );
                    for (case, prefix, mli, padding) in [
                        ("nonzero padding", [0xa6, 0x59, 0x59, 0xa6], 7, 1),
                        ("zero MLI", [0xa6, 0x59, 0x59, 0xa6], 0, 0),
                        ("oversized MLI", [0xa6, 0x59, 0x59, 0xa6], 9, 0),
                        ("wrong AIV prefix", [0xa6, 0x59, 0x59, 0xa7], 7, 0),
                    ] {
                        let error = unwrap(transform(prefix, mli, padding))
                            .expect_err("malformed one-block KWP construction");
                        assert!(
                            !error.message().contains(&hex::encode(payload)),
                            "{case}: {error}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn unrestricted_des3_wrap_remains_randomized_legacy_service_and_approved_only_rejects_it() {
        // The interoperability vector of section 3.4 of Request for Comments
        // (RFC) 3217.
        let kek = "255e0d1c07b646dfb3134cc843ba8aa71f025b7c0838251f";
        let plaintext = "2923bf85e06dd6ae529149f1f1bae9eab3a7da3d860d3e98";
        let published =
            "690107618ef092b3b48ca1796b234ae9fa33ebb4159604037db5d6a84eb3aac2768c632775a467d4";
        let unrestricted = context(false);
        assert_eq!(
            output(
                json!({
                    "algorithm":"DES3-WRAP", "action":"decrypt", "key_hex":kek,
                    "data_hex":published, "purpose":"key-wrap"
                }),
                &unrestricted,
            )
            .expect("RFC 3217 section 3.4 unwrap"),
            plaintext
        );

        for length in [8, 16, 24] {
            let input = (0..length)
                .map(|value| (value as u8).wrapping_mul(17).wrapping_add(3))
                .collect::<Vec<_>>();
            let wrapped = output(
                json!({
                    "algorithm":"DES3-WRAP", "action":"encrypt", "key_hex":kek,
                    "data_hex":hex::encode(&input), "purpose":"key-wrap"
                }),
                &unrestricted,
            )
            .expect("unrestricted CMS3DESwrap payload");
            assert_eq!(wrapped.len() / 2, length + 16);
            let unwrapped = output(
                json!({
                    "algorithm":"DES3-WRAP", "action":"decrypt", "key_hex":kek,
                    "data_hex":wrapped, "purpose":"key-wrap"
                }),
                &unrestricted,
            )
            .expect("unrestricted CMS3DESwrap inverse");
            assert_eq!(unwrapped, hex::encode(input));
        }

        let value = json!({
            "algorithm":"DES3-WRAP", "action":"encrypt",
            "key_hex":kek, "data_hex":plaintext, "purpose":"key-wrap"
        });
        let first = output(value.clone(), &unrestricted).expect("unrestricted legacy DES3 wrap");
        let second =
            output(value.clone(), &unrestricted).expect("second unrestricted legacy DES3 wrap");
        assert_eq!(first.len(), 80);
        assert_eq!(second.len(), 80);
        assert_ne!(
            first, second,
            "DES3-WRAP must retain its generated-IV behavior"
        );
        for ciphertext in [first, second] {
            let plaintext = output(
                json!({
                    "algorithm":"DES3-WRAP", "action":"decrypt",
                    "key_hex":kek,
                    "data_hex":ciphertext, "purpose":"key-wrap"
                }),
                &unrestricted,
            )
            .expect("unrestricted legacy DES3 unwrap");
            assert_eq!(
                plaintext,
                "2923bf85e06dd6ae529149f1f1bae9eab3a7da3d860d3e98"
            );
        }

        let unwrap = json!({
            "algorithm":"DES3-WRAP", "action":"decrypt", "key_hex":kek,
            "data_hex":published, "purpose":"key-wrap"
        });
        for mutation in ["wrong-key", "bit", "truncate", "trailing"] {
            let mut damaged = unwrap.clone();
            let field = if mutation == "wrong-key" {
                "key_hex"
            } else {
                "data_hex"
            };
            let mut bytes = hex::decode(damaged[field].as_str().unwrap()).unwrap();
            match mutation {
                "wrong-key" => bytes[0] ^= 2,
                "bit" => bytes[0] ^= 1,
                "truncate" => {
                    bytes.pop();
                }
                "trailing" => bytes.extend_from_slice(&[0; 8]),
                _ => unreachable!(),
            }
            damaged[field] = json!(hex::encode(bytes));
            let error = output(damaged, &unrestricted).expect_err("invalid RFC 3217 unwrap");
            assert!(!error.message().contains(plaintext), "{mutation}: {error}");
        }
        assert!(output(value, &context(true)).is_err());
    }
}
