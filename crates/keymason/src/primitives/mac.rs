// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use foreign_types::ForeignTypeRef;
use serde::Deserialize;
use std::ffi::{CStr, CString};
use std::ptr::NonNull;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::aead::gcm;
use super::{
    Context, SecretHex, ServiceResult, checked_output_size, digest, maximum_input, maximum_secret,
    parameters::Parameters,
};
use crate::error::openssl_error;

pub(crate) const ALGORITHMS: &[&str] = &["HMAC", "CMAC", "GMAC", "KMAC-128", "KMAC-256"];

pub(super) struct Mac(NonNull<openssl_sys::EVP_MAC>);
impl Drop for Mac {
    fn drop(&mut self) {
        unsafe { openssl_sys::EVP_MAC_free(self.0.as_ptr()) };
    }
}
struct MacContext(NonNull<openssl_sys::EVP_MAC_CTX>);
impl Drop for MacContext {
    fn drop(&mut self) {
        unsafe { openssl_sys::EVP_MAC_CTX_free(self.0.as_ptr()) };
    }
}

pub(super) fn fetch(context: &Context, algorithm: &str) -> Result<Mac, crate::Error> {
    let name = CString::new(algorithm).map_err(|_| "MAC name contains a NUL byte.")?;
    let query = CString::new(context.property_query()).map_err(|_| "Invalid provider query.")?;
    let raw = unsafe {
        openssl_sys::EVP_MAC_fetch(context.lib_ctx().as_ptr(), name.as_ptr(), query.as_ptr())
    };
    let mac = Mac(NonNull::new(raw).ok_or_else(|| openssl_error("MAC fetch"))?);
    check(context, mac.0, &name)?;
    Ok(mac)
}

fn check(
    context: &Context,
    mac: NonNull<openssl_sys::EVP_MAC>,
    name: &CStr,
) -> Result<(), crate::Error> {
    unsafe {
        let observed = openssl_sys::EVP_MAC_get0_name(mac.as_ptr());
        if observed.is_null()
            || CStr::from_ptr(observed).to_bytes().is_empty()
            || openssl_sys::EVP_MAC_get0_provider(mac.as_ptr()) != context.provider_ptr()
            || openssl_sys::EVP_MAC_is_a(mac.as_ptr(), name.as_ptr()) != 1
        {
            return Err("MAC selected an unexpected algorithm or provider.".into());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) key_hex: Option<SecretHex>,
    pub(crate) derivation_id: Option<String>,
    pub(crate) data_hex: SecretHex,
    pub(crate) digest: Option<String>,
    pub(crate) cipher: Option<String>,
    pub(crate) iv_hex: Option<SecretHex>,
    pub(crate) output_bytes: Option<usize>,
    pub(crate) customization_hex: Option<SecretHex>,
    pub(crate) xof: Option<bool>,
    pub(crate) expected_hex: Option<SecretHex>,
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    let algorithm = request.algorithm.to_ascii_uppercase();
    if !ALGORITHMS.contains(&algorithm.as_str()) {
        return Err("Unsupported MAC algorithm.".into());
    }
    if algorithm == "GMAC" {
        if !context.approved_only {
            return Err("GMAC is available only in an approved-only library, with a one-time key per tag (a Keymason rule).".into());
        }
        return approved_only_gmac(request, context);
    }
    if request.derivation_id.is_some() {
        return Err("derivation_id applies only to GMAC in an approved-only library.".into());
    }
    let key = request
        .key_hex
        .as_ref()
        .ok_or("MAC requires key_hex.")?
        .decode(maximum_secret()?)?;
    let data = request.data_hex.decode_bulk(maximum_input()?)?;
    let mut parameters = Parameters::default();
    // The Keccak message authentication code (KMAC) uses its built-in Keccak
    // code, and lacks a fetch properties parameter. HMAC and the cipher-based
    // message authentication code (CMAC) fetch a digest or cipher inside.
    if !algorithm.starts_with("KMAC-") {
        parameters.text(c"properties", context.property_query())?;
    }
    let length = match algorithm.as_str() {
        "HMAC" => {
            if request.cipher.is_some()
                || request.iv_hex.is_some()
                || request.customization_hex.is_some()
                || request.xof.is_some()
            {
                return Err("HMAC accepts a digest, key and data; cipher, IV and KMAC fields are not applicable.".into());
            }
            if context.approved_only && key.len() < 14 {
                return Err("Approved-only HMAC requires a key of at least 112 bits (NIST SP 800-131A Rev. 2).".into());
            }
            let name =
                digest::canonical(request.digest.as_deref().ok_or("HMAC requires a digest.")?)?;
            if name.starts_with("SHAKE-") || name.starts_with("KECCAK-") {
                return Err("HMAC requires a fixed-length SHA digest.".into());
            }
            let fetched = digest::fetch(context, name)?;
            parameters.text(c"digest", name)?;
            fetched.size()
        }
        "CMAC" => {
            if request.digest.is_some()
                || request.customization_hex.is_some()
                || request.xof.is_some()
            {
                return Err("CMAC does not accept digest or KMAC-specific fields.".into());
            }
            let cipher = request
                .cipher
                .as_deref()
                .ok_or("CMAC requires a cipher.")?
                .to_ascii_uppercase();
            let ciphers = ["AES-128-CBC", "AES-192-CBC", "AES-256-CBC"];
            let tdea = cipher == "DES-EDE3-CBC";
            if !(ciphers.contains(&cipher.as_str()) || tdea && !context.approved_only) {
                return Err("The MAC requires an allowed AES cipher. Unrestricted CMAC also accepts DES-EDE3-CBC.".into());
            }
            let required = if tdea || cipher.contains("-192-") {
                24
            } else if cipher.contains("-256-") {
                32
            } else {
                16
            };
            if key.len() != required {
                return Err("MAC key length does not match the selected cipher.".into());
            }
            if request.iv_hex.is_some() {
                return Err("CMAC does not accept an IV.".into());
            }
            parameters.text(c"cipher", &cipher)?;
            if tdea { 8 } else { 16 }
        }
        "KMAC-128" | "KMAC-256" => {
            if request.digest.is_some() || request.cipher.is_some() || request.iv_hex.is_some() {
                return Err("KMAC does not accept a digest, cipher or IV.".into());
            }
            let minimum = if algorithm == "KMAC-128" { 16 } else { 32 };
            if context.approved_only && key.len() < minimum {
                return Err("Approved-only KMAC requires a key at least as long as the security strength (a Keymason rule).".into());
            }
            let length = request
                .output_bytes
                .ok_or("KMAC requires an explicit output_bytes value.")?;
            checked_output_size(length)?;
            if context.approved_only && length < minimum {
                return Err("Approved-only KMAC output must be at least as long as the security strength (a Keymason rule).".into());
            }
            parameters.size(c"size", length);
            parameters.integer(c"xof", i32::from(request.xof.unwrap_or(false)));
            if let Some(customization) = &request.customization_hex {
                parameters.bytes(c"custom", &customization.decode(512)?.expose())?;
            }
            length
        }
        _ => return Err("Unsupported MAC algorithm.".into()),
    };
    checked_output_size(length)?;
    if request
        .output_bytes
        .is_some_and(|requested| requested != length)
    {
        return Err("Requested MAC length differs from the full algorithm output; truncation is not implicit.".into());
    }
    let name = CString::new(algorithm.as_str()).map_err(|_| "MAC name contains a NUL byte.")?;
    let fetched = fetch(context, &algorithm)?;
    let operation = unsafe { openssl_sys::EVP_MAC_CTX_new(fetched.0.as_ptr()) };
    let operation =
        MacContext(NonNull::new(operation).ok_or_else(|| openssl_error("MAC context allocation"))?);
    parameters.validate_supported(unsafe {
        openssl_sys::EVP_MAC_CTX_settable_params(operation.0.as_ptr())
    })?;
    let key_view = key.expose();
    if parameters.with(|parameters| unsafe {
        openssl_sys::EVP_MAC_init(
            operation.0.as_ptr(),
            key_view.as_ptr(),
            key_view.len(),
            parameters.as_ptr(),
        )
    }) != 1
    {
        return Err(openssl_error("MAC initialization"));
    }
    drop(key_view);
    let actual = unsafe { openssl_sys::EVP_MAC_CTX_get0_mac(operation.0.as_ptr()) };
    check(
        context,
        NonNull::new(actual).ok_or("MAC context has no algorithm.")?,
        &name,
    )?;
    if unsafe { openssl_sys::EVP_MAC_CTX_get_mac_size(operation.0.as_ptr()) } != length {
        return Err("MAC context reports an unexpected output size.".into());
    }
    let data_view = data.expose();
    if unsafe {
        openssl_sys::EVP_MAC_update(operation.0.as_ptr(), data_view.as_ptr(), data_view.len())
    } != 1
    {
        return Err(openssl_error("MAC update"));
    }
    drop(data_view);
    let mut result = Zeroizing::new(vec![0u8; length]);
    let mut written = 0;
    if unsafe {
        openssl_sys::EVP_MAC_final(
            operation.0.as_ptr(),
            result.as_mut_ptr(),
            &mut written,
            result.len(),
        )
    } != 1
        || written != length
    {
        return Err(openssl_error("MAC finalization"));
    }
    if let Some(expected) = &request.expected_hex {
        let expected = expected.decode_bulk(maximum_input()?)?;
        if expected.len() != result.len() {
            return Err(format!(
                "expected_hex must encode exactly {} bytes for the selected MAC parameters.",
                result.len()
            )
            .into());
        }
        return Ok(ServiceResult::Verification {
            valid: expected.expose().ct_eq(&result).unwrap_u8() == 1,
        });
    }
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode(&result),
    })
}

fn approved_only_gmac(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    if request.digest.is_some() || request.customization_hex.is_some() || request.xof.is_some() {
        return Err("GMAC does not accept digest or KMAC-specific fields.".into());
    }
    let cipher = request
        .cipher
        .as_deref()
        .ok_or("GMAC requires a cipher.")?
        .to_ascii_uppercase();
    if gcm::key_bytes(&cipher).is_none() {
        return Err("GMAC requires an allowed AES-GCM cipher.".into());
    }
    if request
        .output_bytes
        .is_some_and(|length| length != gcm::TAG_BYTES)
    {
        return Err("Approved-only GMAC produces a full 128-bit tag (a Keymason rule).".into());
    }
    if request.expected_hex.is_none() && request.iv_hex.is_some() {
        return Err(
            "Approved-only GMAC uses an IV the provider generates (FIPS 140-3 IG C.H). Omit iv_hex."
                .into(),
        );
    }
    let data = request
        .data_hex
        .decode_bulk(maximum_input()?.min(i32::MAX as usize))?;
    let base_key = request.key_hex.as_ref();
    let derivation_id = request.derivation_id.as_deref();
    if let Some(expected) = &request.expected_hex {
        let iv = request
            .iv_hex
            .as_ref()
            .ok_or("Approved-only GMAC verification requires iv_hex.")?
            .decode(gcm::IV_BYTES)?;
        let expected = expected.decode(gcm::TAG_BYTES)?;
        return Ok(ServiceResult::Verification {
            valid: gcm::verify_approved_only_gmac(
                context,
                &cipher,
                base_key,
                derivation_id,
                &iv.expose(),
                &data.expose(),
                &expected.expose(),
            )?,
        });
    }
    let tag = gcm::approved_only_gmac(context, &cipher, base_key, derivation_id, &data.expose())?;
    Ok(ServiceResult::Mac {
        tag_hex: SecretHex::encode(&tag.tag),
        iv_hex: hex::encode(tag.iv),
        derivation_id: tag.derivation_id,
    })
}

#[cfg(test)]
mod tests {
    use crate::primitives::test_utils::{bytes, context, request};
    use crate::primitives::{
        Context, SecretHex, ServiceResult, aead, digest, mac, maximum_input, maximum_secret,
    };
    use serde_json::json;

    #[derive(serde::Deserialize)]
    struct MacVector {
        source_id: String,
        source_case: String,
        request: mac::Request,
        expected_hex: Option<String>,
        expected_prefix_hex: Option<String>,
        approved_only_error: Option<String>,
    }

    #[derive(serde::Deserialize)]
    struct MacVectorSource {
        id: String,
        url: String,
    }

    #[derive(serde::Deserialize)]
    struct MacVectors {
        sources: Vec<MacVectorSource>,
        vectors: Vec<MacVector>,
    }

    fn mac_vectors() -> MacVectors {
        let vectors: MacVectors = serde_json::from_str(include_str!(
            "../../tests/vectors/published-mac-services.json"
        ))
        .unwrap();
        assert_eq!(vectors.vectors.len(), 23, "published MAC corpus changed");
        let cases = vectors
            .vectors
            .iter()
            .map(|vector| (vector.source_id.as_str(), vector.source_case.as_str()))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(cases.len(), vectors.vectors.len(), "duplicate MAC vector");
        let variants = vectors
            .vectors
            .iter()
            .map(|vector| {
                let request = &vector.request;
                format!(
                    "{}:{}:{}:{}",
                    request.algorithm,
                    request.digest.as_deref().unwrap_or(""),
                    request.cipher.as_deref().unwrap_or(""),
                    request.xof.unwrap_or(false)
                )
            })
            .collect::<std::collections::BTreeSet<_>>();
        let mut expected = digest::ALGORITHMS
            .iter()
            .filter(|name| !name.starts_with("SHAKE") && !name.starts_with("KECCAK"))
            .map(|name| format!("HMAC:{name}::false"))
            .collect::<std::collections::BTreeSet<_>>();
        for bits in [128, 192, 256] {
            expected.insert(format!("CMAC::AES-{bits}-CBC:false"));
            expected.insert(format!("GMAC::AES-{bits}-GCM:false"));
        }
        expected.insert("CMAC::DES-EDE3-CBC:false".into());
        for bits in [128, 256] {
            for xof in [false, true] {
                expected.insert(format!("KMAC-{bits}:::{xof}"));
            }
        }
        assert_eq!(variants, expected, "published MAC variant coverage changed");
        vectors
    }

    fn independent_sha2_hmac(request: &mac::Request) -> Option<Vec<u8>> {
        use hmac::{Hmac, Mac as _};
        use sha2::{Sha256, Sha384, Sha512, Sha512_224, Sha512_256};

        if !request.algorithm.eq_ignore_ascii_case("HMAC") {
            return None;
        }
        let key = request
            .key_hex
            .as_ref()?
            .decode(maximum_secret().unwrap())
            .unwrap();
        let data = request.data_hex.decode(maximum_input().unwrap()).unwrap();
        macro_rules! compute {
            ($digest:ty) => {{
                let mut mac = Hmac::<$digest>::new_from_slice(&key.expose()).unwrap();
                mac.update(&data.expose());
                mac.finalize().into_bytes().to_vec()
            }};
        }
        match request.digest.as_deref()? {
            "SHA2-256" | "SHA256" => Some(compute!(Sha256)),
            "SHA2-384" | "SHA384" => Some(compute!(Sha384)),
            "SHA2-512" | "SHA512" => Some(compute!(Sha512)),
            "SHA2-512/224" => Some(compute!(Sha512_224)),
            "SHA2-512/256" => Some(compute!(Sha512_256)),
            _ => None,
        }
    }

    fn mac_known_answers(context: &Context) {
        let vectors = mac_vectors();
        let source_ids = vectors
            .sources
            .iter()
            .map(|source| {
                assert!(source.url.starts_with("https://"));
                source.id.as_str()
            })
            .collect::<std::collections::BTreeSet<_>>();
        for mut vector in vectors.vectors {
            assert!(source_ids.contains(vector.source_id.as_str()));
            let case = format!("{}: {}", vector.source_id, vector.source_case);
            if vector.request.algorithm.eq_ignore_ascii_case("GMAC") {
                let cipher = vector.request.cipher.as_deref().expect("GMAC cipher");
                let key = vector
                    .request
                    .key_hex
                    .as_ref()
                    .expect("GMAC key")
                    .decode(maximum_secret().unwrap())
                    .unwrap();
                let iv = vector
                    .request
                    .iv_hex
                    .as_ref()
                    .expect("GMAC IV")
                    .decode(12)
                    .unwrap();
                let data = vector
                    .request
                    .data_hex
                    .decode_bulk(maximum_input().unwrap())
                    .unwrap();
                let tag = hex::decode(vector.expected_hex.as_ref().expect("GMAC tag")).unwrap();
                assert!(
                    aead::gcm::verify_gmac(
                        context,
                        cipher,
                        &key.expose(),
                        &iv.expose(),
                        &data.expose(),
                        &tag,
                    )
                    .unwrap_or_else(|error| panic!("{case}: {error}")),
                    "{case}"
                );
                continue;
            }
            if context.approved_only
                && let Some(expected_error) = vector.approved_only_error
            {
                let error = match mac::execute(&vector.request, context) {
                    Err(error) => error,
                    Ok(_) => panic!("{case}: expected approved-only rejection"),
                };
                assert!(error.message().contains(&expected_error), "{case}: {error}");
                continue;
            }
            let outcome = mac::execute(&vector.request, context);
            let output = bytes(outcome.unwrap_or_else(|error| panic!("{case}: {error}")));
            let output_hex = hex::encode(&*output.expose());
            if !context.approved_only
                && let Some(independent) = independent_sha2_hmac(&vector.request)
            {
                assert_eq!(
                    &*output.expose(),
                    independent.as_slice(),
                    "{case}: independent HMAC"
                );
            }
            if let Some(expected) = &vector.expected_hex {
                assert_eq!(&output_hex, expected, "{case}");
            } else {
                let expected = vector
                    .expected_prefix_hex
                    .as_deref()
                    .expect("vector must publish an expected value");
                assert!(output_hex.starts_with(expected), "{case}: {output_hex}");
            }

            // Verify the full generated tag, including for truncated published vectors.
            vector.request.expected_hex = Some(SecretHex::encode(&output.expose()));
            assert!(matches!(
                mac::execute(&vector.request, context)
                    .unwrap_or_else(|error| panic!("{case}: {error}")),
                ServiceResult::Verification { valid: true }
            ));
        }
    }

    #[test]
    fn unrestricted_mac_published_vectors_cover_every_supported_variant() {
        mac_known_answers(&context(false));
    }

    #[test]
    fn unrestricted_profile_does_not_expose_raw_key_gmac() {
        let error = mac::execute(
            &request(json!({
                "algorithm":"GMAC", "cipher":"AES-128-GCM",
                "key_hex":"00".repeat(16), "iv_hex":"00".repeat(12), "data_hex":""
            })),
            &context(false),
        )
        .err()
        .expect("unrestricted GMAC must be unavailable");
        assert!(
            error.message().contains("only in an approved-only library"),
            "{error}"
        );
    }

    #[test]
    fn unrestricted_hmac_distinguishes_omitted_and_explicit_empty_keys() {
        let unrestricted = context(false);
        assert!(
            mac::execute(
                &request(json!({
                    "algorithm":"HMAC", "digest":"SHA2-256", "data_hex":""
                })),
                &unrestricted,
            )
            .is_err()
        );

        let output = bytes(
            mac::execute(
                &request(json!({
                    "algorithm":"HMAC", "digest":"SHA2-256", "key_hex":"",
                    "data_hex":""
                })),
                &unrestricted,
            )
            .expect("an explicitly empty unrestricted HMAC key is valid"),
        );
        assert_eq!(
            hex::encode(&*output.expose()),
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
    }

    #[test]
    fn approved_only_mac_published_vectors_cover_allowed_variants_and_rejections() {
        mac_known_answers(&context(true));
    }

    #[test]
    fn approved_only_gmac_derives_a_fresh_key_from_the_caller_base_key_for_every_operation() {
        let approved_only = context(true);
        let base_key = "000102030405060708090a0b0c0d0e0f1011121314151617";
        let ServiceResult::Mac {
            tag_hex,
            iv_hex,
            derivation_id,
        } = mac::execute(
            &request(json!({
                "algorithm":"GMAC", "cipher":"AES-192-GCM", "data_hex":"010203",
                "key_hex":base_key
            })),
            &approved_only,
        )
        .expect("generated derived GMAC")
        else {
            panic!("expected a GMAC result");
        };
        let verification = json!({
            "algorithm":"GMAC", "cipher":"AES-192-GCM", "data_hex":"010203",
            "key_hex":base_key,
            "derivation_id":derivation_id, "iv_hex":iv_hex,
            "expected_hex":tag_hex.0.as_str()
        });
        assert!(matches!(
            mac::execute(&request(verification.clone()), &approved_only)
                .expect("verify with the derived operation key"),
            ServiceResult::Verification { valid: true }
        ));

        for field in [
            "key_hex",
            "derivation_id",
            "iv_hex",
            "data_hex",
            "expected_hex",
        ] {
            let mut changed = verification.clone();
            let mut octets = hex::decode(changed[field].as_str().unwrap()).unwrap();
            octets[0] ^= 1;
            changed[field] = json!(hex::encode(octets));
            assert!(matches!(
                mac::execute(&request(changed), &approved_only).unwrap(),
                ServiceResult::Verification { valid: false }
            ));
        }

        let ServiceResult::Mac {
            derivation_id: next_id,
            ..
        } = mac::execute(
            &request(json!({
                "algorithm":"GMAC", "cipher":"AES-192-GCM", "data_hex":"010203",
                "key_hex":base_key
            })),
            &approved_only,
        )
        .expect("reuse the base key")
        else {
            panic!("expected a GMAC result");
        };
        assert_ne!(next_id, derivation_id);
    }

    #[test]
    fn approved_only_gmac_rejects_missing_keys_caller_ivs_truncated_tags_and_keystore_fields() {
        let approved_only = context(true);
        for value in [
            json!({"algorithm":"GMAC","cipher":"AES-256-GCM","key_hex":"","data_hex":""}),
            json!({"algorithm":"GMAC","cipher":"AES-256-GCM","data_hex":""}),
            json!({"algorithm":"GMAC","cipher":"AES-256-GCM","key_hex":"00".repeat(32),"data_hex":"","iv_hex":"00".repeat(12)}),
            json!({"algorithm":"GMAC","cipher":"AES-256-GCM","key_hex":"00".repeat(32),"data_hex":"","output_bytes":15}),
        ] {
            assert!(mac::execute(&request(value), &approved_only).is_err());
        }
        for field in ["keystore", "key_id"] {
            let mut value = json!({"algorithm":"GMAC","cipher":"AES-256-GCM","key_hex":"00".repeat(32),"data_hex":""});
            value[field] = json!("00".repeat(16));
            let error = serde_json::from_value::<mac::Request>(value)
                .err()
                .unwrap_or_else(|| panic!("{field} must be an unknown field"));
            assert!(
                error.to_string().contains("unknown field"),
                "{field}: {error}"
            );
        }
    }

    fn representative_mac_requests() -> Vec<mac::Request> {
        [
            json!({"algorithm":"HMAC","digest":"SHA2-256","key_hex":"00112233445566778899aabbccddeeff","data_hex":"000102ff80"}),
            json!({"algorithm":"CMAC","cipher":"AES-128-CBC","key_hex":"77a77faf290c1fa30c683df16ba7a77b","data_hex":"020683e1f0392f4cac54318b6029259e9c553dbc4b6ad998e64d58e4e7dc2e13"}),
            json!({"algorithm":"KMAC-128","key_hex":"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f","data_hex":"00010203","output_bytes":32,"customization_hex":"","xof":false}),
        ]
        .into_iter()
        .map(request)
        .collect()
    }

    fn mac_negative_cases(context: &Context) {
        for mut original in representative_mac_requests() {
            let algorithm = original.algorithm.clone();
            let expected = bytes(mac::execute(&original, context).unwrap());

            let mut wrong_key = original
                .key_hex
                .as_ref()
                .expect("representative request key")
                .decode(maximum_secret().unwrap())
                .unwrap();
            wrong_key.expose_mut()[0] ^= 1;
            original.key_hex = Some(SecretHex::encode(&wrong_key.expose()));
            original.expected_hex = Some(SecretHex::encode(&expected.expose()));
            assert!(matches!(
                mac::execute(&original, context).unwrap(),
                ServiceResult::Verification { valid: false }
            ));

            original.key_hex = Some(match algorithm.as_str() {
                "HMAC" => SecretHex(String::from("00112233445566778899aabbccddeeff").into()),
                "CMAC" => SecretHex(String::from("77a77faf290c1fa30c683df16ba7a77b").into()),
                "KMAC-128" => SecretHex(
                    String::from(
                        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
                    )
                    .into(),
                ),
                _ => unreachable!(),
            });
            original.data_hex = SecretHex(format!("{}00", original.data_hex.0.as_str()).into());
            assert!(matches!(
                mac::execute(&original, context).unwrap(),
                ServiceResult::Verification { valid: false }
            ));

            let original_data_len = original.data_hex.0.len();
            original.data_hex = SecretHex(
                original.data_hex.0[..original_data_len - 2]
                    .to_string()
                    .into(),
            );
            let mut wrong_tag = expected.expose().to_vec();
            wrong_tag[0] ^= 1;
            original.expected_hex = Some(SecretHex::encode(&wrong_tag));
            assert!(matches!(
                mac::execute(&original, context).unwrap(),
                ServiceResult::Verification { valid: false }
            ));

            wrong_tag.pop();
            original.expected_hex = Some(SecretHex::encode(&wrong_tag));
            let error = match mac::execute(&original, context) {
                Err(error) => error,
                Ok(_) => panic!("{algorithm}: truncated tag was accepted"),
            };
            assert!(
                error.message().contains("must encode exactly"),
                "{algorithm}: {error}"
            );

            original.expected_hex = Some(SecretHex(String::from("xyz").into()));
            assert!(mac::execute(&original, context).is_err(), "{algorithm}");
        }
    }

    #[test]
    fn unrestricted_mac_rejects_wrong_inputs_tags_and_truncation() {
        mac_negative_cases(&context(false));
    }

    #[test]
    fn approved_only_mac_rejects_wrong_inputs_tags_and_truncation() {
        mac_negative_cases(&context(true));
    }

    #[test]
    fn approved_only_mac_restrictions_cover_keys_algorithms_and_output_sizes() {
        let context = context(true);
        for value in [
            json!({"algorithm":"HMAC","digest":"SHA2-256","key_hex":"00".repeat(13),"data_hex":""}),
            json!({"algorithm":"HMAC","digest":"SHAKE-128","key_hex":"00".repeat(16),"data_hex":""}),
            json!({"algorithm":"CMAC","cipher":"DES-EDE3-CBC","key_hex":"00".repeat(24),"data_hex":""}),
            json!({"algorithm":"CMAC","cipher":"AES-256-CBC","key_hex":"00".repeat(16),"data_hex":""}),
            json!({"algorithm":"CMAC","cipher":"AES-128-CBC","key_hex":"00".repeat(16),"data_hex":"","output_bytes":8}),
            json!({"algorithm":"GMAC","cipher":"AES-128-GCM","key_hex":"00".repeat(16),"iv_hex":"00".repeat(12),"data_hex":""}),
            json!({"algorithm":"KMAC-128","key_hex":"00".repeat(15),"data_hex":"","output_bytes":16}),
            json!({"algorithm":"KMAC-128","key_hex":"00".repeat(16),"data_hex":"","output_bytes":15}),
            json!({"algorithm":"KMAC-256","key_hex":"00".repeat(31),"data_hex":"","output_bytes":32}),
            json!({"algorithm":"KMAC-256","key_hex":"00".repeat(32),"data_hex":"","output_bytes":31}),
        ] {
            let request: mac::Request = request(value);
            assert!(mac::execute(&request, &context).is_err());
        }
    }

    #[test]
    fn mac_preserves_empty_zero_and_non_ascii_bytes() {
        use hmac::{Hmac, Mac as _};
        use sha2::Sha256;

        let unrestricted = context(false);
        let approved_only = context(true);
        for data in [
            Vec::new(),
            vec![0],
            vec![0, 255, 128, 0, 195, 169],
            (0..=255).collect::<Vec<u8>>(),
        ] {
            for mut request in representative_mac_requests() {
                request.data_hex = SecretHex::encode(&data);
                let provider = bytes(mac::execute(&request, &unrestricted).unwrap());
                if request.algorithm == "HMAC" {
                    let key = request
                        .key_hex
                        .as_ref()
                        .expect("representative HMAC key")
                        .decode(maximum_secret().unwrap())
                        .unwrap();
                    let mut independent = Hmac::<Sha256>::new_from_slice(&key.expose()).unwrap();
                    independent.update(&data);
                    assert_eq!(
                        &*provider.expose(),
                        independent.finalize().into_bytes().as_slice()
                    );
                }
                let approved_only_tag = bytes(mac::execute(&request, &approved_only).unwrap());
                assert_eq!(&*provider.expose(), &*approved_only_tag.expose());
                request.expected_hex = Some(SecretHex::encode(&provider.expose()));
                for context in [&unrestricted, &approved_only] {
                    assert!(matches!(
                        mac::execute(&request, context).unwrap(),
                        ServiceResult::Verification { valid: true }
                    ));
                }
            }
        }
    }

    #[test]
    fn rfc4231_hmac_known_answers() {
        for approved_only in [false, true] {
            let context = context(approved_only);
            let result = mac::execute(&request(json!({"algorithm":"HMAC","digest":"SHA256","key_hex":"0b".repeat(20),"data_hex":hex::encode(b"Hi There")})), &context).unwrap();
            assert_eq!(
                hex::encode(&*bytes(result).expose()),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
            );
        }
    }
}
