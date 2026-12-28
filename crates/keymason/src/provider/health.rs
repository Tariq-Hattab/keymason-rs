// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use openssl::hash::{MessageDigest, hash};
use std::io::{self, Read};
use zeroize::Zeroizing;

use crate::primitives::service::{DigestAlgorithm, HmacContext};

/// Checks default FIPS properties and fetches SHA-256 from the FIPS provider.
pub(crate) fn require_fips() -> Result<(), crate::Error> {
    let enabled =
        unsafe { openssl_sys::EVP_default_properties_is_fips_enabled(std::ptr::null_mut()) };
    if enabled == 0 {
        return Err("FIPS provider is not active. Run keymason::self_test to diagnose.".into());
    }
    openssl::md::Md::fetch(None, "SHA2-256", Some("provider=fips,fips=yes"))
        .map_err(|error| format!("FIPS provider algorithms are unavailable: {error}"))?;
    Ok(())
}

/// The FIPS provider and `libcrypto` can have different versions. Query the
/// loaded provider directly with `OSSL_PROVIDER_get_params`.
pub(crate) fn fips_provider_version() -> Result<String, crate::Error> {
    use openssl_sys::OSSL_PARAM;
    use std::os::raw::{c_char, c_int};

    unsafe extern "C" {
        fn OSSL_PARAM_construct_utf8_ptr(
            key: *const c_char,
            buffer: *mut *mut c_char,
            size: usize,
        ) -> OSSL_PARAM;
        fn OSSL_PROVIDER_get_params(
            prov: *const openssl_sys::OSSL_PROVIDER,
            params: *mut OSSL_PARAM,
        ) -> c_int;
    }

    let provider_name = std::ffi::CString::new("fips").expect("static provider name");
    let param_key = std::ffi::CString::new("version").expect("static param key");

    unsafe {
        // The configuration already loaded this provider. The matching unload
        // releases only the reference acquired here.
        let prov = openssl_sys::OSSL_PROVIDER_load(std::ptr::null_mut(), provider_name.as_ptr());
        if prov.is_null() {
            return Err("FIPS provider is not loaded.".into());
        }

        let mut version_ptr: *mut c_char = std::ptr::null_mut();
        let mut params = [
            OSSL_PARAM_construct_utf8_ptr(param_key.as_ptr(), &mut version_ptr, 0),
            openssl_sys::OSSL_PARAM_construct_end(),
        ];

        let ok = OSSL_PROVIDER_get_params(prov, params.as_mut_ptr());
        // The provider's string is copied before the reference is released.
        let version = if ok == 1 && !version_ptr.is_null() {
            Ok(std::ffi::CStr::from_ptr(version_ptr)
                .to_string_lossy()
                .into_owned())
        } else {
            Err("FIPS provider did not report a version.".into())
        };
        openssl_sys::OSSL_PROVIDER_unload(prov);
        version
    }
}

/// Core HMAC computation over any reader. Fails on empty input.
fn hmac_raw(
    algo: DigestAlgorithm,
    key_bytes: &[u8],
    reader: &mut dyn Read,
) -> Result<Vec<u8>, crate::Error> {
    let mut signer = HmacContext::new(algo, key_bytes)?;
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0usize;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("Read failed: {}", e))?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n)
            .ok_or_else(|| "Input byte count overflow.".to_string())?;
        signer
            .update(&buf[..n])
            .map_err(|e| crate::Error::with_kind(e.kind(), format!("HMAC update failed: {}", e)))?;
    }
    if total == 0 {
        return Err("Input is empty (0 bytes).".into());
    }
    signer.finish()
}

/// Computes HMAC over a small in-memory buffer and returns it as hex.
fn compute_hmac(
    algo: DigestAlgorithm,
    key_bytes: &[u8],
    data: &[u8],
) -> Result<String, crate::Error> {
    require_fips()?;
    let raw = hmac_raw(algo, key_bytes, &mut io::Cursor::new(data))?;
    Ok(hex::encode(&raw))
}

pub(crate) fn check_default_properties() -> Result<(), crate::Error> {
    let enabled =
        unsafe { openssl_sys::EVP_default_properties_is_fips_enabled(std::ptr::null_mut()) };
    if enabled == 0 {
        return Err(
            "FIPS provider is NOT active. Crypto operations may succeed \
             using the default provider, but they are not FIPS-validated.\n\
             Check that openssl.cnf has 'default_properties = fips=yes' \
             and that fipsmodule.cnf is present."
                .into(),
        );
    }
    Ok(())
}

pub(crate) fn random_test_key() -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    let mut key = Zeroizing::new(vec![0u8; 32]);
    crate::primitives::random::fill_public(&mut key)?;
    Ok(key)
}

pub(crate) fn check_hmac(key: &[u8]) -> Result<String, crate::Error> {
    let result = compute_hmac(DigestAlgorithm::Sha256, key, b"FIPS verification test data")?;
    if result.len() != 64
        || !result
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(format!("Invalid HMAC output: {result}").into());
    }
    Ok(result)
}

pub(crate) fn check_sha256() -> Result<(), crate::Error> {
    let digest = hash(MessageDigest::sha256(), b"test").map_err(|error| {
        format!("SHA-256 computation failed. FIPS provider may not be active: {error}")
    })?;
    let hex = hex::encode(digest);
    if hex != "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" {
        return Err(format!("SHA-256 produced wrong output: {hex}").into());
    }
    Ok(())
}

pub(crate) fn check_md5_rejected() -> Result<(), crate::Error> {
    if hash(MessageDigest::md5(), b"test").is_ok() {
        return Err(
            "FIPS boundary broken: MD5 (a non-FIPS algorithm) succeeded. \
             The default provider may be active alongside FIPS, or \
             default_properties is not set to fips=yes."
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha512_matches_rfc4231_test_case_one() {
        crate::provider::init::ensure_test_fips_initialized();
        // Section 4.2 of Request for Comments (RFC) 4231, a published
        // interoperability vector.
        let expected = concat!(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde",
            "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        let actual = compute_hmac(DigestAlgorithm::Sha512, &[0x0b; 20], b"Hi There").unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn hmac_accepts_supported_algorithms_and_rejects_empty_input() {
        crate::provider::init::ensure_test_fips_initialized();
        for algo in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ] {
            assert!(hmac_raw(algo, &[0x0b; 20], &mut b"Hi There".as_slice()).is_ok());
            let error = hmac_raw(algo, &[0x0b; 20], &mut b"".as_slice()).unwrap_err();
            assert!(error.message().contains("Input is empty"), "{error}");
        }
    }
}
