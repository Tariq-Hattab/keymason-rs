// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::ffi::CStr;
use std::os::raw::c_char;
use std::ptr::NonNull;

use crate::primitives::cipher::{EVP_CIPHER_get0_name, EVP_CIPHER_get0_provider, EVP_CIPHER_is_a};
use crate::primitives::digest::{EVP_MD_get0_name, EVP_MD_get0_provider, EVP_MD_is_a};
use crate::primitives::parameters::OSSL_PARAM_construct_utf8_string;
use foreign_types::ForeignTypeRef;
use openssl::cipher_ctx::CipherCtxRef;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::{MdCtx, MdCtxRef};

const FIPS_PROPERTIES: &CStr = c"provider=fips,fips=yes";

// Absent from openssl-sys 0.9.117.
unsafe extern "C" {
    pub(crate) fn OSSL_PROVIDER_get0_name(
        provider: *const openssl_sys::OSSL_PROVIDER,
    ) -> *const c_char;
}

fn operation_error(operation: &str) -> crate::Error {
    format!("{operation}: {}", openssl::error::ErrorStack::get()).into()
}

// Pointers are obtained only from borrowed, live OpenSSL operation objects.
pub(super) unsafe fn require_fips_provider(
    provider: *const openssl_sys::OSSL_PROVIDER,
) -> Result<(), crate::Error> {
    if provider.is_null() {
        return Err("The operation has no provider implementation.".into());
    }
    let name = unsafe { OSSL_PROVIDER_get0_name(provider) };
    if name.is_null() || unsafe { CStr::from_ptr(name) }.to_bytes() != b"fips" {
        return Err("The operation did not select the FIPS provider.".into());
    }
    Ok(())
}

/// A SHA-2 digest for the streaming digest and HMAC operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlgorithm {
    /// SHA-256, from FIPS 180-4.
    Sha256,
    /// SHA-384, from FIPS 180-4.
    Sha384,
    /// SHA-512, from FIPS 180-4.
    Sha512,
}

fn digest_name(algorithm: DigestAlgorithm) -> &'static CStr {
    match algorithm {
        DigestAlgorithm::Sha256 => c"SHA2-256",
        DigestAlgorithm::Sha384 => c"SHA2-384",
        DigestAlgorithm::Sha512 => c"SHA2-512",
    }
}

fn check_digest(digest: &MdRef, expected: &CStr) -> Result<(), crate::Error> {
    // Check the operation's algorithm. `is_a` accepts OpenSSL's aliases.
    unsafe {
        let name = EVP_MD_get0_name(digest.as_ptr());
        if name.is_null()
            || CStr::from_ptr(name).to_bytes().is_empty()
            || EVP_MD_is_a(digest.as_ptr(), expected.as_ptr()) != 1
        {
            return Err("The digest service does not match the requested algorithm.".into());
        }
        require_fips_provider(EVP_MD_get0_provider(digest.as_ptr()))
    }
}

pub(crate) fn check_fips_digest_context(
    context: &MdCtxRef,
    expected: &CStr,
) -> Result<(), crate::Error> {
    let digest = unsafe { openssl_sys::EVP_MD_CTX_get0_md(context.as_ptr()) };
    if digest.is_null() {
        return Err("The digest operation is not initialized.".into());
    }
    check_digest(unsafe { MdRef::from_ptr(digest.cast_mut()) }, expected)
}

pub(crate) fn check_fips_cipher_context(
    context: &CipherCtxRef,
    expected: &CStr,
) -> Result<(), crate::Error> {
    unsafe {
        let cipher = openssl_sys::EVP_CIPHER_CTX_get0_cipher(context.as_ptr());
        if cipher.is_null() {
            return Err("The cipher operation is not initialized.".into());
        }
        let name = EVP_CIPHER_get0_name(cipher);
        if name.is_null()
            || CStr::from_ptr(name).to_bytes().is_empty()
            || EVP_CIPHER_is_a(cipher, expected.as_ptr()) != 1
        {
            return Err("The cipher service does not match the requested algorithm.".into());
        }
        require_fips_provider(EVP_CIPHER_get0_provider(cipher))
    }
}

/// A fixed-output SHA-2 operation with explicit provider selection.
pub(crate) struct DigestContext {
    context: MdCtx,
    digest: Md,
    expected: &'static CStr,
}

impl DigestContext {
    pub(crate) fn new(algorithm: DigestAlgorithm) -> Result<Self, crate::Error> {
        crate::provider::health::require_fips()?;
        let expected = digest_name(algorithm);
        let digest = Md::fetch(
            None,
            expected.to_str().expect("static ASCII name"),
            Some("provider=fips,fips=yes"),
        )
        .map_err(|error| format!("Failed to fetch the digest service: {error}"))?;
        let mut context = MdCtx::new().map_err(|error| error.to_string())?;
        context
            .digest_init(&digest)
            .map_err(|error| error.to_string())?;
        check_fips_digest_context(&context, expected)?;
        Ok(Self {
            context,
            digest,
            expected,
        })
    }

    pub(crate) fn update(&mut self, input: &[u8]) -> Result<(), crate::Error> {
        self.context
            .digest_update(input)
            .map_err(|error| error.to_string().into())
    }

    pub(crate) fn finish(mut self) -> Result<Vec<u8>, crate::Error> {
        check_fips_digest_context(&self.context, self.expected)?;
        let expected_length = self.digest.size();
        let mut output = vec![0u8; expected_length];
        let length = self
            .context
            .digest_final(&mut output)
            .map_err(|error| error.to_string())?;
        if length != expected_length {
            return Err("The digest service returned an unexpected output length.".into());
        }
        Ok(output)
    }
}

/// The SHA-256 digest of `data`.
pub(crate) fn sha256(data: &[u8]) -> Result<[u8; 32], crate::Error> {
    let mut digest = DigestContext::new(DigestAlgorithm::Sha256)?;
    digest.update(data)?;
    digest
        .finish()?
        .try_into()
        .map_err(|_| "SHA-256 returned an unexpected length.".into())
}

struct Mac(NonNull<openssl_sys::EVP_MAC>);

impl Drop for Mac {
    fn drop(&mut self) {
        unsafe { openssl_sys::EVP_MAC_free(self.0.as_ptr()) };
    }
}

/// An HMAC context inside the provider. OpenSSL holds and clears its internal key
/// copies. The caller retains responsibility for its borrowed input key.
pub(crate) struct HmacContext {
    context: NonNull<openssl_sys::EVP_MAC_CTX>,
    output_length: usize,
}

impl Drop for HmacContext {
    fn drop(&mut self) {
        unsafe { openssl_sys::EVP_MAC_CTX_free(self.context.as_ptr()) };
    }
}

impl HmacContext {
    pub(crate) fn new(algorithm: DigestAlgorithm, key: &[u8]) -> Result<Self, crate::Error> {
        crate::provider::health::require_fips()?;
        if key.len() < 14 || key.len() > crate::util::limits::MAX_KEY_HEX_CHARS / 2 {
            return Err("HMAC key length is outside the supported range.".into());
        }
        let expected = digest_name(algorithm);
        let digest = Md::fetch(
            None,
            expected.to_str().expect("static ASCII name"),
            Some("provider=fips,fips=yes"),
        )
        .map_err(|error| error.to_string())?;
        check_digest(&digest, expected)?;
        let mac = Mac(NonNull::new(unsafe {
            openssl_sys::EVP_MAC_fetch(
                std::ptr::null_mut(),
                c"HMAC".as_ptr(),
                FIPS_PROPERTIES.as_ptr(),
            )
        })
        .ok_or_else(|| operation_error("Failed to fetch HMAC"))?);
        let context = NonNull::new(unsafe { openssl_sys::EVP_MAC_CTX_new(mac.0.as_ptr()) })
            .ok_or_else(|| operation_error("Failed to create HMAC context"))?;
        let operation = Self {
            context,
            output_length: digest.size(),
        };
        // The OpenSSL parameter constructor borrows these non-secret strings
        // only for `EVP_MAC_init`. The provider resolves and retains its digest.
        let mut digest_parameter = expected.to_bytes_with_nul().to_vec();
        let mut property_parameter = FIPS_PROPERTIES.to_bytes_with_nul().to_vec();
        let params = unsafe {
            [
                OSSL_PARAM_construct_utf8_string(
                    c"digest".as_ptr(),
                    digest_parameter.as_mut_ptr().cast(),
                    0,
                ),
                OSSL_PARAM_construct_utf8_string(
                    c"properties".as_ptr(),
                    property_parameter.as_mut_ptr().cast(),
                    0,
                ),
                openssl_sys::OSSL_PARAM_construct_end(),
            ]
        };
        if unsafe {
            openssl_sys::EVP_MAC_init(context.as_ptr(), key.as_ptr(), key.len(), params.as_ptr())
        } != 1
        {
            return Err(operation_error("Failed to initialize HMAC"));
        }
        operation.check_service()?;
        Ok(operation)
    }

    fn check_service(&self) -> Result<(), crate::Error> {
        unsafe {
            let mac = openssl_sys::EVP_MAC_CTX_get0_mac(self.context.as_ptr());
            if mac.is_null() {
                return Err("The HMAC operation has no algorithm implementation.".into());
            }
            let name = openssl_sys::EVP_MAC_get0_name(mac);
            if name.is_null() || CStr::from_ptr(name).to_bytes() != b"HMAC" {
                return Err("The MAC service is not HMAC.".into());
            }
            require_fips_provider(openssl_sys::EVP_MAC_get0_provider(mac))?;
            if openssl_sys::EVP_MAC_CTX_get_mac_size(self.context.as_ptr()) != self.output_length {
                return Err("The HMAC service returned an unexpected output length.".into());
            }
        }
        Ok(())
    }

    pub(crate) fn update(&mut self, input: &[u8]) -> Result<(), crate::Error> {
        if unsafe {
            openssl_sys::EVP_MAC_update(self.context.as_ptr(), input.as_ptr(), input.len())
        } != 1
        {
            return Err(operation_error("HMAC update failed"));
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<Vec<u8>, crate::Error> {
        self.check_service()?;
        let mut output = vec![0u8; self.output_length];
        let mut length = 0usize;
        if unsafe {
            openssl_sys::EVP_MAC_final(
                self.context.as_ptr(),
                output.as_mut_ptr(),
                &mut length,
                output.len(),
            )
        } != 1
        {
            return Err(operation_error("HMAC finalization failed"));
        }
        if length != self.output_length {
            return Err("The HMAC service returned an unexpected output length.".into());
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_fips_180_4_abc_example() {
        crate::provider::init::ensure_test_fips_initialized();
        let mut digest = DigestContext::new(DigestAlgorithm::Sha256).unwrap();
        digest.update(b"a").unwrap();
        digest.update(b"bc").unwrap();
        assert_eq!(
            hex::encode(digest.finish().unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_matches_rfc_4231_case_one_all_sha2_variants() {
        crate::provider::init::ensure_test_fips_initialized();
        for (algorithm, expected) in [
            (
                DigestAlgorithm::Sha256,
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                DigestAlgorithm::Sha384,
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
            ),
            (
                DigestAlgorithm::Sha512,
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
        ] {
            let mut mac = HmacContext::new(algorithm, &[0x0b; 20]).unwrap();
            mac.update(b"Hi ").unwrap();
            mac.update(b"There").unwrap();
            assert_eq!(hex::encode(mac.finish().unwrap()), expected);
        }
    }

    #[test]
    fn hmac_stream_boundaries_do_not_change_the_tag() {
        crate::provider::init::ensure_test_fips_initialized();
        let data = (0..=256).map(|value| value as u8).collect::<Vec<_>>();
        for algorithm in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ] {
            let mut whole = HmacContext::new(algorithm, &[0x5a; 32]).unwrap();
            whole.update(&data).unwrap();
            let expected = whole.finish().unwrap();

            for chunk_size in [1, 63, 64, 65, 127, 128, 129] {
                let mut streamed = HmacContext::new(algorithm, &[0x5a; 32]).unwrap();
                for chunk in data.chunks(chunk_size) {
                    streamed.update(chunk).unwrap();
                }
                assert_eq!(
                    streamed.finish().unwrap(),
                    expected,
                    "chunk size {chunk_size}"
                );
            }
        }
    }

    #[test]
    fn observations_reject_a_different_initialized_service() {
        crate::provider::init::ensure_test_fips_initialized();
        let digest = DigestContext::new(DigestAlgorithm::Sha256).unwrap();
        assert!(check_fips_digest_context(&digest.context, c"SHA2-384").is_err());

        let cipher =
            openssl::cipher::Cipher::fetch(None, "AES-128-ECB", Some("provider=fips,fips=yes"))
                .unwrap();
        let mut context = openssl::cipher_ctx::CipherCtx::new().unwrap();
        // FIPS 197 Appendix C.1's published AES-128 key.
        let key = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        context
            .encrypt_init(Some(&cipher), Some(&key), None)
            .unwrap();
        check_fips_cipher_context(&context, c"AES-128-ECB").unwrap();
        assert!(check_fips_cipher_context(&context, c"AES-128-CBC").is_err());
    }
}
