// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::one_time_key::OneTimeKey;
use crate::error::openssl_error;
use crate::primitives::{Context, SecretHex, cipher};
use foreign_types::ForeignTypeRef;
use openssl::cipher_ctx::CipherCtx;

/// The provider generates a 96-bit initialization vector (IV).
pub(crate) const IV_BYTES: usize = 12;

/// OpenSSL caps IVs at 1024 bits (`GCM_IV_MAX_SIZE`).
const MAX_IV_BYTES: usize = 128;

/// Approved-only operations require a full tag.
pub(crate) const TAG_BYTES: usize = 16;

unsafe extern "C" {
    fn EVP_CIPHER_CTX_get_original_iv(
        context: *mut openssl_sys::EVP_CIPHER_CTX,
        output: *mut std::ffi::c_void,
        length: usize,
    ) -> std::os::raw::c_int;
}

pub(crate) fn key_bytes(cipher: &str) -> Option<usize> {
    match cipher {
        "AES-128-GCM" => Some(16),
        "AES-192-GCM" => Some(24),
        "AES-256-GCM" => Some(32),
        _ => None,
    }
}

/// Special Publication (SP) 800-38D lists these lengths in section 5.2.1.2.
pub(super) fn allows_tag_length(length: usize) -> bool {
    [4, 8, 12, 13, 14, 15, 16].contains(&length)
}

/// Approved-only encryption leaves IV generation to the provider.
/// Decryption needs the original IV in both policies.
pub(super) fn iv_length(
    approved_only: bool,
    encrypt: bool,
    given: Option<usize>,
) -> Result<usize, crate::Error> {
    match given {
        Some(_) if approved_only && encrypt => Err("Approved-only AES-GCM encryption takes no iv_hex: the provider generates the IV (FIPS 140-3 IG C.H). An unrestricted library accepts an explicit IV.".into()),
        Some(0) => Err("GCM IV must be nonempty.".into()),
        Some(length) if approved_only && length != IV_BYTES => {
            Err("Approved-only AES-GCM requires a 96-bit IV (a Keymason rule).".into())
        }
        Some(length) if length > MAX_IV_BYTES => Err(format!(
            "GCM IV must be at most {MAX_IV_BYTES} bytes, the longest that OpenSSL takes."
        )
        .into()),
        Some(length) => Ok(length),
        None if encrypt => Ok(IV_BYTES),
        None => Err("This operation requires iv_hex.".into()),
    }
}

/// In Galois/Counter Mode (GCM), OpenSSL takes the tag after the ciphertext.
pub(super) fn set_tag(
    operation: &mut CipherCtx,
    tag: Option<&crate::util::secret_memory::SecretBytes>,
) -> Result<(), crate::Error> {
    operation
        .set_tag(&tag.ok_or("The GCM tag is missing.")?.expose())
        .map_err(|error| error.to_string().into())
}

pub(super) fn generated_iv(operation: &CipherCtx) -> Result<[u8; IV_BYTES], crate::Error> {
    let mut iv = [0u8; IV_BYTES];
    if unsafe {
        EVP_CIPHER_CTX_get_original_iv(operation.as_ptr(), iv.as_mut_ptr().cast(), iv.len())
    } != 1
    {
        return Err(openssl_error("generated GCM IV retrieval"));
    }
    Ok(iv)
}

fn gmac_operation(
    context: &Context,
    algorithm: &str,
    key: &[u8],
    iv: Option<&[u8]>,
    encrypt: bool,
) -> Result<CipherCtx, crate::Error> {
    let fetched = cipher::fetch(context, algorithm)?;
    if fetched.iv_length() != IV_BYTES {
        return Err("Approved-only GMAC uses the provider's 96-bit IV (FIPS 140-3 IG C.H).".into());
    }
    if key.len() != fetched.key_length() {
        return Err("GMAC key length does not match the selected cipher.".into());
    }
    if iv.is_some_and(|value| value.len() != IV_BYTES) {
        return Err(
            "Approved-only GMAC verification requires a 96-bit IV (a Keymason rule).".into(),
        );
    }
    let mut operation = CipherCtx::new().map_err(|error| error.to_string())?;
    if encrypt {
        operation.encrypt_init(Some(&fetched), None, None)
    } else {
        operation.decrypt_init(Some(&fetched), None, None)
    }
    .map_err(|error| error.to_string())?;
    operation
        .set_iv_length(IV_BYTES)
        .map_err(|error| error.to_string())?;
    if encrypt {
        operation.encrypt_init(None, Some(key), iv)
    } else {
        operation.decrypt_init(None, Some(key), iv)
    }
    .map_err(|error| error.to_string())?;
    cipher::check_operation(context, &operation, algorithm)?;
    Ok(operation)
}

/// Return the IV with the Galois message authentication code (GMAC) so
/// the caller can verify it later.
fn gmac(
    context: &Context,
    algorithm: &str,
    key: &[u8],
    data: &[u8],
) -> Result<(Vec<u8>, [u8; IV_BYTES]), crate::Error> {
    let mut operation = gmac_operation(context, algorithm, key, None, true)?;
    operation
        .cipher_update(data, None)
        .map_err(|_| "GMAC rejected the authenticated data.")?;
    let mut empty_output = [0u8; 16];
    let written = operation
        .cipher_final(&mut empty_output)
        .map_err(|_| "GMAC finalization failed.")?;
    if written != 0 {
        return Err("GMAC unexpectedly produced ciphertext.".into());
    }
    let mut tag = vec![0u8; TAG_BYTES];
    operation.tag(&mut tag).map_err(|error| error.to_string())?;
    Ok((tag, generated_iv(&operation)?))
}

pub(crate) fn verify_gmac(
    context: &Context,
    algorithm: &str,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
    expected: &[u8],
) -> Result<bool, crate::Error> {
    if expected.len() != TAG_BYTES {
        return Err(
            "Approved-only GMAC verification requires a full 128-bit tag (a Keymason rule).".into(),
        );
    }
    let mut operation = gmac_operation(context, algorithm, key, Some(iv), false)?;
    operation
        .cipher_update(data, None)
        .map_err(|_| "GMAC rejected the authenticated data.")?;
    operation
        .set_tag(expected)
        .map_err(|error| error.to_string())?;
    let mut empty_output = [0u8; 16];
    match operation.cipher_final(&mut empty_output) {
        Ok(0) => Ok(true),
        Ok(_) => Err("GMAC verification unexpectedly produced plaintext.".into()),
        Err(_) => {
            let _ = openssl::error::ErrorStack::get();
            Ok(false)
        }
    }
}

/// Keep the IV and derivation ID with the tag. Verification needs both.
pub(crate) struct GmacTag {
    pub(crate) tag: Vec<u8>,
    pub(crate) iv: [u8; IV_BYTES],
    pub(crate) derivation_id: String,
}

pub(crate) fn approved_only_gmac(
    context: &Context,
    algorithm: &str,
    base_key: Option<&SecretHex>,
    derivation_id: Option<&str>,
    data: &[u8],
) -> Result<GmacTag, crate::Error> {
    let one_time = OneTimeKey::new(context, algorithm, base_key, derivation_id)?;
    let (tag, iv) = gmac(context, algorithm, &one_time.key.expose(), data)?;
    Ok(GmacTag {
        tag,
        iv,
        derivation_id: one_time.derivation_id,
    })
}

/// Reconstruct the one-time key from `base_key` and `derivation_id` to verify
/// an approved-only GMAC tag.
pub(crate) fn verify_approved_only_gmac(
    context: &Context,
    algorithm: &str,
    base_key: Option<&SecretHex>,
    derivation_id: Option<&str>,
    iv: &[u8],
    data: &[u8],
    expected: &[u8],
) -> Result<bool, crate::Error> {
    let one_time = OneTimeKey::rebuild(context, algorithm, base_key, derivation_id)?;
    verify_gmac(
        context,
        algorithm,
        &one_time.key.expose(),
        iv,
        data,
        expected,
    )
}

#[cfg(test)]
mod tests {
    use super::super::Aead;
    use super::super::sealed::tests::sealed;
    use super::super::sealed::{OPEN_FAILED, open_with_key};
    use super::super::service::tests::run;
    use crate::primitives::test_utils::{context, request};
    use crate::primitives::{SecretHex, ServiceResult, cipher};
    use serde_json::json;

    #[test]
    fn nist_aes_gcm_known_answer_and_failed_tag_withholds_plaintext() {
        // National Institute of Standards and Technology (NIST) SP 800-38D.
        // The AES-128 case uses a zero key, IV and plaintext with no associated data.
        let unrestricted = context(false);
        let encryption: cipher::Request = request(
            json!({"algorithm":"AES-128-GCM","action":"encrypt","key_hex":"00".repeat(16),"iv_hex":"00".repeat(12),"data_hex":"00".repeat(16),"tag_bytes":16}),
        );
        let result = cipher::execute(&encryption, &unrestricted).unwrap();
        let ServiceResult::Cipher {
            data_hex, tag_hex, ..
        } = result
        else {
            panic!("Expected cipher output")
        };
        assert_eq!(&*data_hex.0, "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(tag_hex.as_deref(), Some("ab6e47d42cec13bdf53a67b21257bddf"));
        let mut decryption: cipher::Request = request(
            json!({"algorithm":"AES-128-GCM","action":"decrypt","key_hex":"00".repeat(16),"iv_hex":"00".repeat(12),"data_hex":"0388dace60b6a392f328c2b971b2fe78","tag_hex":"ab6e47d42cec13bdf53a67b21257bddf"}),
        );
        let result = cipher::execute(&decryption, &unrestricted).unwrap();
        let ServiceResult::Cipher { data_hex, .. } = result else {
            panic!("Expected cipher output")
        };
        assert_eq!(&*data_hex.decode(16).unwrap().expose(), &[0; 16]);
        decryption.tag_hex = Some(SecretHex::encode(&[0; 16]));
        assert!(cipher::execute(&decryption, &unrestricted).is_err());
    }

    #[test]
    fn approved_only_gcm_generates_iv_in_provider_and_unrestricted_accepts_explicit_iv() {
        let approved_only = context(true);
        let mut encryption: cipher::Request = request(
            json!({"algorithm":"AES-256-GCM","action":"encrypt","key_hex":"00".repeat(32),"data_hex":"616263","tag_bytes":16}),
        );
        let result = cipher::execute(&encryption, &approved_only).unwrap();
        let ServiceResult::Cipher {
            data_hex,
            iv_hex,
            tag_hex,
            derivation_id,
            ..
        } = result
        else {
            panic!("Expected cipher output")
        };
        assert_eq!(iv_hex.as_ref().unwrap().len(), 24);
        let decryption: cipher::Request = request(
            json!({"algorithm":"AES-256-GCM","action":"decrypt","key_hex":"00".repeat(32),"derivation_id":derivation_id,"data_hex":&*data_hex.0,"iv_hex":iv_hex,"tag_hex":tag_hex}),
        );
        let result = cipher::execute(&decryption, &approved_only).unwrap();
        let ServiceResult::Cipher { data_hex, .. } = result else {
            panic!("Expected cipher output")
        };
        assert_eq!(&*data_hex.decode(3).unwrap().expose(), b"abc");
        encryption.iv_hex = Some(SecretHex::encode(&[0; 12]));
        assert!(
            cipher::execute(&encryption, &approved_only)
                .err()
                .expect("operation must fail")
                .message()
                .contains("the provider generates the IV")
        );
    }

    #[test]
    fn gcm_iv_and_tag_lengths_follow_the_selected_profile() {
        let key = "11".repeat(16);
        let unrestricted = context(false);
        for tag in [4, 8, 12, 13, 14, 15, 16] {
            let (ciphertext, produced) = run(
                json!({"algorithm":"AES-128-GCM","action":"encrypt","key_hex":key,"iv_hex":"22","data_hex":"33","tag_bytes":tag}),
                &unrestricted,
            )
            .expect("unrestricted GCM tag length");
            assert_eq!((ciphertext.len(), produced.unwrap().len()), (2, tag * 2));
        }
        for tag in [0, 3, 5, 6, 7, 9, 10, 11, 17] {
            assert!(run(
                json!({"algorithm":"AES-128-GCM","action":"encrypt","key_hex":key,"iv_hex":"22","data_hex":"33","tag_bytes":tag}),
                &unrestricted,
            )
            .unwrap_err()
            .message().contains("tag length"));
        }
        assert!(run(
            json!({"algorithm":"AES-128-GCM","action":"encrypt","key_hex":key,"iv_hex":"","data_hex":"33","tag_bytes":16}),
            &unrestricted,
        )
        .unwrap_err()
        .message().contains("nonempty"));
        // OpenSSL accepts GCM IVs up to 128 bytes. Longer inputs should get
        // the same Keymason error on encryption and decryption.
        let (longest_ciphertext, longest_tag) = run(
            json!({"algorithm":"AES-128-GCM","action":"encrypt","key_hex":key,"iv_hex":"22".repeat(128),"data_hex":"33","tag_bytes":16}),
            &unrestricted,
        )
        .expect("a 128-byte GCM IV");
        for length in [129, 257, 1024, 1025] {
            for value in [
                json!({"algorithm":"AES-128-GCM","action":"encrypt","key_hex":key,"iv_hex":"22".repeat(length),"data_hex":"33","tag_bytes":16}),
                json!({"algorithm":"AES-128-GCM","action":"decrypt","key_hex":key,"iv_hex":"22".repeat(length),"data_hex":longest_ciphertext,"tag_hex":longest_tag}),
            ] {
                let error = run(value, &unrestricted).unwrap_err();
                assert!(
                    error.message().contains("at most 128 bytes"),
                    "a {length}-byte IV: {error}"
                );
            }
        }

        let approved_only = context(true);
        let (ciphertext, tag) = run(
            json!({"algorithm":"AES-128-GCM","action":"encrypt","key_hex":key,"data_hex":"33","tag_bytes":16}),
            &approved_only,
        )
        .expect("approved-only GCM with a provider IV");
        for (iv, tag_hex, reason) in [
            ("22".repeat(8), tag.clone().unwrap(), "96-bit IV"),
            ("22".repeat(16), tag.clone().unwrap(), "96-bit IV"),
            ("22".repeat(12), tag.unwrap()[..24].to_string(), "tag_bytes"),
        ] {
            assert!(run(
                json!({"algorithm":"AES-128-GCM","action":"decrypt","key_hex":key,"iv_hex":iv,"data_hex":ciphertext,"tag_hex":tag_hex}),
                &approved_only,
            )
            .unwrap_err()
            .message().contains(reason));
        }
    }

    #[test]
    fn open_with_key_matches_nist_cavp_aes_256_gcm_and_rejects_its_fail_cases() {
        // The file `gcmDecrypt256.rsp` of the NIST Cryptographic Algorithm
        // Validation Program (CAVP), section
        // `[Keylen = 256] [IVlen = 96] [PTlen = 128] [AADlen = 0] [Taglen = 128]`.
        // Source: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
        // SHA-256 f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023
        for approved_only in [false, true] {
            let provider = context(approved_only);
            // Count = 0, a PASS case.
            let plaintext = open_with_key(
                &provider,
                Aead::Aes256Gcm,
                &hex::decode("4c8ebfe1444ec1b2d503c6986659af2c94fafe945f72c1e8486a5acfedb8a0f8")
                    .unwrap(),
                &[],
                &sealed(
                    "473360e0ad24889959858995",
                    "d2c78110ac7e8f107c0df0570bd7c90c",
                    "c26a379b6d98ef2852ead8ce83a833a7",
                ),
            )
            .expect("CAVP pass case");
            assert_eq!(hex::encode(&*plaintext), "7789b41cb3ee548814ca0b388c10b343");
            // Count = 2, a FAIL case: the tag does not authenticate.
            let error = open_with_key(
                &provider,
                Aead::Aes256Gcm,
                &hex::decode("c997768e2d14e3d38259667a6649079de77beb4543589771e5068e6cd7cd0b14")
                    .unwrap(),
                &[],
                &sealed(
                    "835090aed9552dbdd45277e2",
                    "9f6607d68e22ccf21928db0986be126e",
                    "f32617f67c574fd9f44ef76ff880ab9f",
                ),
            )
            .expect_err("CAVP fail case");
            assert_eq!(error.message(), OPEN_FAILED);
        }
    }
}
