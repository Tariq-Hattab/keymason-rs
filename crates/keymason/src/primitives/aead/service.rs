// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::algorithm::Mode;
use super::one_time_key::OneTimeKey;
use super::tag::tag_length;
use super::{ccm, gcm};
use crate::primitives::cipher::{self, Action};
use crate::primitives::{Context, SecretHex, ServiceResult, maximum_input, maximum_secret};
use openssl::cipher_ctx::CipherCtx;
use zeroize::Zeroizing;

/// Approved-only encryption returns the ID needed to reconstruct the
/// message key. Unrestricted encryption uses the supplied key directly.
pub(crate) fn execute(
    request: &cipher::Request,
    context: &Context,
    algorithm: &str,
    mode: Mode,
) -> Result<ServiceResult, crate::Error> {
    let encrypt = request.action == Action::Encrypt;
    if encrypt && request.tag_hex.is_some() {
        return Err("Encryption produces a tag. It does not accept tag_hex.".into());
    }
    if !context.approved_only && request.derivation_id.is_some() {
        return Err(
            "derivation_id applies only to AES-GCM and AES-CCM in an approved-only library.".into(),
        );
    }
    // Lengths and parameters are checked before the payload is decoded.
    let input_length = request.data_hex.decoded_length(maximum_input()?)?;
    if input_length > i32::MAX as usize {
        return Err("Cipher input exceeds the OpenSSL update length limit.".into());
    }
    // Check the initialization vector (IV) length before decoding so an
    // oversized IV reports the limit for the selected mode.
    let given = request
        .iv_hex
        .as_ref()
        .map(|value| value.decoded_length(usize::MAX))
        .transpose()?;
    let iv_length = match mode {
        Mode::Gcm => gcm::iv_length(context.approved_only, encrypt, given)?,
        Mode::Ccm => ccm::nonce_length(given, input_length)?,
    };
    let iv = request
        .iv_hex
        .as_ref()
        .map(|value| value.decode(iv_length))
        .transpose()?;
    let tag = request
        .tag_hex
        .as_ref()
        .map(|value| value.decode(16))
        .transpose()?;
    let tag_length = tag_length(
        mode,
        context.approved_only,
        encrypt,
        request.tag_bytes,
        tag.as_ref(),
    )?;
    let cipher = cipher::fetch(context, algorithm)?;
    let (key, derivation_id) = if context.approved_only {
        let base_key = request.key_hex.as_ref();
        let id = request.derivation_id.as_deref();
        let one_time = if encrypt {
            OneTimeKey::new(context, algorithm, base_key, id)?
        } else {
            OneTimeKey::rebuild(context, algorithm, base_key, id)?
        };
        (one_time.key, Some(one_time.derivation_id))
    } else {
        let key = request
            .key_hex
            .as_ref()
            .ok_or("Cipher requires key_hex.")?
            .decode(maximum_secret()?)?;
        (key, None)
    };
    if key.len() != cipher.key_length() {
        return Err("Cipher key length does not match the selected algorithm.".into());
    }
    let input = request.data_hex.decode_bulk(maximum_input()?)?;
    let aad = request
        .aad_hex
        .as_ref()
        .map(|value| value.decode_bulk(maximum_input()?.min(i32::MAX as usize)))
        .transpose()?;

    let mut operation = CipherCtx::new().map_err(|error| error.to_string())?;
    if encrypt {
        operation.encrypt_init(Some(&cipher), None, None)
    } else {
        operation.decrypt_init(Some(&cipher), None, None)
    }
    .map_err(|error| error.to_string())?;
    operation
        .set_iv_length(iv_length)
        .map_err(|error| error.to_string())?;
    if mode == Mode::Ccm {
        ccm::set_tag(&mut operation, tag_length, tag.as_ref())?;
    }
    let iv_view = iv.as_ref().map(|value| value.expose());
    let key_view = key.expose();
    if encrypt {
        operation.encrypt_init(None, Some(&key_view), iv_view.as_deref())
    } else {
        operation.decrypt_init(None, Some(&key_view), iv_view.as_deref())
    }
    .map_err(|error| error.to_string())?;
    drop(key_view);
    if mode == Mode::Ccm {
        operation
            .set_data_len(input.len())
            .map_err(|error| error.to_string())?;
    }
    cipher::check_operation(context, &operation, algorithm)?;
    if let Some(aad) = &aad {
        operation
            .cipher_update(&aad.expose(), None)
            .map_err(|_| "Cipher rejected the associated data.")?;
    }
    let allocation = input
        .len()
        .checked_add(cipher.block_size().max(16) * 2)
        .ok_or("Cipher output size overflow.")?;
    let mut result = Zeroizing::new(vec![0u8; allocation]);
    let mut written = operation
        .cipher_update(&input.expose(), Some(&mut result))
        .map_err(|_| "Cipher operation failed, so no output was released.")?;
    if mode == Mode::Gcm && !encrypt {
        gcm::set_tag(&mut operation, tag.as_ref())?;
    }
    written += operation
        .cipher_final(&mut result[written..])
        .map_err(|_| "Authentication failed, so no output was released.")?;
    result.truncate(written);
    let output_tag = if encrypt {
        let mut tag = vec![0u8; tag_length];
        operation.tag(&mut tag).map_err(|error| error.to_string())?;
        Some(hex::encode(tag))
    } else {
        None
    };
    let output_iv = match &iv {
        Some(value) => hex::encode(&*value.expose()),
        None => hex::encode(gcm::generated_iv(&operation)?),
    };
    Ok(ServiceResult::Cipher {
        data_hex: SecretHex::encode(&result),
        iv_hex: Some(output_iv),
        tag_hex: output_tag,
        derivation_id,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use crate::primitives::test_utils::{context, request};
    use crate::primitives::{Context, ServiceResult, cipher};
    use serde_json::{Value, json};

    /// Runs a cipher request and returns its data, tag and derivation ID.
    pub(in crate::primitives::aead) fn run_with_id(
        value: Value,
        provider: &Context,
    ) -> Result<(String, Option<String>, Option<String>), crate::Error> {
        match cipher::execute(&request(value), provider)? {
            ServiceResult::Cipher {
                data_hex,
                tag_hex,
                derivation_id,
                ..
            } => Ok((data_hex.0.to_string(), tag_hex, derivation_id)),
            _ => Err("Cipher returned an unexpected result kind.".into()),
        }
    }

    /// Runs a cipher request and returns its data and tag.
    pub(in crate::primitives::aead) fn run(
        value: Value,
        provider: &Context,
    ) -> Result<(String, Option<String>), crate::Error> {
        run_with_id(value, provider).map(|(data, tag, _)| (data, tag))
    }

    #[test]
    fn invalid_gcm_aad_is_rejected_in_approved_only_mode() {
        let provider = context(true);
        for aad in ["0", "zz"] {
            let error = run(
                json!({
                    "algorithm": "AES-256-GCM",
                    "action": "encrypt",
                    "key_hex": "00".repeat(32),
                    "data_hex": "616263",
                    "aad_hex": aad,
                    "tag_bytes": 16,
                }),
                &provider,
            )
            .expect_err("invalid AAD");
            assert!(
                error.message().contains("invalid length")
                    || error.message().contains("invalid hexadecimal"),
                "{aad}: {error}"
            );
        }
    }
}
