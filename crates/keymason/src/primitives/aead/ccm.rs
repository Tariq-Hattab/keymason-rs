// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::util::secret_memory::SecretBytes;
use openssl::cipher_ctx::CipherCtx;

pub(crate) fn key_bytes(cipher: &str) -> Option<usize> {
    match cipher {
        "AES-128-CCM" => Some(16),
        "AES-192-CCM" => Some(24),
        "AES-256-CCM" => Some(32),
        _ => None,
    }
}

/// The shared tag check enforces the size limits. This mode also
/// requires an even byte count (Special Publication (SP) 800-38C, A.1).
pub(super) fn allows_tag_length(length: usize) -> bool {
    length.is_multiple_of(2)
}

pub(super) fn nonce_length(given: Option<usize>, payload: usize) -> Result<usize, crate::Error> {
    let length = given.ok_or("This operation requires iv_hex.")?;
    if !(7..=13).contains(&length) {
        return Err("CCM nonce length must be 7 through 13 bytes.".into());
    }
    // The nonce and payload length share 15 bytes (SP 800-38C, A.1).
    if length > 7 && (payload as u64) >> (8 * (15 - length)) != 0 {
        return Err("CCM payload is too long for the length field left by this nonce size.".into());
    }
    Ok(length)
}

/// OpenSSL needs the tag length or verification tag before the key.
pub(super) fn set_tag(
    operation: &mut CipherCtx,
    length: usize,
    tag: Option<&SecretBytes>,
) -> Result<(), crate::Error> {
    match tag {
        Some(tag) => operation.set_tag(&tag.expose()),
        None => operation.set_tag_length(length),
    }
    .map_err(|error| error.to_string().into())
}

#[cfg(test)]
mod tests {
    use super::super::service::tests::{run, run_with_id};
    use crate::primitives::test_utils::context;
    use serde_json::{Value, json};

    #[test]
    fn ccm_nonce_tag_and_payload_length_boundaries() {
        let key = "0f".repeat(32);
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let encrypt = |nonce: usize, tag: usize, payload: usize, aad: Option<&str>| {
                let mut value = json!({
                    "algorithm": "AES-256-CCM", "action": "encrypt", "key_hex": key,
                    "iv_hex": "5a".repeat(nonce), "data_hex": "c3".repeat(payload), "tag_bytes": tag,
                });
                if let Some(aad) = aad {
                    value["aad_hex"] = json!(aad);
                }
                run_with_id(value, &provider)
            };
            // A 13-byte nonce leaves two length octets: 65,535 bytes fit, 65,536 do not.
            for (payload, aad) in [(0, None), (0, Some("0102")), (1, Some("")), (65_535, None)] {
                let (ciphertext, tag, id) = encrypt(13, 16, payload, aad).expect("CCM boundary");
                assert_eq!(ciphertext.len() / 2, payload);
                assert_eq!(
                    id.is_some(),
                    approved_only,
                    "approved-only mode returns a derivation_id"
                );
                let mut value = json!({
                    "algorithm": "AES-256-CCM", "action": "decrypt", "key_hex": key,
                    "iv_hex": "5a".repeat(13), "data_hex": ciphertext, "tag_hex": tag.unwrap(),
                    "derivation_id": id,
                });
                if let Some(aad) = aad {
                    value["aad_hex"] = json!(aad);
                }
                assert_eq!(run(value, &provider).unwrap().0, "c3".repeat(payload));
            }
            assert!(
                encrypt(13, 16, 65_536, None)
                    .unwrap_err()
                    .message()
                    .contains("too long for the length field")
            );
            for nonce in [6, 14] {
                assert!(
                    encrypt(nonce, 16, 16, None)
                        .unwrap_err()
                        .message()
                        .contains("nonce length")
                );
            }
            for tag in [2, 5, 18] {
                assert!(
                    encrypt(7, tag, 16, None)
                        .unwrap_err()
                        .message()
                        .contains("tag length")
                );
            }
            if approved_only {
                assert!(
                    encrypt(7, 8, 16, None)
                        .unwrap_err()
                        .message()
                        .contains("full 128-bit")
                );
            } else {
                assert!(encrypt(7, 4, 16, None).is_ok());
            }
        }
    }

    #[test]
    fn approved_only_ccm_encrypts_each_message_under_its_own_one_time_key() {
        let approved_only = context(true);
        let encryption = json!({
            "algorithm": "AES-256-CCM", "action": "encrypt", "key_hex": "0f".repeat(32),
            "iv_hex": "5a".repeat(13), "data_hex": "c3".repeat(16), "aad_hex": "0102",
            "tag_bytes": 16,
        });
        let encrypt = || {
            let (data, tag, id) = run_with_id(encryption.clone(), &approved_only)
                .expect("approved-only CCM encryption");
            (data, tag.expect("a tag"), id.expect("a derivation_id"))
        };
        let (first, tag, id) = encrypt();
        let (second, _, second_id) = encrypt();
        assert_ne!(id, second_id, "each message gets a new derivation_id");
        assert_ne!(
            first, second,
            "the same key, nonce and data give another ciphertext"
        );
        let (under_base_key, _) = run(encryption.clone(), &context(false)).unwrap();
        assert_ne!(
            first, under_base_key,
            "the base key does not encrypt the data"
        );

        let decryption = json!({
            "algorithm": "AES-256-CCM", "action": "decrypt", "key_hex": "0f".repeat(32),
            "iv_hex": "5a".repeat(13), "data_hex": first, "aad_hex": "0102", "tag_hex": tag,
            "derivation_id": id,
        });
        assert_eq!(
            run(decryption.clone(), &approved_only).unwrap().0,
            "c3".repeat(16)
        );
        let mut missing = decryption.clone();
        missing["derivation_id"] = Value::Null;
        let error = run(missing, &approved_only).unwrap_err();
        assert!(error.message().contains("require derivation_id"), "{error}");
        let mut changed = decryption;
        changed["derivation_id"] = json!("00".repeat(16));
        let error = run(changed, &approved_only).unwrap_err();
        assert!(
            error.message().contains("no output was released"),
            "{error}"
        );
        let mut supplied = encryption.clone();
        supplied["derivation_id"] = json!("00".repeat(16));
        let error = run(supplied, &approved_only).unwrap_err();
        assert!(error.message().contains("Do not supply"), "{error}");
        let mut unrestricted = encryption;
        unrestricted["derivation_id"] = json!("00".repeat(16));
        let error = run(unrestricted, &context(false)).unwrap_err();
        assert!(error.message().contains("applies only to"), "{error}");
    }
}
