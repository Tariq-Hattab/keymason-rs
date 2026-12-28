// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::algorithm::key_bytes;
use crate::primitives::{Context, SecretHex, maximum_secret};
use crate::util::secret_memory::SecretBytes;
use zeroize::Zeroizing;

pub(super) const DERIVATION_ID_BYTES: usize = 16;

/// This prefix is part of the sealed format. Changing it would prevent
/// readers from deriving the keys for existing messages.
const DERIVATION_CONTEXT: &[u8] = b"keymason/aead-derived/v1\0";

/// Include the cipher name so a shared base key and ID derive different
/// keys for different ciphers.
pub(super) fn one_time_key(
    context: &Context,
    base_key: &[u8],
    cipher: &str,
    id: &[u8],
) -> Result<SecretBytes, crate::Error> {
    if id.len() != DERIVATION_ID_BYTES {
        return Err("A derivation ID must hold exactly 16 bytes.".into());
    }
    let length = key_bytes(cipher)
        .ok_or("One-time keys exist only for AES-GCM, AES-CCM and ChaCha20-Poly1305.")?;
    if base_key.len() != length {
        return Err(format!("The base key of {cipher} must hold {length} bytes.").into());
    }
    let mut info = Zeroizing::new(DERIVATION_CONTEXT.to_vec());
    info.extend_from_slice(cipher.as_bytes());
    info.push(0);
    info.extend_from_slice(id);
    crate::primitives::kdf::derive_hmac_sha256_kbkdf(context, base_key, &info, length)
}

/// Store the hexadecimal ID alongside the ciphertext or authentication
/// tag so a reader can reconstruct the key.
pub(super) struct OneTimeKey {
    pub(super) key: SecretBytes,
    pub(super) derivation_id: String,
}

impl OneTimeKey {
    /// Derives a one-time key under a new random derivation ID. A caller
    /// cannot choose the ID, so `derivation_id` must be `None`.
    pub(super) fn new(
        context: &Context,
        cipher: &str,
        base_key: Option<&SecretHex>,
        derivation_id: Option<&str>,
    ) -> Result<Self, crate::Error> {
        if derivation_id.is_some() {
            return Err("Encryption generates derivation_id. Do not supply one.".into());
        }
        let base = decode_base_key(base_key, cipher)?;
        let id = crate::primitives::random::private_bytes(context, DERIVATION_ID_BYTES, 128)?;
        Ok(Self {
            key: one_time_key(context, &base.expose(), cipher, &id)?,
            derivation_id: hex::encode(&id),
        })
    }

    /// Rebuilds the one-time key of an earlier encryption or authentication tag from
    /// its derivation ID.
    pub(super) fn rebuild(
        context: &Context,
        cipher: &str,
        base_key: Option<&SecretHex>,
        derivation_id: Option<&str>,
    ) -> Result<Self, crate::Error> {
        let id = decode_derivation_id(derivation_id.ok_or(
            "Approved-only AES-GCM and AES-CCM decryption and GMAC verification require derivation_id (a Keymason rule).",
        )?)?;
        let base = decode_base_key(base_key, cipher)?;
        Ok(Self {
            key: one_time_key(context, &base.expose(), cipher, &id)?,
            derivation_id: hex::encode(id),
        })
    }
}

fn decode_base_key(value: Option<&SecretHex>, cipher: &str) -> Result<SecretBytes, crate::Error> {
    let value = value.ok_or(
        "Approved-only AES-GCM, AES-CCM and GMAC require key_hex, the base key of each one-time key (a Keymason rule).",
    )?;
    let expected = key_bytes(cipher)
        .ok_or("One-time keys exist only for AES-GCM, AES-CCM and ChaCha20-Poly1305.")?;
    if value.decoded_length(maximum_secret()?)? != expected {
        return Err(format!("The base key of {cipher} must hold {expected} bytes.").into());
    }
    value.decode(expected)
}

fn decode_derivation_id(value: &str) -> Result<Vec<u8>, crate::Error> {
    if value.len() != 2 * DERIVATION_ID_BYTES || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("derivation_id must encode exactly 16 bytes as hexadecimal.".into());
    }
    hex::decode(value).map_err(|_| "derivation_id is not valid hexadecimal.".into())
}

#[cfg(test)]
mod tests {
    use super::super::service::tests::run;
    use super::*;
    use crate::primitives::cipher;
    use crate::primitives::test_utils::context;
    use serde_json::json;

    #[test]
    fn approved_only_gcm_and_ccm_require_a_caller_held_base_key_and_take_no_keystore() {
        let provider = context(true);
        for (algorithm, iv) in [
            ("AES-256-GCM", None),
            ("AES-256-CCM", Some("5a".repeat(13))),
        ] {
            let error = run(
                json!({
                    "algorithm": algorithm,
                    "action": "encrypt",
                    "iv_hex": iv,
                    "data_hex": "616263",
                    "tag_bytes": 16,
                }),
                &provider,
            )
            .expect_err("no base key");
            assert!(
                error.message().contains("require key_hex"),
                "{algorithm}: {error}"
            );
        }
        for (field, value) in [
            ("keystore", json!("keys.db")),
            ("key_id", json!("00".repeat(16))),
        ] {
            let mut value_request = json!({
                "algorithm": "AES-256-GCM",
                "action": "encrypt",
                "key_hex": "00".repeat(32),
                "data_hex": "616263",
                "tag_bytes": 16,
            });
            value_request[field] = value;
            let error = serde_json::from_value::<cipher::Request>(value_request)
                .err()
                .unwrap_or_else(|| panic!("{field} must be an unknown field"));
            assert!(
                error.to_string().contains("unknown field"),
                "{field}: {error}"
            );
        }
    }

    #[test]
    fn a_ccm_key_never_equals_the_gcm_key_of_the_same_base_key_and_id() {
        let approved_only = context(true);
        let id = [9u8; 16];
        for bits in [128, 192, 256] {
            let base = vec![7u8; bits / 8];
            let gcm = one_time_key(&approved_only, &base, &format!("AES-{bits}-GCM"), &id).unwrap();
            let ccm = one_time_key(&approved_only, &base, &format!("AES-{bits}-CCM"), &id).unwrap();
            assert_eq!(ccm.expose().len(), bits / 8);
            assert_ne!(*ccm.expose(), *gcm.expose(), "AES-{bits}");
        }
    }
}
