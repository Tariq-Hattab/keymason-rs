// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::util::secret_memory::SecretBytes;

/// Hexadecimal bytes in a string that is wiped on drop.
#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub(crate) struct SecretHex(pub(crate) HexText);

/// The text of a [`SecretHex`]: on the heap for data, or in locked memory for
/// a secret input.
pub(crate) enum HexText {
    /// Data and results, wiped on drop.
    Heap(Zeroizing<String>),
    /// A key, password or shared secret, locked and wiped on drop.
    Locked(SecretBytes),
}

impl HexText {
    pub(crate) fn as_str(&self) -> &str {
        self
    }
}

impl std::ops::Deref for HexText {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Heap(text) => text,
            // A locked text is never scrambled and holds only hexadecimal
            // digits, so both checks always pass.
            Self::Locked(bytes) => bytes
                .unscrambled()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .unwrap_or_default(),
        }
    }
}

impl From<String> for HexText {
    fn from(text: String) -> Self {
        Self::Heap(Zeroizing::new(text))
    }
}

impl Serialize for HexText {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self)
    }
}

impl<'de> Deserialize<'de> for HexText {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Zeroizing::<String>::deserialize(deserializer).map(Self::Heap)
    }
}

impl SecretHex {
    /// Byte length after decoding, checked without allocating.
    pub(crate) fn decoded_length(&self, maximum: usize) -> Result<usize, crate::Error> {
        if !self.0.len().is_multiple_of(2) || self.0.len() / 2 > maximum {
            return Err("Hex input has an invalid length or exceeds its byte limit.".into());
        }
        Ok(self.0.len() / 2)
    }

    pub(crate) fn decode(&self, maximum: usize) -> Result<SecretBytes, crate::Error> {
        let mut bytes = SecretBytes::zeroed(self.decoded_length(maximum)?)?;
        self.decode_into(&mut bytes)?;
        Ok(bytes)
    }

    /// Decodes a payload into a buffer wiped on drop.
    /// Key material uses [`Self::decode`] for locked storage.
    pub(crate) fn decode_bulk(&self, maximum: usize) -> Result<SecretBytes, crate::Error> {
        let mut bytes = SecretBytes::bulk_zeroed(self.decoded_length(maximum)?)?;
        self.decode_into(&mut bytes)?;
        Ok(bytes)
    }

    fn decode_into(&self, bytes: &mut SecretBytes) -> Result<(), crate::Error> {
        hex::decode_to_slice(self.0.as_bytes(), &mut bytes.expose_mut())
            .map_err(|_| "Input contains invalid hexadecimal encoding.".into())
    }

    /// Encodes data on the heap. Secret inputs use [`Self::encode_secret`].
    pub(crate) fn encode(bytes: &[u8]) -> Self {
        Self(HexText::Heap(Zeroizing::new(hex::encode(bytes))))
    }

    /// Encodes a secret input straight into locked memory, with no heap copy.
    pub(crate) fn encode_secret(bytes: &[u8]) -> Result<Self, crate::Error> {
        let mut text = SecretBytes::staging_zeroed(bytes.len() * 2)?;
        hex::encode_to_slice(bytes, &mut text.expose_mut())
            .map_err(|_| "Cannot encode a secret input.".to_string())?;
        Ok(Self(HexText::Locked(text)))
    }
}

#[cfg(test)]
mod tests {
    use crate::primitives::test_utils::{context, key_pair, request};
    use crate::primitives::{HexText, SecretHex, ServiceResult, kdf, public_key};
    use serde_json::json;

    #[test]
    fn derived_keys_and_shared_secrets_leave_the_provider_as_locked_hex() {
        let context = context(true);
        let locked = |result: ServiceResult| {
            matches!(
                result,
                ServiceResult::Bytes {
                    data_hex: SecretHex(HexText::Locked(_))
                }
            )
        };
        let derived = kdf::execute(
            &request(
                json!({"algorithm":"HKDF","purpose":"key-establishment","digest":"SHA2-256",
                "mode":"EXTRACT_AND_EXPAND","key_hex":"0b".repeat(22),"output_bytes":42}),
            ),
            &context,
        )
        .unwrap();
        assert!(locked(derived));
        let (private, _) = key_pair(&context, "EC", Some("secp384r1"), None);
        let (_, peer) = key_pair(&context, "EC", Some("secp384r1"), None);
        let agreed = public_key::key_exchange::execute(
            &public_key::key_exchange::Request {
                algorithm: "ECDH".into(),
                private_key_pem: private,
                peer_public_key_pem: peer,
                purpose: Some("ephemeral-key-establishment".into()),
                pad: None,
            },
            &context,
        )
        .unwrap();
        assert!(locked(agreed));
    }
}
