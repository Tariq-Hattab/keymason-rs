// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use serde::Serialize;
use zeroize::Zeroizing;

use super::SecretHex;
use super::public_key::ffc;

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub(crate) enum ServiceResult {
    Bytes {
        data_hex: SecretHex,
    },
    Cipher {
        data_hex: SecretHex,
        #[serde(skip_serializing_if = "Option::is_none")]
        iv_hex: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tag_hex: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        derivation_id: Option<String>,
    },
    Mac {
        tag_hex: SecretHex,
        iv_hex: String,
        derivation_id: String,
    },
    KeyPair {
        private_key_pem: Zeroizing<String>,
        public_key_pem: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        ffc_validation: Option<ffc::Validation>,
    },
    PublicKey {
        public_key_pem: String,
    },
    /// A raw key pair in the provider's layout, for keys without a PEM form.
    RawKeyPair {
        private_key_hex: SecretHex,
        public_key_hex: String,
    },
    /// The raw public key of a [`Self::RawKeyPair`] private key.
    RawPublicKey {
        public_key_hex: String,
    },
    Parameters {
        parameters_pem: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        ffc_validation: Option<ffc::Validation>,
    },
    Verification {
        valid: bool,
    },
    KeyValidation {
        valid: bool,
        key_bits: u32,
    },
    Encapsulation {
        ciphertext_hex: String,
        shared_secret_hex: SecretHex,
    },
}
