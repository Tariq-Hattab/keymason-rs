// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::public_key::{kem, key, signature};
use super::{cipher, digest, kdf, mac, random};

/// Resolve aliases within the chosen operation before checking algorithm
/// restrictions.
#[derive(Clone, Copy)]
pub(crate) enum Family {
    Digest,
    Mac,
    Kdf,
    Cipher,
    Random,
    Key,
    Signature,
    Kem,
    Agreement,
}

/// Normalize algorithm names before checking the allowed set. Examples include
/// `sha384`, `hmac`, `hkdf`, `aes-256-gcm`, `ml-dsa-65` and `rsa-rsasve`.
pub(crate) fn algorithm_name(family: Family, name: &str) -> Result<String, crate::Error> {
    let listed = |table: &[&str], error: &str| {
        table
            .iter()
            .find(|known| known.eq_ignore_ascii_case(name))
            .map(|known| known.to_ascii_lowercase())
            .ok_or_else(|| crate::Error::from(error))
    };
    match family {
        Family::Digest => Ok(match digest::canonical(name)? {
            "SHA2-256" => "sha256".into(),
            "SHA2-384" => "sha384".into(),
            "SHA2-512" => "sha512".into(),
            other => other.to_ascii_lowercase(),
        }),
        Family::Mac => listed(mac::ALGORITHMS, "Unsupported MAC algorithm."),
        Family::Kdf => listed(kdf::ALGORITHMS, "Unsupported KDF algorithm."),
        Family::Cipher => cipher::canonical(name).map(|name| name.to_ascii_lowercase()),
        Family::Random => listed(random::ALGORITHMS, "Unsupported DRBG algorithm."),
        Family::Key => key::canonical(name).map(|name| name.to_ascii_lowercase()),
        Family::Signature => listed(signature::ALGORITHMS, "Unsupported signature algorithm."),
        Family::Kem => kem::canonical(name).map(str::to_ascii_lowercase),
        Family::Agreement => listed(
            &["ECDH", "DH", "DHX", "X25519", "X448"],
            "Unsupported key agreement algorithm.",
        ),
    }
}

/// Keep unrecognized digest and cipher names in lowercase so they still go
/// through the caller's algorithm restrictions.
pub(crate) fn parameter_name(family: Family, name: &str) -> String {
    algorithm_name(family, name).unwrap_or_else(|_| name.to_ascii_lowercase())
}
