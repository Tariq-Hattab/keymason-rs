// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Public-Key Cryptography Standards (PKCS) #11 and YubiKey slots differ
//! only in how the token computes the P-384 shared secret Z. Both derive
//! the slot key from Z with the HMAC-based key derivation function (HKDF)
//! and SHA-384.
//!
//! The one-pass scheme C(1e, 1s) uses cofactor Diffie-Hellman.
//! See National Institute of Standards and Technology (NIST) Special
//! Publication (SP) 800-56A Rev. 3 §6.2.2.2.

use der::{DecodePem, EncodePem};
use keymason::{KeyAction, KeyRequest, SecretBytes};
use spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};

use crate::{Error, SlotKind, crypto};

/// An uncompressed P-384 point: `04`, then x and y.
pub(crate) const POINT_BYTES: usize = 97;
pub(crate) const SALT_BYTES: usize = 48;
/// Shared secret length in bytes for the x-coordinate of the shared point.
pub(crate) const SHARED_SECRET_BYTES: usize = 48;
/// `id-ecPublicKey`.
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

/// The SubjectPublicKeyInfo PEM of a P-384 point.
fn point_pem(point: &[u8; POINT_BYTES]) -> Result<String, Error> {
    let info = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: EC_PUBLIC_KEY,
            parameters: Some(der::Any::encode_from(&SECP384R1).map_err(|_| Error::Corrupted)?),
        },
        subject_public_key: der::asn1::BitString::from_bytes(point)
            .map_err(|_| Error::Corrupted)?,
    };
    info.to_pem(der::pem::LineEnding::LF)
        .map_err(|_| Error::Corrupted)
}

/// Step V: exactly 97 bytes, the `04` prefix, and the SP 800-56A section
/// 5.6.2.3.3 full public-key check.
pub(crate) fn validate_point(point: &[u8]) -> Result<(), Error> {
    let refused = || Error::rejected("A stored P-384 point is not valid.");
    let point: &[u8; POINT_BYTES] = point.try_into().map_err(|_| refused())?;
    if point[0] != 4 {
        return Err(refused());
    }
    let pem = point_pem(point)?;
    match crypto::library()?.key(&KeyRequest {
        algorithm: "EC",
        action: KeyAction::ValidatePublic,
        key_pem: Some(&pem),
        ..KeyRequest::default()
    }) {
        Ok(keymason::Output::KeyValidation { valid: true, .. }) => Ok(()),
        _ => Err(refused()),
    }
}

/// `FixedInfo`: each field with a 4-byte big-endian length. The label states
/// the slot kind.
fn fixed_info(kind: SlotKind, store_id: &[u8], index: u32, q_e: &[u8], q_s: &[u8]) -> Vec<u8> {
    let label = format!("keymason-keystore {}", kind.as_str());
    let mut info = Vec::new();
    for field in [label.as_bytes(), store_id, &index.to_be_bytes(), q_e, q_s] {
        info.extend_from_slice(&u32::try_from(field.len()).unwrap_or(0).to_be_bytes());
        info.extend_from_slice(field);
    }
    info
}

/// The key-encryption key of a `kind` slot from Z.
pub(crate) fn kek(
    kind: SlotKind,
    z: &SecretBytes,
    salt: &[u8],
    store_id: &[u8],
    index: u32,
    q_e: &[u8],
    q_s: &[u8],
) -> Result<SecretBytes, Error> {
    crypto::hkdf(
        &z.expose(),
        salt,
        &fixed_info(kind, store_id, index, q_e, q_s),
        crypto::KEY_BYTES,
    )
}

/// An ephemeral key pair's result: `Q_e` and Z with `q_s`.
pub(crate) fn ephemeral(
    q_s: &[u8; POINT_BYTES],
) -> Result<([u8; POINT_BYTES], SecretBytes), Error> {
    let library = crypto::library()?;
    let keymason::Output::KeyPair {
        private_key_pem,
        public_key_pem,
        ..
    } = library.key(&KeyRequest {
        algorithm: "EC",
        action: KeyAction::Generate,
        group: Some("secp384r1"),
        ..KeyRequest::default()
    })?
    else {
        return Err(Error::rejected(
            "The provider did not make a P-384 key pair.",
        ));
    };
    let info = SubjectPublicKeyInfoOwned::from_pem(public_key_pem.as_bytes())
        .map_err(|_| Error::rejected("The provider's P-384 public key is not readable."))?;
    let q_e: [u8; POINT_BYTES] = info
        .subject_public_key
        .raw_bytes()
        .try_into()
        .map_err(|_| Error::rejected("The provider's P-384 point has the wrong size."))?;
    let z = library.agree(&keymason::AgreementRequest {
        algorithm: "ECDH",
        private_key_pem: &private_key_pem.expose(),
        peer_public_key_pem: &point_pem(q_s)?,
        purpose: Some("ephemeral-key-establishment"),
        pad: None,
    })?;
    drop(private_key_pem);
    #[cfg(test)]
    hooks::AGREED.with(|agreed| *agreed.borrow_mut() = z.expose().to_vec());
    Ok((q_e, z))
}

#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::{Cell, RefCell};

    thread_local! {
        #[cfg(feature = "pkcs11")]
        pub(crate) static LOGIN_CALLS: Cell<u32> = const { Cell::new(0) };
        /// The number of times a token computed Z on this thread.
        pub(crate) static DERIVE_CALLS: Cell<u32> = const { Cell::new(0) };
        /// The last Z from `Library::agree` at enrollment.
        pub(crate) static AGREED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        /// The last Z the token computed.
        pub(crate) static TOKEN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }
}
