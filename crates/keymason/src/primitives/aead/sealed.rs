// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The sealed buffer starts with the derivation ID and nonce so the receiver
//! can reconstruct the message key before checking the tag.

use super::algorithm::Aead;
use super::one_time_key::{DERIVATION_ID_BYTES, one_time_key};
use super::{chacha20_poly1305, gcm};
use crate::primitives::{Context, cipher};
use crate::util::secret_memory::SecretBytes;
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use zeroize::Zeroizing;

/// Keep the failed check out of the decryption error.
pub(super) const OPEN_FAILED: &str =
    "Decryption failed: the key is wrong or the data was changed. No plaintext was released.";

/// Checks key and nonce sizes against the selected cipher.
fn fetch_sealing(context: &Context, algorithm: Aead, key: &[u8]) -> Result<Cipher, crate::Error> {
    if key.len() != Aead::KEY_BYTES {
        return Err("Cipher key length does not match the selected algorithm.".into());
    }
    let cipher = cipher::fetch(context, algorithm.provider_name())?;
    if cipher.key_length() != Aead::KEY_BYTES || cipher.iv_length() != Aead::NONCE_BYTES {
        return Err("The provider cipher has unexpected key or nonce sizes.".into());
    }
    Ok(cipher)
}

/// Recreates the message key from the ID at the start of `sealed`.
///
/// # Errors
/// Returns an error if `sealed` is shorter than a derivation ID, the key has
/// the wrong length, or the derivation fails.
pub(crate) fn message_key(
    context: &Context,
    algorithm: Aead,
    key: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, crate::Error> {
    let id = sealed
        .get(..DERIVATION_ID_BYTES)
        .ok_or("Sealed input is shorter than its derivation ID.")?;
    one_time_key(context, key, algorithm.provider_name(), id)
}

/// Returns the derivation ID, nonce, ciphertext and tag in one buffer.
/// Supply `aad` separately when decrypting.
///
/// For AES in Galois/Counter Mode (AES-GCM), the provider generates the
/// initialization vector (IV). See National Institute of Standards and
/// Technology (NIST) Special Publication (SP) 800-38D
/// section 8.2.2.
///
/// To stay within the per-key limit for random nonces in section 8.3,
/// derive a fresh message key from a random 128-bit ID.
///
/// # Errors
/// - if the key has the wrong length
/// - if the plaintext is empty, or too long for one OpenSSL update
/// - if the provider fails
pub(crate) fn seal(
    context: &Context,
    algorithm: Aead,
    key: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    if plaintext.is_empty() {
        return Err("Input is empty (0 bytes).".into());
    }
    if plaintext.len()
        > i32::MAX as usize - DERIVATION_ID_BYTES - Aead::NONCE_BYTES - Aead::TAG_BYTES
    {
        return Err("Cipher input exceeds the OpenSSL update length limit.".into());
    }
    let id = crate::primitives::random::private_bytes(context, DERIVATION_ID_BYTES, 128)?;
    let message_key = one_time_key(context, key, algorithm.provider_name(), &id)?;
    let exposed = message_key.expose();
    let key: &[u8] = &exposed;
    let cipher = fetch_sealing(context, algorithm, key)?;
    let chosen_nonce = match algorithm {
        Aead::Aes256Gcm => None,
        Aead::ChaCha20Poly1305 => Some(chacha20_poly1305::new_nonce(context)?),
    };
    let mut operation = CipherCtx::new().map_err(|error| error.to_string())?;
    operation
        .encrypt_init(Some(&cipher), None, None)
        .map_err(|error| error.to_string())?;
    operation
        .encrypt_init(
            None,
            Some(key),
            chosen_nonce.as_ref().map(|nonce| nonce.as_slice()),
        )
        .map_err(|error| error.to_string())?;
    cipher::check_operation(context, &operation, algorithm.provider_name())?;
    if !aad.is_empty() {
        operation
            .cipher_update(aad, None)
            .map_err(|_| "Cipher rejected the associated data.")?;
    }
    let mut ciphertext = Zeroizing::new(vec![0u8; plaintext.len() + cipher.block_size().max(16)]);
    let mut written = operation
        .cipher_update(plaintext, Some(&mut ciphertext))
        .map_err(|_| "Encryption failed, so no output was released.")?;
    written += operation
        .cipher_final(&mut ciphertext[written..])
        .map_err(|_| "Encryption failed, so no output was released.")?;
    if written != plaintext.len() {
        return Err(
            "Cipher returned an unexpected output length, so no output was released.".into(),
        );
    }
    let mut tag = [0u8; Aead::TAG_BYTES];
    operation.tag(&mut tag).map_err(|error| error.to_string())?;
    let nonce = match &chosen_nonce {
        Some(chosen) => chosen.to_vec(),
        None => gcm::generated_iv(&operation)?.to_vec(),
    };
    let mut sealed = Zeroizing::new(Vec::with_capacity(
        DERIVATION_ID_BYTES + Aead::NONCE_BYTES + written + Aead::TAG_BYTES,
    ));
    sealed.extend_from_slice(&id);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext[..written]);
    sealed.extend_from_slice(&tag);
    Ok(sealed)
}

/// Authenticate `sealed` before releasing any plaintext. Authentication
/// failures return [`OPEN_FAILED`]. Setup errors retain their own messages.
///
/// # Errors
/// - if `sealed` is too short to hold a derivation ID, a nonce, one
///   ciphertext byte and a tag
/// - if the key has the wrong length
/// - if authentication fails
pub(crate) fn open(
    context: &Context,
    algorithm: Aead,
    key: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    if sealed.len() <= DERIVATION_ID_BYTES + Aead::NONCE_BYTES + Aead::TAG_BYTES {
        return Err(format!(
            "Sealed input must hold a {}-byte derivation ID, a {}-byte nonce, at least one ciphertext byte and a {}-byte tag.",
            DERIVATION_ID_BYTES,
            Aead::NONCE_BYTES,
            Aead::TAG_BYTES
        ).into());
    }
    if sealed.len() > i32::MAX as usize {
        return Err("Cipher input exceeds the OpenSSL update length limit.".into());
    }
    let (id, rest) = sealed.split_at(DERIVATION_ID_BYTES);
    let message_key = one_time_key(context, key, algorithm.provider_name(), id)?;
    open_with_key(context, algorithm, &message_key.expose(), aad, rest)
}

/// Use the supplied message key directly. The input starts with the nonce
/// and contains no derivation ID.
pub(super) fn open_with_key(
    context: &Context,
    algorithm: Aead,
    key: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    if sealed.len() <= Aead::NONCE_BYTES + Aead::TAG_BYTES {
        return Err(OPEN_FAILED.into());
    }
    let cipher = fetch_sealing(context, algorithm, key)?;
    let (nonce, rest) = sealed.split_at(Aead::NONCE_BYTES);
    let (ciphertext, tag) = rest.split_at(rest.len() - Aead::TAG_BYTES);
    let mut operation = CipherCtx::new().map_err(|error| error.to_string())?;
    operation
        .decrypt_init(Some(&cipher), None, None)
        .map_err(|error| error.to_string())?;
    operation
        .decrypt_init(None, Some(key), Some(nonce))
        .map_err(|error| error.to_string())?;
    cipher::check_operation(context, &operation, algorithm.provider_name())?;
    if !aad.is_empty() {
        operation
            .cipher_update(aad, None)
            .map_err(|_| OPEN_FAILED.to_string())?;
    }
    let mut plaintext = Zeroizing::new(vec![0u8; ciphertext.len() + cipher.block_size().max(16)]);
    let mut written = operation
        .cipher_update(ciphertext, Some(&mut plaintext))
        .map_err(|_| OPEN_FAILED.to_string())?;
    operation
        .set_tag(tag)
        .map_err(|_| OPEN_FAILED.to_string())?;
    written += operation
        .cipher_final(&mut plaintext[written..])
        .map_err(|_| OPEN_FAILED.to_string())?;
    if written != ciphertext.len() {
        return Err(OPEN_FAILED.into());
    }
    plaintext.truncate(written);
    Ok(plaintext)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::primitives::test_utils::context;

    /// Builds what a message key seals: nonce, then ciphertext, then tag.
    pub(in crate::primitives::aead) fn sealed(nonce: &str, ciphertext: &str, tag: &str) -> Vec<u8> {
        hex::decode(format!("{nonce}{ciphertext}{tag}")).expect("vector hex")
    }

    #[test]
    fn seal_round_trips_with_a_fresh_nonce_and_rejects_every_changed_byte() {
        let key = [7u8; Aead::KEY_BYTES];
        let plaintext = b"patient-shaped dummy text";
        for (approved_only, algorithm) in [
            (false, Aead::Aes256Gcm),
            (true, Aead::Aes256Gcm),
            (false, Aead::ChaCha20Poly1305),
        ] {
            let provider = context(approved_only);
            let first = seal(&provider, algorithm, &key, &[], plaintext).unwrap();
            let second = seal(&provider, algorithm, &key, &[], plaintext).unwrap();
            let id = Aead::DERIVATION_ID_BYTES;
            assert_eq!(
                first.len(),
                id + Aead::NONCE_BYTES + plaintext.len() + Aead::TAG_BYTES
            );
            assert_ne!(
                first[id..id + Aead::NONCE_BYTES],
                second[id..id + Aead::NONCE_BYTES],
                "{algorithm:?}: each encryption draws a new nonce"
            );
            let opened = open(&provider, algorithm, &key, &[], &first).unwrap();
            assert_eq!(opened.as_slice(), plaintext);
            for index in 0..first.len() {
                let mut changed = first.to_vec();
                changed[index] ^= 0x80;
                assert_eq!(
                    open(&provider, algorithm, &key, &[], &changed)
                        .unwrap_err()
                        .message(),
                    OPEN_FAILED,
                    "{algorithm:?} byte {index}"
                );
            }
            let shortest = id + Aead::NONCE_BYTES + Aead::TAG_BYTES;
            let short = open(&provider, algorithm, &key, &[], &first[..shortest]).unwrap_err();
            assert!(short.message().contains("must hold"), "{short}");
            assert!(seal(&provider, algorithm, &key[..16], &[], plaintext).is_err());
            assert!(seal(&provider, algorithm, &key, &[], &[]).is_err());
        }
    }

    #[test]
    fn seal_encrypts_each_message_under_its_own_derived_key() {
        // NIST SP 800-38D §8.3 limits random nonces to 2^32 messages per key.
        // Derive a separate key for each message with SP 800-108.
        let key = [7u8; Aead::KEY_BYTES];
        let plaintext = b"patient-shaped dummy text";
        let id = Aead::DERIVATION_ID_BYTES;
        for (approved_only, algorithm) in [
            (false, Aead::Aes256Gcm),
            (true, Aead::Aes256Gcm),
            (false, Aead::ChaCha20Poly1305),
        ] {
            let provider = context(approved_only);
            let first = seal(&provider, algorithm, &key, b"aad", plaintext).unwrap();
            let second = seal(&provider, algorithm, &key, b"aad", plaintext).unwrap();
            assert_ne!(first[..id], second[..id], "{algorithm:?}: a new ID each");
            let first_key = message_key(&provider, algorithm, &key, &first).unwrap();
            let second_key = message_key(&provider, algorithm, &key, &second).unwrap();
            assert_ne!(*first_key.expose(), *second_key.expose(), "{algorithm:?}");
            assert_ne!(*first_key.expose(), key, "{algorithm:?}");
            // The rest is sealed under the derived key. The caller's key
            // fails to open it.
            let opened = open_with_key(
                &provider,
                algorithm,
                &first_key.expose(),
                b"aad",
                &first[id..],
            )
            .unwrap();
            assert_eq!(opened.as_slice(), plaintext);
            assert_eq!(
                open_with_key(&provider, algorithm, &key, b"aad", &first[id..])
                    .unwrap_err()
                    .message(),
                OPEN_FAILED,
                "{algorithm:?}"
            );
            // A changed ID selects a different key and invalidates the tag.
            let mut changed = first.to_vec();
            changed[0] ^= 1;
            assert_eq!(
                open(&provider, algorithm, &key, b"aad", &changed)
                    .unwrap_err()
                    .message(),
                OPEN_FAILED,
                "{algorithm:?}"
            );
            assert!(message_key(&provider, algorithm, &key, &first[..id - 1]).is_err());
        }
    }
}
