// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Only unrestricted libraries can use ChaCha20-Poly1305 because the OpenSSL
//! FIPS provider does not implement it.

use super::Aead;
use crate::primitives::Context;
use zeroize::Zeroizing;

pub(super) const NAME: &str = "ChaCha20-Poly1305";

pub(super) fn key_bytes(cipher: &str) -> Option<usize> {
    (cipher == NAME).then_some(Aead::KEY_BYTES)
}

/// The provider leaves nonce generation to the caller. Draw 96 random bits
/// from this context.
pub(super) fn new_nonce(context: &Context) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    crate::primitives::random::private_bytes(context, Aead::NONCE_BYTES, 128)
}

#[cfg(test)]
mod tests {
    use super::super::Aead;
    use super::super::sealed::tests::sealed;
    use super::super::sealed::{OPEN_FAILED, open_with_key, seal};
    use crate::primitives::test_utils::context;

    #[test]
    fn open_with_key_matches_rfc_8439_chacha20_poly1305() {
        // Request for Comments (RFC) 8439, section 2.8.2.
        // The nonce is the 32-bit constant 07000000, followed by the 64-bit
        // initialization vector.
        let provider = context(false);
        let key = hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let ciphertext = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116";
        let tag = "1ae10b594f09e26a7e902ecbd0600691";
        let plaintext = open_with_key(
            &provider,
            Aead::ChaCha20Poly1305,
            &key,
            &aad,
            &sealed("070000004041424344454647", ciphertext, tag),
        )
        .expect("RFC 8439 vector");
        assert_eq!(
            String::from_utf8(plaintext.to_vec()).unwrap(),
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        );
        let mut changed = sealed("070000004041424344454647", ciphertext, tag);
        changed[20] ^= 1;
        assert_eq!(
            open_with_key(&provider, Aead::ChaCha20Poly1305, &key, &aad, &changed)
                .unwrap_err()
                .message(),
            OPEN_FAILED
        );
        assert_eq!(
            open_with_key(
                &provider,
                Aead::ChaCha20Poly1305,
                &key,
                &[],
                &sealed("070000004041424344454647", ciphertext, tag),
            )
            .unwrap_err()
            .message(),
            OPEN_FAILED,
            "the associated data is authenticated"
        );
    }

    #[test]
    fn chacha20_poly1305_is_not_in_the_approved_only_provider() {
        let error = seal(
            &context(true),
            Aead::ChaCha20Poly1305,
            &[7u8; Aead::KEY_BYTES],
            &[],
            b"data",
        )
        .expect_err("the FIPS provider has no ChaCha20-Poly1305");
        assert!(error.message().contains("Cannot fetch"), "{error}");
    }
}
