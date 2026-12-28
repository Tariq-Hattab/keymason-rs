// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use openssl::cipher::Cipher;
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::primitives::SecretHex;
use crate::util::secret_memory::SecretBytes;

pub(crate) const KEK_LEN: usize = 32;
pub(crate) const SALT_LEN: usize = 16;
/// An unverified iteration count could force expensive derivations. Check it
/// against the fixed version 1 value before doing any work.
pub(crate) const DEFAULT_ITERATIONS: u32 = 600_000;
/// Minimum passphrase length in characters.
pub(crate) const MIN_PASSPHRASE_LEN: usize = 20;
/// Lowering the limit for new passphrases must leave existing keys accessible.
/// Keep the unlock limit fixed in bytes.
pub(crate) const MAX_PASSPHRASE_BYTES: usize = 4096;
/// The envelope is restricted to keys and their bounded identity metadata.
pub(crate) const MAX_ENVELOPE_BYTES: usize = 64 * 1024;
/// AES key wrap with padding (KWP) rounds the input up to a multiple of
/// eight bytes and adds an eight-byte integrity block.
pub(crate) const MAX_WRAPPED_BYTES: usize = MAX_ENVELOPE_BYTES + 8;
const ENVELOPE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    version: u32,
    context_hex: &'a str,
    secret_hex: &'a str,
}

pub(crate) fn validate_passphrase(passphrase: &str) -> Result<(), crate::Error> {
    if passphrase.len() as u64
        > crate::util::limits::ResourceLimits::active().max_secret_input_bytes
    {
        return Err("Passphrase exceeds the configured secret input limit.".into());
    }
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(format!("Passphrase must be at least {MIN_PASSPHRASE_LEN} characters.").into());
    }
    Ok(())
}

/// A new passphrase must also be possible to type at the prompt, so it has no control characters.
pub(crate) fn validate_new_passphrase(passphrase: &str) -> Result<(), crate::Error> {
    validate_passphrase(passphrase)?;
    if passphrase.chars().any(char::is_control) {
        return Err(
            "A new passphrase must not contain line breaks, tabs, NULs or other control characters."
                .into(),
        );
    }
    Ok(())
}

pub(crate) fn random_bytes(len: usize) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    crate::provider::health::require_fips()?;
    if len == 0 || len > MAX_ENVELOPE_BYTES {
        return Err("Random key material length is outside the supported range.".into());
    }
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    super::random::fill_private(&mut bytes)?;
    Ok(bytes)
}

/// Generates a key in the process's locked arena. Salts, IVs and public values use
/// [`random_bytes`].
pub(crate) fn random_key(len: usize) -> Result<SecretBytes, crate::Error> {
    crate::provider::health::require_fips()?;
    if len == 0 || len > MAX_ENVELOPE_BYTES {
        return Err("Random key material length is outside the supported range.".into());
    }
    let mut key = SecretBytes::zeroed(len)?;
    super::random::fill_private(&mut key.expose_mut())?;
    Ok(key)
}

/// New passphrase rules could lock users out of existing keys. During unlock,
/// check only the stored parameters and the fixed byte limit.
pub(crate) fn derive_kek(
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<SecretBytes, crate::Error> {
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(format!("A passphrase is at most {MAX_PASSPHRASE_BYTES} bytes.").into());
    }
    let maximum = crate::util::limits::ResourceLimits::active().max_kdf_iterations;
    if salt.len() != SALT_LEN || iterations < DEFAULT_ITERATIONS || u64::from(iterations) > maximum
    {
        return Err("Unsupported password-derivation parameters for wrapping format v1.".into());
    }
    crate::provider::health::require_fips()?;
    let mut kek = SecretBytes::zeroed(KEK_LEN)?;
    openssl::pkcs5::pbkdf2_hmac(
        passphrase.as_bytes(),
        salt,
        iterations as usize,
        openssl::hash::MessageDigest::sha512(),
        &mut kek.expose_mut(),
    )
    .map_err(|error| format!("Failed to derive the key-encryption key: {error}"))?;
    Ok(kek)
}

/// Authenticate context together with a secret. Hex fields allow borrowed
/// deserialization, so every secret copy stays guarded when a parse fails.
pub(crate) fn seal(key: &[u8], context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, crate::Error> {
    if context.len() > MAX_ENVELOPE_BYTES / 4 || plaintext.len() > MAX_ENVELOPE_BYTES / 4 {
        return Err("Key-wrapping input exceeds the format limit.".into());
    }
    let secret_hex = SecretHex::encode_secret(plaintext)?;
    let context_hex = hex::encode(context);
    let envelope = Envelope {
        version: ENVELOPE_VERSION,
        context_hex: &context_hex,
        secret_hex: secret_hex.0.as_str(),
    };
    let encoded = secret_json(&envelope).map_err(|error| {
        crate::Error::with_kind(
            error.kind(),
            format!("Failed to encode wrapped key context: {error}"),
        )
    })?;
    if encoded.len() > MAX_ENVELOPE_BYTES {
        return Err("Key-wrapping envelope exceeds the format limit.".into());
    }
    kwp(key, &encoded, true).map(|value| value.to_vec())
}

pub(crate) fn open(key: &[u8], context: &[u8], sealed: &[u8]) -> Result<SecretBytes, crate::Error> {
    if context.len() > MAX_ENVELOPE_BYTES / 4 {
        return Err("Key-wrapping context exceeds the format limit.".into());
    }
    // A wrong key and modified data produce the same error. Preserve resource
    // errors so callers can identify failures such as insufficient locked
    // memory.
    let encoded = kwp(key, sealed, false).map_err(|error| match error.kind() {
        crate::ErrorKind::Environment(_) => error,
        _ => unwrap_error(),
    })?;
    if encoded.len() > MAX_ENVELOPE_BYTES {
        return Err(unwrap_error());
    }
    let envelope: Envelope<'_> = serde_json::from_slice(&encoded).map_err(|_| unwrap_error())?;
    if envelope.version != ENVELOPE_VERSION || envelope.context_hex != hex::encode(context) {
        return Err(unwrap_error());
    }
    if envelope.secret_hex.len() > MAX_ENVELOPE_BYTES / 2
        || !envelope.secret_hex.len().is_multiple_of(2)
    {
        return Err(unwrap_error());
    }
    let mut secret = SecretBytes::zeroed(envelope.secret_hex.len() / 2)?;
    hex::decode_to_slice(envelope.secret_hex, &mut secret.expose_mut())
        .map_err(|_| unwrap_error())?;
    Ok(secret)
}

fn unwrap_error() -> crate::Error {
    "Failed to unwrap key material: credentials, ciphertext, or bound record identity are invalid."
        .into()
}

/// Serializes `value` to JSON in one locked allocation that is wiped on drop,
/// so no reallocation or heap page leaves a secret copy behind.
fn secret_json(value: &impl Serialize) -> Result<Staged, crate::Error> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_err(|error| error.to_string())?;
    let mut encoded = SecretBytes::staging_zeroed(count.0)?;
    {
        let mut view = encoded.expose_mut();
        serde_json::to_writer(&mut view[..], value).map_err(|error| error.to_string())?;
    }
    Ok(Staged {
        bytes: encoded,
        length: count.0,
    })
}

/// Bytes in a locked staging buffer that is wiped on drop: a secret
/// envelope, or the output of AES-KWP.
struct Staged {
    bytes: SecretBytes,
    length: usize,
}

impl std::ops::Deref for Staged {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // A staging buffer is never scrambled.
        self.bytes
            .unscrambled()
            .map_or(&[], |bytes| &bytes[..self.length])
    }
}

impl PartialEq for Staged {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl std::fmt::Debug for Staged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Staged({} bytes)", self.length)
    }
}

/// The only cipher operation here. The extra output space follows OpenSSL's
/// buffer rules for KWP. The update runs exactly once, because KWP works on
/// the whole input at once. The output stays in locked memory, because
/// unwrapped it is a secret.
fn kwp(key: &[u8], input: &[u8], encrypt: bool) -> Result<Staged, crate::Error> {
    if key.len() != KEK_LEN {
        return Err(format!("AES-256-KWP requires a {KEK_LEN}-byte key.").into());
    }
    if input.is_empty()
        || input.len() > MAX_WRAPPED_BYTES
        || (!encrypt && (input.len() < 16 || !input.len().is_multiple_of(8)))
    {
        return Err("Invalid AES-KWP input length.".into());
    }
    crate::provider::health::require_fips()?;
    let cipher = Cipher::fetch(None, "AES-256-WRAP-PAD", Some("provider=fips,fips=yes"))
        .map_err(|error| format!("Failed to fetch AES-256-KWP: {error}"))?;
    let mut ctx = CipherCtx::new().map_err(|error| error.to_string())?;
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    if encrypt {
        ctx.encrypt_init(Some(&cipher), Some(key), None)
    } else {
        ctx.decrypt_init(Some(&cipher), Some(key), None)
    }
    .map_err(|error| format!("Failed to initialize AES-KWP: {error}"))?;
    crate::primitives::service::check_fips_cipher_context(&ctx, c"AES-256-WRAP-PAD")?;
    let mut output = SecretBytes::staging_zeroed(input.len() + 24)?;
    let count = {
        let mut view = output.expose_mut();
        let count = ctx
            .cipher_update(input, Some(&mut view))
            .map_err(|_| unwrap_error())?;
        count
            + ctx
                .cipher_final(&mut view[count..])
                .map_err(|_| unwrap_error())?
    };
    Ok(Staged {
        bytes: output,
        length: count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::test_utils::{for_each_mutation, mutation_count};

    #[test]
    fn a_locked_memory_failure_while_unwrapping_keeps_its_class() {
        crate::provider::init::ensure_test_fips_initialized();
        let key = [7u8; KEK_LEN];
        let sealed = seal(&key, b"context", b"secret").expect("seal");
        crate::util::secret_memory::test_hooks::FAIL_STAGING.with(|fail| fail.set(true));
        let opened = open(&key, b"context", &sealed);
        crate::util::secret_memory::test_hooks::FAIL_STAGING.with(|fail| fail.set(false));
        let error = opened.expect_err("staging fails");
        assert_eq!(
            error.kind(),
            crate::ErrorKind::Environment(crate::Requirement::LockedMemory)
        );
    }

    #[test]
    fn aes256_kwp_matches_published_openssl_vector() {
        crate::provider::init::ensure_test_fips_initialized();
        // rust-openssl 0.10.76 cipher_ctx::test_aes256_wrap_pad_default_iv,
        // https://github.com/sfackler/rust-openssl/blob/openssl-v0.10.76/openssl/src/cipher_ctx.rs
        let key = hex::decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .unwrap();
        let plaintext = hex::decode("00112233445566778899aabbccddee").unwrap();
        let expected = hex::decode("dc3c166a854afd68aea624a4272693554bf2e4fcbae602cd").unwrap();
        let encrypted = kwp(&key, &plaintext, true).expect("KWP known answer");
        assert_eq!(&*encrypted, &expected);
        assert_eq!(&*kwp(&key, &expected, false).unwrap(), &plaintext);
        assert_eq!(
            encrypted,
            kwp(&key, &plaintext, true).expect("KWP is deterministic"),
            "AES-KWP has no nonce or randomized-ciphertext mode"
        );
    }

    #[test]
    fn random_key_envelope_rejects_tampering_and_context_substitution() {
        crate::provider::init::ensure_test_fips_initialized();
        let key = random_bytes(KEK_LEN).unwrap();
        let secret = random_bytes(KEK_LEN).unwrap();
        assert_ne!(&*key, &*secret, "fresh wrapping roles must not self-wrap");
        let sealed = seal(&key, b"keystore/recipient", &secret).unwrap();
        assert_eq!(
            sealed,
            seal(&key, b"keystore/recipient", &secret).unwrap(),
            "the authenticated context is plaintext inside deterministic KWP, not AAD"
        );
        assert_eq!(
            &*open(&key, b"keystore/recipient", &sealed).unwrap().expose(),
            &*secret
        );
        assert!(open(&key, b"other/recipient", &sealed).is_err());
        let cases = for_each_mutation(&sealed, |case, altered| {
            assert!(
                open(&key, b"keystore/recipient", altered).is_err(),
                "wrapped-key mutation unexpectedly authenticated: {case}"
            );
        });
        assert_eq!(cases, mutation_count(sealed.len()));
    }

    #[test]
    fn new_passphrases_reject_control_characters_but_existing_ones_still_unlock() {
        let base = "a sufficiently long passphrase";
        assert!(validate_new_passphrase(base).is_ok());
        assert!(validate_new_passphrase(" café α 中文 🧠 passphrase ").is_ok());
        for control in ['\0', '\t', '\n', '\r', '\u{1b}', '\u{7f}', '\u{85}'] {
            let candidate = format!("{base}{control}end");
            assert!(validate_new_passphrase(&candidate).is_err(), "{control:?}");
            assert!(validate_passphrase(&candidate).is_ok(), "{control:?}");
        }
    }

    #[test]
    fn unlocking_checks_only_the_stored_parameters_and_a_fixed_cap() {
        crate::provider::init::ensure_test_fips_initialized();
        let salt = [7u8; SALT_LEN];
        let short = derive_kek("short", &salt, DEFAULT_ITERATIONS).expect("no length rule");
        assert_eq!(short.len(), KEK_LEN);
        derive_kek("line\nbreak", &salt, DEFAULT_ITERATIONS).expect("no character rule");
        let longest = "a".repeat(MAX_PASSPHRASE_BYTES);
        derive_kek(&longest, &salt, DEFAULT_ITERATIONS).expect("the cap is inclusive");
        assert!(derive_kek(&format!("{longest}a"), &salt, DEFAULT_ITERATIONS).is_err());
        assert!(derive_kek("short", &salt[1..], DEFAULT_ITERATIONS).is_err());
    }

    #[test]
    fn untrusted_kdf_work_is_rejected_before_derivation() {
        for iterations in [0, 1, 1000, DEFAULT_ITERATIONS - 1, u32::MAX] {
            assert!(
                derive_kek("a sufficiently long passphrase", &[0; SALT_LEN], iterations).is_err()
            );
        }
    }

    #[test]
    fn authenticated_malformed_and_out_of_contract_envelopes_are_rejected() {
        crate::provider::init::ensure_test_fips_initialized();
        let key = random_bytes(KEK_LEN).unwrap();
        let context = b"keystore/key";
        let context_hex = hex::encode(context);

        let canonical = serde_json::to_vec(&Envelope {
            version: ENVELOPE_VERSION,
            context_hex: &context_hex,
            secret_hex: "0011",
        })
        .unwrap();
        let mut whitespace = canonical.clone();
        whitespace.extend_from_slice(b" \r\n\t");
        let sealed = kwp(&key, &whitespace, true).expect("wrap test data with KWP");
        assert_eq!(
            &*open(&key, context, &sealed)
                .expect("valid JSON whitespace")
                .expose(),
            &[0, 17]
        );

        for malformed in [
            format!(
                r#"{{"version":1,"context_hex":"{context_hex}","secret_hex":"0011","secret_hex":"0022"}}"#
            ),
            format!(r#"{{"version":1,"context_hex":"{context_hex}"}}"#),
            format!(r#"{{"version":"1","context_hex":"{context_hex}","secret_hex":"0011"}}"#),
            // A JSON escape cannot be borrowed as a hex field.
            format!(
                r#"{{"version":1,"context_hex":"{context_hex}","secret_hex":"{}u0030011"}}"#,
                char::from(0x5c)
            ),
        ] {
            let sealed = kwp(&key, malformed.as_bytes(), true).expect("wrap test data with KWP");
            assert!(open(&key, context, &sealed).is_err(), "{malformed}");
        }

        let mut trailing_json = canonical.clone();
        trailing_json.extend_from_slice(b"{}");
        let sealed = kwp(&key, &trailing_json, true).expect("wrap test data with KWP");
        assert!(
            open(&key, context, &sealed).is_err(),
            "authenticated extra JSON must not widen the format"
        );

        let unknown_field = serde_json::to_vec(&serde_json::json!({
            "version": ENVELOPE_VERSION,
            "context_hex": context_hex.clone(),
            "secret_hex": "0011",
            "unexpected": true
        }))
        .unwrap();
        let sealed = kwp(&key, &unknown_field, true).expect("wrap test data with KWP");
        assert!(open(&key, context, &sealed).is_err());

        let wrong_version = serde_json::to_vec(&Envelope {
            version: ENVELOPE_VERSION + 1,
            context_hex: &context_hex,
            secret_hex: "0011",
        })
        .unwrap();
        let sealed = kwp(&key, &wrong_version, true).expect("wrap test data with KWP");
        assert!(open(&key, context, &sealed).is_err());

        let mut oversized = canonical.clone();
        oversized.resize(MAX_ENVELOPE_BYTES + 1, b' ');
        let sealed = kwp(&key, &oversized, true).expect("wrap test data with KWP");
        assert!(open(&key, context, &sealed).is_err());

        for secret_hex in [
            "0".to_string(),
            "gg".to_string(),
            "00".repeat(MAX_ENVELOPE_BYTES / 4 + 1),
        ] {
            let encoded = serde_json::to_vec(&Envelope {
                version: ENVELOPE_VERSION,
                context_hex: &context_hex,
                secret_hex: &secret_hex,
            })
            .unwrap();
            let sealed = kwp(&key, &encoded, true).expect("wrap test data with KWP");
            assert!(open(&key, context, &sealed).is_err());
        }
    }

    #[test]
    fn envelopes_round_trip_at_their_smallest_and_largest_sizes() {
        crate::provider::init::ensure_test_fips_initialized();
        let key = random_bytes(KEK_LEN).unwrap();
        let empty = seal(&key, b"", b"").unwrap();
        assert!(open(&key, b"", &empty).unwrap().is_empty());
        let largest = vec![0xA5; MAX_ENVELOPE_BYTES / 4];
        let sealed = seal(&key, b"keystore/key", &largest).unwrap();
        assert_eq!(
            &*open(&key, b"keystore/key", &sealed).unwrap().expose(),
            largest.as_slice()
        );
        assert!(
            seal(
                &key,
                b"keystore/key",
                &vec![0xA5; MAX_ENVELOPE_BYTES / 4 + 1]
            )
            .is_err()
        );
    }

    #[test]
    fn new_passphrases_start_at_the_minimum_length_in_characters() {
        validate_new_passphrase(&"é".repeat(MIN_PASSPHRASE_LEN)).expect("minimum length");
        assert!(
            validate_new_passphrase(&"é".repeat(MIN_PASSPHRASE_LEN - 1))
                .unwrap_err()
                .message()
                .contains("at least 20 characters")
        );
    }

    #[test]
    fn malformed_lengths_and_kwp_padding_never_release_plaintext() {
        crate::provider::init::ensure_test_fips_initialized();
        let key = random_bytes(KEK_LEN).unwrap();
        let context = b"keystore/key";
        for length in [
            0,
            1,
            8,
            15,
            16,
            17,
            MAX_WRAPPED_BYTES + 1,
            MAX_WRAPPED_BYTES + 8,
        ] {
            assert!(open(&key, context, &vec![0u8; length]).is_err());
        }

        let mut sealed = seal(&key, context, b"data encryption key").unwrap();
        *sealed.last_mut().expect("wrapped output") ^= 1;
        assert!(
            open(&key, context, &sealed).is_err(),
            "provider padding/integrity failure must not return partial plaintext"
        );
    }
}
