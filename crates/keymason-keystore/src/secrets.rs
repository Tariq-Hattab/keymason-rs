// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use keymason::{SecretBytes, SecretString};
use unicode_normalization::UnicodeNormalization;

use crate::Error;
use crate::format;

pub(crate) const RECOVERY_KEY_BYTES: usize = 32;
/// The Crockford base32 alphabet.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The characters of a recovery key: 52 for the key and 4 for the checksum.
const RECOVERY_KEY_CHARS: usize = 56;

/// Maximum UTF-8 expansion under Normalization Form C. See Unicode
/// Standard Annex #15 on stability of normalized forms.
const NFC_EXPANSION: usize = 3;

/// Prepares a password with the OpaqueString profile of Request for Comments
/// (RFC) 8265. Spaces outside ASCII become U+0020, then the password takes
/// Unicode Normalization Form C.
///
/// Growing the buffer could leave a copy of the password in memory. Reserve the
/// maximum expansion up front and wipe the buffer after transferring the
/// result to locked memory.
pub(crate) fn prepare_password(password: &SecretString) -> Result<SecretString, Error> {
    let exposed = password.expose();
    let mut prepared =
        zeroize::Zeroizing::new(String::with_capacity(exposed.len() * NFC_EXPANSION));
    for character in exposed
        .chars()
        .map(|character| {
            if !character.is_ascii() && is_space_separator(character) {
                ' '
            } else {
                character
            }
        })
        .nfc()
    {
        if prepared.len() + character.len_utf8() > prepared.capacity() {
            return Err(Error::rejected(
                "The prepared password outgrew its buffer, which Unicode doesn't allow.",
            ));
        }
        prepared.push(character);
    }
    Ok(SecretString::new(std::mem::take(&mut *prepared))?)
}

/// True for the Unicode `Zs` space separators.
fn is_space_separator(character: char) -> bool {
    matches!(
        character,
        '\u{0020}' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// Encode 56 Crockford base32 characters in groups of four. The final group
/// carries the first 20 bits of the key's SHA-384 digest.
pub(crate) fn encode_recovery_key(key: &SecretBytes) -> Result<SecretString, Error> {
    let exposed = key.expose();
    let digest = format::sha384(&exposed)?;
    let mut characters = zeroize::Zeroizing::new(String::with_capacity(70));
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut written = 0usize;
    let mut push = |value: u32, characters: &mut String| {
        if written > 0 && written.is_multiple_of(4) {
            characters.push('-');
        }
        characters.push(char::from(
            ALPHABET[usize::try_from(value).unwrap_or(0) & 31],
        ));
        written += 1;
    };
    for byte in exposed.iter() {
        bits = (bits << 8) | u32::from(*byte);
        count += 8;
        while count >= 5 {
            count -= 5;
            push((bits >> count) & 31, &mut characters);
        }
    }
    // 256 bits leave 1 bit, padded to 5 with zeros.
    push((bits << (5 - count)) & 31, &mut characters);
    let checksum =
        (u32::from(digest[0]) << 12) | (u32::from(digest[1]) << 4) | (u32::from(digest[2]) >> 4);
    for shift in [15, 10, 5, 0] {
        push((checksum >> shift) & 31, &mut characters);
    }
    Ok(SecretString::new(characters.as_str().to_owned())?)
}

/// Ignore case, spaces and hyphens. Accept `I` and `L` for `1` and `O` for
/// `0`.
///
/// # Errors
/// Returns [`Error::Rejected`] for a wrong length, a character outside the
/// alphabet, or a checksum that does not match.
pub(crate) fn decode_recovery_key(text: &SecretString) -> Result<SecretBytes, Error> {
    let exposed = text.expose();
    let mut values = zeroize::Zeroizing::new(Vec::with_capacity(RECOVERY_KEY_CHARS));
    for character in exposed.chars() {
        if character == '-' || character == ' ' {
            continue;
        }
        let upper = match character.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        };
        let value = ALPHABET
            .iter()
            .position(|letter| char::from(*letter) == upper)
            .ok_or_else(|| {
                Error::rejected(
                    "A recovery key holds only the letters and digits it was shown with.",
                )
            })?;
        values.push(u32::try_from(value).unwrap_or(0));
    }
    if values.len() != RECOVERY_KEY_CHARS {
        return Err(Error::rejected(
            "A recovery key is 56 letters and digits in 14 groups of 4. Check that none is missing.",
        ));
    }
    let mut key = SecretBytes::zeroed(RECOVERY_KEY_BYTES)?;
    {
        let mut out = key.expose_mut();
        let mut bits = 0u64;
        let mut count = 0u32;
        let mut index = 0usize;
        for value in &values[..52] {
            bits = (bits << 5) | u64::from(*value);
            count += 5;
            if count >= 8 && index < RECOVERY_KEY_BYTES {
                count -= 8;
                out[index] = u8::try_from((bits >> count) & 0xff).unwrap_or(0);
                index += 1;
            }
            bits &= (1 << count) - 1;
        }
        if bits != 0 {
            return Err(Error::rejected(
                "The recovery key has a typing error. Check each group against the written key.",
            ));
        }
    }
    let digest = format::sha384(&key.expose())?;
    let expected =
        (u32::from(digest[0]) << 12) | (u32::from(digest[1]) << 4) | (u32::from(digest[2]) >> 4);
    let found = values[52..]
        .iter()
        .fold(0u32, |total, value| (total << 5) | value);
    if found != expected {
        return Err(Error::rejected(
            "The recovery key has a typing error. Check each group against the written key.",
        ));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use crate::test_utils::{REASON, header, new_store, open, secret, test_folder};
    use crate::{Credential, Error, Keystore, NewSlot, OpenOptions, SlotSelector, secrets, slots};

    #[test]
    fn a_password_at_the_largest_normalization_growth_is_prepared() {
        // U+1D160 is 4 UTF-8 bytes. Normalization Form C turns it into three
        // characters of 12 bytes, the largest growth Unicode allows.
        let prepared =
            secrets::prepare_password(&secret(&"\u{1D160}".repeat(64))).expect("prepare");
        assert_eq!(
            &*prepared.expose(),
            "\u{1D158}\u{1D165}\u{1D16E}".repeat(64)
        );
    }

    #[test]
    fn composed_and_decomposed_passwords_open_the_same_slot_and_an_old_short_one_still_opens() {
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        let composed = secret("caf\u{e9} au lait with a long passphrase");
        let decomposed = secret("cafe\u{301} au lait with a long passphrase");
        store
            .add_slot(
                &NewSlot::Password {
                    alias: "accent",
                    password: &composed,
                },
                &REASON,
            )
            .expect("slot");
        Keystore::open(
            &path,
            &Credential::Password(&decomposed),
            &OpenOptions::default(),
        )
        .expect("the decomposed form opens");
        // Applying today's password rules during unlock could lock users out
        // of older keystores. Check only the stored parameters.
        let short = secret("old");
        let old = slots::enroll_password(
            &header(&path).store_id.0,
            9,
            "old",
            &short,
            store.test_master_key(),
            false,
        )
        .expect("slot");
        store
            .forge(|header, body| {
                header.slots.push(old.clear.clone());
                body.slot_info.push(old.record.clone());
            })
            .expect("forge");
        Keystore::open(
            &path,
            &Credential::Password(&short),
            &OpenOptions {
                slot: Some(SlotSelector::Index(9)),
                ..OpenOptions::default()
            },
        )
        .expect("the old short password opens");
    }

    #[test]
    fn recovery_keys_are_case_blind_and_catch_typing_errors() {
        let folder = test_folder();
        let (path, _store, text) = new_store(folder.path());
        let shown = text.expose().to_string();
        assert_eq!(shown.len(), 69);
        assert_eq!(shown.split('-').count(), 14);
        let lower = secret(&shown.to_lowercase().replace('-', " "));
        open(&path, &lower, &OpenOptions::default()).expect("lower case");
        let confusable = secret(&shown.replace('1', "l").replace('0', "O"));
        open(&path, &confusable, &OpenOptions::default()).expect("confusable letters");
        let mut typo = shown.clone().into_bytes();
        typo[5] = if typo[5] == b'A' { b'B' } else { b'A' };
        let typo = secret(&String::from_utf8(typo).expect("text"));
        assert!(matches!(
            open(&path, &typo, &OpenOptions::default()),
            Err(Error::Rejected { .. })
        ));
        assert!(matches!(
            open(&path, &secret(&shown[..60]), &OpenOptions::default()),
            Err(Error::Rejected { .. })
        ));
        let key = keymason::random_key(32).expect("key");
        let encoded = secrets::encode_recovery_key(&key).expect("encode");
        let decoded = secrets::decode_recovery_key(&encoded).expect("decode");
        assert_eq!(&*decoded.expose(), &*key.expose());
    }
}
