// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keep the PIN check and key agreement in one `PC/SC` transaction so no
//! other program can use the unlocked card between commands. If we checked
//! the PIN, reset the card when the transaction ends.
//!
//! The Personal Identity Verification (PIV) application computes Z for
//! [`crate::ecdh`] with `GENERAL AUTHENTICATE` from National Institute of
//! Standards and Technology (NIST) Special Publication (SP) 800-73-4.
//! `GET SERIAL` and `GET METADATA` are Yubico extensions.

use std::ffi::{CStr, CString};

use keymason::{SecretBytes, SecretString};
use pcsc::{Card, Context, Disposition, Protocols, Scope, ShareMode};

use crate::ecdh::{POINT_BYTES, SHARED_SECRET_BYTES, validate_point};
use crate::{Error, TouchPrompt};

/// The PIV application identifier, without its version suffix.
const PIV_AID: [u8; 5] = [0xa0, 0x00, 0x00, 0x03, 0x08];
/// The PIV algorithm identifier of P-384.
const P384: u8 = 0x14;
/// The longest PIV PIN. Shorter PINs are padded with `FF`.
const PIN_BYTES: usize = 8;
/// A short response: 256 data bytes and the status word.
const RESPONSE_BYTES: usize = 258;
/// The most bytes that GET RESPONSE may add to one response.
const MAX_RESPONSE_BYTES: usize = 4096;
/// Maximum number of consecutive empty GET RESPONSE replies.
const MAX_EMPTY_CONTINUATIONS: usize = 8;
const SW_OK: u16 = 0x9000;
/// Security status not satisfied: no PIN, or no touch in time.
const SW_SECURITY: u16 = 0x6982;
const SW_BLOCKED: u16 = 0x6983;
const SW_NOT_FOUND: u16 = 0x6a88;
const SW_NOT_SUPPORTED: u16 = 0x6d00;
const TOUCH_ALWAYS: u8 = 2;
const TOUCH_CACHED: u8 = 3;

/// A YubiKey present now: its reader and serial number.
#[derive(Clone)]
pub(crate) struct Present {
    reader: CString,
    pub(crate) serial: String,
}

/// True for a PIV key slot that can hold a key: 9a, 9c, 9d, 9e and the
/// retired slots 82 to 95.
pub(crate) fn is_key_slot(slot: u8) -> bool {
    matches!(slot, 0x9a | 0x9c | 0x9d | 0x9e | 0x82..=0x95)
}

/// Every YubiKey present with its PIV application, by serial number.
pub(crate) fn present() -> Result<Vec<Present>, Error> {
    let context = match Context::establish(Scope::User) {
        Ok(context) => context,
        Err(pcsc::Error::NoService | pcsc::Error::ServiceStopped) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let readers = match context.list_readers_owned() {
        Ok(readers) => readers,
        Err(pcsc::Error::NoReadersAvailable) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut found = Vec::new();
    for reader in readers {
        // A reader without a card, or a card without PIV, is not a YubiKey.
        if let Ok(serial) = with_card(&context, &reader, Disposition::LeaveCard, read_serial) {
            found.push(Present { reader, serial });
        }
    }
    Ok(found)
}

/// The YubiKey with `serial`, or the only one present when `None`.
pub(crate) fn find(serial: Option<&str>) -> Result<Present, Error> {
    crate::slots::unique_device(&present()?, serial, |card| &card.serial).cloned()
}

/// The P-384 public key in PIV `slot` of `card`.
pub(crate) fn public_key(card: &Present, slot: u8) -> Result<[u8; POINT_BYTES], Error> {
    let context = Context::establish(Scope::User)?;
    with_card(
        &context,
        &card.reader,
        Disposition::LeaveCard,
        |connected| {
            check_serial(connected, &card.serial)?;
            Ok(read_metadata(connected, slot)?.public_key)
        },
    )
}

/// Keep PIN verification and key agreement in one transaction. Prompt with
/// `on_touch` if required and return the shared secret in locked memory.
pub(crate) fn shared_secret(
    card: &Present,
    slot: u8,
    q_e: &[u8; POINT_BYTES],
    pin: &SecretString,
    on_touch: Option<TouchPrompt<'_>>,
    expected_public: &[u8],
) -> Result<SecretBytes, Error> {
    validate_point(q_e)?;
    if !(6..=PIN_BYTES).contains(&pin.expose().len()) {
        return Err(Error::rejected("A YubiKey PIV PIN is 6 to 8 characters."));
    }
    let context = Context::establish(Scope::User)?;
    with_card(
        &context,
        &card.reader,
        Disposition::ResetCard,
        |connected| {
            check_serial(connected, &card.serial)?;
            let metadata = read_metadata(connected, slot)?;
            if metadata.public_key != expected_public {
                return Err(Error::WrongCredential);
            }
            // A key with PIN policy "always" needs the PIN right before each use,
            // so nothing is sent between the two.
            verify(connected, pin)?;
            if metadata.needs_touch
                && let Some(TouchPrompt(prompt)) = on_touch
            {
                prompt();
            }
            agree(connected, slot, q_e, metadata.needs_touch)
        },
    )
}

/// The parts of a slot's metadata the slot uses.
struct Metadata {
    public_key: [u8; POINT_BYTES],
    needs_touch: bool,
}

/// Connects to `reader`, selects PIV inside one transaction, runs `use_card`
/// and ends the transaction with `disposition`.
fn with_card<T>(
    context: &Context,
    reader: &CStr,
    disposition: Disposition,
    use_card: impl FnOnce(&Card) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut card = context.connect(reader, ShareMode::Shared, Protocols::T1)?;
    let transaction = card.transaction()?;
    let result = select(&transaction).and_then(|()| use_card(&transaction));
    if let Err((_, error)) = transaction.end(disposition) {
        tracing::warn!(
            name: "keystore.yubikey_transaction_end_failed",
            target: "keymason_keystore",
            {
                exception.message = %error,
            },
            "the YubiKey transaction did not end cleanly"
        );
    }
    result
}

/// The data and status word of a response.
fn split(response: &[u8]) -> Result<(&[u8], u16), Error> {
    let at = response
        .len()
        .checked_sub(2)
        .ok_or_else(|| Error::rejected("The YubiKey's answer is too short."))?;
    let (data, status) = response.split_at(at);
    Ok((data, u16::from_be_bytes([status[0], status[1]])))
}

/// Checks the response-size and progress bounds, and returns whether another
/// GET RESPONSE command is required.
fn continues(
    data_bytes: usize,
    answer_bytes: usize,
    status: u16,
    empty_continuations: &mut usize,
) -> Result<bool, Error> {
    if answer_bytes > MAX_RESPONSE_BYTES {
        return Err(Error::rejected("The YubiKey's answer is too long."));
    }
    if status >> 8 != 0x61 {
        return Ok(false);
    }
    if data_bytes == 0 {
        *empty_continuations = empty_continuations
            .checked_add(1)
            .ok_or_else(|| Error::rejected("The YubiKey's answer made no progress."))?;
        if *empty_continuations > MAX_EMPTY_CONTINUATIONS {
            return Err(Error::rejected("The YubiKey's answer made no progress."));
        }
    } else {
        *empty_continuations = 0;
    }
    Ok(true)
}

/// Sends a command whose response is not secret, and collects the rest of
/// any response that GET RESPONSE continues.
fn command(card: &Card, apdu: &[u8]) -> Result<(Vec<u8>, u16), Error> {
    let mut buffer = [0_u8; RESPONSE_BYTES];
    let mut answer = Vec::new();
    let mut empty_continuations = 0;
    let mut response = card.transmit(apdu, &mut buffer)?;
    loop {
        let (data, status) = split(response)?;
        answer.extend_from_slice(data);
        if !continues(data.len(), answer.len(), status, &mut empty_continuations)? {
            return Ok((answer, status));
        }
        let more = [0x00, 0xc0, 0x00, 0x00, status.to_be_bytes()[1]];
        response = card.transmit(&more, &mut buffer)?;
    }
}

fn select(card: &Card) -> Result<(), Error> {
    let mut apdu = vec![0x00, 0xa4, 0x04, 0x00, 0x05];
    apdu.extend_from_slice(&PIV_AID);
    match command(card, &apdu)? {
        (_, SW_OK) => Ok(()),
        (_, status) => Err(Error::rejected(format!(
            "The card has no PIV application (status {status:04x})."
        ))),
    }
}

fn read_serial(card: &Card) -> Result<String, Error> {
    match command(card, &[0x00, 0xf8, 0x00, 0x00])? {
        (data, SW_OK) => {
            let bytes: [u8; 4] = data
                .as_slice()
                .try_into()
                .map_err(|_| Error::rejected("The YubiKey's serial number is not readable."))?;
            Ok(u32::from_be_bytes(bytes).to_string())
        }
        (_, SW_NOT_SUPPORTED) => Err(Error::rejected(
            "This YubiKey doesn't report its serial number. A YubiKey slot needs firmware 5 or later.",
        )),
        (_, status) => Err(Error::rejected(format!(
            "The YubiKey refused to give its serial number (status {status:04x})."
        ))),
    }
}

/// Fails when the card in the reader is not the YubiKey with `serial`.
fn check_serial(card: &Card, serial: &str) -> Result<(), Error> {
    if read_serial(card)? == serial {
        Ok(())
    } else {
        Err(Error::TokenNotFound {
            serial: serial.to_owned(),
        })
    }
}

fn read_metadata(card: &Card, slot: u8) -> Result<Metadata, Error> {
    if !is_key_slot(slot) {
        return Err(Error::rejected(format!(
            "{slot:02x} is not a PIV key slot. Use 9a, 9c, 9d, 9e or 82 to 95."
        )));
    }
    let data = match command(card, &[0x00, 0xf7, 0x00, slot])? {
        (data, SW_OK) => data,
        (_, SW_NOT_FOUND) => {
            return Err(Error::rejected(format!(
                "The YubiKey has no key in PIV slot {slot:02x}. Make an ECCP384 key there first."
            )));
        }
        (_, SW_NOT_SUPPORTED) => {
            return Err(Error::rejected(
                "This YubiKey doesn't report its keys. A YubiKey slot needs firmware 5.3 or later.",
            ));
        }
        (_, status) => {
            return Err(Error::rejected(format!(
                "The YubiKey refused to describe slot {slot:02x} (status {status:04x})."
            )));
        }
    };
    if find_tag(&data, 0x01)? != [P384] {
        return Err(Error::rejected(format!(
            "The key in PIV slot {slot:02x} is not a P-384 key. Make an ECCP384 key for the keystore."
        )));
    }
    let policy = find_tag(&data, 0x02)?;
    let [_, touch] = policy else {
        return Err(unreadable());
    };
    let point = find_tag(find_tag(&data, 0x04)?, 0x86)?;
    let public_key: [u8; POINT_BYTES] = point.try_into().map_err(|_| unreadable())?;
    validate_point(&public_key)?;
    Ok(Metadata {
        public_key,
        needs_touch: matches!(*touch, TOUCH_ALWAYS | TOUCH_CACHED),
    })
}

fn unreadable() -> Error {
    Error::rejected("The YubiKey's answer is not readable.")
}

/// Reads the first matching tag from a sequence of tag-length-value (TLV)
/// entries encoded with Basic Encoding Rules (BER). Only one-byte tags are supported.
fn find_tag(mut data: &[u8], tag: u8) -> Result<&[u8], Error> {
    while let [found, rest @ ..] = data {
        let (length, rest) = match rest {
            [length @ 0..=0x7f, rest @ ..] => (usize::from(*length), rest),
            [0x81, length, rest @ ..] => (usize::from(*length), rest),
            [0x82, high, low, rest @ ..] => (usize::from(u16::from_be_bytes([*high, *low])), rest),
            _ => return Err(unreadable()),
        };
        if rest.len() < length {
            return Err(unreadable());
        }
        let (value, rest) = rest.split_at(length);
        if *found == tag {
            return Ok(value);
        }
        data = rest;
    }
    Err(unreadable())
}

/// VERIFY: the PIN padded with `FF` to 8 bytes, built in locked memory.
fn verify(card: &Card, pin: &SecretString) -> Result<(), Error> {
    let pin = pin.expose();
    let mut apdu = SecretBytes::zeroed(5 + PIN_BYTES)?;
    {
        let mut bytes = apdu.expose_mut();
        bytes[..5].copy_from_slice(&[0x00, 0x20, 0x00, 0x80, 0x08]);
        bytes[5..].fill(0xff);
        bytes[5..5 + pin.len()].copy_from_slice(pin.as_bytes());
    }
    let mut buffer = [0_u8; RESPONSE_BYTES];
    let (_, status) = split(card.transmit(&apdu.expose(), &mut buffer)?)?;
    match status {
        SW_OK => Ok(()),
        0x63c1..=0x63cf => Err(Error::PinIncorrect {
            retries_left: Some(u32::from(status & 0x0f)),
        }),
        0x63c0 | SW_BLOCKED => Err(Error::PinLocked),
        status => Err(Error::rejected(format!(
            "The YubiKey refused the PIN check (status {status:04x})."
        ))),
    }
}

/// GENERAL AUTHENTICATE with the key in `slot` and the point `q_e`: Z, the
/// 48-byte x-coordinate, read straight into locked memory.
fn agree(
    card: &Card,
    slot: u8,
    q_e: &[u8; POINT_BYTES],
    needs_touch: bool,
) -> Result<SecretBytes, Error> {
    // `7C 65 { 82 00, 85 61 Q_e }`: the response template and the peer point.
    let mut apdu = vec![
        0x00, 0x87, P384, slot, 0x67, 0x7c, 0x65, 0x82, 0x00, 0x85, 0x61,
    ];
    apdu.extend_from_slice(q_e);
    let mut buffer = SecretBytes::zeroed(RESPONSE_BYTES)?;
    let mut exposed = buffer.expose_mut();
    let (data, status) = split(card.transmit(&apdu, &mut exposed)?)?;
    match status {
        SW_OK => {}
        // The PIN was checked just before, so a security error here means a
        // missing touch.
        SW_SECURITY if needs_touch => return Err(Error::TouchTimeout),
        status => {
            return Err(Error::rejected(format!(
                "The YubiKey refused the key agreement (status {status:04x})."
            )));
        }
    }
    // 7C 32 { 82 30 Z }.
    let [0x7c, 0x32, 0x82, 0x30, z @ ..] = data else {
        return Err(Error::rejected(
            "The YubiKey returned a shared secret of the wrong size.",
        ));
    };
    if z.len() != SHARED_SECRET_BYTES {
        return Err(Error::rejected(
            "The YubiKey returned a shared secret of the wrong size.",
        ));
    }
    let mut value = SecretBytes::zeroed(SHARED_SECRET_BYTES)?;
    value.expose_mut().copy_from_slice(z);
    #[cfg(test)]
    {
        crate::ecdh::hooks::DERIVE_CALLS.with(|calls| calls.set(calls.get() + 1));
        crate::ecdh::hooks::TOKEN.with(|token| *token.borrow_mut() = z.to_vec());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::{MAX_EMPTY_CONTINUATIONS, continues, find_tag, is_key_slot, split};

    #[test]
    fn empty_continuations_are_bounded_and_data_resets_the_progress_count() {
        let mut empty = 0;
        for _ in 0..MAX_EMPTY_CONTINUATIONS {
            assert!(continues(0, 0, 0x6100, &mut empty).unwrap());
        }
        assert!(continues(0, 0, 0x6100, &mut empty).is_err());

        empty = MAX_EMPTY_CONTINUATIONS;
        assert!(continues(1, 1, 0x6101, &mut empty).unwrap());
        assert_eq!(empty, 0);
        assert!(!continues(0, 1, 0x9000, &mut empty).unwrap());
        assert!(continues(1, super::MAX_RESPONSE_BYTES + 1, 0x9000, &mut empty).is_err());
    }

    #[test]
    fn tlvs_with_long_lengths_are_read_and_truncated_ones_rejected() {
        let mut data = vec![0x01, 0x01, 0x14, 0x04, 0x81, 0x03, 0x86, 0x01, 0x04];
        data.extend_from_slice(&[0x06, 0x82, 0x00, 0x02, 0x03, 0x03]);
        assert_eq!(find_tag(&data, 0x01).expect("algorithm"), [0x14]);
        assert_eq!(
            find_tag(find_tag(&data, 0x04).expect("key"), 0x86).expect("point"),
            [0x04]
        );
        assert_eq!(find_tag(&data, 0x06).expect("retries"), [0x03, 0x03]);
        assert!(find_tag(&data, 0x02).is_err());
        assert!(find_tag(&[0x01, 0x05, 0x14], 0x01).is_err());
        assert!(find_tag(&[0x01, 0x83, 0x00, 0x00, 0x01], 0x01).is_err());
    }

    #[test]
    fn status_words_split_from_data_and_short_answers_are_rejected() {
        assert_eq!(
            split(&[0xaa, 0x90, 0x00]).expect("split"),
            (&[0xaa][..], 0x9000)
        );
        assert!(split(&[0x90]).is_err());
    }

    #[test]
    fn only_piv_key_slots_are_accepted() {
        for slot in [0x9a, 0x9c, 0x9d, 0x9e, 0x82, 0x95] {
            assert!(is_key_slot(slot));
        }
        for slot in [0x00, 0x81, 0x96, 0x9b, 0xf9] {
            assert!(!is_key_slot(slot));
        }
    }

    #[cfg(feature = "yubikey-test")]
    mod device {
        //! Slots on a physical YubiKey. Most tests reach it directly, through
        //! the system's smart-card service. The `ykcs11_` tests go through
        //! Yubico's driver. They only read the YubiKey and derive. They never
        //! make a key, and never change a PIN, PIN unblocking key (PUK) or
        //! management key. Before the run, make these PIV keys:
        //!
        //! - 9d: `ECCP384`, PIN policy `once`, touch policy `never`.
        //! - 9a: `ECCP256`.
        //! - 9e: `ECCP384`, PIN policy `once`, touch policy `always`.
        //! - 82: `ECCP384`, PIN policy `always`, touch policy `never`.
        //! - 83: no key.
        //!
        //! The ignored tests need a person at the YubiKey, or Yubico's driver.
        //! The PIN lock test leaves the PIN locked until the PUK unblocks it.

        use std::io::Write;
        use std::path::{Path, PathBuf};
        use std::sync::{Mutex, MutexGuard, PoisonError};

        use keymason::SecretString;

        use crate::ecdh::hooks;
        use crate::test_utils::{REASON, new_store, secret, test_folder};
        use crate::{Credential, Error, Keystore, NewSlot, OpenOptions, TouchPrompt};

        /// Concurrent tests could consume PIN retries on the same device.
        /// Serialize access and reuse the PIN entered at the terminal.
        static YUBIKEY: Mutex<Option<SecretString>> = Mutex::new(None);

        struct YubiKey {
            one: MutexGuard<'static, Option<SecretString>>,
            serial: String,
        }

        impl YubiKey {
            fn pin(&self) -> &SecretString {
                self.one.as_ref().expect("the PIN is asked before use")
            }

            /// A PIN of the longest PIV length that differs from the YubiKey's
            /// PIN, so every wrong try reaches the retry counter.
            fn wrong_pin(&self) -> SecretString {
                secret(if &*self.pin().expose() == "00000000" {
                    "11111111"
                } else {
                    "00000000"
                })
            }

            /// Adds a YubiKey slot on `piv_slot` to a new keystore in `folder`.
            fn enroll(&self, folder: &Path, piv_slot: u8) -> Result<PathBuf, Error> {
                let (path, mut store, _) = new_store(folder);
                store.add_slot(
                    &NewSlot::YubiKey {
                        alias: "yubikey",
                        serial: Some(&self.serial),
                        piv_slot,
                        pin: Some(self.pin()),
                        on_touch: Some(TouchPrompt(&touch_now)),
                    },
                    &REASON,
                )?;
                Ok(path)
            }

            fn open(&self, path: &Path, pin: &SecretString) -> Result<Keystore<'static>, Error> {
                let credential = Credential::YubiKey {
                    pin,
                    on_touch: Some(TouchPrompt(&touch_now)),
                };
                Keystore::open(path, &credential, &OpenOptions::default())
            }
        }

        /// Bypass output capture so the touch prompt appears while the test is
        /// waiting.
        fn touch_now() {
            writeln!(std::io::stderr(), "Touch the YubiKey now.").expect("write to the terminal");
        }

        fn setting(name: &str, what: &str) -> String {
            std::env::var(name).unwrap_or_else(|_| panic!("Set {name} to {what}."))
        }

        /// The one YubiKey present, with its PIN, which the person at the
        /// terminal types once per run.
        fn yubikey() -> YubiKey {
            let mut one = YUBIKEY.lock().unwrap_or_else(PoisonError::into_inner);
            if one.is_none() {
                let typed = rpassword::prompt_password("YubiKey PIV PIN: ").expect("read the PIN");
                *one = Some(SecretString::new(typed).expect("PIN in locked memory"));
            }
            let present = crate::yubikey::present().expect("list YubiKeys");
            let [card] = present.as_slice() else {
                panic!("Insert exactly one YubiKey; found {}.", present.len());
            };
            YubiKey {
                one,
                serial: card.serial.clone(),
            }
        }

        #[test]
        fn a_yubikey_slot_enrolls_and_opens() {
            let key = yubikey();
            let folder = test_folder();
            let path = key.enroll(folder.path(), 0x9d).expect("YubiKey slot");
            // The YubiKey computed the same Z as the enrolling side.
            let agreed = hooks::AGREED.with(|agreed| agreed.borrow().clone());
            assert_eq!(agreed.len(), 48);
            assert_eq!(hooks::TOKEN.with(|token| token.borrow().clone()), agreed);
            key.open(&path, key.pin()).expect("open with the YubiKey");
        }

        #[test]
        fn a_wrong_pin_reports_the_tries_left_and_the_right_pin_still_opens() {
            let key = yubikey();
            let folder = test_folder();
            let path = key.enroll(folder.path(), 0x9d).expect("YubiKey slot");
            assert!(matches!(
                key.open(&path, &key.wrong_pin()),
                Err(Error::PinIncorrect {
                    retries_left: Some(2)
                })
            ));
            // The right PIN opens and resets the YubiKey's retry counter.
            key.open(&path, key.pin()).expect("open after a wrong PIN");
        }

        #[test]
        fn a_p256_key_an_empty_slot_and_a_slot_that_holds_no_key_are_rejected() {
            let key = yubikey();
            for piv_slot in [0x9a, 0x83, 0xf9] {
                let folder = test_folder();
                assert!(
                    matches!(
                        key.enroll(folder.path(), piv_slot),
                        Err(Error::Rejected { .. })
                    ),
                    "slot {piv_slot:02x}"
                );
            }
        }

        #[test]
        fn a_yubikey_that_is_not_present_is_not_found() {
            let key = yubikey();
            let folder = test_folder();
            let (_, mut store, _) = new_store(folder.path());
            assert!(matches!(
                store.add_slot(
                    &NewSlot::YubiKey {
                        alias: "absent",
                        serial: Some("1"),
                        piv_slot: 0x9d,
                        pin: Some(key.pin()),
                        on_touch: None,
                    },
                    &REASON,
                ),
                Err(Error::TokenNotFound { .. })
            ));
        }

        #[test]
        fn a_key_that_needs_the_pin_before_every_use_opens() {
            let key = yubikey();
            let folder = test_folder();
            let path = key.enroll(folder.path(), 0x82).expect("YubiKey slot");
            key.open(&path, key.pin())
                .expect("open with a PIN-always key");
        }

        #[test]
        #[ignore = "touch the YubiKey each time it blinks: twice"]
        fn a_key_that_needs_a_touch_opens_when_touched() {
            let key = yubikey();
            let folder = test_folder();
            let path = key.enroll(folder.path(), 0x9e).expect("YubiKey slot");
            key.open(&path, key.pin()).expect("open with a touch");
        }

        #[test]
        #[ignore = "do not touch the YubiKey while it blinks"]
        fn a_key_that_needs_a_touch_reports_a_missed_touch() {
            let key = yubikey();
            let folder = test_folder();
            assert!(matches!(
                key.enroll(folder.path(), 0x9e),
                Err(Error::TouchTimeout)
            ));
        }

        #[test]
        #[ignore = "locks the PIN; unblock it with the PUK afterwards"]
        fn three_wrong_pins_lock_the_pin_and_each_try_left_is_reported() {
            let key = yubikey();
            let folder = test_folder();
            let path = key.enroll(folder.path(), 0x9d).expect("YubiKey slot");
            let wrong = key.wrong_pin();
            for left in [2, 1] {
                assert!(matches!(
                    key.open(&path, &wrong),
                    Err(Error::PinIncorrect { retries_left: Some(found) }) if found == left
                ));
            }
            assert!(matches!(key.open(&path, &wrong), Err(Error::PinLocked)));
            assert!(matches!(key.open(&path, key.pin()), Err(Error::PinLocked)));
        }

        #[test]
        #[ignore = "goes through Yubico's driver: set KEYMASON_TEST_YKCS11_MODULE"]
        fn ykcs11_a_pkcs11_slot_through_yubicos_driver_enrolls_and_opens() {
            let key = yubikey();
            let module = PathBuf::from(setting(
                "KEYMASON_TEST_YKCS11_MODULE",
                "the absolute path of Yubico's YKCS11 module (libykcs11)",
            ));
            let folder = test_folder();
            let (path, mut store, _) = new_store(folder.path());
            // Yubico's driver, `ykcs11`, gives PIV slot 9d the `CKA_ID` 3.
            store
                .add_slot(
                    &NewSlot::Pkcs11 {
                        alias: "ykcs11",
                        module: &module,
                        token_serial: &key.serial,
                        key_id: &[3],
                        pin: Some(key.pin()),
                    },
                    &REASON,
                )
                .expect("PKCS #11 slot");
            Keystore::open(
                &path,
                &Credential::Pkcs11 {
                    module: &module,
                    pin: key.pin(),
                },
                &OpenOptions::default(),
            )
            .expect("open through Yubico's driver");
        }
    }
}
