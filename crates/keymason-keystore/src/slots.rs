// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use keymason::{SecretBytes, SecretString};

use crate::crypto::{self, KEY_BYTES};
use crate::format::{ClearSlot, Header, Hex, SlotRecord, is_printable};
use crate::secrets::{self, RECOVERY_KEY_BYTES};
use crate::{Credential, Error, NewSlot, SlotKind, SlotSelector};

pub(crate) const MAX_SLOTS: usize = 32;
/// Format 1 fixes these parameters for every password slot.
const PASSWORD_PRF: &str = "hmac-sha512";
/// Allow room for the slot context and 32-byte master key after AES key
/// wrap with padding (AES-KWP).
const MAX_WRAPPED_MASTER_BYTES: usize = 1024;
pub(crate) const MAX_ALIAS: usize = 64;
const MAX_SERIAL: usize = 64;

/// A new slot's stored parts and what it returns once.
pub(crate) struct Enrolled {
    pub(crate) clear: ClearSlot,
    pub(crate) record: SlotRecord,
    pub(crate) recovery_key: Option<SecretString>,
    /// A successful unwrap proves that the supplied credential works with the
    /// new master key.
    pub(crate) proof: Option<SecretBytes>,
}

/// Checks every clear field of every slot: exact parameter sets, lengths,
/// unique indexes and the slot cap. Points are checked at use.
pub(crate) fn validate(header: &Header) -> Result<(), Error> {
    if header.slots.is_empty() || header.slots.len() > MAX_SLOTS {
        return Err(Error::Corrupted);
    }
    let mut indexes: Vec<u32> = header.slots.iter().map(|slot| slot.index).collect();
    indexes.sort_unstable();
    indexes.dedup();
    if indexes.len() != header.slots.len() {
        return Err(Error::Corrupted);
    }
    for slot in &header.slots {
        validate_slot(slot)?;
    }
    Ok(())
}

fn validate_slot(slot: &ClearSlot) -> Result<SlotKind, Error> {
    let kind = SlotKind::parse(&slot.kind)?;
    let length =
        |value: &Option<Hex>, bytes: usize| value.as_ref().is_some_and(|v| v.0.len() == bytes);
    let none = |values: &[bool]| values.iter().all(|absent| *absent);
    let ok = (1..=MAX_WRAPPED_MASTER_BYTES).contains(&slot.wrapped_master.0.len())
        && match kind {
            SlotKind::Password => {
                slot.iterations == Some(keymason::PASSPHRASE_ITERATIONS)
                    && slot.prf.as_deref() == Some(PASSWORD_PRF)
                    && length(&slot.salt, keymason::PASSPHRASE_SALT_BYTES)
                    && none(&[
                        slot.context_index.is_none(),
                        slot.ephemeral_public.is_none(),
                        slot.key_id.is_none(),
                        slot.token_public.is_none(),
                        slot.token_serial.is_none(),
                        slot.uri.is_none(),
                        slot.wrapped_entry_key.is_none(),
                    ])
            }
            SlotKind::RecoveryKey => none(&[
                slot.context_index.is_none(),
                slot.ephemeral_public.is_none(),
                slot.iterations.is_none(),
                slot.key_id.is_none(),
                slot.prf.is_none(),
                slot.salt.is_none(),
                slot.token_public.is_none(),
                slot.token_serial.is_none(),
                slot.uri.is_none(),
                slot.wrapped_entry_key.is_none(),
            ]),
            SlotKind::Cloud => {
                slot.context_index.is_some()
                    && slot
                        .uri
                        .as_deref()
                        .is_some_and(|uri| is_printable(uri, 1024))
                    && slot
                        .wrapped_entry_key
                        .as_ref()
                        .is_some_and(|wrapped| (1..=4096).contains(&wrapped.0.len()))
                    && none(&[
                        slot.ephemeral_public.is_none(),
                        slot.iterations.is_none(),
                        slot.key_id.is_none(),
                        slot.prf.is_none(),
                        slot.salt.is_none(),
                        slot.token_public.is_none(),
                        slot.token_serial.is_none(),
                    ])
            }
            SlotKind::Pkcs11 | SlotKind::YubiKey => {
                length(&slot.ephemeral_public, 97)
                    && length(&slot.token_public, 97)
                    && length(&slot.salt, 48)
                    && slot.key_id.as_ref().is_some_and(|id| {
                        if kind == SlotKind::YubiKey {
                            id.0.len() == 1
                        } else {
                            (1..=255).contains(&id.0.len())
                        }
                    })
                    && slot
                        .token_serial
                        .as_deref()
                        .is_some_and(|serial| is_printable(serial, MAX_SERIAL))
                    && none(&[
                        slot.context_index.is_none(),
                        slot.iterations.is_none(),
                        slot.prf.is_none(),
                        slot.uri.is_none(),
                        slot.wrapped_entry_key.is_none(),
                    ])
            }
        };
    if ok { Ok(kind) } else { Err(Error::Corrupted) }
}

pub(crate) fn new_alias<'s>(slot: &NewSlot<'s>) -> &'s str {
    match slot {
        NewSlot::Password { alias, .. } | NewSlot::RecoveryKey { alias } => alias,
        #[cfg(feature = "cloud")]
        NewSlot::Cloud { alias, .. } => alias,
        #[cfg(feature = "pkcs11")]
        NewSlot::Pkcs11 { alias, .. } => alias,
        #[cfg(feature = "yubikey")]
        NewSlot::YubiKey { alias, .. } => alias,
    }
}

fn recovery_kek(key: &SecretBytes, store_id: &[u8], index: u32) -> Result<SecretBytes, Error> {
    let mut context = store_id.to_vec();
    context.extend_from_slice(&index.to_be_bytes());
    crypto::kbkdf(
        &key.expose(),
        "keymason-keystore recovery-slot",
        &context,
        KEY_BYTES,
    )
}

fn password_kek(password: &SecretString, salt: &[u8]) -> Result<SecretBytes, Error> {
    let prepared = secrets::prepare_password(password)?;
    Ok(keymason::derive_key_encryption_key(
        &prepared.expose(),
        salt,
        keymason::PASSPHRASE_ITERATIONS,
    )?)
}

fn record(index: u32, alias: &str) -> SlotRecord {
    SlotRecord {
        alias: alias.to_owned(),
        created: crate::store::now(),
        index,
        verified_at: None,
    }
}

/// A clear slot with only the fields every kind has.
fn clear(index: u32, kind: SlotKind, wrapped_master: Vec<u8>) -> ClearSlot {
    ClearSlot {
        index,
        kind: kind.as_str().to_owned(),
        wrapped_master: Hex(wrapped_master),
        ..ClearSlot::default()
    }
}

/// Enrolls a new password slot. `check_new` applies the rules for a new
/// password. A kept slot skips them.
pub(crate) fn enroll_password(
    store_id: &[u8],
    index: u32,
    alias: &str,
    password: &SecretString,
    master_key: &SecretBytes,
    check_new: bool,
) -> Result<Enrolled, Error> {
    if check_new {
        let prepared = secrets::prepare_password(password)?;
        keymason::validate_new_passphrase(&prepared.expose())?;
    }
    let salt = keymason::random_bytes(keymason::PASSPHRASE_SALT_BYTES)?;
    let kek = password_kek(password, &salt)?;
    let context = crypto::slot_context(store_id, index, SlotKind::Password.as_str());
    let wrapped = keymason::wrap_key(&kek.expose(), &context, &master_key.expose())?;
    let mut clear = clear(index, SlotKind::Password, wrapped);
    clear.iterations = Some(keymason::PASSPHRASE_ITERATIONS);
    clear.prf = Some(PASSWORD_PRF.to_owned());
    clear.salt = Some(Hex(salt));
    Ok(Enrolled {
        clear,
        record: record(index, alias),
        recovery_key: None,
        proof: Some(kek),
    })
}

/// Enrolls a recovery-key slot with `key`, a new one when `None`.
pub(crate) fn enroll_recovery(
    store_id: &[u8],
    index: u32,
    alias: &str,
    key: Option<SecretBytes>,
    master_key: &SecretBytes,
) -> Result<Enrolled, Error> {
    let shown = key.is_none();
    let key = match key {
        Some(key) => key,
        None => keymason::random_key(RECOVERY_KEY_BYTES)?,
    };
    let kek = recovery_kek(&key, store_id, index)?;
    let context = crypto::slot_context(store_id, index, SlotKind::RecoveryKey.as_str());
    let wrapped = keymason::wrap_key(&kek.expose(), &context, &master_key.expose())?;
    Ok(Enrolled {
        clear: clear(index, SlotKind::RecoveryKey, wrapped),
        record: record(index, alias),
        recovery_key: if shown {
            Some(secrets::encode_recovery_key(&key)?)
        } else {
            None
        },
        proof: Some(kek),
    })
}

#[cfg(feature = "cloud")]
pub(crate) fn cloud_context(
    store_id: &[u8],
    index: u32,
) -> Result<keymason_cloud::WrapContext, Error> {
    Ok(keymason_cloud::WrapContext::new(&[
        ("purpose", "keymason-keystore-slot"),
        ("store", &hex::encode(store_id)),
        ("slot", &index.to_string()),
    ])?)
}

#[cfg(feature = "cloud")]
pub(crate) fn enroll_cloud(
    store_id: &[u8],
    index: u32,
    alias: &str,
    key: &keymason_cloud::WrappingKey,
    master_key: &SecretBytes,
) -> Result<Enrolled, Error> {
    // Azure's RSA with optimal asymmetric encryption padding (RSA-OAEP-256)
    // does not accept a context. The master key envelope still binds the slot to its
    // store and index.
    let context = key
        .binds_context()
        .then(|| cloud_context(store_id, index))
        .transpose()?;
    let new = key.wrap_new_key(KEY_BYTES, context.as_ref())?;
    let context = crypto::slot_context(store_id, index, SlotKind::Cloud.as_str());
    let wrapped = keymason::wrap_key(&new.key.expose(), &context, &master_key.expose())?;
    let mut clear = clear(index, SlotKind::Cloud, wrapped);
    clear.context_index = Some(index);
    clear.uri = Some(new.wrapping_key.uri());
    clear.wrapped_entry_key = Some(Hex(new.wrapped));
    Ok(Enrolled {
        clear,
        record: record(index, alias),
        recovery_key: None,
        proof: Some(new.key),
    })
}

/// A token key pair: the token, the key's ID and its public point. The ID
/// is a `CKA_ID` on a Public-Key Cryptography Standards (PKCS) #11 token,
/// and the Personal Identity Verification (PIV) slot on a YubiKey.
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
pub(crate) struct TokenKey<'k> {
    pub(crate) kind: SlotKind,
    pub(crate) serial: &'k str,
    pub(crate) key_id: &'k [u8],
    pub(crate) q_s: [u8; crate::ecdh::POINT_BYTES],
}

/// The token computing Z from `Q_e`, to prove a slot.
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
pub(crate) type TokenProof<'p> =
    &'p dyn Fn(&[u8; crate::ecdh::POINT_BYTES]) -> Result<SecretBytes, Error>;

/// Enrolls a token slot on the token key. With a proof, the token
/// recomputes Z once and must agree.
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
pub(crate) fn enroll_token(
    store_id: &[u8],
    index: u32,
    alias: &str,
    token_key: &TokenKey<'_>,
    proof: Option<TokenProof<'_>>,
    master_key: &SecretBytes,
) -> Result<Enrolled, Error> {
    let (kind, token_serial, key_id, q_s) = (
        token_key.kind,
        token_key.serial,
        token_key.key_id,
        &token_key.q_s,
    );
    if !is_printable(token_serial, MAX_SERIAL) || !(1..=255).contains(&key_id.len()) {
        return Err(Error::rejected(
            "A token serial is 1 to 64 printable ASCII characters and a key ID 1 to 255 bytes.",
        ));
    }
    crate::ecdh::validate_point(q_s)?;
    let (q_e, z) = crate::ecdh::ephemeral(q_s)?;
    let salt = keymason::random_bytes(crate::ecdh::SALT_BYTES)?;
    let kek = crate::ecdh::kek(kind, &z, &salt, store_id, index, &q_e, q_s)?;
    let mut verified_at = None;
    let mut proved = None;
    if let Some(prove) = proof {
        let token_z = prove(&q_e)?;
        if !crypto::same(&token_z.expose(), &z.expose()) {
            return Err(Error::rejected(
                "The token's private key does not match its public key. Make the key pair again on the token, then enroll it.",
            ));
        }
        verified_at = Some(crate::store::now());
        proved = Some(crate::ecdh::kek(
            kind, &token_z, &salt, store_id, index, &q_e, q_s,
        )?);
    }
    let context = crypto::slot_context(store_id, index, kind.as_str());
    let wrapped = keymason::wrap_key(&kek.expose(), &context, &master_key.expose())?;
    let mut clear = clear(index, kind, wrapped);
    clear.ephemeral_public = Some(Hex(q_e.to_vec()));
    clear.key_id = Some(Hex(key_id.to_vec()));
    clear.salt = Some(Hex(salt));
    clear.token_public = Some(Hex(q_s.to_vec()));
    clear.token_serial = Some(token_serial.to_owned());
    let mut record = record(index, alias);
    record.verified_at = verified_at;
    Ok(Enrolled {
        clear,
        record,
        recovery_key: None,
        proof: proved,
    })
}

/// Enrolls `slot` at `index`.
pub(crate) fn enroll(
    slot: &NewSlot<'_>,
    store_id: &[u8],
    index: u32,
    master_key: &SecretBytes,
) -> Result<Enrolled, Error> {
    let alias = new_alias(slot);
    if !is_printable(alias, MAX_ALIAS) {
        return Err(Error::rejected(
            "A slot alias is 1 to 64 printable ASCII characters.",
        ));
    }
    match slot {
        NewSlot::Password { password, .. } => {
            enroll_password(store_id, index, alias, password, master_key, true)
        }
        NewSlot::RecoveryKey { .. } => enroll_recovery(store_id, index, alias, None, master_key),
        #[cfg(feature = "cloud")]
        NewSlot::Cloud { key, .. } => enroll_cloud(store_id, index, alias, key, master_key),
        #[cfg(feature = "pkcs11")]
        NewSlot::Pkcs11 {
            module,
            token_serial,
            key_id,
            pin,
            ..
        } => {
            let module = crate::pkcs11::Module::load(module)?;
            let token = module.token(token_serial)?;
            let q_s = module.public_key(token, key_id)?;
            let token_key = TokenKey {
                kind: SlotKind::Pkcs11,
                serial: token_serial,
                key_id,
                q_s,
            };
            let prove = pin.map(|pin| {
                move |q_e: &[u8; crate::ecdh::POINT_BYTES]| {
                    module.shared_secret(token, key_id, q_e, pin, &q_s, token_serial)
                }
            });
            enroll_token(
                store_id,
                index,
                alias,
                &token_key,
                prove.as_ref().map(|prove| prove as TokenProof<'_>),
                master_key,
            )
        }
        #[cfg(feature = "yubikey")]
        NewSlot::YubiKey {
            serial,
            piv_slot,
            pin,
            on_touch,
            ..
        } => {
            let card = crate::yubikey::find(*serial)?;
            let q_s = crate::yubikey::public_key(&card, *piv_slot)?;
            let key_id = [*piv_slot];
            let token_key = TokenKey {
                kind: SlotKind::YubiKey,
                serial: &card.serial,
                key_id: &key_id,
                q_s,
            };
            let prove = pin.map(|pin| {
                let card = &card;
                move |q_e: &[u8; crate::ecdh::POINT_BYTES]| {
                    crate::yubikey::shared_secret(card, *piv_slot, q_e, pin, *on_touch, &q_s)
                }
            });
            enroll_token(
                store_id,
                index,
                alias,
                &token_key,
                prove.as_ref().map(|prove| prove as TokenProof<'_>),
                master_key,
            )
        }
    }
}

pub(crate) fn credential_kind(credential: &Credential<'_>) -> SlotKind {
    match credential {
        Credential::Password(_) => SlotKind::Password,
        Credential::RecoveryKey(_) => SlotKind::RecoveryKey,
        #[cfg(feature = "cloud")]
        Credential::Cloud(_) => SlotKind::Cloud,
        #[cfg(feature = "pkcs11")]
        Credential::Pkcs11 { .. } => SlotKind::Pkcs11,
        #[cfg(feature = "yubikey")]
        Credential::YubiKey { .. } => SlotKind::YubiKey,
    }
}

/// The stored parts of a token slot.
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
struct TokenFields<'s> {
    q_e: [u8; crate::ecdh::POINT_BYTES],
    q_s: &'s [u8],
    salt: &'s [u8],
    key_id: &'s [u8],
}

/// A token slot's `Q_e`, checked `Q_s`, salt and key ID.
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
fn token_fields(slot: &ClearSlot) -> Result<TokenFields<'_>, Error> {
    let (Some(q_e), Some(q_s), Some(salt), Some(key_id)) = (
        slot.ephemeral_public.as_ref(),
        slot.token_public.as_ref(),
        slot.salt.as_ref(),
        slot.key_id.as_ref(),
    ) else {
        return Err(Error::Corrupted);
    };
    crate::ecdh::validate_point(&q_s.0)?;
    Ok(TokenFields {
        q_e: q_e.0.as_slice().try_into().map_err(|_| Error::Corrupted)?,
        q_s: &q_s.0,
        salt: &salt.0,
        key_id: &key_id.0,
    })
}

/// Choose one device before consulting any slot. Both hardware interfaces
/// can report the same serial for multiple devices.
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
pub(crate) fn unique_device<'a, T>(
    present: &'a [T],
    selected: Option<&str>,
    serial: impl Fn(&T) -> &str,
) -> Result<&'a T, Error> {
    let mut devices = present
        .iter()
        .filter(|device| selected.is_none_or(|s| s == serial(device)));
    let device = devices.next().ok_or_else(|| Error::TokenNotFound {
        serial: selected.unwrap_or_default().to_owned(),
    })?;
    if devices.next().is_some() {
        return Err(Error::rejected(
            "Multiple tokens match. Connect one token or specify its unique serial number.",
        ));
    }
    Ok(device)
}

#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
fn present_token<'c, T>(
    candidates: &[&'c ClearSlot],
    present: &'c [T],
    selected: Option<&str>,
    serial: impl Fn(&T) -> &str,
) -> Result<(&'c ClearSlot, &'c T), Error> {
    let device = unique_device(present, selected, &serial)?;
    let mut usable = candidates
        .iter()
        .copied()
        .filter(|slot| Some(serial(device)) == slot.token_serial.as_deref());
    match (usable.next(), usable.next()) {
        (None, _) => Err(Error::TokenNotFound {
            serial: candidates
                .first()
                .and_then(|slot| slot.token_serial.clone())
                .unwrap_or_default(),
        }),
        (Some(slot), None) => Ok((slot, device)),
        _ => Err(Error::SlotSelectorRequired),
    }
}

/// Unwraps a master key, or `None` when the key-encryption key is wrong.
fn unwrap_master(
    kek: &SecretBytes,
    store_id: &[u8],
    slot: &ClearSlot,
) -> Result<Option<SecretBytes>, Error> {
    let context = crypto::slot_context(store_id, slot.index, &slot.kind);
    match keymason::unwrap_key(&kek.expose(), &context, &slot.wrapped_master.0) {
        Ok(master_key) if master_key.len() == KEY_BYTES => Ok(Some(master_key)),
        Ok(_) => Ok(None),
        Err(error) if matches!(error.kind(), keymason::ErrorKind::Environment(_)) => {
            Err(error.into())
        }
        Err(_) => Ok(None),
    }
}

/// Unlocks one slot of `header` with `credential` and returns its index and
/// the master key.
pub(crate) fn unlock(
    header: &Header,
    credential: &Credential<'_>,
    options: &crate::OpenOptions<'_>,
) -> Result<(u32, SecretBytes), Error> {
    let kind = credential_kind(credential);
    let index = match options.slot {
        None => None,
        Some(SlotSelector::Index(index)) => Some(index),
        Some(SlotSelector::Alias(_)) => {
            return Err(Error::rejected(
                "Aliases are sealed, so an alias selects a slot only on an open keystore. Select the slot by index.",
            ));
        }
    };
    let candidates: Vec<&ClearSlot> = header
        .slots
        .iter()
        .filter(|slot| slot.kind == kind.as_str() && index.is_none_or(|index| slot.index == index))
        .collect();
    if candidates.is_empty() {
        return Err(Error::NoSlotOfKind);
    }
    let store_id = &header.store_id.0;
    match credential {
        Credential::Password(password) => {
            for slot in candidates {
                let salt = slot.salt.as_ref().ok_or(Error::Corrupted)?;
                let kek = password_kek(password, &salt.0)?;
                if let Some(master_key) = unwrap_master(&kek, store_id, slot)? {
                    return Ok((slot.index, master_key));
                }
            }
            Err(Error::WrongCredential)
        }
        Credential::RecoveryKey(text) => {
            let key = secrets::decode_recovery_key(text)?;
            for slot in candidates {
                let kek = recovery_kek(&key, store_id, slot.index)?;
                if let Some(master_key) = unwrap_master(&kek, store_id, slot)? {
                    return Ok((slot.index, master_key));
                }
            }
            Err(Error::WrongCredential)
        }
        #[cfg(feature = "cloud")]
        Credential::Cloud(key) => {
            let mut named = false;
            for slot in candidates {
                let uri = slot.uri.as_deref().ok_or(Error::Corrupted)?;
                let Ok(stored) = keymason_cloud::WrappingKey::parse(uri) else {
                    continue;
                };
                if !key.matches(&stored) {
                    continue;
                }
                named = true;
                let context_index = slot.context_index.ok_or(Error::Corrupted)?;
                let context = stored
                    .binds_context()
                    .then(|| cloud_context(store_id, context_index))
                    .transpose()?;
                let entry_key = stored.unwrap(
                    &slot.wrapped_entry_key.as_ref().ok_or(Error::Corrupted)?.0,
                    context.as_ref(),
                )?;
                if let Some(master_key) = unwrap_master(&entry_key, store_id, slot)? {
                    return Ok((slot.index, master_key));
                }
            }
            Err(if named {
                Error::WrongCredential
            } else {
                Error::NoSlotOfKind
            })
        }
        #[cfg(feature = "pkcs11")]
        Credential::Pkcs11 { module, pin } => {
            let module = crate::pkcs11::Module::load(module)?;
            let present = module.tokens()?;
            let (slot, (token, serial)) = present_token(
                &candidates,
                &present,
                options.token_serial,
                |(_, serial)| serial,
            )?;
            let TokenFields {
                q_e,
                q_s,
                salt,
                key_id,
            } = token_fields(slot)?;
            let z = module.shared_secret(*token, key_id, &q_e, pin, q_s, serial)?;
            let kek =
                crate::ecdh::kek(SlotKind::Pkcs11, &z, salt, store_id, slot.index, &q_e, q_s)?;
            unwrap_master(&kek, store_id, slot)?
                .map(|master_key| (slot.index, master_key))
                .ok_or(Error::WrongCredential)
        }
        #[cfg(feature = "yubikey")]
        Credential::YubiKey { pin, on_touch } => {
            let present = crate::yubikey::present()?;
            let (slot, card) =
                present_token(&candidates, &present, options.token_serial, |card| {
                    &card.serial
                })?;
            let TokenFields {
                q_e,
                q_s,
                salt,
                key_id,
            } = token_fields(slot)?;
            let [piv_slot] = key_id else {
                return Err(Error::Corrupted);
            };
            let z = crate::yubikey::shared_secret(card, *piv_slot, &q_e, pin, *on_touch, q_s)?;
            let kek =
                crate::ecdh::kek(SlotKind::YubiKey, &z, salt, store_id, slot.index, &q_e, q_s)?;
            unwrap_master(&kek, store_id, slot)?
                .map(|master_key| (slot.index, master_key))
                .ok_or(Error::WrongCredential)
        }
    }
}

/// To rewrap a password, recovery or cloud slot, supply its credential. For
/// PKCS #11 and YubiKey slots, reuse the stored public key and verify access
/// if the caller supplied a credential.
pub(crate) fn keep(
    old: &ClearSlot,
    old_record: &SlotRecord,
    credential: Option<&Credential<'_>>,
    store_id: &[u8],
    old_master_key: &SecretBytes,
    new_master_key: &SecretBytes,
) -> Result<Enrolled, Error> {
    let kind = SlotKind::parse(&old.kind)?;
    let alias = old_record.alias.as_str();
    let needs = || {
        Error::rejected(format!(
            "Keeping slot {} under a new master key needs its credential.",
            old.index
        ))
    };
    let check_old = |master_key: Option<SecretBytes>| match master_key {
        Some(master_key) if crypto::same(&master_key.expose(), &old_master_key.expose()) => Ok(()),
        _ => Err(Error::WrongCredential),
    };
    let mut enrolled = match (kind, credential) {
        (SlotKind::Password, Some(Credential::Password(password))) => {
            let salt = old.salt.as_ref().ok_or(Error::Corrupted)?;
            check_old(unwrap_master(
                &password_kek(password, &salt.0)?,
                store_id,
                old,
            )?)?;
            enroll_password(store_id, old.index, alias, password, new_master_key, false)?
        }
        (SlotKind::RecoveryKey, Some(Credential::RecoveryKey(text))) => {
            let key = secrets::decode_recovery_key(text)?;
            check_old(unwrap_master(
                &recovery_kek(&key, store_id, old.index)?,
                store_id,
                old,
            )?)?;
            enroll_recovery(store_id, old.index, alias, Some(key), new_master_key)?
        }
        #[cfg(feature = "cloud")]
        (SlotKind::Cloud, Some(Credential::Cloud(key))) => {
            let stored =
                keymason_cloud::WrappingKey::parse(old.uri.as_deref().unwrap_or_default())?;
            if !key.matches(&stored) {
                return Err(Error::NoSlotOfKind);
            }
            enroll_cloud(store_id, old.index, alias, &stored, new_master_key)?
        }
        #[cfg(feature = "pkcs11")]
        (SlotKind::Pkcs11, credential) => {
            let token_key = kept_token_key(SlotKind::Pkcs11, old)?;
            match credential {
                Some(Credential::Pkcs11 { module, pin }) => {
                    let module = crate::pkcs11::Module::load(module)?;
                    let token = module.token(token_key.serial)?;
                    let prove = |q_e: &[u8; crate::ecdh::POINT_BYTES]| {
                        module.shared_secret(
                            token,
                            token_key.key_id,
                            q_e,
                            pin,
                            &token_key.q_s,
                            token_key.serial,
                        )
                    };
                    enroll_token(
                        store_id,
                        old.index,
                        alias,
                        &token_key,
                        Some(&prove),
                        new_master_key,
                    )?
                }
                None => enroll_token(store_id, old.index, alias, &token_key, None, new_master_key)?,
                Some(_) => return Err(needs()),
            }
        }
        #[cfg(feature = "yubikey")]
        (SlotKind::YubiKey, credential) => {
            let token_key = kept_token_key(SlotKind::YubiKey, old)?;
            let [piv_slot] = token_key.key_id else {
                return Err(Error::Corrupted);
            };
            match credential {
                Some(Credential::YubiKey { pin, on_touch }) => {
                    let card = crate::yubikey::find(Some(token_key.serial))?;
                    let prove = |q_e: &[u8; crate::ecdh::POINT_BYTES]| {
                        crate::yubikey::shared_secret(
                            &card,
                            *piv_slot,
                            q_e,
                            pin,
                            *on_touch,
                            &token_key.q_s,
                        )
                    };
                    enroll_token(
                        store_id,
                        old.index,
                        alias,
                        &token_key,
                        Some(&prove),
                        new_master_key,
                    )?
                }
                None => enroll_token(store_id, old.index, alias, &token_key, None, new_master_key)?,
                Some(_) => return Err(needs()),
            }
        }
        _ => return Err(needs()),
    };
    enrolled.record.created.clone_from(&old_record.created);
    if enrolled.record.verified_at.is_none() {
        enrolled
            .record
            .verified_at
            .clone_from(&old_record.verified_at);
    }
    Ok(enrolled)
}

/// The stored token key of a kept token slot.
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
fn kept_token_key(kind: SlotKind, old: &ClearSlot) -> Result<TokenKey<'_>, Error> {
    let (Some(q_s), Some(key_id), Some(serial)) = (
        old.token_public.as_ref(),
        old.key_id.as_ref(),
        old.token_serial.as_deref(),
    ) else {
        return Err(Error::Corrupted);
    };
    Ok(TokenKey {
        kind,
        serial,
        key_id: &key_id.0,
        q_s: q_s.0.as_slice().try_into().map_err(|_| Error::Corrupted)?,
    })
}

/// Proves that `slot` opens `master_key` with the key-encryption key `kek`.
pub(crate) fn prove(
    kek: &SecretBytes,
    store_id: &[u8],
    slot: &ClearSlot,
    master_key: &SecretBytes,
) -> Result<bool, Error> {
    Ok(unwrap_master(kek, store_id, slot)?
        .is_some_and(|found| crypto::same(&found.expose(), &master_key.expose())))
}

#[cfg(test)]
mod tests {
    use crate::test_utils::{REASON, header, new_store, open, secret, test_folder};
    use crate::{
        Credential, Error, ExistingSlot, Keystore, MasterKeyPlan, NewSlot, OpenOptions,
        SlotSelector, slots,
    };

    const PASSWORD: &str = "correct horse battery staple";

    #[cfg(any(feature = "pkcs11", feature = "yubikey"))]
    #[test]
    fn every_device_selection_requires_a_unique_match() {
        let devices = ["one", "two", "one"];
        let choose = |serial| slots::unique_device(&devices, serial, |s| *s).copied();
        assert!(matches!(choose(None), Err(Error::Rejected { .. })));
        assert!(matches!(choose(Some("one")), Err(Error::Rejected { .. })));
        assert!(matches!(
            choose(Some("missing")),
            Err(Error::TokenNotFound { .. })
        ));
        assert_eq!(choose(Some("two")).unwrap(), "two");
    }

    #[test]
    #[cfg(any(feature = "pkcs11", feature = "yubikey"))]
    fn the_header_cannot_choose_between_connected_tokens() {
        let mut slot = slots::clear(1, crate::SlotKind::YubiKey, Vec::new());
        slot.token_serial = Some("second".into());
        let choose = |tokens: &[&str], selected| {
            slots::present_token(&[&slot], tokens, selected, |s| *s).map(|_| ())
        };
        assert!(choose(&["first", "second"], None).is_err());
        assert!(choose(&["first", "second"], Some("first")).is_err());
        assert!(choose(&["second", "second"], Some("second")).is_err());
        choose(&["first", "second"], Some("second")).unwrap();
        choose(&["second"], None).unwrap();
    }

    #[test]
    fn two_slots_that_unwrap_different_master_keys_are_altered() {
        let folder = test_folder();
        let (path, store, _) = new_store(folder.path());
        let other_master = keymason::random_key(32).expect("key");
        let store_id = header(&path).store_id.0;
        let mut enrolled =
            slots::enroll_recovery(&store_id, 2, "other", None, &other_master).expect("slot");
        let other_text = enrolled.recovery_key.take().expect("text");
        store
            .forge(|header, body| {
                header.slots.push(enrolled.clear.clone());
                body.slot_info.push(enrolled.record.clone());
            })
            .expect("forge");
        assert!(matches!(
            open(&path, &other_text, &OpenOptions::default()),
            Err(Error::Altered)
        ));
    }

    #[test]
    fn a_weaker_password_parameter_set_is_rejected() {
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        let store_id = header(&path).store_id.0;
        let mut weak = slots::enroll_password(
            &store_id,
            2,
            "weak",
            &secret(PASSWORD),
            store.test_master_key(),
            true,
        )
        .expect("slot");
        weak.clear.iterations = Some(100_000);
        store
            .forge(|header, body| {
                header.slots.push(weak.clear.clone());
                body.slot_info.push(weak.record.clone());
            })
            .expect("forge");
        assert!(matches!(
            open(&path, &text, &OpenOptions::default()),
            Err(Error::Corrupted)
        ));
    }

    #[test]
    fn password_slots_reject_wrong_and_short_passwords_and_change() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        let password = secret(PASSWORD);
        let short = Keystore::create(
            &path,
            &NewSlot::Password {
                alias: "short",
                password: &secret("too short"),
            },
            &OpenOptions::default(),
            &REASON,
        );
        assert!(matches!(short, Err(Error::Keymason(_))), "{short:?}");
        let (mut store, _) = Keystore::create(
            &path,
            &NewSlot::Password {
                alias: "main",
                password: &password,
            },
            &OpenOptions::default(),
            &REASON,
        )
        .expect("create");
        let second = secret("a second long passphrase for slot two");
        store
            .add_slot(
                &NewSlot::Password {
                    alias: "second",
                    password: &second,
                },
                &REASON,
            )
            .expect("second slot");
        let wrong = Keystore::open(
            &path,
            &Credential::Password(&secret("wrong")),
            &OpenOptions::default(),
        );
        assert!(matches!(wrong, Err(Error::WrongCredential)));
        Keystore::open(
            &path,
            &Credential::Password(&second),
            &OpenOptions::default(),
        )
        .expect("second password");
        let changed = secret("the replacement passphrase is long");
        let info = store
            .change_password(SlotSelector::Alias("second"), &changed, &REASON)
            .expect("change");
        assert!(!info.revocation_complete);
        let slot_two = OpenOptions {
            slot: Some(SlotSelector::Index(2)),
            ..OpenOptions::default()
        };
        assert!(matches!(
            Keystore::open(&path, &Credential::Password(&second), &slot_two),
            Err(Error::WrongCredential)
        ));
        Keystore::open(&path, &Credential::Password(&changed), &slot_two)
            .expect("changed password");
    }

    #[test]
    fn slots_reject_removing_the_last_or_opening_slot() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        assert!(matches!(
            store.kill_slot(SlotSelector::Index(1), true, &REASON),
            Err(Error::Rejected { .. })
        ));
        let created = store
            .add_slot(&NewSlot::RecoveryKey { alias: "spare" }, &REASON)
            .expect("slot");
        assert!(created.anchor.is_some());
        assert!(matches!(
            store.kill_slot(SlotSelector::Alias("safe"), false, &REASON),
            Err(Error::Rejected { .. })
        ));
        let killed = store
            .kill_slot(SlotSelector::Alias("spare"), false, &REASON)
            .expect("kill");
        assert!(!killed.revocation_complete);
        store.verify().expect("verify");
    }

    #[test]
    fn a_slot_selected_by_alias_before_unlock_is_rejected() {
        let folder = test_folder();
        let (path, _store, text) = new_store(folder.path());
        assert!(matches!(
            open(
                &path,
                &text,
                &OpenOptions {
                    slot: Some(SlotSelector::Alias("safe")),
                    ..OpenOptions::default()
                }
            ),
            Err(Error::Rejected { .. })
        ));
        assert!(matches!(
            Keystore::open(
                &path,
                &Credential::Password(&secret(PASSWORD)),
                &OpenOptions::default()
            ),
            Err(Error::NoSlotOfKind)
        ));
        let info = Keystore::check_slot(
            &path,
            &Credential::RecoveryKey(&text),
            &OpenOptions::default(),
        )
        .expect("check slot");
        assert_eq!(info.alias, "safe");
    }

    #[test]
    fn reencrypt_rejects_dropping_the_opening_slot() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        let result = store.reencrypt(
            &MasterKeyPlan {
                existing: &[ExistingSlot::Drop(1)],
                new: &[NewSlot::RecoveryKey { alias: "new" }],
            },
            &REASON,
        );
        assert!(matches!(result, Err(Error::Rejected { .. })), "{result:?}");
    }

    #[cfg(feature = "cloud")]
    mod vendor_cli;

    #[cfg(feature = "cloud")]
    mod cloud {
        //! Cloud slots against an emulator of the Amazon Web Services (AWS)
        //! Key Management Service (KMS), such as LocalStack.

        use crate::test_utils::{AES, REASON, new_store, temporary_folder, test_folder, usable};
        use crate::{
            Credential, Error, ExistingSlot, Keystore, MasterKeyPlan, NewMaterial, NewSlot,
            OpenOptions,
        };

        /// The emulator port from `KEYMASON_TEST_KMS_EMULATOR_PORT`.
        fn port() -> std::num::NonZeroU16 {
            std::env::var("KEYMASON_TEST_KMS_EMULATOR_PORT")
                .ok()
                .and_then(|value| value.parse().ok())
                .expect(
                    "Set KEYMASON_TEST_KMS_EMULATOR_PORT to a local KMS emulator port (1 to 65535).",
                )
        }

        /// Isolate the test account from the caller's profiles and proxies.
        fn aws(arguments: &[&str]) -> serde_json::Value {
            let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
            let mut command = std::process::Command::new("aws");
            command.env_clear();
            for name in [
                "PATH",
                "SystemRoot",
                "WINDIR",
                "TEMP",
                "TMP",
                "TMPDIR",
                "LANG",
            ] {
                if let Some(value) = std::env::var_os(name) {
                    command.env(name, value);
                }
            }
            // The Windows AWS command-line interface (CLI) resolves the home
            // directory on startup,
            // even with both configuration files disabled.
            let home = temporary_folder();
            let output = command
                .env("USERPROFILE", home.path())
                .env("HOME", home.path())
                .env("NO_PROXY", "*")
                .env("AWS_CONFIG_FILE", null)
                .env("AWS_SHARED_CREDENTIALS_FILE", null)
                .env("AWS_EC2_METADATA_DISABLED", "true")
                .env("AWS_PAGER", "")
                .args(["--endpoint-url", &format!("http://127.0.0.1:{}", port())])
                .args(["--region", "us-east-1", "--output", "json"])
                .args(arguments)
                .env("AWS_ACCESS_KEY_ID", "emulator")
                .env("AWS_SECRET_ACCESS_KEY", "emulator")
                .output()
                .unwrap_or_else(|error| panic!("The AWS CLI `aws` is needed on PATH: {error}"));
            assert!(
                output.status.success(),
                "aws {arguments:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            serde_json::from_slice(&output.stdout).unwrap_or(serde_json::Value::Null)
        }

        /// A new symmetric emulator key and its wrapping key.
        fn new_key() -> (String, keymason_cloud::WrappingKey) {
            keymason_cloud::set_emulator_only(true);
            let created = aws(&["kms", "create-key"]);
            let id = created["KeyMetadata"]["KeyId"]
                .as_str()
                .expect("key ID")
                .to_owned();
            let arn = created["KeyMetadata"]["Arn"].as_str().expect("ARN");
            let key =
                keymason_cloud::WrappingKey::parse(&format!("aws-kms-emulator://{}/{arn}", port()))
                    .expect("URI");
            (id, key)
        }

        #[test]
        fn a_cloud_slot_opens_with_its_key_only() {
            let (_, key) = new_key();
            let (_, other) = new_key();
            let folder = test_folder();
            let (path, mut store, _) = new_store(folder.path());
            let created = store
                .add_slot(
                    &NewSlot::Cloud {
                        alias: "kms",
                        key: &key,
                    },
                    &REASON,
                )
                .expect("cloud slot");
            assert_eq!(created.slots[0].uri.as_deref(), Some(key.uri().as_str()));
            store
                .create_key("k", AES, NewMaterial::Generate, &REASON)
                .expect("key");
            // Rekeying restarts SoftHSM2 and requires exclusive use of the token.
            drop(store);
            let mut opened =
                Keystore::open(&path, &Credential::Cloud(&key), &OpenOptions::default())
                    .expect("open with the cloud key");
            assert!(usable(&opened, "k"));
            assert!(matches!(
                Keystore::open(&path, &Credential::Cloud(&other), &OpenOptions::default()),
                Err(Error::NoSlotOfKind)
            ));
            let credential = Credential::Cloud(&key);
            let existing = [
                ExistingSlot::Drop(1),
                ExistingSlot::Keep {
                    index: 2,
                    credential: Some(&credential),
                },
            ];
            // The handle the cloud slot opened may drop the recovery-key slot.
            opened
                .reencrypt(
                    &MasterKeyPlan {
                        existing: &existing,
                        new: &[],
                    },
                    &REASON,
                )
                .expect("reencrypt proved by the cloud slot");
            drop(opened);
            let reopened =
                Keystore::open(&path, &credential, &OpenOptions::default()).expect("open after");
            assert!(usable(&reopened, "k"));
            assert_eq!(reopened.slots().len(), 1);
        }

        #[test]
        fn the_cloud_context_binds_the_slot_index() {
            let (_, key) = new_key();
            let (_, other) = new_key();
            let folder = test_folder();
            let (path, mut store, _) = new_store(folder.path());
            store
                .add_slot(
                    &NewSlot::Cloud {
                        alias: "kms",
                        key: &key,
                    },
                    &REASON,
                )
                .expect("cloud slot");
            let header = super::header(&path);
            let slot = header
                .slots
                .iter()
                .find(|slot| slot.kind == "cloud")
                .expect("slot");
            let wrapped = &slot.wrapped_entry_key.as_ref().expect("entry").0;
            let store_id = &header.store_id.0;
            let right = crate::slots::cloud_context(store_id, slot.index).expect("context");
            let wrong = crate::slots::cloud_context(store_id, slot.index + 1).expect("context");
            key.unwrap(wrapped, Some(&right)).expect("own index");
            assert!(key.unwrap(wrapped, Some(&wrong)).is_err());
            let mut other_store = store_id.clone();
            other_store[0] ^= 1;
            let foreign = crate::slots::cloud_context(&other_store, slot.index).unwrap();
            assert!(key.unwrap(wrapped, Some(&foreign)).is_err());
            assert!(key.unwrap(wrapped, None).is_err());
            assert!(other.unwrap(wrapped, Some(&right)).is_err());
            let mut changed = wrapped.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(key.unwrap(&changed, Some(&right)).is_err());
            key.unwrap(wrapped, Some(&right)).expect("unchanged entry");
        }

        #[test]
        fn rotation_preserves_existing_slots_and_allows_new_entries() {
            let (id, key) = new_key();
            let folder = test_folder();
            let (path, mut store, _) = new_store(folder.path());
            store
                .add_slot(
                    &NewSlot::Cloud {
                        alias: "kms",
                        key: &key,
                    },
                    &REASON,
                )
                .unwrap();
            store
                .create_key("k", AES, NewMaterial::Generate, &REASON)
                .unwrap();
            drop(store);
            aws(&["kms", "rotate-key-on-demand", "--key-id", &id]);
            let credential = Credential::Cloud(&key);
            let mut reopened = Keystore::open(&path, &credential, &OpenOptions::default()).unwrap();
            assert!(usable(&reopened, "k"));
            reopened
                .reencrypt(
                    &MasterKeyPlan {
                        existing: &[
                            ExistingSlot::Drop(1),
                            ExistingSlot::Keep {
                                index: 2,
                                credential: Some(&credential),
                            },
                        ],
                        new: &[],
                    },
                    &REASON,
                )
                .unwrap();
            drop(reopened);
            let rotated = Keystore::open(&path, &credential, &OpenOptions::default()).unwrap();
            assert!(usable(&rotated, "k"));
        }

        fn check_key_state(change: impl FnOnce(&str), expected: keymason_cloud::ErrorKind) {
            let folder = test_folder();
            let (id, key) = new_key();
            let (path, mut store, recovery) = new_store(folder.path());
            store
                .add_slot(
                    &NewSlot::Cloud {
                        alias: "kms",
                        key: &key,
                    },
                    &REASON,
                )
                .expect("cloud slot");
            store
                .create_key("k", AES, NewMaterial::Generate, &REASON)
                .unwrap();
            drop(store);
            let original = std::fs::read(&path).unwrap();
            let options = OpenOptions::default();
            let credential = Credential::Cloud(&key);
            let blocked = |expected| {
                assert!(matches!(
                    Keystore::open(&path, &credential, &options),
                    Err(Error::Cloud { kind, .. }) if kind == expected
                ));
                assert!(matches!(
                    key.wrap_new_key(32, None),
                    Err(keymason_cloud::Error::ToolFailed { kind, .. }) if kind == expected
                ));
                assert!(std::fs::read(&path).unwrap() == original);
            };
            change(&id);
            blocked(expected);
            let recovered = crate::test_utils::open(&path, &recovery, &options).unwrap();
            assert!(usable(&recovered, "k"));
            drop(recovered);
            if expected == keymason_cloud::ErrorKind::KeyState {
                aws(&["kms", "cancel-key-deletion", "--key-id", &id]);
                blocked(keymason_cloud::ErrorKind::KeyDisabled);
            }
            aws(&["kms", "enable-key", "--key-id", &id]);
            let reopened = Keystore::open(&path, &credential, &options).unwrap();
            assert!(usable(&reopened, "k"));
        }

        #[test]
        fn disabled_key_reports_key_disabled() {
            check_key_state(
                |id| {
                    aws(&["kms", "disable-key", "--key-id", id]);
                },
                keymason_cloud::ErrorKind::KeyDisabled,
            );
        }

        #[test]
        fn pending_deletion_reports_key_state() {
            check_key_state(
                |id| {
                    aws(&[
                        "kms",
                        "schedule-key-deletion",
                        "--key-id",
                        id,
                        "--pending-window-in-days",
                        "7",
                    ]);
                },
                keymason_cloud::ErrorKind::KeyState,
            );
        }
    }
}
