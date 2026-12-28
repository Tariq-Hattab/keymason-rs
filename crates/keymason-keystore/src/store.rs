// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};

use keymason::{SecretBytes, StorageKind};

use crate::crypto::{self, KEY_BYTES, MAC_BYTES};
use crate::files::{self, MAX_FILE_BYTES, MAX_ORDINARY_BYTES, WARN_BYTES};
use crate::format::{
    self, ArchiveRecord, AuditKeyRecord, Body, ClearSlot, Header, Hex, KeyRecord, ObjectRecord,
    RetiredToken, SlotRecord, TokenEntry, TokenRecord, VersionRecord, is_printable,
};
use crate::slots::{self, Enrolled, MAX_SLOTS};
use crate::token::{self, Part, Pins, Token};
use crate::types::fixed;
use crate::{
    Anchor, AuditAttributes, AuditRow, Change, ClearSlotInfo, Created, Credential, Error,
    ExistingSlot, FileInfo, FreshnessStore, ImportedVersion, KeyAlgorithm, KeyInfo, KeyState,
    MasterKeyPlan, NewMaterial, NewSlot, OpenOptions, SalvageProblem, SecondaryStatus, SlotInfo,
    SlotKind, SlotSelector, StoreIdentity, VerifyReport, Warning, Witness,
};
use crate::{attributes, otlp};

const MAX_NAME: usize = 128;
/// Version ID length in bytes. Both ciphertexts and tags start with this ID.
const VERSION_ID_BYTES: usize = 16;
/// Format 1 starts directly with the version ID. Later formats prefix it
/// with this marker.
const CIPHERTEXT_MARKER: [u8; 4] = *b"KMX\x01";
const MAX_REASON: usize = 1024;

/// The current time in Coordinated Universal Time (UTC), to the second, in
/// the format of Request for Comments (RFC) 3339.
pub(crate) fn now() -> String {
    jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// An open keystore keeps the master key in locked memory. Other keys stay on
/// the token for the duration of the session.
pub struct Keystore<'a> {
    path: PathBuf,
    header: Header,
    body: Body,
    master_key: SecretBytes,
    /// The open token. A new master key closes it while it gives a copy a
    /// new token key. A failure to open it again leaves none.
    token: Option<Token>,
    opening_slot: u32,
    options: OpenOptions<'a>,
    /// Recorded state that an accepted restore would replace.
    restore_from: Option<Anchor>,
    size: usize,
}

impl std::fmt::Debug for Keystore<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Keystore")
            .field("path", &self.path)
            .field("generation", &self.header.generation)
            .field("opening_slot", &self.opening_slot)
            .finish_non_exhaustive()
    }
}

/// One parsed copy of the file.
struct Copy {
    header: Header,
    bytes: Vec<u8>,
}

fn parse_copy(bytes: &[u8]) -> Result<Header, Error> {
    let header = format::parse_header(format::split_file(bytes)?)?;
    slots::validate(&header)?;
    Ok(header)
}

/// Read the primary file first. Authenticate the header before comparing
/// write counts to select a copy.
///
/// Report [`Error::UnsupportedVersion`] for an unsupported primary file.
/// Ignore a secondary copy with an unsupported version. Anyone with write
/// access to the directory could change its version before authentication.
fn read_copies(path: &Path) -> Result<Vec<Copy>, Error> {
    let mut copies = Vec::new();
    let mut first_error = None;
    for (position, copy) in [path.to_path_buf(), files::secondary_path(path)]
        .into_iter()
        .enumerate()
    {
        let parsed = files::read_file(&copy)
            .and_then(|bytes| parse_copy(&bytes).map(|header| Copy { header, bytes }));
        match parsed {
            Ok(parsed) => copies.push(parsed),
            Err(error @ Error::UnsupportedVersion { .. }) if position == 0 => return Err(error),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    if copies.is_empty() {
        return Err(first_error.unwrap_or(Error::Corrupted));
    }
    Ok(copies)
}

/// Prefer the primary copy when its commitment and header message
/// authentication code (MAC) verify. Require the same checks before falling
/// back to the secondary copy.
///
/// # Errors
/// Returns [`Error::Altered`] when no copy verifies, and the read errors.
fn authenticated_copy(path: &Path, master_key: &SecretBytes) -> Result<Copy, Error> {
    for copy in read_copies(path)? {
        if !crypto::same(
            &crypto::commitment(master_key, &copy.header.store_id.0)?,
            &copy.header.commitment.0,
        ) {
            continue;
        }
        match crypto::check_header(master_key, &copy.header) {
            Ok(()) => return Ok(copy),
            Err(Error::Altered | Error::Corrupted) => {}
            Err(error) => return Err(error),
        }
    }
    Err(Error::Altered)
}

/// Preserve setup errors such as a memory limit. Map other failures to
/// [`Error::Altered`] so the error does not identify the failed check.
fn unwrap_failed(error: keymason::Error) -> Error {
    match error.kind() {
        keymason::ErrorKind::Environment(_) => error.into(),
        _ => Error::Altered,
    }
}

fn anchor_of(header: &Header) -> Result<Anchor, Error> {
    Ok(Anchor {
        identity: StoreIdentity {
            store_id: fixed(&header.store_id)?,
            commitment: fixed(&header.commitment)?,
        },
        generation: header.generation,
        head: fixed(header.mac.as_ref().ok_or(Error::Corrupted)?)?,
    })
}

fn chain_key(
    master_key: &SecretBytes,
    store_id: &[u8],
    record: &AuditKeyRecord,
) -> Result<SecretBytes, Error> {
    let audit_key = keymason::unwrap_key(
        &master_key.expose(),
        &crypto::audit_key_context(store_id, record.number),
        &record.wrapped.0,
    )
    .map_err(unwrap_failed)?;
    let mut context = store_id.to_vec();
    context.extend_from_slice(&record.number.to_be_bytes());
    crypto::kbkdf(
        &audit_key.expose(),
        "keymason-keystore audit-chain",
        &context,
        MAC_BYTES,
    )
}

/// The bytes a row's `record_mac` covers: the row's canonical JSON without
/// the `record_mac` entry of its `chain` group.
fn row_input(row: &AuditRow) -> Vec<u8> {
    let mut unsigned = row.clone();
    unsigned.attributes.keystore.chain.record_mac = None;
    format::to_json(&unsigned)
}

/// Bound the archived row count so sequence numbers cannot wrap.
///
/// # Errors
/// Returns [`Error::Altered`] for a larger count.
fn archived_rows(body: &Body) -> Result<u64, Error> {
    body.archives
        .iter()
        .try_fold(0_u64, |sum, archive| sum.checked_add(archive.rows))
        .filter(|sum| *sum <= format::MAX_INTEGER)
        .ok_or(Error::Altered)
}

/// Checks the whole audit chain and returns the number of rows.
pub(crate) fn verify_chain(
    master_key: &SecretBytes,
    store_id: &[u8],
    body: &Body,
) -> Result<usize, Error> {
    let mut keys: Vec<(u32, SecretBytes)> = Vec::new();
    for record in body.retired_audit_keys.iter().chain([&body.audit_key]) {
        keys.push((record.number, chain_key(master_key, store_id, record)?));
    }
    let mut previous = body
        .archives
        .last()
        .map(|archive| hex::encode(&archive.last_record_mac.0))
        .unwrap_or_default();
    // The counts come from the sealed body, but no count may wrap or panic.
    let first = archived_rows(body)?;
    for (sequence, row) in (first..).zip(&body.audit) {
        let keystore = &row.attributes.keystore;
        let chain = &keystore.chain;
        let key = keys
            .iter()
            .find(|(number, _)| *number == chain.key_number)
            .ok_or(Error::Altered)?;
        let record_mac = hex::decode(chain.record_mac.as_deref().unwrap_or_default())
            .map_err(|_| Error::Altered)?;
        if chain.previous_mac != previous
            || chain.sequence != sequence
            || !crypto::hmac_verify(&key.1.expose(), &row_input(row), &record_mac)?
        {
            return Err(Error::Altered);
        }
        if sequence == 0
            && (row.event_name != "created"
                || keystore.store.id.as_deref() != Some(hex::encode(store_id).as_str()))
        {
            return Err(Error::Altered);
        }
        previous = chain.record_mac.clone().unwrap_or_default();
    }
    Ok(body.audit.len())
}

/// Defines [`Action`], each with its audit row `eventName` and its log
/// message. The log event name is the `eventName` under `keystore.`.
macro_rules! actions {
    ($($action:ident => $event_name:literal, $message:literal;)*) => {
        /// A change that writes an audit row and a log event.
        #[derive(Clone, Copy, Debug)]
        enum Action {
            $($action,)*
        }

        impl Action {
            fn event_name(self) -> &'static str {
                match self {
                    $(Self::$action => $event_name,)*
                }
            }

            fn log(self, generation: u64, head: &str, record_mac: &str) {
                match self {
                    $(Self::$action => tracing::info!(
                        name: concat!("keystore.", $event_name),
                        target: "keymason_keystore",
                        {
                            keystore.store.generation = generation,
                            keystore.store.head = head,
                            keystore.chain.record_mac = record_mac,
                        },
                        $message
                    ),)*
                }
            }
        }
    };
}

actions! {
    Created => "created", "keystore created";
    KeyCreated => "key.created", "key created";
    KeyRotated => "key.rotated", "key rotated";
    KeyImported => "key.imported", "key imported";
    KeyStateChanged => "key.state_changed", "key state changed";
    KeyDestroyed => "key.destroyed", "key destroyed";
    SlotAdded => "slot.added", "slot added";
    SlotRemoved => "slot.removed", "slot removed";
    SlotPasswordChanged => "slot.password_changed", "slot password changed";
    MasterKeyRotated => "master_key.rotated", "master key rotated";
    AuditArchived => "audit.archived", "audit trail archived";
    Restored => "restored", "keystore restored";
    Recovered => "recovered", "keystore recovered";
    RecoveryProblem => "recovery.problem", "salvage problem recorded";
    Upgraded => "upgraded", "keystore upgraded";
}

struct Working {
    header: Header,
    body: Body,
    master_key: SecretBytes,
    opening_slot: u32,
    reason: Option<String>,
    /// A change that includes an ordinary operation must respect the normal
    /// size limit even if it also performs maintenance.
    ordinary: bool,
    /// Delay archive creation until the conflict check succeeds.
    archive: Option<(PathBuf, Vec<u8>)>,
    /// Audit events in insertion order.
    actions: Vec<Action>,
    /// Discard newly created token objects if the write fails.
    made: Vec<(Vec<u8>, &'static [Part])>,
    /// Remove these objects only after saving the change. The next write
    /// retries any removals still listed in the file.
    destroy: Vec<(Vec<u8>, &'static [Part])>,
    /// Retain both sets of PINs until the keystore points to the rekeyed copy.
    rekey: Option<(Pins, Pins)>,
}

/// A set of changes written as one atomic write by [`Keystore::edit`].
pub struct Edit<'e> {
    working: &'e mut Working,
    token: &'e Token,
}

impl std::fmt::Debug for Edit<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Edit").finish_non_exhaustive()
    }
}

fn owner() -> Option<String> {
    ["USERNAME", "USER"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| is_printable(value, 64))
}

fn check_reason(change: &Change<'_>) -> Result<Option<String>, Error> {
    match change.reason {
        Some(reason) if !is_printable(reason, MAX_REASON) => Err(Error::rejected(
            "A change reason is 1 to 1024 printable ASCII characters.",
        )),
        reason => Ok(reason.map(str::to_owned)),
    }
}

impl Working {
    fn store_id(&self) -> Vec<u8> {
        self.header.store_id.0.clone()
    }

    /// Appends one audit row of an ordinary operation.
    fn record(&mut self, action: Action, keystore: attributes::Keystore) -> Result<(), Error> {
        self.record_row(action, false, keystore)
    }

    /// Appends one audit row signed with the current audit key. A change
    /// whose rows are all `fixing` may write up to the full size cap.
    fn record_row(
        &mut self,
        action: Action,
        fixing: bool,
        mut keystore: attributes::Keystore,
    ) -> Result<(), Error> {
        #[cfg(test)]
        hooks::fail_once(&hooks::RECORD_FAILS)?;
        self.ordinary |= !fixing;
        keystore.change.reason.clone_from(&self.reason);
        let previous_mac = match (self.body.audit.last(), self.body.archives.last()) {
            (Some(row), _) => row
                .attributes
                .keystore
                .chain
                .record_mac
                .clone()
                .unwrap_or_default(),
            (None, Some(archive)) => hex::encode(&archive.last_record_mac.0),
            (None, None) => String::new(),
        };
        let archived = archived_rows(&self.body)?;
        keystore.chain = attributes::Chain {
            key_number: self.body.audit_key.number,
            previous_mac,
            record_mac: None,
            sequence: archived + u64::try_from(self.body.audit.len()).unwrap_or(u64::MAX),
        };
        let mut row = AuditRow {
            time_unix_nano: u64::try_from(jiff::Timestamp::now().as_nanosecond())
                .unwrap_or_default(),
            severity_number: otlp::SEVERITY_NUMBER_INFO,
            severity_text: otlp::SEVERITY_TEXT_INFO.to_owned(),
            event_name: action.event_name().to_owned(),
            attributes: AuditAttributes {
                keystore,
                process_owner: owner(),
                process_pid: Some(std::process::id()),
            },
        };
        let key = chain_key(&self.master_key, &self.store_id(), &self.body.audit_key)?;
        row.attributes.keystore.chain.record_mac =
            Some(hex::encode(crypto::hmac(&key.expose(), &row_input(&row))?));
        self.body.audit.push(row);
        self.actions.push(action);
        Ok(())
    }

    fn next_index(&self) -> u32 {
        self.header
            .slots
            .iter()
            .map(|slot| slot.index)
            .max()
            .unwrap_or(0)
            + 1
    }

    fn find_slot(&self, selector: SlotSelector<'_>) -> Result<u32, Error> {
        let index = match selector {
            SlotSelector::Index(index) => Some(index),
            SlotSelector::Alias(alias) => self
                .body
                .slot_info
                .iter()
                .find(|record| record.alias == alias)
                .map(|record| record.index),
        };
        index
            .filter(|index| self.header.slots.iter().any(|slot| slot.index == *index))
            .ok_or_else(|| Error::NotFound {
                name: match selector {
                    SlotSelector::Alias(alias) => format!("The slot {alias}"),
                    SlotSelector::Index(index) => format!("Slot {index}"),
                },
            })
    }

    fn add(&mut self, enrolled: Enrolled) -> Result<SlotInfo, Error> {
        if self.header.slots.len() >= MAX_SLOTS {
            return Err(Error::rejected("A keystore holds at most 32 slots."));
        }
        if self
            .body
            .slot_info
            .iter()
            .any(|record| record.alias == enrolled.record.alias)
        {
            return Err(Error::Exists {
                name: enrolled.record.alias,
            });
        }
        let info = slot_info(&enrolled.clear, Some(&enrolled.record))?;
        self.header.slots.push(enrolled.clear);
        self.header.slots.sort_by_key(|slot| slot.index);
        self.body.slot_info.push(enrolled.record);
        self.body.slot_info.sort_by_key(|record| record.index);
        Ok(info)
    }

    fn key_mut(&mut self, name: &str) -> Result<&mut KeyRecord, Error> {
        self.body
            .keys
            .iter_mut()
            .find(|key| key.name == name)
            .ok_or_else(|| Error::NotFound {
                name: name.to_owned(),
            })
    }

    fn wrap_objects(
        &self,
        name: &str,
        algorithm: KeyAlgorithm,
        version: u32,
        version_id: &[u8],
        objects: &[ObjectRecord],
    ) -> Result<Hex, Error> {
        let context = crypto::key_context(
            &self.header.store_id.0,
            name,
            version,
            version_id,
            algorithm.as_str(),
        );
        Ok(Hex(keymason::wrap_key(
            &self.master_key.expose(),
            &context,
            &format::to_json(&objects),
        )?))
    }

    fn make(
        &mut self,
        token: &Token,
        name: &str,
        algorithm: KeyAlgorithm,
        version: u32,
        version_id: &[u8],
        material: Option<&SecretBytes>,
    ) -> Result<Hex, Error> {
        let objects = token.generate(name, version_id, algorithm.parts(), material)?;
        self.made.push((version_id.to_vec(), algorithm.parts()));
        self.wrap_objects(name, algorithm, version, version_id, &objects)
    }
}

/// The token object records a version's envelope holds.
fn unwrap_objects(
    master_key: &SecretBytes,
    store_id: &[u8],
    key: &KeyRecord,
    record: &VersionRecord,
) -> Result<Vec<ObjectRecord>, Error> {
    let Some(wrapped) = &record.wrapped else {
        return Err(Error::Destroyed {
            name: key.name.clone(),
            version: record.version,
        });
    };
    let context = crypto::key_context(
        store_id,
        &key.name,
        record.version,
        &record.version_id.0,
        &key.kind,
    );
    let plain =
        keymason::unwrap_key(&master_key.expose(), &context, &wrapped.0).map_err(unwrap_failed)?;
    let objects: Vec<ObjectRecord> = format::parse_canonical(&plain.expose())?;
    let algorithm = KeyAlgorithm::parse(&key.kind)?;
    let parts: Vec<&str> = objects.iter().map(|object| object.part.as_str()).collect();
    let expected: Vec<&str> = algorithm.parts().iter().map(|part| part.as_str()).collect();
    if parts != expected {
        return Err(Error::Altered);
    }
    Ok(objects)
}

/// A key version chosen for an operation.
struct Selected {
    info: KeyInfo,
    version_id: Vec<u8>,
    objects: Vec<ObjectRecord>,
    /// Whether it decrypts format 1 ciphertexts.
    legacy_ciphertexts: bool,
}

/// Detect repeat imports without keeping the imported key in the file.
/// Format 1 stores a SHA-384 hash of the version context and key bytes.
/// Later formats protect that hash with HMAC-SHA-384 using `fingerprint_key`.
fn material_commitment(
    fingerprint_key: &SecretBytes,
    context: &[u8],
    material: &SecretBytes,
) -> Result<Hex, Error> {
    let mut data = zeroize::Zeroizing::new(context.to_vec());
    data.extend_from_slice(&material.expose());
    keyed_commitment(fingerprint_key, &format::sha384(&data)?)
}

/// Authenticate the version and nonce alongside the caller's data. The tag
/// covers these fields in order.
///
/// - the marker
/// - the version's number and identifier
/// - the nonce
/// - the caller's `aad`, which comes last as the only part of variable length
fn bound_aad(version: u32, version_id: &[u8], nonce: &[u8], aad: &[u8]) -> Vec<u8> {
    [
        &CIPHERTEXT_MARKER[..],
        &version.to_be_bytes(),
        version_id,
        nonce,
        aad,
    ]
    .concat()
}

/// The commitment `plain`, a SHA-384 as a format 1 file holds it, keyed.
fn keyed_commitment(fingerprint_key: &SecretBytes, plain: &[u8]) -> Result<Hex, Error> {
    Ok(Hex(crypto::hmac(&fingerprint_key.expose(), plain)?))
}

/// A new fingerprint key for `store_id`, derived from `master_key`, in its
/// envelope.
fn new_fingerprint_key(master_key: &SecretBytes, store_id: &[u8]) -> Result<Hex, Error> {
    let key = crypto::kbkdf(
        &master_key.expose(),
        "keymason-keystore fingerprint key",
        store_id,
        KEY_BYTES,
    )?;
    Ok(Hex(keymason::wrap_key(
        &master_key.expose(),
        &crypto::fingerprint_key_context(store_id),
        &key.expose(),
    )?))
}

fn fingerprint_key(
    master_key: &SecretBytes,
    store_id: &[u8],
    body: &Body,
) -> Result<SecretBytes, Error> {
    let wrapped = body.fingerprint_key.as_ref().ok_or(Error::Corrupted)?;
    keymason::unwrap_key(
        &master_key.expose(),
        &crypto::fingerprint_key_context(store_id),
        &wrapped.0,
    )
    .map_err(unwrap_failed)
}

/// Authenticates the token directory record for this keystore.
fn token_record_mac(
    fingerprint_key: &SecretBytes,
    store_id: &[u8],
    folder: &str,
    files: &[TokenEntry],
) -> Result<Vec<u8>, Error> {
    let key = crypto::kbkdf(
        &fingerprint_key.expose(),
        "keymason-keystore token file record",
        store_id,
        MAC_BYTES,
    )?;
    let mut data = folder.as_bytes().to_vec();
    data.push(0);
    data.extend_from_slice(&format::to_json(&files));
    crypto::hmac(&key.expose(), &data)
}

/// Keep a [`format::TokenFileRecord`] beside the token directory. If the
/// listing matches the previous write, the record is already current.
fn record_token_files(
    path: &Path,
    master_key: &SecretBytes,
    store_id: &[u8],
    body: &Body,
    previous: Option<&[TokenEntry]>,
) -> Result<Vec<TokenEntry>, Error> {
    let tokens = token::tokens_folder(path, &body.token.folder)?;
    let files = token::list_files(&tokens)?;
    if previous == Some(files.as_slice()) {
        return Ok(files);
    }
    let key = fingerprint_key(master_key, store_id, body)?;
    let record = format::TokenFileRecord {
        mac: Hex(token_record_mac(
            &key,
            store_id,
            &body.token.folder,
            &files,
        )?),
        files,
    };
    keymason::replace_file(&token::record_path(&tokens), &format::to_json(&record))?;
    Ok(record.files)
}

/// Returns the recorded token files only if the record exists and its MAC verifies.
pub(crate) fn recorded_token_files(
    tokens: &Path,
    folder: &str,
    fingerprint_key: &SecretBytes,
    store_id: &[u8],
) -> Result<Vec<TokenEntry>, Error> {
    let Ok(bytes) = files::read_file(&token::record_path(tokens)) else {
        return Ok(Vec::new());
    };
    let Ok(record) = format::parse_canonical::<format::TokenFileRecord>(&bytes) else {
        return Ok(Vec::new());
    };
    let mac = token_record_mac(fingerprint_key, store_id, folder, &record.files)?;
    Ok(if crypto::same(&mac, &record.mac.0) {
        record.files
    } else {
        Vec::new()
    })
}

/// A crash can leave the token directory ahead of the keystore file. Include
/// entries from both the sealed body and the latest token file record to
/// account for interrupted writes and older copies. Format 1 has no listing.
fn accepted_files(
    path: &Path,
    master_key: &SecretBytes,
    store_id: &[u8],
    body: &Body,
) -> Result<Option<Vec<TokenEntry>>, Error> {
    let Some(listed) = &body.token.files else {
        return Ok(None);
    };
    let key = fingerprint_key(master_key, store_id, body)?;
    let tokens = token::tokens_folder(path, &body.token.folder)?;
    let mut accepted = listed.clone();
    accepted.extend(recorded_token_files(
        &tokens,
        &body.token.folder,
        &key,
        store_id,
    )?);
    Ok(Some(accepted))
}

/// Checks the token folder of `body` against [`accepted_files`].
fn check_token_files(
    path: &Path,
    master_key: &SecretBytes,
    store_id: &[u8],
    body: &Body,
) -> Result<(), Error> {
    match accepted_files(path, master_key, store_id, body)? {
        Some(accepted) => {
            token::check_files(&token::tokens_folder(path, &body.token.folder)?, &accepted)
        }
        None => Ok(()),
    }
}

fn key_info(key: &KeyRecord, version: &VersionRecord) -> Result<KeyInfo, Error> {
    Ok(KeyInfo {
        name: key.name.clone(),
        algorithm: KeyAlgorithm::parse(&key.kind)?,
        version: version.version,
        version_id: fixed(&version.version_id)?,
        state: KeyState::parse(&version.state)?,
        created: version.created.clone(),
        deactivated: version.deactivated.clone(),
        destroyed: version.destroyed.clone(),
        superseded_by: version.superseded_by,
        external_id: version.external_id.clone(),
        imported: version.imported,
    })
}

fn slot_info(clear: &ClearSlot, record: Option<&SlotRecord>) -> Result<SlotInfo, Error> {
    let kind = SlotKind::parse(&clear.kind)?;
    Ok(SlotInfo {
        index: clear.index,
        kind,
        alias: record
            .map(|record| record.alias.clone())
            .unwrap_or_default(),
        created: record
            .map(|record| record.created.clone())
            .unwrap_or_default(),
        verified_at: record.and_then(|record| record.verified_at.clone()),
        uri: clear.uri.clone(),
        token_serial: clear.token_serial.clone(),
        token_key_fingerprint: clear
            .token_public
            .as_ref()
            .map(|point| format::sha384(&point.0).map(hex::encode))
            .transpose()?,
        usable: kind.usable(),
        revocation_complete: true,
    })
}

fn key_name_ok(name: &str) -> Result<(), Error> {
    if is_printable(name, MAX_NAME) {
        Ok(())
    } else {
        Err(Error::rejected(
            "A key name is 1 to 128 printable ASCII characters.",
        ))
    }
}

fn time_ok(time: &str) -> Result<(), Error> {
    let parsed: jiff::Timestamp = time.parse().map_err(|_| {
        Error::rejected("A time is RFC 3339 UTC to the second, such as 2026-01-31T12:00:00Z.")
    })?;
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ").to_string() == time {
        Ok(())
    } else {
        Err(Error::rejected(
            "A time is RFC 3339 UTC to the second, such as 2026-01-31T12:00:00Z.",
        ))
    }
}

/// The caller's material of a new version, `None` for material the token
/// makes.
fn imported<'m>(material: &NewMaterial<'m>) -> Option<&'m SecretBytes> {
    match material {
        NewMaterial::Generate => None,
        NewMaterial::Import(bytes) => Some(bytes),
    }
}

fn version_id(given: Option<[u8; 16]>) -> Result<Vec<u8>, Error> {
    match given {
        Some(id) => Ok(id.to_vec()),
        None => Ok(keymason::random_bytes(16)?),
    }
}

impl Edit<'_> {
    /// Adds a key with version 1 active. The token makes or imports the
    /// material.
    ///
    /// # Errors
    /// Returns [`Error::Exists`] for a known name and [`Error::Rejected`] for a
    /// name out of range or material the algorithm can't import.
    pub fn create_key(
        &mut self,
        name: &str,
        algorithm: KeyAlgorithm,
        material: NewMaterial<'_>,
    ) -> Result<KeyInfo, Error> {
        key_name_ok(name)?;
        let working = &mut *self.working;
        if working.body.keys.iter().any(|key| key.name == name) {
            return Err(Error::Exists {
                name: name.to_owned(),
            });
        }
        let id = version_id(None)?;
        let wrapped = working.make(self.token, name, algorithm, 1, &id, imported(&material))?;
        let kind = algorithm.as_str();
        let key = KeyRecord {
            kind: kind.to_owned(),
            name: name.to_owned(),
            versions: vec![VersionRecord {
                created: now(),
                deactivated: None,
                destroyed: None,
                external_id: None,
                imported: false,
                legacy_ciphertexts: false,
                material_commitment: None,
                state: KeyState::Active.as_str().to_owned(),
                superseded_by: None,
                version: 1,
                version_id: Hex(id.clone()),
                wrapped: Some(wrapped),
            }],
        };
        let info = key_info(&key, &key.versions[0])?;
        working.body.keys.push(key);
        working
            .body
            .keys
            .sort_by(|left, right| left.name.cmp(&right.name));
        working.record(
            Action::KeyCreated,
            attributes::Keystore {
                key: attributes::Key {
                    kind: Some(kind.to_owned()),
                    name: Some(name.to_owned()),
                    version: Some(1),
                    version_id: Some(hex::encode(&id)),
                    ..attributes::Key::default()
                },
                ..attributes::Keystore::default()
            },
        )?;
        Ok(info)
    }

    /// Adds the next version of a key as active and deactivates the old
    /// active version. The change needs a reason.
    ///
    /// # Errors
    /// Returns [`Error::NotFound`] for an unknown name and [`Error::Rejected`]
    /// without a reason.
    pub fn rotate_key(&mut self, name: &str, material: NewMaterial<'_>) -> Result<KeyInfo, Error> {
        let working = &mut *self.working;
        if working.reason.is_none() {
            return Err(Error::rejected(
                "Rotating a key needs a reason. Give one in the change.",
            ));
        }
        let key = working.key_mut(name)?;
        let kind = key.kind.clone();
        let algorithm = KeyAlgorithm::parse(&kind)?;
        let version = key
            .versions
            .iter()
            .map(|version| version.version)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| {
                Error::rejected(format!(
                    "{name} already has the largest version number, so it can't rotate. Make a new key instead."
                ))
            })?;
        let id = version_id(None)?;
        let wrapped = working.make(
            self.token,
            name,
            algorithm,
            version,
            &id,
            imported(&material),
        )?;
        let time = now();
        let key = working.key_mut(name)?;
        for old in &mut key.versions {
            if old.state == KeyState::Active.as_str() {
                old.state = KeyState::Deactivated.as_str().to_owned();
                old.deactivated = Some(time.clone());
                old.superseded_by = Some(version);
            }
        }
        key.versions.push(VersionRecord {
            created: time,
            deactivated: None,
            destroyed: None,
            external_id: None,
            imported: false,
            legacy_ciphertexts: false,
            material_commitment: None,
            state: KeyState::Active.as_str().to_owned(),
            superseded_by: None,
            version,
            version_id: Hex(id.clone()),
            wrapped: Some(wrapped),
        });
        let info = key_info(key, key.versions.last().ok_or(Error::Corrupted)?)?;
        working.record(
            Action::KeyRotated,
            attributes::Keystore {
                key: attributes::Key {
                    kind: Some(kind),
                    name: Some(name.to_owned()),
                    version: Some(version),
                    version_id: Some(hex::encode(&id)),
                    ..attributes::Key::default()
                },
                ..attributes::Keystore::default()
            },
        )?;
        Ok(info)
    }

    /// Import one key version into the token with its original number, state,
    /// timestamps and identifiers. Repeating the import with the same
    /// `external_id` and key material has no effect.
    ///
    /// The `key.imported` row identifies the source store and its last audit
    /// head.
    ///
    /// # Errors
    /// - [`Error::Conflict`] for a known `external_id` with other material
    /// - [`Error::Rejected`] on a name with versions made here, for a version
    ///   number in use, or for a field that breaks its rule
    pub fn import_version(
        &mut self,
        name: &str,
        version: ImportedVersion<'_>,
    ) -> Result<KeyInfo, Error> {
        key_name_ok(name)?;
        let kind = version.algorithm.as_str();
        time_ok(version.created)?;
        if let Some(time) = version.deactivated {
            time_ok(time)?;
        }
        if !is_printable(version.external_id, MAX_NAME) {
            return Err(Error::rejected(
                "An external ID is 1 to 128 printable ASCII characters.",
            ));
        }
        if !is_printable(version.source_store_id, MAX_NAME)
            || !(version.source_audit_head.is_empty()
                || is_printable(version.source_audit_head, MAX_NAME))
        {
            return Err(Error::rejected(
                "A source store ID is 1 to 128 printable ASCII characters, and a source audit head at most 128.",
            ));
        }
        if version.version == 0 {
            return Err(Error::rejected("Version numbers start at 1."));
        }
        let destroyed = version.state == KeyState::Destroyed;
        if destroyed != version.material.is_none() {
            return Err(Error::rejected(
                "A destroyed version is imported without material, and every other version with it.",
            ));
        }
        let working = &mut *self.working;
        let store_id = working.store_id();
        let commitment_key = fingerprint_key(&working.master_key, &store_id, &working.body)?;
        if let Some(key) = working.body.keys.iter().find(|key| key.name == name) {
            if key.versions.iter().any(|old| !old.imported) {
                return Err(Error::rejected(
                    "Versions are imported only on a name whose versions were all imported.",
                ));
            }
            if key.kind != kind {
                return Err(Error::rejected(
                    "An imported version keeps its key's algorithm.",
                ));
            }
            if let Some(old) = key
                .versions
                .iter()
                .find(|old| old.external_id.as_deref() == Some(version.external_id))
            {
                let same = match (&old.material_commitment, version.material) {
                    (Some(commitment), Some(material)) => {
                        let context = crypto::key_context(
                            &store_id,
                            name,
                            old.version,
                            &old.version_id.0,
                            &key.kind,
                        );
                        crypto::same(
                            &material_commitment(&commitment_key, &context, material)?.0,
                            &commitment.0,
                        )
                    }
                    (None, None) => true,
                    _ => false,
                };
                return if same && old.version == version.version {
                    key_info(key, old)
                } else {
                    Err(Error::Conflict)
                };
            }
            if key
                .versions
                .iter()
                .any(|old| old.version == version.version)
            {
                return Err(Error::rejected("That version number is already in use."));
            }
            if version.state == KeyState::Active
                && key
                    .versions
                    .iter()
                    .any(|old| old.state == KeyState::Active.as_str())
            {
                return Err(Error::rejected("A key has at most one active version."));
            }
        }
        if version.algorithm == KeyAlgorithm::MlDsa65EcdsaP384 {
            return Err(Error::rejected(
                "Only secret keys are imported. A signing key is made in the token.",
            ));
        }
        let id = version_id(version.version_id)?;
        let context = crypto::key_context(&store_id, name, version.version, &id, kind);
        let commitment = version
            .material
            .map(|material| material_commitment(&commitment_key, &context, material))
            .transpose()?;
        let wrapped = version
            .material
            .map(|material| {
                working.make(
                    self.token,
                    name,
                    version.algorithm,
                    version.version,
                    &id,
                    Some(material),
                )
            })
            .transpose()?;
        let record = VersionRecord {
            created: version.created.to_owned(),
            deactivated: version.deactivated.map(str::to_owned),
            destroyed: None,
            external_id: Some(version.external_id.to_owned()),
            imported: true,
            // Its source keystore may hold format 1 ciphertexts.
            legacy_ciphertexts: version.algorithm == KeyAlgorithm::Aes256Gcm,
            material_commitment: commitment,
            state: version.state.as_str().to_owned(),
            superseded_by: version.superseded_by,
            version: version.version,
            version_id: Hex(id.clone()),
            wrapped,
        };
        let position = match working.body.keys.iter().position(|key| key.name == name) {
            Some(position) => position,
            None => {
                working.body.keys.push(KeyRecord {
                    kind: kind.to_owned(),
                    name: name.to_owned(),
                    versions: Vec::new(),
                });
                working
                    .body
                    .keys
                    .sort_by(|left, right| left.name.cmp(&right.name));
                working
                    .body
                    .keys
                    .iter()
                    .position(|key| key.name == name)
                    .ok_or(Error::Corrupted)?
            }
        };
        let key = &mut working.body.keys[position];
        key.versions.push(record);
        key.versions.sort_by_key(|record| record.version);
        let info = key_info(
            key,
            key.versions
                .iter()
                .find(|record| record.version == version.version)
                .ok_or(Error::Corrupted)?,
        )?;
        working.record(
            Action::KeyImported,
            attributes::Keystore {
                key: attributes::Key {
                    kind: Some(kind.to_owned()),
                    name: Some(name.to_owned()),
                    state: Some(version.state.as_str().to_owned()),
                    version: Some(version.version),
                    version_id: Some(hex::encode(&id)),
                },
                source: attributes::Source {
                    audit_head: (!version.source_audit_head.is_empty())
                        .then(|| version.source_audit_head.to_owned()),
                    store_id: Some(version.source_store_id.to_owned()),
                    ..attributes::Source::default()
                },
                ..attributes::Keystore::default()
            },
        )?;
        Ok(info)
    }

    /// Moves a version forward: active to deactivated or compromised, and
    /// deactivated to compromised.
    ///
    /// # Errors
    /// Returns [`Error::Rejected`] for a move backward or to destroyed, which
    /// [`Edit::destroy_key`] does.
    pub fn set_key_state(
        &mut self,
        name: &str,
        version: u32,
        state: KeyState,
    ) -> Result<KeyInfo, Error> {
        let working = &mut *self.working;
        let key = working.key_mut(name)?;
        let kind = key.kind.clone();
        let record = key
            .versions
            .iter_mut()
            .find(|record| record.version == version)
            .ok_or_else(|| Error::NotFound {
                name: format!("{name} version {version}"),
            })?;
        let old = KeyState::parse(&record.state)?;
        if state == KeyState::Destroyed {
            return Err(Error::rejected("Destroy a version with destroy_key."));
        }
        if state <= old || old == KeyState::Destroyed {
            return Err(Error::rejected(
                "A key state only moves forward: active, deactivated, compromised.",
            ));
        }
        if old == KeyState::Active {
            record.deactivated = Some(now());
        }
        record.state = state.as_str().to_owned();
        let id = hex::encode(&record.version_id.0);
        let key = working.key_mut(name)?;
        let info = key_info(
            key,
            key.versions
                .iter()
                .find(|record| record.version == version)
                .ok_or(Error::Corrupted)?,
        )?;
        working.record_row(
            Action::KeyStateChanged,
            state == KeyState::Compromised,
            attributes::Keystore {
                key: attributes::Key {
                    kind: Some(kind),
                    name: Some(name.to_owned()),
                    state: Some(state.as_str().to_owned()),
                    version: Some(version),
                    version_id: Some(id),
                },
                ..attributes::Keystore::default()
            },
        )?;
        Ok(info)
    }

    /// Mark this version as destroyed and keep its history. Confirm with
    /// `"{name}/{version}"`.
    ///
    /// After committing the change, Keymason calls the token to remove key
    /// objects. The next write retries interrupted cleanup. Earlier
    /// backups and exported copies may still contain the key.
    ///
    /// # Errors
    /// Returns [`Error::Rejected`] for a wrong confirmation or the active
    /// version, and [`Error::Destroyed`] when it is already destroyed.
    pub fn destroy_key(
        &mut self,
        name: &str,
        version: u32,
        confirm: &str,
    ) -> Result<KeyInfo, Error> {
        if confirm != format!("{name}/{version}") {
            return Err(Error::rejected(format!(
                "Destroying a version needs the confirmation {name}/{version}."
            )));
        }
        let working = &mut *self.working;
        let key = working.key_mut(name)?;
        let kind = key.kind.clone();
        let record = key
            .versions
            .iter_mut()
            .find(|record| record.version == version)
            .ok_or_else(|| Error::NotFound {
                name: format!("{name} version {version}"),
            })?;
        match KeyState::parse(&record.state)? {
            KeyState::Active => {
                return Err(Error::rejected(
                    "The active version can't be destroyed. Rotate the key or deactivate the version first.",
                ));
            }
            KeyState::Destroyed => {
                return Err(Error::Destroyed {
                    name: name.to_owned(),
                    version,
                });
            }
            KeyState::Deactivated | KeyState::Compromised => {}
        }
        record.state = KeyState::Destroyed.as_str().to_owned();
        record.destroyed = Some(now());
        record.wrapped = None;
        let version_id = record.version_id.0.clone();
        let id = hex::encode(&version_id);
        working
            .body
            .token
            .pending_destroys
            .push(Hex(version_id.clone()));
        working
            .destroy
            .push((version_id, KeyAlgorithm::parse(&kind)?.parts()));
        let key = working.key_mut(name)?;
        let info = key_info(
            key,
            key.versions
                .iter()
                .find(|record| record.version == version)
                .ok_or(Error::Corrupted)?,
        )?;
        working.record(
            Action::KeyDestroyed,
            attributes::Keystore {
                key: attributes::Key {
                    kind: Some(kind),
                    name: Some(name.to_owned()),
                    version: Some(version),
                    version_id: Some(id),
                    ..attributes::Key::default()
                },
                ..attributes::Keystore::default()
            },
        )?;
        Ok(info)
    }

    /// Adds a slot under the current master key.
    ///
    /// # Errors
    /// Returns [`Error::Exists`] for a known alias, [`Error::Rejected`] past 32
    /// slots or for a password that breaks the rules, and the slot kind's
    /// errors.
    pub fn add_slot(&mut self, slot: &NewSlot<'_>) -> Result<Created, Error> {
        let working = &mut *self.working;
        if working.header.slots.len() >= MAX_SLOTS {
            return Err(Error::rejected("A keystore holds at most 32 slots."));
        }
        let index = working.next_index();
        let mut enrolled = slots::enroll(slot, &working.store_id(), index, &working.master_key)?;
        let recovery_key = enrolled.recovery_key.take();
        let info = working.add(enrolled)?;
        working.record(
            Action::SlotAdded,
            attributes::Keystore {
                slot: attributes::Slot {
                    alias: Some(info.alias.clone()),
                    index: Some(index),
                    kind: Some(info.kind.as_str().to_owned()),
                },
                ..attributes::Keystore::default()
            },
        )?;
        Ok(Created {
            anchor: None,
            slots: vec![info],
            recovery_keys: recovery_key.map(|key| (index, key)).into_iter().collect(),
            left_out: Vec::new(),
        })
    }

    /// Remove a slot without changing the master key. An old credential
    /// can still unlock an earlier copy. To protect future writes with a
    /// new master key, use [`Keystore::reencrypt`].
    ///
    /// # Errors
    /// Returns [`Error::Rejected`] for the last slot, and for the slot that
    /// opened the handle unless `allow_self` is set.
    pub fn kill_slot(
        &mut self,
        slot: SlotSelector<'_>,
        allow_self: bool,
    ) -> Result<SlotInfo, Error> {
        let working = &mut *self.working;
        let index = working.find_slot(slot)?;
        if working.header.slots.len() == 1 {
            return Err(Error::rejected(
                "The last slot can't be removed. Add another slot first.",
            ));
        }
        if index == working.opening_slot && !allow_self {
            return Err(Error::rejected(
                "This slot opened the keystore. Set allow_self to remove it.",
            ));
        }
        let position = working
            .header
            .slots
            .iter()
            .position(|slot| slot.index == index)
            .ok_or(Error::Corrupted)?;
        let clear = working.header.slots.remove(position);
        let record_position = working
            .body
            .slot_info
            .iter()
            .position(|record| record.index == index);
        let record = record_position.map(|position| working.body.slot_info.remove(position));
        let mut info = slot_info(&clear, record.as_ref())?;
        info.revocation_complete = false;
        working.record_row(
            Action::SlotRemoved,
            true,
            attributes::Keystore {
                slot: attributes::Slot {
                    alias: Some(info.alias.clone()),
                    index: Some(index),
                    kind: Some(info.kind.as_str().to_owned()),
                },
                ..attributes::Keystore::default()
            },
        )?;
        Ok(info)
    }

    /// Sets a new password on a password slot, with a new salt under the same
    /// index. The master key stays. See [`Edit::kill_slot`].
    ///
    /// # Errors
    /// Returns [`Error::Rejected`] for a slot of another kind or a password
    /// that breaks the rules.
    pub fn change_password(
        &mut self,
        slot: SlotSelector<'_>,
        new: &keymason::SecretString,
    ) -> Result<SlotInfo, Error> {
        let working = &mut *self.working;
        let index = working.find_slot(slot)?;
        let position = working
            .header
            .slots
            .iter()
            .position(|slot| slot.index == index)
            .ok_or(Error::Corrupted)?;
        if working.header.slots[position].kind != SlotKind::Password.as_str() {
            return Err(Error::rejected("Only a password slot has a password."));
        }
        let record = working
            .body
            .slot_info
            .iter()
            .find(|record| record.index == index)
            .cloned()
            .ok_or(Error::Corrupted)?;
        let enrolled = slots::enroll_password(
            &working.store_id(),
            index,
            &record.alias,
            new,
            &working.master_key,
            true,
        )?;
        working.header.slots[position] = enrolled.clear;
        let mut info = slot_info(&working.header.slots[position], Some(&record))?;
        info.revocation_complete = false;
        working.record_row(
            Action::SlotPasswordChanged,
            true,
            attributes::Keystore {
                slot: attributes::Slot {
                    alias: Some(record.alias.clone()),
                    index: Some(index),
                    kind: Some(SlotKind::Password.as_str().to_owned()),
                },
                ..attributes::Keystore::default()
            },
        )?;
        Ok(info)
    }
}

fn new_body(master_key: &SecretBytes, store_id: &[u8], token: TokenRecord) -> Result<Body, Error> {
    let audit_key = keymason::random_key(KEY_BYTES)?;
    Ok(Body {
        archives: Vec::new(),
        audit: Vec::new(),
        audit_key: AuditKeyRecord {
            number: 1,
            wrapped: Hex(keymason::wrap_key(
                &master_key.expose(),
                &crypto::audit_key_context(store_id, 1),
                &audit_key.expose(),
            )?),
        },
        fingerprint_key: Some(new_fingerprint_key(master_key, store_id)?),
        keys: Vec::new(),
        retired_audit_keys: Vec::new(),
        slot_info: Vec::new(),
        token,
    })
}

/// Only one SoftHSM2 module can load per process. Tests can select a different
/// keymason-sys installation with `KEYMASON_TEST_SOFTHSM2_MODULE`.
pub(crate) fn token_module(options: &OpenOptions<'_>) -> Result<PathBuf, Error> {
    #[cfg(test)]
    if options.token_module.is_none()
        && let Some(module) = std::env::var_os("KEYMASON_TEST_SOFTHSM2_MODULE")
    {
        return Ok(PathBuf::from(module));
    }
    match options.token_module {
        Some(module) => Ok(module.to_path_buf()),
        None => token::embedded_module(),
    }
}

/// The token a new keystore starts with.
enum NewToken<'s> {
    Empty,
    /// A copy of a salvaged keystore's token, under new PINs.
    Salvaged(&'s Salvaged),
}

/// Seals `body` into `header`, signs it and returns the file bytes.
fn seal(master_key: &SecretBytes, header: &mut Header, body: &Body) -> Result<Vec<u8>, Error> {
    header.commitment = Hex(crypto::commitment(master_key, &header.store_id.0)?);
    header.mac = None;
    let json = zeroize::Zeroizing::new(format::to_json(body));
    header.body = Hex(crypto::seal_body(master_key, header, &json)?);
    crypto::sign_header(master_key, header)?;
    format::file_bytes(&format::to_json(header))
}

/// Opens and parses the body of a verified header.
pub(crate) fn open_body(master_key: &SecretBytes, header: &Header) -> Result<Body, Error> {
    crypto::check_header(master_key, header)?;
    let plain = crypto::open_body(master_key, header)?;
    let exposed = plain.expose();
    let body: Body = format::parse_canonical(format::unpad_body(&exposed)?)?;
    if header.version > 1 && (body.token.files.is_none() || body.fingerprint_key.is_none()) {
        return Err(Error::Altered);
    }
    let mut indexes: Vec<u32> = body.slot_info.iter().map(|record| record.index).collect();
    indexes.sort_unstable();
    let mut expected: Vec<u32> = header.slots.iter().map(|slot| slot.index).collect();
    expected.sort_unstable();
    if indexes != expected {
        return Err(Error::Altered);
    }
    Ok(body)
}

/// Records the identity of the keystore at `path` after a create or a new
/// master key. The file is already written, so a failure is only logged.
/// After a new master key, the store's record holds the new identity, and
/// the next open moves the path record. After a create, a path record of
/// another keystore makes the next open fail with [`Error::StoreChanged`].
fn bind_or_warn(freshness: &dyn FreshnessStore, path: &Path, identity: &StoreIdentity) {
    if let Err(error) = known_path(path).and_then(|known| freshness.bind(&known, identity)) {
        tracing::warn!(
            name: "keystore.freshness_bind_failed",
            target: "keymason_keystore",
            {
                exception.message = %error,
            },
            "the path record was not moved to this keystore"
        );
    }
}

/// The new file is already on disk. Leave the write pending if `finish`
/// fails so the next open can complete it and still reject the old copy.
fn finish_or_warn(freshness: &dyn FreshnessStore, to: &Anchor) {
    if let Err(error) = freshness.finish(to) {
        tracing::warn!(
            name: "keystore.freshness_finish_failed",
            target: "keymason_keystore",
            {
                exception.message = %error,
                keystore.store.generation = to.generation,
            },
            "the freshness record stays pending; the next open finishes it"
        );
    }
}

/// Logs one event for each row a change appended: the last rows of `audit`.
fn emit_rows(audit: &[AuditRow], actions: &[Action], generation: u64, head: &[u8]) {
    let head = hex::encode(head);
    let rows = &audit[audit.len().saturating_sub(actions.len())..];
    for (row, action) in rows.iter().zip(actions) {
        let record_mac = row.attributes.keystore.chain.record_mac.as_deref();
        action.log(generation, &head, record_mac.unwrap_or_default());
    }
}

/// Canonicalize the parent so aliases of the same directory share one
/// rollback record.
pub(crate) fn known_path(path: &Path) -> Result<PathBuf, Error> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::rejected("The keystore path has no file name."))?;
    Ok(std::fs::canonicalize(files::folder(path))?.join(name))
}

/// Fails as [`Error::NotExpectedStore`] unless `found` is the keystore the
/// caller pinned, if any.
fn check_expected(options: &OpenOptions<'_>, found: &StoreIdentity) -> Result<(), Error> {
    match options.expected {
        Some(expected)
            if expected.store_id != found.store_id
                || !crypto::same(&expected.commitment, &found.commitment) =>
        {
            Err(Error::NotExpectedStore)
        }
        _ => Ok(()),
    }
}

/// Check the records for both the path and the store ID before returning
/// the last recorded state.
///
/// # Errors
/// Returns [`Error::StoreChanged`] when either record is of another
/// keystore and the caller pinned none.
fn records_of(
    freshness: &dyn FreshnessStore,
    path: &Path,
    known_path: &Path,
    found: StoreIdentity,
    options: &OpenOptions<'_>,
) -> Result<(Option<StoreIdentity>, Option<Witness>), Error> {
    let witness = freshness.load(&found.store_id)?;
    // A new master key changes the commitment, so the identity of a
    // pending write counts as recorded too.
    let recorded = witness.is_some_and(|witness| {
        witness.current.identity == found
            || witness
                .pending
                .is_some_and(|pending| pending.identity == found)
    });
    // An explicit `expected` match authorizes the new identity at this path.
    let accepted = options.expected.is_some();
    let known = freshness.store_at(known_path)?;
    // A path record from before a new master key moves to the identity
    // the store's record holds.
    let path_changed = known
        .is_some_and(|known| known != found && !(known.store_id == found.store_id && recorded));
    // The same `store_id` under another master key is another keystore.
    let store_changed = witness.is_some() && !recorded;
    if !accepted && (path_changed || store_changed) {
        return Err(Error::StoreChanged {
            path: path.to_path_buf(),
            found,
        });
    }
    Ok((known, witness.filter(|_| recorded)))
}

/// A crash can leave a published write marked pending. Accepting the previous
/// state then could hide a rollback. Compare against the pending state
/// whenever one exists.
fn stale(anchor: &Anchor, witness: &Witness) -> Option<Error> {
    match witness.pending {
        Some(pending) if pending == *anchor => None,
        Some(pending) if witness.current == *anchor => {
            Some(if pending.generation > anchor.generation {
                Error::RolledBack {
                    found: anchor.generation,
                    expected: pending.generation,
                }
            } else {
                Error::Diverged
            })
        }
        None if witness.current == *anchor => None,
        _ => Some(not_fresh(anchor.generation, witness)),
    }
}

/// The error for a state at `generation` that is neither the current nor
/// the pending state of `witness`.
fn not_fresh(generation: u64, witness: &Witness) -> Error {
    let newest = witness
        .pending
        .map_or(witness.current.generation, |pending| pending.generation);
    if generation < witness.current.generation {
        Error::RolledBack {
            found: generation,
            expected: witness.current.generation,
        }
    } else if generation == witness.current.generation || generation >= newest {
        // The pending generation with another head is another history,
        // as is a generation the record never saw.
        Error::Diverged
    } else {
        Error::RolledBack {
            found: generation,
            expected: newest,
        }
    }
}

/// Apply the same identity and rollback checks during recovery as on open.
/// If the header MAC fails, the write count cannot establish which version
/// survived. Require `restore` when a record exists and leave it unchanged.
pub(crate) fn check_salvage_source(
    path: &Path,
    found: StoreIdentity,
    generation: u64,
    head: Option<[u8; MAC_BYTES]>,
    options: &OpenOptions<'_>,
) -> Result<(), Error> {
    check_expected(options, &found)?;
    let Some(freshness) = options.freshness else {
        return Ok(());
    };
    let (_, witness) = records_of(freshness, path, &known_path(path)?, found, options)?;
    let Some(witness) = witness else {
        return Ok(());
    };
    if options.restore {
        return Ok(());
    }
    let Some(head) = head else {
        let newest = witness
            .pending
            .map_or(witness.current.generation, |pending| pending.generation);
        return Err(Error::rejected(format!(
            "The damaged keystore's header does not verify, so it can't be compared with the newest state the freshness store saw. Its unverified generation is {generation} and the store saw generation {newest}: it may be an older copy. Salvage with restore to accept this copy."
        )));
    };
    let anchor = Anchor {
        identity: found,
        generation,
        head,
    };
    stale(&anchor, &witness).map_or(Ok(()), Err)
}

/// Fails when the file, secondary copy or token folder of `path` exists.
/// With `lock`, also fails when the lock file exists.
fn reject_existing(path: &Path, lock: bool) -> Result<(), Error> {
    let lock_path = lock.then(|| files::lock_path(path));
    for existing in [
        path.to_path_buf(),
        files::secondary_path(path),
        token::folder(path),
    ]
    .into_iter()
    .chain(lock_path)
    {
        match std::fs::symlink_metadata(&existing) {
            Ok(_) => {
                return Err(Error::Exists {
                    name: existing.display().to_string(),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// The writer lock coordinates writers but cannot prove that a name still
/// refers to the object this call created. Keep even empty folders.
fn report_failed_create(path: &Path, attempted_token: bool) {
    files::report_retained_lock(path);
    let folder = token::folder(path);
    if attempted_token
        && !matches!(std::fs::symlink_metadata(&folder), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        tracing::warn!(
            name: "keystore.token_folder_left",
            target: "keymason_keystore",
            {
                file.path = %folder.display(),
            },
            "creation failed. Check the token folder and use a fresh keystore path."
        );
    }
}

/// A keystore could overwrite another keystore's lock, secondary copy or token
/// directory. Reserve the suffixes used by those files and directories.
fn reject_companion_name(path: &Path) -> Result<(), Error> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::rejected("The keystore path has no file name."))?
        .to_string_lossy();
    if [
        files::LOCK_SUFFIX,
        files::SECONDARY_SUFFIX,
        token::FOLDER_SUFFIX,
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
    {
        return Err(Error::rejected(
            "A keystore name can't end in .lock, .secondary or .token, which name a keystore's companion files. Choose another name.",
        ));
    }
    Ok(())
}

fn storage_check(path: &Path, allow: bool) -> Result<(), Error> {
    match keymason::classify(path) {
        StorageKind::Local => Ok(()),
        _ if allow => Ok(()),
        kind => Err(Error::NetworkStorage { kind }),
    }
}

impl<'a> Keystore<'a> {
    /// The number of bytes [`Self::encrypt`] adds to the plaintext.
    pub const CIPHERTEXT_OVERHEAD: usize =
        CIPHERTEXT_MARKER.len() + VERSION_ID_BYTES + token::XAES_NONCE_BYTES + token::TAG_BYTES;

    /// Creates a keystore at `path` with one slot. It rejects an existing
    /// `path`, `<path>.secondary`, `<path>.token` or `<path>.lock`, and a
    /// name that ends in `.lock`, `.secondary` or `.token`. It publishes both
    /// copies with a rename that never replaces a file.
    ///
    /// A failed create keeps its lock file and any token folder. Check the
    /// reported paths and retry at a fresh path.
    ///
    /// # Errors
    /// - [`Error::Exists`] for an existing file
    /// - [`Error::Rejected`] for a companion file's name
    /// - the storage errors, and the slot kind's errors
    pub fn create(
        path: &Path,
        first: &NewSlot<'_>,
        options: &OpenOptions<'a>,
        change: &Change<'_>,
    ) -> Result<(Self, Created), Error> {
        Self::create_with(
            path,
            std::slice::from_ref(first),
            options,
            change,
            &NewToken::Empty,
        )
    }

    /// Creates a keystore with `new_slots`, numbered from 1, and
    /// `new_token`. Every slot is enrolled and the whole body is built
    /// before anything is published, so a step that fails publishes nothing.
    fn create_with(
        path: &Path,
        new_slots: &[NewSlot<'_>],
        options: &OpenOptions<'a>,
        change: &Change<'_>,
        new_token: &NewToken<'_>,
    ) -> Result<(Self, Created), Error> {
        reject_companion_name(path)?;
        let reason = check_reason(change)?;
        let module = token_module(options)?;
        // Check before slot setup and again under the lock.
        reject_existing(path, true)?;
        storage_check(path, options.allow_network_storage)?;
        if new_slots.len() > MAX_SLOTS {
            return Err(Error::rejected("A keystore holds at most 32 slots."));
        }
        let master_key = keymason::random_key(KEY_BYTES)?;
        let store_id = keymason::random_bytes(16)?;
        #[cfg(test)]
        let store_id = hooks::NEXT_STORE_ID
            .with(std::cell::Cell::take)
            .map_or(store_id, |id| id.to_vec());
        let mut enrolled = Vec::new();
        for (index, slot) in (1..).zip(new_slots) {
            enrolled.push(slots::enroll(slot, &store_id, index, &master_key)?);
        }
        let pins = Pins::random()?;
        let label = match new_token {
            NewToken::Empty => token::label_for(&store_id),
            NewToken::Salvaged(salvaged) => salvaged.token_label()?.to_owned(),
        };
        let token_record = TokenRecord {
            files: None,
            folder: token::FIRST_TOKENS.to_owned(),
            label,
            pending_destroys: Vec::new(),
            pins: pins.wrap(&master_key, &store_id)?,
            retired: Vec::new(),
        };
        let mut working = Working {
            header: Header {
                body: Hex::default(),
                commitment: Hex::default(),
                ext: None,
                format: format::FORMAT.to_owned(),
                generation: 1,
                mac: None,
                requires: Vec::new(),
                slots: Vec::new(),
                store_id: Hex(store_id.clone()),
                version: format::VERSION,
            },
            body: new_body(&master_key, &store_id, token_record)?,
            master_key,
            opening_slot: 1,
            reason,
            ordinary: false,
            archive: None,
            actions: Vec::new(),
            made: Vec::new(),
            destroy: Vec::new(),
            rekey: None,
        };
        working.record(
            Action::Created,
            attributes::Keystore {
                store: attributes::Store {
                    id: Some(hex::encode(&store_id)),
                },
                ..attributes::Keystore::default()
            },
        )?;
        let mut created = Created {
            anchor: None,
            slots: Vec::new(),
            recovery_keys: Vec::new(),
            left_out: Vec::new(),
        };
        for mut slot in enrolled {
            let index = slot.clear.index;
            if let Some(key) = slot.recovery_key.take() {
                created.recovery_keys.push((index, key));
            }
            let info = working.add(slot)?;
            working.record(
                Action::SlotAdded,
                attributes::Keystore {
                    slot: attributes::Slot {
                        alias: Some(info.alias.clone()),
                        index: Some(index),
                        kind: Some(info.kind.as_str().to_owned()),
                    },
                    ..attributes::Keystore::default()
                },
            )?;
            created.slots.push(info);
        }
        #[cfg(test)]
        hooks::run(&hooks::BEFORE_CREATE_LOCK, path);
        let _lock = files::create_lock(path, options.lock_timeout)?;
        reject_existing(path, false).inspect_err(|_| report_failed_create(path, false))?;
        let (token, working, size, anchor, left_out) =
            publish_created(path, &module, &pins, new_token, working, options)
                .inspect_err(|_| report_failed_create(path, true))?;
        // The path is bound only to a keystore that was written.
        if let Some(freshness) = options.freshness {
            finish_or_warn(freshness, &anchor);
            bind_or_warn(freshness, path, &anchor.identity);
        }
        let Working {
            header,
            body,
            master_key,
            actions,
            ..
        } = working;
        emit_rows(&body.audit, &actions, header.generation, &anchor.head);
        created.anchor = Some(anchor);
        created.left_out = left_out;
        let store = Self {
            path: path.to_path_buf(),
            header,
            body,
            master_key,
            token: Some(token),
            opening_slot: 1,
            options: *options,
            restore_from: None,
            size,
        };
        Ok((store, created))
    }

    /// Reads the clear fields of a keystore without a credential. Nothing it
    /// returns is authenticated.
    ///
    /// # Errors
    /// Returns [`Error::Corrupted`] when line 1 can't be parsed, and
    /// [`Error::Io`] when the file can't be read.
    pub fn inspect(path: &Path) -> Result<FileInfo, Error> {
        let bytes = files::read_file(path)?;
        let checksum_ok = format::split_file(&bytes).is_ok();
        let line1 = bytes
            .split(|byte| *byte == b'\n')
            .next()
            .ok_or(Error::Corrupted)?;
        format::check_header_budget(line1)?;
        let header: Header = serde_json::from_slice(line1).map_err(|_| Error::Corrupted)?;
        let secondary = match files::read_file(&files::secondary_path(path)) {
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                SecondaryStatus::Missing
            }
            Ok(other) if other == bytes => SecondaryStatus::Same,
            // As on open, a copy of an unknown version is a damaged one.
            Ok(other) if parse_copy(&other).is_ok() => SecondaryStatus::Different,
            _ => SecondaryStatus::Damaged,
        };
        let slots = header
            .slots
            .iter()
            .map(|slot| {
                Ok(ClearSlotInfo {
                    index: slot.index,
                    kind: SlotKind::parse(&slot.kind)?,
                    uri: slot.uri.clone(),
                    token_serial: slot.token_serial.clone(),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(FileInfo {
            version: header.version,
            requires: header.requires.clone(),
            identity: StoreIdentity {
                store_id: fixed(&header.store_id)?,
                commitment: fixed(&header.commitment)?,
            },
            generation: header.generation,
            head: fixed(header.mac.as_ref().ok_or(Error::Corrupted)?)?,
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            slots,
            checksum_ok,
            secondary,
            temporary_files: files::temporary_files(path),
        })
    }

    /// Opens a keystore with one credential. Opening never writes the file.
    ///
    /// # Errors
    /// Returns the unlock errors, the file-state errors such as
    /// [`Error::Corrupted`], [`Error::Altered`], [`Error::NotExpectedStore`],
    /// [`Error::StoreChanged`], [`Error::RolledBack`] and
    /// [`Error::Diverged`], and [`Error::Io`].
    pub fn open(
        path: &Path,
        credential: &Credential<'_>,
        options: &OpenOptions<'a>,
    ) -> Result<Self, Error> {
        // A failed credential must never trigger a retry against an older
        // copy. Use the secondary only if the primary is missing or damaged.
        let copies = read_copies(path)?;
        let mut unlocked: Option<(ClearSlot, u32, SecretBytes)> = None;
        let mut last_error = Error::Corrupted;
        for copy in copies {
            let reuse = unlocked.as_ref().and_then(|(slot, index, master_key)| {
                copy.header
                    .slots
                    .iter()
                    .any(|candidate| candidate == slot)
                    .then(|| SecretBytes::from_slice(&master_key.expose()).map(|key| (*index, key)))
            });
            let (index, master_key) = match reuse {
                Some(found) => found?,
                None => {
                    let (index, master_key) = match slots::unlock(&copy.header, credential, options)
                    {
                        Ok(unlocked) => unlocked,
                        Err(error @ (Error::Altered | Error::Corrupted)) => {
                            last_error = error;
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    let slot = copy
                        .header
                        .slots
                        .iter()
                        .find(|slot| slot.index == index)
                        .cloned()
                        .ok_or(Error::Corrupted)?;
                    unlocked = Some((slot, index, SecretBytes::from_slice(&master_key.expose())?));
                    (index, master_key)
                }
            };
            match Self::finish_open(path, copy, index, master_key, options) {
                Ok(store) => return Ok(store),
                Err(error @ (Error::Altered | Error::Corrupted)) => last_error = error,
                Err(error) => return Err(error),
            }
        }
        Err(last_error)
    }

    fn finish_open(
        path: &Path,
        copy: Copy,
        opening_slot: u32,
        master_key: SecretBytes,
        options: &OpenOptions<'a>,
    ) -> Result<Self, Error> {
        Self::finish_open_with(path, copy, opening_slot, master_key, options, false)
    }

    /// A writer can temporarily leave the token directory out of sync with
    /// the file. If the caller lacks the writer lock, wait for the write to
    /// finish and reread the file before checking the token.
    fn finish_open_with(
        path: &Path,
        copy: Copy,
        opening_slot: u32,
        master_key: SecretBytes,
        options: &OpenOptions<'a>,
        locked: bool,
    ) -> Result<Self, Error> {
        let header = copy.header;
        if !crypto::same(
            &crypto::commitment(&master_key, &header.store_id.0)?,
            &header.commitment.0,
        ) {
            return Err(Error::Altered);
        }
        let anchor = anchor_of(&header)?;
        check_expected(options, &anchor.identity)?;
        let body = open_body(&master_key, &header)?;
        verify_chain(&master_key, &header.store_id.0, &body)?;
        let tokens = token::tokens_folder(path, &body.token.folder)?;
        // Reject an unsafe token directory before recording a first open.
        token::checked_folder(&tokens)?;
        if let Err(error) = check_token_files(path, &master_key, &header.store_id.0, &body) {
            if locked {
                return Err(error);
            }
            let _lock = files::lock(path, options.lock_timeout)?;
            let copy = authenticated_copy(path, &master_key)?;
            return Self::finish_open_with(path, copy, opening_slot, master_key, options, true);
        }
        let restore_from = Self::check_fresh(path, &anchor, options)?;
        let pins = Pins::unwrap(&body.token.pins, &master_key, &header.store_id.0)?;
        let token = Token::open(&token_module(options)?, &tokens, &body.token.label, &pins)?;
        #[cfg(test)]
        hooks::RELEASED.with(|released| released.set(released.get() + 1));
        tracing::info!(
            name: "keystore.unlocked",
            target: "keymason_keystore",
            {
                keystore.slot.index = opening_slot,
                keystore.store.generation = header.generation,
            },
            "keystore unlocked"
        );
        let size = copy.bytes.len();
        if size > WARN_BYTES {
            tracing::warn!(
                name: "keystore.file_oversized",
                target: "keymason_keystore",
                {
                    file.size = size,
                },
                "keystore file is over 8 MiB"
            );
        }
        Ok(Self {
            path: path.to_path_buf(),
            header,
            body,
            master_key,
            token: Some(token),
            opening_slot,
            options: *options,
            restore_from,
            size,
        })
    }

    /// Record the first open. On later opens, check the identity at this path
    /// and the last write for this store ID. Return the previous record only
    /// when the caller must accept a restore.
    fn check_fresh(
        path: &Path,
        anchor: &Anchor,
        options: &OpenOptions<'_>,
    ) -> Result<Option<Anchor>, Error> {
        let Some(freshness) = options.freshness else {
            return Ok(None);
        };
        let found = anchor.identity;
        let known_path = known_path(path)?;
        let (known, mut witness) = records_of(freshness, path, &known_path, found, options)?;
        if known != Some(found) {
            freshness.bind(&known_path, &found)?;
        }
        if witness.is_none() {
            freshness.accept_new(anchor, options.expected.is_some())?;
            // Another caller may have recorded the keystore during
            // `accept_new`. Compare against the record now in the store.
            witness = records_of(freshness, path, &known_path, found, options)?.1;
        }
        let Some(witness) = witness else {
            return Ok(None);
        };
        let Some(error) = stale(anchor, &witness) else {
            if witness.pending.as_ref() == Some(anchor) {
                finish_or_warn(freshness, anchor);
            }
            return Ok(None);
        };
        if options.restore {
            // The restore replaces the newest state the store saw.
            return Ok(Some(witness.pending.unwrap_or(witness.current)));
        }
        Err(error)
    }

    /// Test a recovery credential without returning a keystore handle or
    /// rewriting the keystore file.
    ///
    /// Like [`Keystore::open`], this can update the SoftHSM2 token directory
    /// and record the first open in the [`FreshnessStore`].
    ///
    /// # Errors
    /// Returns the errors of [`Keystore::open`].
    pub fn check_slot(
        path: &Path,
        credential: &Credential<'_>,
        options: &OpenOptions<'_>,
    ) -> Result<SlotInfo, Error> {
        let store = Keystore::open(path, credential, options)?;
        store
            .slots()
            .into_iter()
            .find(|slot| slot.index == store.opening_slot)
            .ok_or(Error::Corrupted)
    }

    /// Identity and write state used to detect substitution or rollback.
    #[must_use]
    pub fn anchor(&self) -> Anchor {
        // A handle only holds headers that passed `anchor_of`.
        anchor_of(&self.header).unwrap_or(Anchor {
            identity: StoreIdentity {
                store_id: [0; 16],
                commitment: [0; 48],
            },
            generation: 0,
            head: [0; 48],
        })
    }

    /// Return `true` if the file changed and the current master key unlocked it.
    /// Check for rollback even if the file still matches this handle.
    ///
    /// # Errors
    /// - [`Error::ReunlockRequired`] when the master key or the opening slot
    ///   changed
    /// - the file-state errors, such as [`Error::RolledBack`] when the file
    ///   was put back to the state this handle holds after a newer one
    pub fn refresh(&mut self) -> Result<bool, Error> {
        let copy = match authenticated_copy(&self.path, &self.master_key) {
            Ok(copy) => copy,
            Err(Error::Altered) => {
                // A new master key changes the commitment. Anything else is
                // a changed file.
                let primary = read_copies(&self.path)?.remove(0);
                return Err(
                    if crypto::same(
                        &crypto::commitment(&self.master_key, &primary.header.store_id.0)?,
                        &primary.header.commitment.0,
                    ) {
                        Error::Altered
                    } else {
                        Error::ReunlockRequired
                    },
                );
            }
            Err(error) => return Err(error),
        };
        if copy.header.generation == self.header.generation && copy.header.mac == self.header.mac {
            // Unchanged for this handle is not current: the file may have
            // been put back to the state this handle holds.
            if let Some(restore_from) =
                Self::check_fresh(&self.path, &self.anchor(), &self.options)?
            {
                self.restore_from = Some(restore_from);
            }
            return Ok(false);
        }
        let opening = self
            .header
            .slots
            .iter()
            .find(|slot| slot.index == self.opening_slot);
        let still = copy
            .header
            .slots
            .iter()
            .find(|slot| slot.index == self.opening_slot);
        if opening.is_none()
            || opening != still
            || copy.header.store_id != self.header.store_id
            || !crypto::same(
                &crypto::commitment(&self.master_key, &copy.header.store_id.0)?,
                &copy.header.commitment.0,
            )
        {
            return Err(Error::ReunlockRequired);
        }
        let master_key = SecretBytes::from_slice(&self.master_key.expose())?;
        let refreshed = Self::finish_open(
            &self.path,
            copy,
            self.opening_slot,
            master_key,
            &self.options,
        )?;
        *self = refreshed;
        Ok(true)
    }

    /// Lists enrolled slots without exposing the credentials that unlock them.
    #[must_use]
    pub fn slots(&self) -> Vec<SlotInfo> {
        self.header
            .slots
            .iter()
            .filter_map(|slot| {
                let record = self
                    .body
                    .slot_info
                    .iter()
                    .find(|record| record.index == slot.index);
                slot_info(slot, record).ok()
            })
            .collect()
    }

    /// Every version of every key.
    #[must_use]
    pub fn keys(&self) -> Vec<KeyInfo> {
        self.body
            .keys
            .iter()
            .flat_map(|key| {
                key.versions
                    .iter()
                    .filter_map(move |version| key_info(key, version).ok())
            })
            .collect()
    }

    fn check_released(&self) -> Result<(), Error> {
        if self.restore_from.is_some() {
            return Err(Error::rejected(
                "This handle was opened to accept a restore. Call accept_restore, then open the keystore again.",
            ));
        }
        Ok(())
    }

    /// The key `name`, its version `version` and its token object records,
    /// for an operation of `algorithm`.
    fn version_objects(
        &self,
        name: &str,
        algorithm: KeyAlgorithm,
        version: impl Fn(&VersionRecord) -> bool,
    ) -> Result<Selected, Error> {
        self.check_released()?;
        let key = self
            .body
            .keys
            .iter()
            .find(|key| key.name == name)
            .ok_or_else(|| Error::NotFound {
                name: name.to_owned(),
            })?;
        if KeyAlgorithm::parse(&key.kind)? != algorithm {
            return Err(Error::rejected(format!(
                "{name} is a {} key. Use the operation of its algorithm.",
                key.kind
            )));
        }
        let record = key
            .versions
            .iter()
            .find(|record| version(record))
            .ok_or_else(|| Error::NotFound {
                name: name.to_owned(),
            })?;
        Ok(Selected {
            info: key_info(key, record)?,
            version_id: record.version_id.0.clone(),
            objects: unwrap_objects(&self.master_key, &self.header.store_id.0, key, record)?,
            // A format 1 file holds format 1 versions only.
            legacy_ciphertexts: record.legacy_ciphertexts || self.header.version == 1,
        })
    }

    /// The active version of `name`, for an operation that applies
    /// protection.
    fn active(&self, name: &str, algorithm: KeyAlgorithm) -> Result<Selected, Error> {
        self.version_objects(name, algorithm, |record| {
            record.state == KeyState::Active.as_str()
        })
    }

    /// The version a ciphertext or tag names, for an operation that
    /// processes protected data: active, deactivated or compromised.
    fn named<'d>(
        &self,
        name: &str,
        algorithm: KeyAlgorithm,
        data: &'d [u8],
    ) -> Result<(Selected, &'d [u8]), Error> {
        if data.len() < VERSION_ID_BYTES {
            return Err(Error::Altered);
        }
        let (id, rest) = data.split_at(VERSION_ID_BYTES);
        let selected = self
            .version_objects(name, algorithm, |record| record.version_id.0 == id)
            .map_err(|error| match error {
                // Even destroyed versions retain their identifiers. An unknown
                // ID therefore indicates a different key or a modified
                // identifier.
                Error::NotFound { .. } if self.body.keys.iter().any(|key| key.name == name) => {
                    Error::Altered
                }
                other => other,
            })?;
        Ok((selected, rest))
    }

    /// Encrypts with the active key version and authenticates `aad`.
    ///
    /// The output uses extended-nonce AES in Galois/Counter Mode
    /// (XAES-256-GCM) from the Community Cryptography Specification Project
    /// (C2SP). Fields appear in this order.
    ///
    /// - a 4-byte marker
    /// - the version identifier
    /// - a 24-byte nonce from the token
    /// - the ciphertext
    /// - the 16-byte tag
    ///
    /// The tag covers the marker, version number, version ID and nonce.
    /// Changing the version invalidates the tag even if both versions
    /// contain the same key bytes.
    ///
    /// XAES derives a key for each message from the version key and nonce.
    /// See the [XAES-256-GCM specification](https://c2sp.org/XAES-256-GCM)
    /// for message and key usage limits.
    ///
    /// # Errors
    /// - [`Error::NotFound`] for an unknown name, or a key without an active
    ///   version
    /// - [`Error::Rejected`] for a key of another algorithm
    /// - [`Error::Altered`] when the token object does not match the file
    pub fn encrypt(&self, name: &str, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let Selected {
            info,
            version_id,
            objects,
            ..
        } = self.active(name, KeyAlgorithm::Aes256Gcm)?;
        let token = self.token()?;
        let nonce = token.random(token::XAES_NONCE_BYTES)?;
        let bound = bound_aad(info.version, &version_id, &nonce, aad);
        let sealed = token.encrypt(&info.name, &version_id, &objects, &nonce, plaintext, &bound)?;
        Ok([&CIPHERTEXT_MARKER[..], &version_id, &nonce, &sealed].concat())
    }

    /// Decrypt data from [`Keystore::encrypt`] with the version named in the
    /// ciphertext. Deactivated and compromised versions remain available to
    /// read old data.
    ///
    /// Format 1 uses AES-256-GCM with a 12-byte nonce and authenticates only
    /// `aad` as associated data. Only format 1 versions and imported versions
    /// can read those ciphertexts.
    ///
    /// # Errors
    /// - [`Error::Altered`] when the ciphertext or `aad` changed, the version
    ///   identifier at its start included. An identifier that matches no
    ///   version of `name` was changed, or comes from another key or
    ///   keystore.
    /// - [`Error::NotFound`] when the keystore lacks a key `name`
    /// - [`Error::Destroyed`] for a destroyed version
    /// - the errors of [`Keystore::encrypt`]
    pub fn decrypt(
        &self,
        name: &str,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<(KeyInfo, SecretBytes), Error> {
        let marked = ciphertext
            .strip_prefix(&CIPHERTEXT_MARKER[..])
            .filter(|rest| self.names_version(name, rest));
        let (selected, current) = match marked {
            Some(rest) => (self.named(name, KeyAlgorithm::Aes256Gcm, rest)?, true),
            None => (
                self.named(name, KeyAlgorithm::Aes256Gcm, ciphertext)?,
                false,
            ),
        };
        let (
            Selected {
                info,
                version_id,
                objects,
                legacy_ciphertexts,
            },
            body,
        ) = selected;
        let token = self.token()?;
        let plain = if current {
            let (nonce, sealed) = body
                .split_at_checked(token::XAES_NONCE_BYTES)
                .ok_or(Error::Altered)?;
            let bound = bound_aad(info.version, &version_id, nonce, aad);
            token.decrypt(&info.name, &version_id, &objects, nonce, sealed, &bound)?
        } else {
            if !legacy_ciphertexts {
                return Err(Error::Altered);
            }
            let (nonce, sealed) = body
                .split_at_checked(token::NONCE_BYTES)
                .ok_or(Error::Altered)?;
            token.decrypt(&info.name, &version_id, &objects, nonce, sealed, aad)?
        };
        Ok((info, plain))
    }

    fn names_version(&self, name: &str, data: &[u8]) -> bool {
        data.get(..VERSION_ID_BYTES).is_some_and(|id| {
            self.body
                .keys
                .iter()
                .filter(|key| key.name == name)
                .flat_map(|key| &key.versions)
                .any(|version| version.version_id.0 == id)
        })
    }

    /// Returns the active version ID followed by the HMAC-SHA-384 tag for `data`.
    ///
    /// # Errors
    /// Returns the errors of [`Keystore::encrypt`].
    pub fn mac(&self, name: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
        let Selected {
            info,
            version_id,
            objects,
            ..
        } = self.active(name, KeyAlgorithm::HmacSha384)?;
        let tag = self.token()?.mac(&info.name, &version_id, &objects, data)?;
        Ok([version_id, tag].concat())
    }

    /// Verify a tag from [`Keystore::mac`]. A truncated tag returns `false`.
    ///
    /// The tag can identify a deactivated or compromised version. Check the
    /// returned [`KeyInfo`] for its state.
    ///
    /// # Errors
    /// - [`Error::Altered`] for a tag without a version identifier, or with
    ///   one that matches no version of `name`
    /// - [`Error::NotFound`] when the keystore lacks a key `name`
    /// - [`Error::Destroyed`] for a destroyed version
    /// - the errors of [`Keystore::encrypt`]
    pub fn verify_mac(
        &self,
        name: &str,
        data: &[u8],
        tag: &[u8],
    ) -> Result<(KeyInfo, bool), Error> {
        let (
            Selected {
                info,
                version_id,
                objects,
                ..
            },
            tag,
        ) = self.named(name, KeyAlgorithm::HmacSha384, tag)?;
        // A shorter check value must never pass as a full tag.
        if tag.len() != MAC_BYTES {
            return Ok((info, false));
        }
        let valid = self
            .token()?
            .verify_mac(&info.name, &version_id, &objects, data, tag)?;
        Ok((info, valid))
    }

    /// Sign `message` with the active version of `name`. The composite
    /// signature follows Request for Comments (RFC) 10073 and combines two
    /// signatures.
    ///
    /// - the Module-Lattice-Based Digital Signature Algorithm (ML-DSA), with
    ///   ML-DSA-65
    /// - the Elliptic Curve Digital Signature Algorithm (ECDSA), with P-384
    ///
    /// Check it with [`Keystore::public_key`] of the returned version.
    ///
    /// # Errors
    /// Returns the errors of [`Keystore::encrypt`].
    pub fn sign(&self, name: &str, message: &[u8]) -> Result<(KeyInfo, Vec<u8>), Error> {
        let Selected {
            info,
            version_id,
            objects,
            ..
        } = self.active(name, KeyAlgorithm::MlDsa65EcdsaP384)?;
        let signature = self
            .token()?
            .sign(&info.name, &version_id, &objects, message)?;
        Ok((info, signature))
    }

    /// Exports the composite public key for a specific signing key version.
    ///
    /// # Errors
    /// Returns [`Error::NotFound`] for an unknown name or version,
    /// [`Error::Destroyed`] for a destroyed version, and the errors of
    /// [`Keystore::encrypt`].
    pub fn public_key(&self, name: &str, version: u32) -> Result<keymason::VerifyingKey, Error> {
        let selected = self.version_objects(name, KeyAlgorithm::MlDsa65EcdsaP384, |record| {
            record.version == version
        })?;
        self.token()?
            .public_key(&selected.info.name, &selected.version_id, &selected.objects)
    }

    /// The file on disk, read under the writer lock: it must still be the
    /// state this handle read.
    ///
    /// # Errors
    /// Returns [`Error::Conflict`] when another write came first, and the
    /// environment errors of reading it.
    fn current_copy(&self) -> Result<Copy, Error> {
        let disk = match authenticated_copy(&self.path, &self.master_key) {
            Ok(copy) => copy,
            Err(error @ Error::Environment { .. }) => return Err(error),
            Err(_) => return Err(Error::Conflict),
        };
        if disk.header.generation != self.header.generation || disk.header.mac != self.header.mac {
            return Err(Error::Conflict);
        }
        Ok(disk)
    }

    /// Removes the token objects of a version. False, and logged as
    /// `keystore.token_object_left`, when they may still be there.
    fn destroy_or_warn(&self, version_id: &[u8], parts: &[Part], event: &str) -> bool {
        match self
            .token()
            .and_then(|token| token.destroy(version_id, parts))
        {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(
                    name: "keystore.token_object_left",
                    target: "keymason_keystore",
                    {
                        exception.message = %error,
                        event = event,
                    },
                    "a token object was left; verify lists it"
                );
                false
            }
        }
    }

    /// Returns the token attached to this handle.
    ///
    /// # Errors
    /// Returns [`Error::Rejected`] when a new master key could not open it
    /// again.
    fn token(&self) -> Result<&Token, Error> {
        self.token.as_ref().ok_or_else(|| {
            Error::rejected(
                "The keystore's token did not open again after the new master key. Open the keystore again.",
            )
        })
    }

    /// Reopens the token after a master key change. If this fails, the
    /// next operation requires the caller to reopen the keystore.
    fn reopen_token(&mut self) {
        let opened = Pins::unwrap(
            &self.body.token.pins,
            &self.master_key,
            &self.header.store_id.0,
        )
        .and_then(|pins| {
            check_token_files(
                &self.path,
                &self.master_key,
                &self.header.store_id.0,
                &self.body,
            )?;
            let tokens = token::tokens_folder(&self.path, &self.body.token.folder)?;
            Token::open(
                &token_module(&self.options)?,
                &tokens,
                &self.body.token.label,
                &pins,
            )
        });
        self.token = opened
            .inspect_err(|error| {
                tracing::warn!(
                    name: "keystore.token_reopen_failed",
                    target: "keymason_keystore",
                    {
                        exception.message = %error,
                    },
                    "the token did not open again; open the keystore again"
                );
            })
            .ok();
    }

    /// SoftHSM2 can serve only one directory per process. Close the active
    /// token before clearing retired tokens. If another handle still uses it,
    /// defer all removals. Return the tokens that still need cleanup.
    fn wipe_retired(&mut self, retired: Vec<RetiredToken>) -> Vec<RetiredToken> {
        let module = token_module(&self.options).and_then(|module| {
            if self.token.as_ref().is_some_and(Token::alone) {
                Ok(module)
            } else {
                Err(Error::rejected(
                    "Another handle of this process uses the keystore's token. Close it, then write again.",
                ))
            }
        });
        let module = match module {
            Ok(module) => module,
            Err(error) => {
                token::wipe_failed(&token::folder(&self.path), &error);
                return retired;
            }
        };
        self.token = None;
        let left = retired
            .into_iter()
            .filter(|entry| {
                match Pins::unwrap(&entry.pins, &self.master_key, &self.header.store_id.0) {
                    Ok(pins) => !Self::wipe_or_warn(
                        &self.path,
                        &module,
                        &self.body.token.label,
                        &entry.folder,
                        entry.files.as_deref(),
                        &pins,
                    ),
                    Err(error) => {
                        token::wipe_failed(&token::folder(&self.path), &error);
                        true
                    }
                }
            })
            .collect();
        self.reopen_token();
        left
    }

    /// Hold the writer lock until the caller commits or drops the change.
    /// Verify that the file and token directory still match the last write
    /// before removing retired objects or upgrading format 1 to format 2.
    ///
    /// # Errors
    /// Returns [`Error::Conflict`] when another write came first, and
    /// [`Error::Rejected`] when the token folder changed since the last write.
    fn working(&mut self, change: &Change<'_>) -> Result<(Working, files::WriterLock), Error> {
        let reason = check_reason(change)?;
        let lock = files::lock(&self.path, self.options.lock_timeout)?;
        self.current_copy()?;
        check_token_files(
            &self.path,
            &self.master_key,
            &self.header.store_id.0,
            &self.body,
        )?;
        let mut body = self.body.clone();
        let retired = std::mem::take(&mut body.token.retired);
        if !retired.is_empty() {
            body.token.retired = self.wipe_retired(retired);
        }
        let pending = std::mem::take(&mut body.token.pending_destroys);
        body.token.pending_destroys = pending
            .into_iter()
            .filter(|version_id| {
                let parts = body
                    .keys
                    .iter()
                    .find(|key| key.versions.iter().any(|v| v.version_id == *version_id))
                    .and_then(|key| KeyAlgorithm::parse(&key.kind).ok())
                    .map_or(&[][..], KeyAlgorithm::parts);
                !self.destroy_or_warn(&version_id.0, parts, "keystore.token_destroy_failed")
            })
            .collect();
        let mut working = Working {
            header: self.header.clone(),
            body,
            master_key: SecretBytes::from_slice(&self.master_key.expose())?,
            opening_slot: self.opening_slot,
            reason,
            ordinary: false,
            archive: None,
            actions: Vec::new(),
            made: Vec::new(),
            destroy: Vec::new(),
            rekey: None,
        };
        if working.header.version < format::VERSION {
            self.migrate(&mut working)?;
        }
        Ok((working, lock))
    }

    /// Moves `working` from format 1 to format 2. The commitments of
    /// imported material are keyed. Each AES version keeps decrypting format
    /// 1 ciphertexts. Each HMAC version gets the format 2 check value once
    /// the format 1 value matches. A version whose objects are gone or
    /// changed keeps the format 1 value, as every use of it fails anyway.
    fn migrate(&self, working: &mut Working) -> Result<(), Error> {
        let store_id = working.store_id();
        if working.body.fingerprint_key.is_none() {
            working.body.fingerprint_key =
                Some(new_fingerprint_key(&working.master_key, &store_id)?);
            let key = fingerprint_key(&working.master_key, &store_id, &working.body)?;
            for version in working
                .body
                .keys
                .iter_mut()
                .flat_map(|key| &mut key.versions)
            {
                if let Some(plain) = &version.material_commitment {
                    version.material_commitment = Some(keyed_commitment(&key, &plain.0)?);
                }
            }
        }
        for key in &mut working.body.keys {
            if key.kind == KeyAlgorithm::Aes256Gcm.as_str() {
                for version in &mut key.versions {
                    version.legacy_ciphertexts = true;
                }
            }
        }
        let token = self.token()?;
        let mut renewed = Vec::new();
        for (key_at, key) in working.body.keys.iter().enumerate() {
            if key.kind != KeyAlgorithm::HmacSha384.as_str() {
                continue;
            }
            for (version_at, version) in key.versions.iter().enumerate() {
                if version.wrapped.is_none() {
                    continue;
                }
                let objects = unwrap_objects(&working.master_key, &store_id, key, version)?;
                match token.renewed(&key.name, &version.version_id.0, &objects) {
                    Ok(objects) => renewed.push((
                        key_at,
                        version_at,
                        working.wrap_objects(
                            &key.name,
                            KeyAlgorithm::HmacSha384,
                            version.version,
                            &version.version_id.0,
                            &objects,
                        )?,
                    )),
                    Err(error @ (Error::Altered | Error::KeyMaterialMissing { .. })) => {
                        tracing::warn!(
                            name: "keystore.check_value_kept",
                            target: "keymason_keystore",
                            {
                                exception.message = %error,
                                keystore.key.name = %key.name,
                                keystore.key.version = version.version,
                            },
                            "a version whose token objects do not match keeps its format 1 check value"
                        );
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        for (key_at, version_at, wrapped) in renewed {
            working.body.keys[key_at].versions[version_at].wrapped = Some(wrapped);
        }
        working.header.version = format::VERSION;
        Ok(())
    }

    /// Applies any number of changes in one atomic write, one audit row per
    /// change. If `f` fails, nothing is written.
    ///
    /// Reserve space for emergency changes when the file reaches 16 MiB. Only
    /// writes limited to marking versions compromised, removing slots or
    /// changing passwords can grow the file to 32 MiB.
    ///
    /// # Errors
    /// Returns the error of `f`, and the write errors such as
    /// [`Error::Conflict`] and [`Error::LockTimeout`].
    pub fn edit<T>(
        &mut self,
        change: &Change<'_>,
        f: impl FnOnce(&mut Edit<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.check_released()?;
        let (mut working, lock) = self.working(change)?;
        let result = f(&mut Edit {
            working: &mut working,
            token: self.token()?,
        });
        let made = std::mem::take(&mut working.made);
        let mut committed = false;
        let written = result.and_then(|result| {
            if working.body.audit.len() != self.body.audit.len() {
                let cap = if working.ordinary {
                    MAX_ORDINARY_BYTES
                } else {
                    MAX_FILE_BYTES
                };
                self.commit(working, cap, None, &lock)?;
                committed = true;
            }
            Ok(result)
        });
        // The objects of a change that was not written are listed nowhere.
        // A written change removed its destroyed versions' objects itself.
        if !committed {
            for (version_id, parts) in made {
                self.destroy_or_warn(&version_id, parts, "keystore.token_cleanup_failed");
            }
        }
        written
    }

    /// Adds a key. See [`Edit::create_key`].
    ///
    /// # Errors
    /// Returns the errors of [`Edit::create_key`] and [`Keystore::edit`].
    pub fn create_key(
        &mut self,
        name: &str,
        algorithm: KeyAlgorithm,
        material: NewMaterial<'_>,
        change: &Change<'_>,
    ) -> Result<KeyInfo, Error> {
        self.edit(change, |edit| edit.create_key(name, algorithm, material))
    }

    /// Rotates a key. See [`Edit::rotate_key`].
    ///
    /// # Errors
    /// Returns the errors of [`Edit::rotate_key`] and [`Keystore::edit`].
    pub fn rotate_key(
        &mut self,
        name: &str,
        material: NewMaterial<'_>,
        change: &Change<'_>,
    ) -> Result<KeyInfo, Error> {
        self.edit(change, |edit| edit.rotate_key(name, material))
    }

    /// Imports a version. See [`Edit::import_version`].
    ///
    /// # Errors
    /// Returns the errors of [`Edit::import_version`] and [`Keystore::edit`].
    pub fn import_version(
        &mut self,
        name: &str,
        version: ImportedVersion<'_>,
        change: &Change<'_>,
    ) -> Result<KeyInfo, Error> {
        self.edit(change, |edit| edit.import_version(name, version))
    }

    /// Moves a version's state forward. See [`Edit::set_key_state`].
    ///
    /// # Errors
    /// Returns the errors of [`Edit::set_key_state`] and [`Keystore::edit`].
    pub fn set_key_state(
        &mut self,
        name: &str,
        version: u32,
        state: KeyState,
        change: &Change<'_>,
    ) -> Result<KeyInfo, Error> {
        self.edit(change, |edit| edit.set_key_state(name, version, state))
    }

    /// Mark the version as destroyed. See [`Edit::destroy_key`] for cleanup and backup limits.
    ///
    /// # Errors
    /// Returns the errors of [`Edit::destroy_key`] and [`Keystore::edit`].
    pub fn destroy_key(
        &mut self,
        name: &str,
        version: u32,
        confirm: &str,
        change: &Change<'_>,
    ) -> Result<KeyInfo, Error> {
        self.edit(change, |edit| edit.destroy_key(name, version, confirm))
    }

    /// Adds a slot. See [`Edit::add_slot`]. The result holds the new anchor.
    ///
    /// # Errors
    /// Returns the errors of [`Edit::add_slot`] and [`Keystore::edit`].
    pub fn add_slot(&mut self, slot: &NewSlot<'_>, change: &Change<'_>) -> Result<Created, Error> {
        let mut created = self.edit(change, |edit| edit.add_slot(slot))?;
        created.anchor = Some(self.anchor());
        Ok(created)
    }

    /// Removes a slot. See [`Edit::kill_slot`].
    ///
    /// # Errors
    /// Returns the errors of [`Edit::kill_slot`] and [`Keystore::edit`].
    pub fn kill_slot(
        &mut self,
        slot: SlotSelector<'_>,
        allow_self: bool,
        change: &Change<'_>,
    ) -> Result<SlotInfo, Error> {
        self.edit(change, |edit| edit.kill_slot(slot, allow_self))
    }

    /// Changes a password. See [`Edit::change_password`].
    ///
    /// # Errors
    /// Returns the errors of [`Edit::change_password`] and [`Keystore::edit`].
    pub fn change_password(
        &mut self,
        slot: SlotSelector<'_>,
        new: &keymason::SecretString,
        change: &Change<'_>,
    ) -> Result<SlotInfo, Error> {
        self.edit(change, |edit| edit.change_password(slot, new))
    }

    /// A stale handle could overwrite a newer generation. Recheck the file
    /// under the writer lock and save the updated token directory listing.
    fn commit(
        &mut self,
        working: Working,
        cap: usize,
        restored: Option<Anchor>,
        _lock: &files::WriterLock,
    ) -> Result<(), Error> {
        storage_check(&self.path, self.options.allow_network_storage)?;
        let Working {
            mut header,
            mut body,
            master_key,
            opening_slot,
            archive,
            actions,
            destroy,
            rekey,
            ..
        } = working;
        header.generation = self.header.generation + 1;
        let identity = self.anchor().identity;
        let from = restored.unwrap_or_else(|| self.anchor());
        let disk = self.current_copy()?;
        // A rolled-back file can still match an old handle. Check the last
        // recorded write unless a restore already supplied it.
        if let (Some(freshness), None) = (self.options.freshness, restored)
            && let Some(witness) = freshness.load(&from.identity.store_id)?
            && let Some(error) = stale(&from, &witness)
        {
            return Err(error);
        }
        // Recheck the old token directory before retiring it so cleanup cannot
        // load files added since the last write.
        if rekey.is_some()
            && let Some(retired) = body
                .token
                .retired
                .iter_mut()
                .find(|entry| entry.folder == self.body.token.folder)
        {
            retired.files = Some(token::list_files(&token::tokens_folder(
                &self.path,
                &retired.folder,
            )?)?);
        }
        // Hold the writer lock while rekeying the copy so another writer
        // cannot change the source before publication.
        let mut rekeyed = None;
        let mut published = match &rekey {
            Some((old, new)) => self
                .rekey_token(&body, old, new)
                .map(|module| rekeyed = Some(module)),
            None => Ok(()),
        };
        let mut sealed = None;
        published = published.and_then(|()| {
            let previous = self
                .body
                .token
                .files
                .as_deref()
                .filter(|_| self.body.token.folder == body.token.folder);
            body.token.files = Some(record_token_files(
                &self.path,
                &master_key,
                &header.store_id.0,
                &body,
                previous,
            )?);
            let bytes = seal(&master_key, &mut header, &body)?;
            if bytes.len() > cap {
                return Err(Error::SizeCap {
                    size: bytes.len(),
                    cap,
                });
            }
            sealed = Some((anchor_of(&header)?, bytes));
            Ok(())
        });
        // The archive is created only after the conflict check, by an atomic
        // rename that never replaces a file. Retain it if publication fails.
        let mut archived = false;
        published = published.and_then(|()| match &archive {
            Some((out, lines)) => files::create_new(out, lines).map(|()| archived = true),
            None => Ok(()),
        });
        let mut begun = false;
        let published = published.and_then(|()| {
            let (to, bytes) = sealed.as_ref().ok_or(Error::Corrupted)?;
            self.options
                .freshness
                .map_or(Ok(()), |freshness| freshness.begin(&from, to))?;
            begun = true;
            #[cfg(test)]
            hooks::crash_point("before-publish")?;
            files::publish(&self.path, bytes, &disk.bytes)
        });
        if let Err(error) = published {
            // The file still holds `from`. Record it as published again, or
            // the pending write would make the next open reject it as an older
            // copy.
            if begun
                && let Some(freshness) = self.options.freshness
                && let Err(reset) = freshness
                    .begin(&from, &from)
                    .and_then(|()| freshness.finish(&from))
            {
                tracing::warn!(
                    name: "keystore.freshness_reset_failed",
                    target: "keymason_keystore",
                    {
                        exception.message = %reset,
                    },
                    "the freshness record keeps a write that failed; open with restore to accept the file"
                );
            }
            if archived && let Some((out, _)) = &archive {
                tracing::warn!(
                    name: "keystore.archive_retained",
                    target: "keymason_keystore",
                    {
                        exception.message = %error,
                        file.path = %out.display(),
                    },
                    "a failed write left its audit archive"
                );
            }
            if rekeyed.is_some() {
                // Only this file's master key opens the copy. A secondary
                // copy that kept this write may name it, so it stays.
                if let Ok(copy) = token::tokens_folder(&self.path, &body.token.folder) {
                    token::copy_left(&copy);
                }
                self.reopen_token();
            }
            return Err(error);
        }
        let (to, bytes) = sealed.ok_or(Error::Corrupted)?;
        if bytes.len() > WARN_BYTES {
            tracing::warn!(
                name: "keystore.file_oversized",
                target: "keymason_keystore",
                {
                    file.size = bytes.len(),
                },
                "keystore file is over 8 MiB"
            );
        }
        #[cfg(test)]
        hooks::crash_point("after-publish")?;
        // The file records the copy and lists the old folder as retired. So
        // the next write finishes a removal that fails here.
        if let (Some(module), Some((old, _))) = (&rekeyed, &rekey) {
            let listed = body
                .token
                .retired
                .iter()
                .find(|entry| entry.folder == self.body.token.folder)
                .and_then(|entry| entry.files.as_deref());
            Self::wipe_or_warn(
                &self.path,
                module,
                &self.body.token.label,
                &self.body.token.folder,
                listed,
                old,
            );
        }
        for (version_id, parts) in &destroy {
            self.destroy_or_warn(version_id, parts, "keystore.token_destroy_failed");
        }
        if let Some(freshness) = self.options.freshness {
            finish_or_warn(freshness, &to);
            if to.identity != identity {
                bind_or_warn(freshness, &self.path, &to.identity);
            }
        }
        emit_rows(&body.audit, &actions, header.generation, &to.head);
        self.header = header;
        self.body = body;
        self.master_key = master_key;
        self.opening_slot = opening_slot;
        self.restore_from = None;
        self.size = bytes.len();
        if rekeyed.is_some() {
            self.reopen_token();
        }
        Ok(())
    }

    /// Changing only the PIN leaves the token key intact. Old PINs and a saved
    /// `token.object` could still unlock new objects. Rekey a copy when the
    /// master key changes.
    ///
    /// SoftHSM2 can serve only one directory per process. Leave the token
    /// closed and return the module.
    ///
    /// # Errors
    /// - [`Error::Rejected`] when the module lacks the rekey call, or another
    ///   handle of this process uses the token
    /// - the errors of [`token::rekey_copy`]
    /// - [`Error::Altered`] or [`Error::KeyMaterialMissing`] when an object of
    ///   the copy does not match its record. The token is open again then.
    fn rekey_token(&mut self, body: &Body, old: &Pins, new: &Pins) -> Result<PathBuf, Error> {
        let module = token_module(&self.options)?;
        if !self.token()?.alone() {
            return Err(Error::rejected(
                "A new master key starts SoftHSM2 again on a copy of the token folder. Close every other handle of this keystore in this process first.",
            ));
        }
        let from = token::tokens_folder(&self.path, &self.body.token.folder)?;
        let to = token::tokens_folder(&self.path, &body.token.folder)?;
        let accepted = accepted_files(
            &self.path,
            &self.master_key,
            &self.header.store_id.0,
            &self.body,
        )?;
        self.token = None;
        let checked = token::rekey_copy(
            &module,
            &from,
            &to,
            accepted.as_deref(),
            &body.token.label,
            old,
            new,
        )
        .and_then(|copy| {
            // A changed object might otherwise go unnoticed until its next
            // use. Verify every version before publishing the copy.
            let result = self.body.keys.iter().try_for_each(|key| {
                key.versions
                    .iter()
                    .filter(|version| version.wrapped.is_some())
                    .try_for_each(|version| {
                        let objects = unwrap_objects(
                            &self.master_key,
                            &self.header.store_id.0,
                            key,
                            version,
                        )?;
                        copy.check(&key.name, &version.version_id.0, &objects)
                    })
            });
            drop(copy);
            result.inspect_err(|_| token::copy_left(&to))
        });
        match checked {
            Ok(()) => Ok(module),
            Err(error) => {
                self.reopen_token();
                Err(error)
            }
        }
    }

    /// If `listed` is available, check the directory against it before clearing
    /// the token with SoftHSM2. Log and return `false` if any objects might remain.
    fn wipe_or_warn(
        path: &Path,
        module: &Path,
        label: &str,
        folder: &str,
        listed: Option<&[TokenEntry]>,
        pins: &Pins,
    ) -> bool {
        match token::tokens_folder(path, folder) {
            Ok(tokens) => {
                let checked = match listed {
                    Some(listed) if tokens.exists() => token::check_files(&tokens, listed),
                    _ => Ok(()),
                };
                checked
                    .and_then(|()| token::wipe(module, &tokens, label, pins))
                    .inspect_err(|error| token::wipe_failed(&tokens, error))
                    .is_ok()
            }
            Err(error) => {
                token::wipe_failed(&token::folder(path), &error);
                false
            }
        }
    }

    /// Replace the master key and update access according to the plan.
    ///
    /// - every envelope is wrapped again
    /// - a new audit key starts a new chain segment
    /// - the plan's slots are kept, dropped or added
    ///
    /// At least one resulting slot must open the new master key with a
    /// credential given in this call.
    ///
    /// To prevent access with old PINs and a saved `token.object`, rekey
    /// a copy of the token directory under the writer lock. Save the new
    /// directory and PINs in the keystore before retiring the original.
    /// If SoftHSM2 cannot remove all retired objects, the next write retries.
    ///
    /// If the write fails before replacement, the keystore still points to
    /// the original directory. The log identifies any unused copy with
    /// `keystore.token_folder_left`. Close other handles in this process first
    /// because SoftHSM2 can use only one token directory per process.
    ///
    /// # Errors
    /// - [`Error::Rejected`] for a plan that leaves out a slot, drops the slot
    ///   that opened the handle, or proves no slot
    /// - [`Error::Rejected`] while another handle of this process uses the
    ///   token, or when the SoftHSM2 module lacks `C_SoftHSM2_RekeyToken`
    /// - [`Error::WrongCredential`] for a kept slot whose credential doesn't
    ///   open it
    /// - [`Error::Altered`] or [`Error::KeyMaterialMissing`] when a token
    ///   object does not match its record
    /// - the write errors
    pub fn reencrypt(
        &mut self,
        plan: &MasterKeyPlan<'_>,
        change: &Change<'_>,
    ) -> Result<Created, Error> {
        self.check_released()?;
        let (mut working, lock) = self.working(change)?;
        let created = rekey(
            &mut working,
            plan,
            &self.header,
            &self.body,
            &self.master_key,
        )?;
        self.commit(working, MAX_FILE_BYTES, None, &lock)?;
        Ok(Created {
            anchor: Some(self.anchor()),
            ..created
        })
    }

    /// Archive the audit rows in an owner-only JSON Lines file at `out`.
    /// Continue the chain in the keystore with an `audit.archived` entry.
    ///
    /// # Errors
    /// Returns [`Error::Exists`] when `out` exists, and the write errors.
    pub fn archive_audit(&mut self, out: &Path, change: &Change<'_>) -> Result<(), Error> {
        self.check_released()?;
        let (mut working, lock) = self.working(change)?;
        let mut lines = Vec::new();
        for row in &working.body.audit {
            lines.extend_from_slice(&format::to_json(row));
            lines.push(b'\n');
        }
        let rows = u64::try_from(working.body.audit.len()).unwrap_or(u64::MAX);
        let last = working
            .body
            .audit
            .last()
            .and_then(|row| row.attributes.keystore.chain.record_mac.clone())
            .ok_or_else(|| Error::rejected("The audit trail is empty."))?;
        let sha384 = format::sha384(&lines)?;
        if out.exists() {
            return Err(Error::Exists {
                name: out.display().to_string(),
            });
        }
        working.archive = Some((out.to_path_buf(), lines));
        working.body.archives.push(ArchiveRecord {
            last_record_mac: Hex(hex::decode(&last).map_err(|_| Error::Corrupted)?),
            rows,
            sha384: Hex(sha384.clone()),
        });
        working.body.audit.clear();
        working.record_row(
            Action::AuditArchived,
            true,
            attributes::Keystore {
                archive: attributes::Archive {
                    rows: Some(rows),
                    sha384: Some(hex::encode(&sha384)),
                },
                audit: attributes::Audit {
                    last_record_mac: Some(last),
                    ..attributes::Audit::default()
                },
                ..attributes::Keystore::default()
            },
        )?;
        self.commit(working, MAX_FILE_BYTES, None, &lock)
    }

    /// Accept the restored copy as current and log a `restored` audit entry.
    /// Requires a handle opened with `restore`.
    ///
    /// # Errors
    /// Returns [`Error::Rejected`] on a handle that needs no restore, and the
    /// write errors.
    pub fn accept_restore(&mut self, change: &Change<'_>) -> Result<(), Error> {
        let Some(previous) = self.restore_from else {
            return Err(Error::rejected("This handle needs no restore."));
        };
        let (mut working, lock) = self.working(change)?;
        working.record_row(
            Action::Restored,
            true,
            attributes::Keystore {
                restore: attributes::Restore {
                    previous_head: Some(hex::encode(previous.head)),
                },
                ..attributes::Keystore::default()
            },
        )?;
        self.commit(working, MAX_FILE_BYTES, Some(previous), &lock)
    }

    /// Writes an `upgraded` row that states the format, 2. Like every
    /// write, it writes a format 1 file as format 2.
    ///
    /// # Errors
    /// Returns the write errors.
    pub fn upgrade(&mut self, change: &Change<'_>) -> Result<(), Error> {
        self.edit(change, |edit| {
            edit.working.record(
                Action::Upgraded,
                attributes::Keystore {
                    format: attributes::Format {
                        version: Some(format::VERSION),
                    },
                    ..attributes::Keystore::default()
                },
            )
        })
    }

    /// The audit rows after the last archive, checked.
    ///
    /// # Errors
    /// Returns [`Error::Altered`] when the chain does not verify.
    pub fn audit(&self) -> Result<Vec<AuditRow>, Error> {
        verify_chain(&self.master_key, &self.header.store_id.0, &self.body)?;
        Ok(self.body.audit.clone())
    }

    /// Checks the stored keys, token fingerprints and audit chain.
    ///
    /// To detect private keys swapped between versions, sign a test message
    /// with each version and verify it against the recorded public key.
    ///
    /// # Errors
    /// Returns [`Error::Altered`] when an envelope, a token object or the
    /// chain does not verify, and [`Error::KeyMaterialMissing`] when the
    /// token lacks an object the file lists.
    pub fn verify(&self) -> Result<VerifyReport, Error> {
        let audit_rows = verify_chain(&self.master_key, &self.header.store_id.0, &self.body)?;
        let mut key_versions = 0;
        let mut listed = Vec::new();
        for key in &self.body.keys {
            for version in &key.versions {
                if version.wrapped.is_some() {
                    let objects =
                        unwrap_objects(&self.master_key, &self.header.store_id.0, key, version)?;
                    let token = self.token()?;
                    token.check(&key.name, &version.version_id.0, &objects)?;
                    let algorithm = KeyAlgorithm::parse(&key.kind)?;
                    // The keystore has no copy of the private key to compare
                    // against. Verify a test signature with the recorded
                    // public key to detect a swap between versions.
                    if algorithm == KeyAlgorithm::MlDsa65EcdsaP384 {
                        token.sign(
                            &key.name,
                            &version.version_id.0,
                            &objects,
                            b"keymason-keystore verify",
                        )?;
                    }
                    for part in algorithm.parts() {
                        listed.push(token::object_id(&version.version_id.0, *part));
                    }
                    key_versions += 1;
                }
            }
        }
        let mut warnings = self.warnings();
        // A modified object file could cause SoftHSM2 to return secret bytes
        // as an ID. Display only IDs in Keymason's format and count the rest.
        let (ids, others): (Vec<Vec<u8>>, Vec<Vec<u8>>) = self
            .token()?
            .objects()?
            .into_iter()
            .filter(|id| !listed.contains(id))
            .partition(|id| token::is_object_id(id));
        if !ids.is_empty() || !others.is_empty() {
            warnings.push(Warning::TokenOrphans {
                ids: ids.into_iter().map(hex::encode).collect(),
                others: others.len(),
            });
        }
        Ok(VerifyReport {
            generation: self.header.generation,
            slots: self.header.slots.len(),
            key_versions,
            audit_rows,
            warnings,
        })
    }

    fn warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        let slots = self.slots();
        if slots.len() == 1 {
            warnings.push(Warning::OneSlot);
        }
        if slots.len() > 1 && slots.iter().all(|slot| slot.kind == slots[0].kind) {
            warnings.push(Warning::OneKind);
        }
        if slots.iter().all(|slot| slot.kind == SlotKind::Cloud) {
            warnings.push(Warning::AllNeedNetwork);
        }
        let serials: Vec<&Option<String>> = slots.iter().map(|slot| &slot.token_serial).collect();
        let token = |kind: SlotKind| matches!(kind, SlotKind::Pkcs11 | SlotKind::YubiKey);
        if slots.iter().all(|slot| token(slot.kind))
            && serials.iter().all(|serial| *serial == serials[0])
        {
            warnings.push(Warning::OneToken);
        }
        if !slots.iter().any(|slot| slot.kind == SlotKind::RecoveryKey) {
            warnings.push(Warning::NoRecoveryKey);
        }
        for slot in &slots {
            if token(slot.kind) && slot.verified_at.is_none() {
                warnings.push(Warning::TokenNotVerified { index: slot.index });
            }
        }
        if self.size > WARN_BYTES {
            warnings.push(Warning::Large {
                size: u64::try_from(self.size).unwrap_or(u64::MAX),
            });
        }
        if keymason::open_restricted_file(&self.path, false).is_err() {
            warnings.push(Warning::Permissions {
                repair: repair_command(&self.path),
            });
        }
        match keymason::classify(&self.path) {
            StorageKind::Local => {}
            kind => warnings.push(Warning::Storage { kind }),
        }
        let temporary = files::temporary_files(&self.path);
        if !temporary.is_empty() {
            warnings.push(Warning::TemporaryFiles { paths: temporary });
        }
        let primary = files::read_file(&self.path).ok();
        let secondary = files::read_file(&files::secondary_path(&self.path)).ok();
        if primary.is_none() || primary != secondary {
            warnings.push(Warning::SecondaryStale);
        }
        warnings
    }

    /// Recover authenticated key versions from both copies without changing
    /// the keystore or its rollback record.
    ///
    /// Use [`OpenOptions::slot`] to select a slot. Otherwise try each slot
    /// compatible with the credential. A destroy marker blocks recovery even
    /// if the other copy contains the version. See [`Salvaged::keys`] for how
    /// unverified markers affect the result.
    ///
    /// If two keystores share a credential, the one with the higher generation
    /// can win. Pin the identity with `expected` or supply a [`FreshnessStore`]
    /// to detect a different keystore at the same path.
    ///
    /// When a record exists, use `restore` to recover an older copy or one
    /// whose header cannot be verified.
    ///
    /// Derive the identity from the unlocked master key. Only recover
    /// additional versions from a copy with the same identity.
    ///
    /// Salvage reads only the keystore files. [`Salvaged::write_new`] checks
    /// the source token directory before copying it.
    ///
    /// # Errors
    /// - the unlock errors
    /// - [`Error::Corrupted`] when neither copy's line 1 can be read
    /// - [`Error::NotExpectedStore`], [`Error::StoreChanged`],
    ///   [`Error::RolledBack`] and [`Error::Diverged`], as [`Keystore::open`]
    ///   returns them
    /// - [`Error::UnsupportedVersion`] for a header of a format that this
    ///   crate does not read
    /// - [`Error::Rejected`] if a rollback record exists and the header cannot
    ///   be verified without `restore`
    pub fn salvage(
        path: &Path,
        credential: &Credential<'_>,
        options: &OpenOptions<'_>,
    ) -> Result<Salvaged, Error> {
        crate::salvage::salvage(path, credential, options)
    }

    /// The body JSON, for tests that find a field inside the sealed body.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn body_json(&self) -> Vec<u8> {
        format::to_json(&self.body)
    }

    /// The canonical JSON of a version's token object records, for tests
    /// that compare an independent reader's output.
    #[cfg(test)]
    pub(crate) fn objects_json(&self, name: &str, version: u32) -> Vec<u8> {
        let key = self
            .body
            .keys
            .iter()
            .find(|key| key.name == name)
            .expect("key");
        let record = key
            .versions
            .iter()
            .find(|record| record.version == version)
            .expect("version");
        format::to_json(
            &unwrap_objects(&self.master_key, &self.header.store_id.0, key, record)
                .expect("objects"),
        )
    }

    /// Encrypts `plaintext` with extended-nonce AES in Galois/Counter Mode
    /// (XAES-256-GCM). It uses the active version of the AES key `name`, and
    /// the 24-byte `nonce` and `aad` as given. Tests compare the result with
    /// published test vectors.
    #[cfg(test)]
    pub(crate) fn test_xaes(
        &self,
        name: &str,
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Vec<u8> {
        let selected = self.active(name, KeyAlgorithm::Aes256Gcm).expect("key");
        self.token()
            .expect("token")
            .encrypt(
                name,
                &selected.version_id,
                &selected.objects,
                nonce,
                plaintext,
                aad,
            )
            .expect("encrypt")
    }

    /// The token's label and PINs, for tests that open its files
    /// themselves.
    #[cfg(test)]
    pub(crate) fn test_token_pins(&self) -> (String, Pins) {
        let pins = Pins::unwrap(
            &self.body.token.pins,
            &self.master_key,
            &self.header.store_id.0,
        )
        .expect("pins");
        (self.body.token.label.clone(), pins)
    }

    /// The SoftHSM2 token folder the keystore uses now, for tests.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn test_tokens_folder(&self) -> PathBuf {
        token::tokens_folder(&self.path, &self.body.token.folder).expect("tokens folder")
    }

    /// The master key, for tests that forge a file.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn test_master_key(&self) -> &SecretBytes {
        &self.master_key
    }

    /// Changes the header with the body kept, signs the header again and
    /// writes both copies, for tests of the body tag.
    #[cfg(test)]
    pub(crate) fn forge_header(&self, change: impl FnOnce(&mut Header)) -> Result<(), Error> {
        let mut header = self.header.clone();
        change(&mut header);
        crypto::sign_header(&self.master_key, &mut header)?;
        let bytes = format::file_bytes(&format::to_json(&header))?;
        std::fs::write(files::secondary_path(&self.path), &bytes)?;
        std::fs::write(&self.path, &bytes)?;
        Ok(())
    }

    /// Writes both copies with `change` applied to the header and body,
    /// sealed and signed with the master key, as only its holder can. The
    /// generation stays.
    #[cfg(test)]
    pub(crate) fn forge(&self, change: impl FnOnce(&mut Header, &mut Body)) -> Result<(), Error> {
        let mut header = self.header.clone();
        let mut body = self.body.clone();
        change(&mut header, &mut body);
        let bytes = seal(&self.master_key, &mut header, &body)?;
        std::fs::write(files::secondary_path(&self.path), &bytes)?;
        std::fs::write(&self.path, &bytes)?;
        Ok(())
    }
}

/// Builds the new master key state of `plan` into `working`.
fn rekey(
    working: &mut Working,
    plan: &MasterKeyPlan<'_>,
    header: &Header,
    body: &Body,
    old_master_key: &SecretBytes,
) -> Result<Created, Error> {
    let store_id = working.store_id();
    for slot in &header.slots {
        let named = plan
            .existing
            .iter()
            .filter(|entry| match entry {
                ExistingSlot::Keep { index, .. } | ExistingSlot::Drop(index) => {
                    *index == slot.index
                }
            })
            .count();
        if named != 1 {
            return Err(Error::rejected(format!(
                "The plan must name slot {} exactly once, as Keep or Drop.",
                slot.index
            )));
        }
    }
    if plan
        .existing
        .iter()
        .any(|entry| matches!(entry, ExistingSlot::Drop(index) if *index == working.opening_slot))
    {
        return Err(Error::rejected(
            "This slot opened the keystore, so a new master key can't drop it. Remove it with kill_slot and allow_self.",
        ));
    }
    if plan.existing.len() != header.slots.len() {
        return Err(Error::rejected(
            "The plan names a slot the keystore doesn't have.",
        ));
    }
    let new_master_key = keymason::random_key(KEY_BYTES)?;
    let mut enrolled_slots = Vec::new();
    for entry in plan.existing {
        if let ExistingSlot::Keep { index, credential } = entry {
            let old = header
                .slots
                .iter()
                .find(|slot| slot.index == *index)
                .ok_or(Error::Corrupted)?;
            let record = body
                .slot_info
                .iter()
                .find(|record| record.index == *index)
                .ok_or(Error::Corrupted)?;
            enrolled_slots.push(slots::keep(
                old,
                record,
                *credential,
                &store_id,
                old_master_key,
                &new_master_key,
            )?);
        }
    }
    let first = header
        .slots
        .iter()
        .map(|slot| slot.index)
        .max()
        .unwrap_or(0)
        + 1;
    let mut recovery_keys = Vec::new();
    let mut new_infos = Vec::new();
    for (next, slot) in (first..).zip(plan.new) {
        let mut enrolled = slots::enroll(slot, &store_id, next, &new_master_key)?;
        if let Some(key) = enrolled.recovery_key.take() {
            recovery_keys.push((next, key));
        }
        new_infos.push(slot_info(&enrolled.clear, Some(&enrolled.record))?);
        enrolled_slots.push(enrolled);
    }
    if enrolled_slots.is_empty() {
        return Err(Error::rejected("The plan leaves no slot."));
    }
    if enrolled_slots.len() > MAX_SLOTS {
        return Err(Error::rejected("A keystore holds at most 32 slots."));
    }
    let mut proved = None;
    for enrolled in &enrolled_slots {
        if let Some(kek) = &enrolled.proof
            && slots::prove(kek, &store_id, &enrolled.clear, &new_master_key)?
        {
            proved = Some(enrolled.clear.index);
            break;
        }
    }
    let Some(proved) = proved else {
        return Err(Error::rejected(
            "The plan proves no slot. Keep or add at least one slot with its credential in this call.",
        ));
    };
    for key in &mut working.body.keys {
        for version in &mut key.versions {
            if let Some(wrapped) = &version.wrapped {
                let context = crypto::key_context(
                    &store_id,
                    &key.name,
                    version.version,
                    &version.version_id.0,
                    &key.kind,
                );
                let material = keymason::unwrap_key(&old_master_key.expose(), &context, &wrapped.0)
                    .map_err(unwrap_failed)?;
                version.wrapped = Some(Hex(keymason::wrap_key(
                    &new_master_key.expose(),
                    &context,
                    &material.expose(),
                )?));
            }
        }
    }
    // Retire every audit key under the new master key, and start a new one.
    let mut retired = Vec::new();
    for record in body.retired_audit_keys.iter().chain([&body.audit_key]) {
        let context = crypto::audit_key_context(&store_id, record.number);
        let audit_key = keymason::unwrap_key(&old_master_key.expose(), &context, &record.wrapped.0)
            .map_err(unwrap_failed)?;
        retired.push(AuditKeyRecord {
            number: record.number,
            wrapped: Hex(keymason::wrap_key(
                &new_master_key.expose(),
                &context,
                &audit_key.expose(),
            )?),
        });
    }
    if let Some(wrapped) = &body.fingerprint_key {
        let context = crypto::fingerprint_key_context(&store_id);
        let key = keymason::unwrap_key(&old_master_key.expose(), &context, &wrapped.0)
            .map_err(unwrap_failed)?;
        working.body.fingerprint_key = Some(Hex(keymason::wrap_key(
            &new_master_key.expose(),
            &context,
            &key.expose(),
        )?));
    }
    let number = body.audit_key.number + 1;
    let audit_key = keymason::random_key(KEY_BYTES)?;
    working.body.retired_audit_keys = retired;
    working.body.audit_key = AuditKeyRecord {
        number,
        wrapped: Hex(keymason::wrap_key(
            &new_master_key.expose(),
            &crypto::audit_key_context(&store_id, number),
            &audit_key.expose(),
        )?),
    };
    working.header.slots = enrolled_slots
        .iter()
        .map(|slot| slot.clear.clone())
        .collect();
    working.header.slots.sort_by_key(|slot| slot.index);
    working.body.slot_info = enrolled_slots.into_iter().map(|slot| slot.record).collect();
    working.body.slot_info.sort_by_key(|record| record.index);
    // A new token folder with a new token key and new PINs. The old folder
    // is retired with its PINs, which remove its objects after the write.
    let old_pins = Pins::unwrap(&body.token.pins, old_master_key, &store_id)?;
    let new_pins = Pins::random()?;
    let mut retired = Vec::new();
    for entry in &working.body.token.retired {
        retired.push(RetiredToken {
            files: entry.files.clone(),
            folder: entry.folder.clone(),
            pins: Pins::unwrap(&entry.pins, old_master_key, &store_id)?
                .wrap(&new_master_key, &store_id)?,
        });
    }
    // The commit lists the old folder's entries.
    retired.push(RetiredToken {
        files: None,
        folder: body.token.folder.clone(),
        pins: old_pins.wrap(&new_master_key, &store_id)?,
    });
    working.body.token.folder = token::next_tokens_name()?;
    working.body.token.pins = new_pins.wrap(&new_master_key, &store_id)?;
    working.body.token.retired = retired;
    working.rekey = Some((old_pins, new_pins));
    working.master_key = new_master_key;
    working.opening_slot = proved;
    let last = body
        .audit
        .last()
        .and_then(|row| row.attributes.keystore.chain.record_mac.clone());
    working.record_row(
        Action::MasterKeyRotated,
        true,
        attributes::Keystore {
            audit: attributes::Audit {
                key_number: Some(number),
                last_record_mac: last,
            },
            ..attributes::Keystore::default()
        },
    )?;
    Ok(Created {
        anchor: None,
        slots: new_infos,
        recovery_keys,
        left_out: Vec::new(),
    })
}

/// A command that gives only the owner access to `path`.
fn repair_command(path: &Path) -> String {
    if cfg!(windows) {
        format!(
            "icacls \"{}\" /inheritance:r /grant:r \"%USERNAME%:F\"",
            path.display()
        )
    } else {
        format!("chmod 600 '{}'", path.display())
    }
}

use crate::salvage::Salvaged;

/// The new-keystore half of a salvage.
pub(crate) fn write_salvaged<'a>(
    salvaged: &Salvaged,
    new_path: &Path,
    plan: &MasterKeyPlan<'_>,
    options: &OpenOptions<'a>,
    change: &Change<'_>,
) -> Result<(Keystore<'a>, Created), Error> {
    if !plan.existing.is_empty() {
        return Err(Error::rejected(
            "A salvaged keystore keeps no old slot. Give only new slots in the plan.",
        ));
    }
    if plan.new.is_empty() {
        return Err(Error::rejected("The plan adds no slot."));
    }
    // The caller can supply a pinned identity or rollback record for the
    // first time here. Check it before creating files.
    salvaged.check_source(options)?;
    Keystore::create_with(
        new_path,
        plan.new,
        options,
        change,
        &NewToken::Salvaged(salvaged),
    )
}

/// Hold the writer lock across token creation, recovery and publication so
/// other writers cannot observe a partially restored keystore.
fn publish_created(
    path: &Path,
    module: &Path,
    pins: &Pins,
    new_token: &NewToken<'_>,
    mut working: Working,
    options: &OpenOptions<'_>,
) -> Result<(Token, Working, usize, Anchor, Vec<KeyInfo>), Error> {
    let (token, left_out) = match new_token {
        NewToken::Empty => (
            Token::create(module, path, &working.body.token.label, pins)?,
            Vec::new(),
        ),
        NewToken::Salvaged(salvaged) => {
            let (token, gone) = salvaged.adopt_token(module, path, pins)?;
            add_salvaged(&mut working, salvaged, &gone)?;
            let left_out = gone
                .iter()
                .map(|position| salvaged.entries()[*position].info.clone())
                .collect();
            (token, left_out)
        }
    };
    working.body.token.files = Some(record_token_files(
        path,
        &working.master_key,
        &working.header.store_id.0,
        &working.body,
        None,
    )?);
    let bytes = seal(&working.master_key, &mut working.header, &working.body)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Error::SizeCap {
            size: bytes.len(),
            cap: MAX_FILE_BYTES,
        });
    }
    // Recovered metadata can violate the file format. Read the result through
    // the normal open path before publishing a keystore that might never
    // reopen.
    parse_copy(&bytes)
        .and_then(|header| open_body(&working.master_key, &header))
        .map_err(|error| match error {
            Error::Corrupted | Error::Altered => Error::rejected(
                "The new keystore would not open: a value it holds, such as one a salvage carried over from a damaged body, is outside the keystore format.",
            ),
            other => other,
        })?;
    let anchor = anchor_of(&working.header)?;
    if let Some(freshness) = options.freshness {
        freshness.begin(&anchor, &anchor)?;
    }
    files::publish_new(path, &bytes)?;
    Ok((token, working, bytes.len(), anchor, left_out))
}

/// Adds these to `working`:
///
/// - every salvaged version whose token objects are still there, except the
///   positions in `gone`
/// - the `recovered` row
/// - a `recovery.problem` row for each problem that the salvage found, and
///   for each version left out
fn add_salvaged(working: &mut Working, salvaged: &Salvaged, gone: &[usize]) -> Result<(), Error> {
    let commitment_key = fingerprint_key(&working.master_key, &working.store_id(), &working.body)?;
    for (_, entry) in salvaged
        .entries()
        .iter()
        .enumerate()
        .filter(|(position, _)| !gone.contains(position))
    {
        let info = &entry.info;
        let version_id = info.version_id;
        let wrapped = working.wrap_objects(
            &info.name,
            info.algorithm,
            info.version,
            &version_id,
            &entry.objects,
        )?;
        let record = VersionRecord {
            created: info.created.clone(),
            deactivated: info.deactivated.clone(),
            destroyed: None,
            external_id: info.external_id.clone(),
            imported: info.imported,
            legacy_ciphertexts: entry.legacy_ciphertexts,
            material_commitment: match &entry.material_commitment {
                Some(plain) if entry.format_version == 1 => {
                    Some(keyed_commitment(&commitment_key, &plain.0)?)
                }
                other => other.clone(),
            },
            state: info.state.as_str().to_owned(),
            superseded_by: info.superseded_by,
            version: info.version,
            version_id: Hex(version_id.to_vec()),
            wrapped: Some(wrapped),
        };
        match working
            .body
            .keys
            .iter_mut()
            .find(|key| key.name == info.name)
        {
            Some(key) => {
                key.versions.push(record);
                key.versions.sort_by_key(|record| record.version);
            }
            None => working.body.keys.push(KeyRecord {
                kind: info.algorithm.as_str().to_owned(),
                name: info.name.clone(),
                versions: vec![record],
            }),
        }
    }
    working
        .body
        .keys
        .sort_by(|left, right| left.name.cmp(&right.name));
    working.record_row(
        Action::Recovered,
        true,
        attributes::Keystore {
            source: attributes::Source {
                commitment: Some(hex::encode(salvaged.identity().commitment)),
                generation: Some(salvaged.source_generation),
                store_id: Some(hex::encode(salvaged.source_store_id)),
                ..attributes::Source::default()
            },
            ..attributes::Keystore::default()
        },
    )?;
    let left_out = gone.iter().map(|position| {
        let info = &salvaged.entries()[*position].info;
        ("material_missing", Some((info.name.clone(), info.version)))
    });
    for (kind, version) in salvaged
        .problems
        .iter()
        .map(|problem| match problem {
            SalvageProblem::Checksum => ("checksum", None),
            SalvageProblem::Mac => ("mac", None),
            SalvageProblem::Tag => ("tag", None),
            SalvageProblem::Chain => ("chain", None),
            SalvageProblem::Body => ("body", None),
            SalvageProblem::Entry { name, version } => ("entry", Some((name.clone(), *version))),
        })
        .chain(left_out)
    {
        let (name, version) = version.unzip();
        working.record_row(
            Action::RecoveryProblem,
            true,
            attributes::Keystore {
                key: attributes::Key {
                    name,
                    version,
                    ..attributes::Key::default()
                },
                problem: attributes::Problem {
                    kind: Some(kind.to_owned()),
                },
                ..attributes::Keystore::default()
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod hooks {
    /// Select the point where a child process stops to simulate an interrupted
    /// write.
    pub(crate) const CRASH_VARIABLE: &str = "KEYMASON_KEYSTORE_TEST_CRASH";

    /// Aborts the process at `point` when the test variable names it.
    pub(crate) fn crash_point(point: &str) -> Result<(), crate::Error> {
        if std::env::var(CRASH_VARIABLE).is_ok_and(|value| value == point) {
            std::process::abort();
        }
        Ok(())
    }

    /// A step a test runs once, in the thread that sets it.
    type Step = Option<Box<dyn FnOnce(&std::path::Path)>>;

    thread_local! {
        /// Set while a test checks that no key is released before the checks.
        pub(crate) static RELEASED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        /// Supply a non-directory for the SoftHSM2 initialization failure test.
        pub(crate) static TOKEN_PATH_OVERRIDE: std::cell::Cell<Option<std::path::PathBuf>> =
            const { std::cell::Cell::new(None) };
        /// Runs before the next SoftHSM2 initialization, given the token folder.
        pub(crate) static BEFORE_INITIALIZE: std::cell::RefCell<Step> =
            const { std::cell::RefCell::new(None) };
        /// Runs before the next create takes the writer lock, given the path.
        pub(crate) static BEFORE_CREATE_LOCK: std::cell::RefCell<Step> =
            const { std::cell::RefCell::new(None) };
        /// The `store_id` the next create uses.
        pub(crate) static NEXT_STORE_ID: std::cell::Cell<Option<[u8; 16]>> =
            const { std::cell::Cell::new(None) };
        /// Fails the next audit row.
        pub(crate) static RECORD_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Fails the next removal of a version's token objects.
        pub(crate) static DESTROY_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Fails once when the test set `flag`.
    pub(crate) fn fail_once(
        flag: &'static std::thread::LocalKey<std::cell::Cell<bool>>,
    ) -> Result<(), crate::Error> {
        if flag.with(|flag| flag.replace(false)) {
            return Err(crate::Error::rejected("The test failed this step."));
        }
        Ok(())
    }

    /// Runs the step `slot` holds, once.
    pub(crate) fn run(
        slot: &'static std::thread::LocalKey<std::cell::RefCell<Step>>,
        path: &std::path::Path,
    ) {
        if let Some(step) = slot.with(|step| step.borrow_mut().take()) {
            step(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::test_utils::{
        AES, REASON, as_format_1, header, keep_slot_1, key_object_files, new_store, open, secret,
        subfolder, test_folder, the_key_object, token_directory, with_record, write_both,
    };
    use crate::{
        Change, Credential, Error, ExistingSlot, ImportedVersion, KeyAlgorithm, KeyState, Keystore,
        MasterKeyPlan, NewMaterial, NewSlot, OpenOptions, SlotSelector, Warning, files,
    };
    use keymason::SecretBytes;
    use std::path::PathBuf;

    #[test]
    fn a_keystore_round_trips_its_keys_and_verifies() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        let info = store
            .create_key("backup", AES, NewMaterial::Generate, &REASON)
            .expect("create key");
        assert_eq!((info.version, info.state), (1, KeyState::Active));
        let sealed = store.encrypt("backup", b"record", b"aad").expect("encrypt");
        let reopened = open(&path, &text, &OpenOptions::default()).expect("open");
        let (found, plain) = reopened
            .decrypt("backup", &sealed, b"aad")
            .expect("decrypt");
        assert_eq!(found.version_id, info.version_id);
        assert_eq!(&*plain.expose(), b"record");
        assert!(matches!(
            reopened.decrypt("backup", &sealed, b"other"),
            Err(Error::Altered)
        ));
        let report = reopened.verify().expect("verify");
        assert_eq!((report.key_versions, report.audit_rows), (1, 3));
        assert!(report.warnings.contains(&Warning::OneSlot));
        let names: Vec<String> = reopened
            .audit()
            .expect("audit")
            .into_iter()
            .map(|row| row.event_name)
            .collect();
        assert_eq!(names, ["created", "slot.added", "key.created"]);
        assert_eq!(
            std::fs::read(&path).expect("primary"),
            std::fs::read(files::secondary_path(&path)).expect("secondary")
        );
    }

    #[test]
    fn no_write_changes_the_version_and_upgrade_writes_a_row() {
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        store.upgrade(&REASON).expect("upgrade");
        let written = header(&path);
        assert_eq!((written.version, written.requires.len()), (2, 0));
        let last = store.audit().expect("audit").pop().expect("row");
        assert_eq!(last.event_name, "upgraded");
    }

    #[test]
    fn keys_are_created_rotated_edited_destroyed_and_verified() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let first = store.encrypt("k", b"one", b"").expect("encrypt");
        assert_eq!(first.len(), b"one".len() + Keystore::CIPHERTEXT_OVERHEAD);
        assert!(matches!(
            store.create_key("k", AES, NewMaterial::Generate, &REASON),
            Err(Error::Exists { .. })
        ));
        assert!(matches!(
            store.rotate_key("missing", NewMaterial::Generate, &REASON),
            Err(Error::NotFound { .. })
        ));
        assert!(matches!(
            store.rotate_key("k", NewMaterial::Generate, &Change { reason: None }),
            Err(Error::Rejected { .. })
        ));
        let rotated = store
            .rotate_key("k", NewMaterial::Generate, &REASON)
            .expect("rotate");
        assert_eq!(rotated.version, 2);
        let (old, plain) = store.decrypt("k", &first, b"").expect("old version");
        assert_eq!(
            (old.state, old.superseded_by, &*plain.expose()),
            (KeyState::Deactivated, Some(2), &b"one"[..])
        );
        let second = store.encrypt("k", b"two", b"").expect("encrypt");
        let (new, _) = store.decrypt("k", &second, b"").expect("new version");
        assert_eq!(new.version, 2);
        store.verify().expect("verify");
        let generation = store.anchor().generation;
        let failed: Result<(), Error> = store.edit(&REASON, |edit| {
            edit.create_key("new", AES, NewMaterial::Generate)?;
            Err(Error::rejected("stop"))
        });
        assert!(failed.is_err());
        assert_eq!(store.anchor().generation, generation);
        assert!(matches!(
            store.encrypt("new", b"", b""),
            Err(Error::NotFound { .. })
        ));
        // The rejected edit removed the object it made.
        let report = store.verify().expect("verify");
        assert!(
            !report
                .warnings
                .iter()
                .any(|warning| matches!(warning, Warning::TokenOrphans { .. })),
            "{:?}",
            report.warnings
        );
        assert!(matches!(
            store.destroy_key("k", 1, "k/2", &REASON),
            Err(Error::Rejected { .. })
        ));
        assert!(matches!(
            store.destroy_key("k", 2, "k/2", &REASON),
            Err(Error::Rejected { .. })
        ));
        let destroyed = store.destroy_key("k", 1, "k/1", &REASON).expect("destroy");
        assert_eq!(destroyed.state, KeyState::Destroyed);
        assert!(matches!(
            store.decrypt("k", &first, b""),
            Err(Error::Destroyed { .. })
        ));
        assert_eq!(store.verify().expect("verify").key_versions, 1);
        assert!(matches!(
            store.set_key_state("k", 2, KeyState::Active, &REASON),
            Err(Error::Rejected { .. })
        ));
        store
            .set_key_state("k", 2, KeyState::Compromised, &REASON)
            .expect("compromised");
        let (compromised, _) = store.decrypt("k", &second, b"").expect("still readable");
        assert_eq!(compromised.state, KeyState::Compromised);
        assert!(matches!(
            store.encrypt("k", b"", b""),
            Err(Error::NotFound { .. })
        ));
        store.verify().expect("verify");
    }

    #[test]
    fn a_new_master_key_checks_every_object_before_it_is_published() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let generation = store.anchor().generation;
        let (object, bytes) = the_key_object(&store);
        as_format_1(&store);
        drop(store);
        std::fs::write(&object, with_record(&bytes, 0x11, &[0x5a; 17])).expect("change");
        let mut store = open(&path, &text, &OpenOptions::default()).expect("open");
        let credential = Credential::RecoveryKey(&text);
        let result = store.reencrypt(
            &MasterKeyPlan {
                existing: &keep_slot_1(&credential),
                new: &[],
            },
            &REASON,
        );
        assert!(matches!(result, Err(Error::Altered)), "{:?}", result.err());
        drop(store);
        let store = open(&path, &text, &OpenOptions::default()).expect("the old master key");
        assert_eq!(
            store.anchor().generation,
            generation,
            "nothing was published"
        );
    }

    #[test]
    fn a_new_master_key_revokes_old_copies_and_needs_a_complete_provable_plan() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let before = store.encrypt("k", b"kept", b"").expect("encrypt");
        let spare = store
            .add_slot(&NewSlot::RecoveryKey { alias: "spare" }, &REASON)
            .expect("slot");
        let (_, spare_text) = &spare.recovery_keys[0];
        let old_copy = std::fs::read(&path).expect("old copy");
        let old_identity = store.anchor().identity;
        let credential = Credential::RecoveryKey(&text);
        let unnamed = [ExistingSlot::Keep {
            index: 1,
            credential: Some(&credential),
        }];
        assert!(matches!(
            store.reencrypt(
                &MasterKeyPlan {
                    existing: &unnamed,
                    new: &[]
                },
                &REASON
            ),
            Err(Error::Rejected { .. })
        ));
        let unproved = [
            ExistingSlot::Keep {
                index: 1,
                credential: None,
            },
            ExistingSlot::Keep {
                index: 2,
                credential: None,
            },
        ];
        assert!(matches!(
            store.reencrypt(
                &MasterKeyPlan {
                    existing: &unproved,
                    new: &[]
                },
                &REASON
            ),
            Err(Error::Rejected { .. })
        ));
        let existing = [
            ExistingSlot::Keep {
                index: 1,
                credential: Some(&credential),
            },
            ExistingSlot::Drop(2),
        ];
        let created = store
            .reencrypt(
                &MasterKeyPlan {
                    existing: &existing,
                    new: &[NewSlot::RecoveryKey { alias: "fresh" }],
                },
                &REASON,
            )
            .expect("reencrypt");
        let new_identity = created.anchor.expect("anchor").identity;
        assert_ne!(new_identity.commitment, old_identity.commitment);
        assert_eq!(created.recovery_keys.len(), 1);
        let (_, after) = store.decrypt("k", &before, b"").expect("decrypt");
        assert_eq!(&*after.expose(), b"kept");
        let rows = store.audit().expect("audit");
        assert_eq!(rows.last().expect("row").event_name, "master_key.rotated");
        store.verify().expect("verify across the new chain segment");
        let pinned = OpenOptions {
            expected: Some(&new_identity),
            ..OpenOptions::default()
        };
        open(&path, &text, &pinned).expect("kept slot");
        drop(store);
        // An old copy with the dropped slot's credential fails the pin.
        write_both(&path, &old_copy);
        assert!(matches!(
            open(&path, spare_text, &pinned),
            Err(Error::NotExpectedStore)
        ));
        // Unpinned, the old copy unlocks, but SoftHSM2 cleared its token folder,
        // which then differs from what the copy lists.
        let unpinned = open(&path, spare_text, &OpenOptions::default());
        assert!(
            matches!(unpinned, Err(Error::Rejected { .. })),
            "{unpinned:?}"
        );
    }

    #[test]
    fn the_audit_trail_archives_and_continues() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let archive = folder.path().join("audit-1.jsonl");
        store.archive_audit(&archive, &REASON).expect("archive");
        let lines = std::fs::read_to_string(&archive).expect("archive");
        assert_eq!(lines.lines().count(), 3);
        store
            .rotate_key("k", NewMaterial::Generate, &REASON)
            .expect("rotate");
        let reopened = open(&path, &text, &OpenOptions::default()).expect("open");
        let rows = reopened.audit().expect("audit");
        assert_eq!(rows[0].event_name, "audit.archived");
        assert_eq!(rows[0].attributes.keystore.chain.sequence, 3);
        assert_eq!(rows[0].attributes.keystore.archive.rows, Some(3));
        reopened.verify().expect("verify");
        assert!(matches!(
            store.archive_audit(&archive, &REASON),
            Err(Error::Exists { .. })
        ));
    }

    /// A change to one field of an audit row.
    type RowChange = dyn Fn(&mut crate::AuditRow);

    #[test]
    fn a_changed_audit_row_field_is_altered() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let changes: [(&str, &RowChange); 10] = [
            ("time", &|row| row.time_unix_nano += 1),
            ("severity number", &|row| row.severity_number = 10),
            ("severity text", &|row| row.severity_text = "WARN".into()),
            ("event name", &|row| row.event_name = "key.rotated".into()),
            ("pid", &|row| row.attributes.process_pid = Some(1)),
            ("owner", &|row| {
                row.attributes.process_owner = Some("someone-else".into());
            }),
            ("reason", &|row| {
                row.attributes.keystore.change.reason = Some("other".into());
            }),
            ("key name", &|row| {
                row.attributes.keystore.key.name = Some("j".into());
            }),
            ("chain key", &|row| {
                row.attributes.keystore.chain.key_number = 2
            }),
            ("chain sequence", &|row| {
                row.attributes.keystore.chain.sequence += 1;
            }),
        ];
        for (name, change) in changes {
            store
                .forge(|_, body| change(body.audit.last_mut().expect("row")))
                .expect("forge");
            assert!(
                matches!(
                    open(&path, &text, &OpenOptions::default()),
                    Err(Error::Altered)
                ),
                "{name}"
            );
        }
        store.forge(|_, _| {}).expect("forge");
        open(&path, &text, &OpenOptions::default()).expect("the original opens");
    }

    #[test]
    fn fixing_operations_write_above_the_ordinary_cap() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        // Key material lives in the token, so the file grows by audit rows: a
        // slot added and removed writes two rows with the longest reason.
        let reason = "r".repeat(1024);
        let change = Change {
            reason: Some(&reason),
        };
        let spares: Vec<String> = (0..30).map(|index| format!("spare-{index}")).collect();
        store
            .edit(&change, |edit| {
                for alias in &spares {
                    edit.add_slot(&NewSlot::RecoveryKey { alias })?;
                }
                Ok(())
            })
            .expect("spare slots");
        // Fill to within one batch of 8 pairs of the cap, in few writes.
        let mut index = 0;
        for batch in [256, 16, 8] {
            loop {
                let start = index;
                let result = store.edit(&change, |edit| {
                    for _ in 0..batch {
                        let alias = format!("fill-{index}");
                        edit.add_slot(&NewSlot::RecoveryKey { alias: &alias })?;
                        edit.kill_slot(SlotSelector::Alias(&alias), false)?;
                        index += 1;
                    }
                    Ok(())
                });
                match result {
                    Ok(()) => {}
                    Err(Error::SizeCap { size, cap }) => {
                        assert_eq!(cap, files::MAX_ORDINARY_BYTES);
                        assert!(size > cap);
                        index = start;
                        break;
                    }
                    Err(error) => panic!("{error:?}"),
                }
            }
        }
        // An ordinary change bundled with a fixing one keeps the ordinary cap.
        let bundled = store.edit(&change, |edit| {
            edit.kill_slot(SlotSelector::Alias("spare-0"), false)?;
            for extra in 0..8 {
                let alias = format!("past-the-cap-{extra}");
                edit.add_slot(&NewSlot::RecoveryKey { alias: &alias })?;
                edit.kill_slot(SlotSelector::Alias(&alias), false)?;
            }
            Ok(())
        });
        assert!(
            matches!(bundled, Err(Error::SizeCap { cap, .. }) if cap == files::MAX_ORDINARY_BYTES),
            "{bundled:?}"
        );
        store
            .edit(&change, |edit| {
                for alias in &spares {
                    edit.kill_slot(SlotSelector::Alias(alias), false)?;
                }
                Ok(())
            })
            .expect("fixing write");
        let size = std::fs::metadata(&path).expect("size").len();
        assert!(size > u64::try_from(files::MAX_ORDINARY_BYTES).expect("cap"));
        let reopened = open(&path, &text, &OpenOptions::default()).expect("reads accept 32 MiB");
        let report = reopened.verify().expect("verify");
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| matches!(warning, Warning::Large { .. }))
        );
    }

    #[test]
    fn refresh_needs_a_new_unlock_after_a_new_master_key() {
        let folder = test_folder();
        let (path, mut first, text) = new_store(folder.path());
        let second = open(&path, &text, &OpenOptions::default()).expect("second");
        let credential = Credential::RecoveryKey(&text);
        let keep = keep_slot_1(&credential);
        let plan = MasterKeyPlan {
            existing: &keep,
            new: &[],
        };
        // A new master key starts SoftHSM2 again on a new token folder.
        let busy = first.reencrypt(&plan, &REASON);
        assert!(matches!(busy, Err(Error::Rejected { .. })), "{busy:?}");
        first.verify().expect("the token stays open");
        drop((first, second));
        // Another process makes the new master key: here, in a copy.
        let elsewhere = subfolder(folder.path(), "elsewhere").join("keys.kks");
        std::fs::copy(&path, &elsewhere).expect("copy");
        crate::token::copy_tokens(&path, &elsewhere).expect("copy the token");
        let mut other = open(&elsewhere, &text, &OpenOptions::default()).expect("copy");
        other.reencrypt(&plan, &REASON).expect("reencrypt");
        drop(other);
        let mut second = open(&path, &text, &OpenOptions::default()).expect("second");
        assert!(!second.refresh().expect("unchanged"));
        write_both(&path, &std::fs::read(&elsewhere).expect("new file"));
        assert!(matches!(second.refresh(), Err(Error::ReunlockRequired)));
    }

    #[test]
    fn imports_keep_history_and_are_idempotent() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        let material = SecretBytes::from_slice(&[1; 48]).expect("material");
        let other = SecretBytes::from_slice(&[2; 48]).expect("material");
        let version = |number, external_id, material, state| ImportedVersion {
            version: number,
            version_id: None,
            algorithm: KeyAlgorithm::HmacSha384,
            state,
            created: "2025-01-01T00:00:00Z",
            deactivated: None,
            superseded_by: None,
            external_id,
            source_store_id: "00112233445566778899aabbccddeeff",
            source_audit_head: "",
            material,
        };
        store
            .import_version(
                "legacy",
                version(3, "old-3", Some(&material), KeyState::Active),
                &REASON,
            )
            .expect("import");
        store
            .import_version(
                "legacy",
                version(1, "old-1", None, KeyState::Destroyed),
                &REASON,
            )
            .expect("destroyed import");
        let generation = store.anchor().generation;
        store
            .import_version(
                "legacy",
                version(3, "old-3", Some(&material), KeyState::Active),
                &REASON,
            )
            .expect("same import");
        assert_eq!(store.anchor().generation, generation);
        assert!(matches!(
            store.import_version(
                "legacy",
                version(3, "old-3", Some(&other), KeyState::Active),
                &REASON
            ),
            Err(Error::Conflict)
        ));
        let info = store
            .keys()
            .into_iter()
            .find(|info| info.name == "legacy" && info.version == 3)
            .expect("imported version");
        assert_eq!((info.imported, info.state), (true, KeyState::Active));
        // The token holds exactly the imported bytes.
        let tag = store.mac("legacy", b"data").expect("mac");
        let mut expected =
            keymason::Hmac::new(keymason::DigestAlgorithm::Sha384, &material.expose())
                .expect("hmac");
        expected.update(b"data").expect("update");
        assert_eq!(&tag[16..], expected.finish().expect("finish").as_slice());
        store
            .create_key("fresh", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        assert!(matches!(
            store.import_version(
                "fresh",
                version(5, "f", Some(&material), KeyState::Deactivated),
                &REASON
            ),
            Err(Error::Rejected { .. })
        ));
    }

    #[test]
    fn an_import_row_identifies_the_source_store_and_its_audit_head() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        let material = SecretBytes::from_slice(&[1; 32]).expect("material");
        let source_store_id = "00112233445566778899aabbccddeeff";
        let source_audit_head = "ab".repeat(48);
        store
            .import_version(
                "legacy",
                ImportedVersion {
                    version: 1,
                    version_id: None,
                    algorithm: AES,
                    state: KeyState::Active,
                    created: "2025-01-01T00:00:00Z",
                    deactivated: None,
                    superseded_by: None,
                    external_id: "old-1",
                    source_store_id,
                    source_audit_head: &source_audit_head,
                    material: Some(&material),
                },
                &REASON,
            )
            .expect("import");
        let rows = store.audit().expect("audit");
        let row = rows.last().expect("row");
        assert_eq!(row.event_name, "key.imported");
        assert_eq!(
            row.attributes.keystore.source.store_id.as_deref(),
            Some(source_store_id)
        );
        assert_eq!(
            row.attributes.keystore.source.audit_head.as_deref(),
            Some(source_audit_head.as_str())
        );
    }

    const REKEY_CRASH_TEST: &str =
        "store::tests::a_crash_at_each_step_of_a_new_master_key_still_opens";

    #[test]
    fn a_crash_at_each_step_of_a_new_master_key_still_opens() {
        if let Ok(point) = std::env::var(crate::store::hooks::CRASH_VARIABLE) {
            let path = PathBuf::from(std::env::var("KEYMASON_KEYSTORE_TEST_PATH").expect("path"));
            let text = secret(&std::env::var("KEYMASON_KEYSTORE_TEST_KEY").expect("key"));
            let mut store = open(&path, &text, &OpenOptions::default()).expect("child open");
            let credential = Credential::RecoveryKey(&text);
            let keep = keep_slot_1(&credential);
            store
                .reencrypt(
                    &MasterKeyPlan {
                        existing: &keep,
                        new: &[],
                    },
                    &REASON,
                )
                .expect("child reencrypt");
            panic!("the child passed the crash point {point}");
        }
        for point in ["before-publish", "between-copies", "after-publish"] {
            let folder = test_folder();
            let (path, mut store, text) = new_store(folder.path());
            store
                .create_key("k", AES, NewMaterial::Generate, &REASON)
                .expect("key");
            let sealed = store.encrypt("k", b"data", b"").expect("encrypt");
            let first_token = token_directory(&store.test_tokens_folder());
            drop(store);
            let status = std::process::Command::new(std::env::current_exe().expect("exe"))
                .args(["--exact", REKEY_CRASH_TEST, "--test-threads=1"])
                .env(crate::store::hooks::CRASH_VARIABLE, point)
                .env("KEYMASON_KEYSTORE_TEST_PATH", &path)
                .env("KEYMASON_KEYSTORE_TEST_KEY", &*text.expose())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("child");
            // A panic exits with 101. An abort does not.
            assert!(
                !status.success() && status.code() != Some(101),
                "{point}: {status}"
            );
            let mut store = open(&path, &text, &OpenOptions::default())
                .unwrap_or_else(|error| panic!("{point}: {error}"));
            let (_, plain) = store
                .decrypt("k", &sealed, b"")
                .unwrap_or_else(|error| panic!("{point}: {error}"));
            assert_eq!(&*plain.expose(), b"data", "{point}");
            // The primary records the copy only once both copies are written.
            let moved = store.test_tokens_folder() != first_token.parent().expect("tokens");
            assert_eq!(moved, point == "after-publish", "{point}");
            assert!(
                !key_object_files(&first_token).is_empty(),
                "{point}: the crash came before the old objects were removed"
            );
            store
                .create_key("next", AES, NewMaterial::Generate, &REASON)
                .unwrap_or_else(|error| panic!("{point}: {error}"));
            assert_eq!(
                key_object_files(&first_token).is_empty(),
                moved,
                "{point}: the next write removes a retired folder's objects"
            );
            let credential = Credential::RecoveryKey(&text);
            let keep = keep_slot_1(&credential);
            store
                .reencrypt(
                    &MasterKeyPlan {
                        existing: &keep,
                        new: &[],
                    },
                    &REASON,
                )
                .unwrap_or_else(|error| panic!("{point}: {error}"));
            let (_, plain) = store
                .decrypt("k", &sealed, b"")
                .unwrap_or_else(|error| panic!("{point}: {error}"));
            assert_eq!(&*plain.expose(), b"data", "{point}");
            store
                .verify()
                .unwrap_or_else(|error| panic!("{point}: {error}"));
        }
    }

    #[test]
    fn a_destroy_whose_audit_row_failed_keeps_the_material() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let sealed = store.encrypt("k", b"data", b"").expect("encrypt");
        store
            .rotate_key("k", NewMaterial::Generate, &REASON)
            .expect("rotate");
        crate::store::hooks::RECORD_FAILS.with(|fails| fails.set(true));
        store
            .edit(&REASON, |edit| {
                // Ignoring the failed row must still prevent the commit.
                drop(edit.destroy_key("k", 1, "k/1"));
                Ok(())
            })
            .expect("nothing to write");
        let (_, plain) = store
            .decrypt("k", &sealed, b"")
            .expect("version 1 keeps its material");
        assert_eq!(&*plain.expose(), b"data");
    }

    /// True when `store`'s token holds objects its file doesn't list.
    fn has_orphans(store: &Keystore<'_>) -> bool {
        store
            .verify()
            .expect("verify")
            .warnings
            .iter()
            .any(|warning| matches!(warning, Warning::TokenOrphans { .. }))
    }

    #[test]
    fn a_destroy_that_failed_after_the_write_finishes_on_the_next_write() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        store
            .rotate_key("k", NewMaterial::Generate, &REASON)
            .expect("rotate");
        crate::store::hooks::DESTROY_FAILS.with(|fails| fails.set(true));
        store
            .destroy_key("k", 1, "k/1", &REASON)
            .expect("the destroy is written");
        assert!(has_orphans(&store), "the token still holds version 1");
        drop(store);
        let mut reopened = open(&path, &text, &OpenOptions::default()).expect("open");
        reopened
            .create_key("other", AES, NewMaterial::Generate, &REASON)
            .expect("the next write");
        assert!(!has_orphans(&reopened));
    }

    #[test]
    fn a_changed_version_identifier_is_altered() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        store
            .create_key(
                "m",
                KeyAlgorithm::HmacSha384,
                NewMaterial::Generate,
                &REASON,
            )
            .expect("MAC key");
        let mut sealed = store.encrypt("k", b"data", b"").expect("encrypt");
        let mut tag = store.mac("m", b"data").expect("mac");
        sealed[0] ^= 0x01;
        tag[15] ^= 0x80;
        let decrypted = store.decrypt("k", &sealed, b"");
        assert!(
            matches!(decrypted, Err(Error::Altered)),
            "{:?}",
            decrypted.err()
        );
        let verified = store.verify_mac("m", b"data", &tag);
        assert!(
            matches!(verified, Err(Error::Altered)),
            "{:?}",
            verified.err()
        );
        assert!(matches!(
            store.decrypt("other", &sealed, b""),
            Err(Error::NotFound { .. })
        ));
    }
}
