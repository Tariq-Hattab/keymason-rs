// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Use a recovery key unless the test exercises password handling.
//! Each password unlock costs 600,000 derivation iterations.

use std::path::{Path, PathBuf};

use keymason::{SecretBytes, SecretString};

use crate::format::Header;
use crate::{
    Change, Credential, Error, ExistingSlot, ImportedVersion, KeyAlgorithm, KeyState, Keystore,
    MasterKeyPlan, NewSlot, OpenOptions, files, format,
};

pub(crate) const REASON: Change<'static> = Change {
    reason: Some("test"),
};

pub(crate) const AES: KeyAlgorithm = KeyAlgorithm::Aes256Gcm;

/// SoftHSM2 shares one token directory per process. Declare this guard before
/// the keystores so they close before the next test takes the lock.
pub(crate) struct TestFolder {
    folder: tempfile::TempDir,
    _token: std::sync::MutexGuard<'static, ()>,
}

impl TestFolder {
    pub(crate) fn path(&self) -> &Path {
        self.folder.path()
    }
}

/// Holds the process's one SoftHSM2 token folder for a test.
pub(crate) fn token_lock() -> std::sync::MutexGuard<'static, ()> {
    static TOKEN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    TOKEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A [`temporary_folder`] that holds [`token_lock`] while it lives.
pub(crate) fn test_folder() -> TestFolder {
    TestFolder {
        _token: token_lock(),
        folder: temporary_folder(),
    }
}

/// The system temporary directory can grant access to other accounts. Create
/// private test directories beside the test binary or under
/// `KEYMASON_TEST_DIRECTORY`.
pub(crate) fn temporary_folder() -> tempfile::TempDir {
    let root = std::env::var_os("KEYMASON_TEST_DIRECTORY").map_or_else(
        || {
            std::env::current_exe()
                .expect("test program")
                .parent()
                .and_then(Path::parent)
                .expect("target folder")
                .join("tmp")
                .join("keystore-tests")
        },
        PathBuf::from,
    );
    std::fs::create_dir_all(&root).expect("test root");
    // Unrecorded token objects can remain after a test. Keep the directory
    // because the guard cannot establish ownership of every file.
    let mut builder = tempfile::Builder::new();
    builder.prefix("test-").disable_cleanup(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(root).expect("test folder")
}

pub(crate) fn secret(text: &str) -> SecretString {
    SecretString::new(text.to_owned()).expect("secret")
}

/// A new keystore with one recovery-key slot, and its key text.
pub(crate) fn new_store(folder: &Path) -> (PathBuf, Keystore<'static>, SecretString) {
    let path = folder.join("keys.kks");
    let (store, mut created) = Keystore::create(
        &path,
        &NewSlot::RecoveryKey { alias: "safe" },
        &OpenOptions::default(),
        &REASON,
    )
    .expect("create");
    let (_, text) = created.recovery_keys.pop().expect("recovery key");
    (path, store, text)
}

/// True when the key `name` encrypts: its active version's token object
/// is present and matches the file.
pub(crate) fn usable(store: &Keystore<'_>, name: &str) -> bool {
    store.encrypt(name, b"", b"").is_ok()
}

pub(crate) fn open<'a>(
    path: &Path,
    text: &SecretString,
    options: &OpenOptions<'a>,
) -> Result<Keystore<'a>, Error> {
    Keystore::open(path, &Credential::RecoveryKey(text), options)
}

/// A salvage with the default options, which compare the file with nothing.
pub(crate) fn salvage(path: &Path, text: &SecretString) -> Result<crate::Salvaged, Error> {
    Keystore::salvage(
        path,
        &Credential::RecoveryKey(text),
        &OpenOptions::default(),
    )
}

pub(crate) fn subfolder(folder: &Path, name: &str) -> PathBuf {
    let path = folder.join(name);
    std::fs::create_dir_all(&path).expect("folder");
    path
}

pub(crate) fn write_both(path: &Path, bytes: &[u8]) {
    std::fs::write(files::secondary_path(path), bytes).expect("secondary");
    std::fs::write(path, bytes).expect("primary");
}

pub(crate) fn line1(path: &Path) -> Vec<u8> {
    let bytes = std::fs::read(path).expect("read");
    format::split_file(&bytes).expect("whole").to_vec()
}

pub(crate) fn header(path: &Path) -> Header {
    serde_json::from_slice(&line1(path)).expect("header")
}

pub(crate) fn position_after(line: &[u8], marker: &str) -> usize {
    String::from_utf8_lossy(line).find(marker).expect("marker") + marker.len()
}

/// Locates each byte string for attribute `kind`. SoftHSM2 stores the
/// type, marker 3 and length as 8-byte big-endian integers before the value.
pub(crate) fn byte_string_records(bytes: &[u8], kind: u64) -> Vec<(usize, usize)> {
    let mut head = kind.to_be_bytes().to_vec();
    head.extend_from_slice(&3_u64.to_be_bytes());
    let mut found = Vec::new();
    for at in 0..bytes.len().saturating_sub(head.len() + 8) {
        if bytes[at..].starts_with(&head) {
            let start = at + head.len() + 8;
            let length = u64::from_be_bytes(bytes[at + head.len()..start].try_into().expect("8"));
            found.push((start, usize::try_from(length).expect("size")));
        }
    }
    found
}

/// `bytes` with the value of its one byte-string record of `kind` replaced
/// by `value`.
pub(crate) fn with_record(bytes: &[u8], kind: u64, value: &[u8]) -> Vec<u8> {
    let [(at, length)] = byte_string_records(bytes, kind)[..] else {
        panic!("one record of {kind:#x}");
    };
    let mut changed = bytes[..at - 8].to_vec();
    changed.extend_from_slice(&(value.len() as u64).to_be_bytes());
    changed.extend_from_slice(value);
    changed.extend_from_slice(&bytes[at + length..]);
    changed
}

/// Format 1 omits the token file list. Use it to exercise the checks
/// that run after file verification would normally reject a modified token.
pub(crate) fn as_format_1(store: &Keystore<'_>) {
    store
        .forge(|header, body| {
            header.version = 1;
            body.token.files = None;
        })
        .expect("format 1");
}

/// Returns the sole key object file and its contents.
pub(crate) fn the_key_object(store: &Keystore<'_>) -> (PathBuf, Vec<u8>) {
    let token = token_directory(&store.test_tokens_folder());
    let [name] = key_object_files(&token)
        .try_into()
        .expect("one object file");
    let path = token.join(name);
    let bytes = std::fs::read(&path).expect("object file");
    (path, bytes)
}

/// The name and field names of each `tracing` event it sees.
#[derive(Default)]
pub(crate) struct EventRecorder(pub(crate) std::sync::Mutex<Vec<(String, Vec<String>)>>);

impl tracing::Subscriber for EventRecorder {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let metadata = event.metadata();
        let fields = metadata
            .fields()
            .iter()
            .map(|field| field.name().to_owned())
            .collect();
        self.0
            .lock()
            .expect("events")
            .push((metadata.name().to_owned(), fields));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

pub(crate) fn read_copies(path: &Path) -> [(PathBuf, Vec<u8>); 2] {
    [path.to_path_buf(), files::secondary_path(path)].map(|copy| {
        let bytes = std::fs::read(&copy).expect("read a copy");
        (copy, bytes)
    })
}

/// Puts back copies that [`read_copies`] read.
pub(crate) fn write_copies(copies: &[(PathBuf, Vec<u8>); 2]) {
    for (copy, bytes) in copies {
        std::fs::write(copy, bytes).expect("write a copy");
    }
}

/// A plan that keeps slot 1 with `credential` and adds nothing.
pub(crate) fn keep_slot_1<'a>(credential: &'a Credential<'a>) -> [ExistingSlot<'a>; 1] {
    [ExistingSlot::Keep {
        index: 1,
        credential: Some(credential),
    }]
}

pub(crate) fn token_directory(tokens: &Path) -> PathBuf {
    let entries: Vec<PathBuf> = std::fs::read_dir(tokens)
        .expect("tokens")
        .map(|entry| entry.expect("entry").path())
        .collect();
    let [token] = entries.as_slice() else {
        panic!("{} holds {} tokens", tokens.display(), entries.len());
    };
    token.clone()
}

/// Copies every file of the token directory `from` into the new folder
/// `to`, except the files named in `skip`.
pub(crate) fn copy_token_files(from: &Path, to: &Path, skip: &[&str]) {
    std::fs::create_dir_all(to).expect("folder");
    for entry in std::fs::read_dir(from).expect("token") {
        let entry = entry.expect("entry");
        if !skip.contains(&&*entry.file_name().to_string_lossy()) {
            std::fs::copy(entry.path(), to.join(entry.file_name())).expect("copy");
        }
    }
}

/// The key object files of the SoftHSM2 token directory `token`.
pub(crate) fn key_object_files(token: &Path) -> Vec<String> {
    std::fs::read_dir(token)
        .expect("token directory")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".object") && name != "token.object")
        .collect()
}

/// Moves the keystore at `from`, its secondary copy and its token folder to
/// `to`.
pub(crate) fn move_store(from: &Path, to: &Path) {
    for (old, new) in [
        (from.to_path_buf(), to.to_path_buf()),
        (files::secondary_path(from), files::secondary_path(to)),
        (crate::token::folder(from), crate::token::folder(to)),
    ] {
        std::fs::rename(&old, &new).expect("move");
    }
}

/// A plan for a salvaged keystore: one new recovery-key slot.
pub(crate) const SALVAGE_PLAN: MasterKeyPlan<'static> = MasterKeyPlan {
    existing: &[],
    new: &[NewSlot::RecoveryKey { alias: "new" }],
};

/// An imported AES version of `material`, active unless `superseded_by`
/// gives the version that replaced it.
pub(crate) fn imported_aes<'m>(
    version: u32,
    external_id: &'m str,
    material: &'m SecretBytes,
    superseded_by: Option<u32>,
) -> ImportedVersion<'m> {
    ImportedVersion {
        version,
        version_id: None,
        algorithm: AES,
        state: if superseded_by.is_some() {
            KeyState::Deactivated
        } else {
            KeyState::Active
        },
        created: "2025-01-01T00:00:00Z",
        deactivated: superseded_by.map(|_| "2025-02-01T00:00:00Z"),
        superseded_by,
        external_id,
        source_store_id: "00112233445566778899aabbccddeeff",
        source_audit_head: "",
        material: Some(material),
    }
}
