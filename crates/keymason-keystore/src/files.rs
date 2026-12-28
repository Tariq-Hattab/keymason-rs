// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::{Error, format};

/// The largest file a read accepts and a fixing write may produce.
pub(crate) const MAX_FILE_BYTES: usize = 32 << 20;
/// The largest file an ordinary write may produce.
pub(crate) const MAX_ORDINARY_BYTES: usize = 16 << 20;
pub(crate) const WARN_BYTES: usize = 8 << 20;
/// The marker `keymason::replace_file` puts in its temporary file names.
const TEMPORARY_MARKER: &str = ".keymason-tmp-";
/// How often a waiting writer tries the lock again.
const LOCK_POLL: Duration = Duration::from_millis(50);

pub(crate) const SECONDARY_SUFFIX: &str = ".secondary";
pub(crate) const LOCK_SUFFIX: &str = ".lock";

/// `<path>.secondary`.
pub(crate) fn secondary_path(path: &Path) -> PathBuf {
    with_suffix(path, SECONDARY_SUFFIX)
}

/// `<path>.lock`.
pub(crate) fn lock_path(path: &Path) -> PathBuf {
    with_suffix(path, LOCK_SUFFIX)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

pub(crate) fn folder(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Reads a whole regular file of at most [`MAX_FILE_BYTES`]. A link is an
/// error.
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(Error::rejected(
            "The keystore path is a link or not a regular file. Give the path of the file itself.",
        ));
    }
    let file = keymason::open_regular_file(path)?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(MAX_FILE_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Error::SizeCap {
            size: bytes.len(),
            cap: MAX_FILE_BYTES,
        });
    }
    Ok(bytes)
}

/// The temporary files a crashed write left next to `path`.
pub(crate) fn temporary_files(path: &Path) -> Vec<PathBuf> {
    let names: Vec<String> = [path.to_path_buf(), secondary_path(path)]
        .iter()
        .filter_map(|copy| copy.file_name())
        .map(|name| format!(".{}{TEMPORARY_MARKER}", name.to_string_lossy()))
        .collect();
    let Ok(entries) = std::fs::read_dir(folder(path)) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            names.iter().any(|prefix| name.starts_with(prefix.as_str()))
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

/// The record a lock holder writes into the lock file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Holder {
    pid: u32,
    since: String,
}

/// A writer lock. Dropping the handle releases the lock and keeps the file.
pub(crate) struct WriterLock {
    _file: File,
}

/// Whether the file still has the name the writer locked.
#[cfg(not(windows))]
fn still_points_to(lock_path: &Path, file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::symlink_metadata(lock_path), file.metadata()) {
        (Ok(named), Ok(held)) => named.dev() == held.dev() && named.ino() == held.ino(),
        _ => false,
    }
}

/// Always true on Windows: the lock file is opened without delete sharing,
/// so nothing removes or renames it while this handle is open.
#[cfg(windows)]
fn still_points_to(_: &Path, _: &File) -> bool {
    true
}

/// Takes the writer lock of `path`, waiting up to `timeout`.
pub(crate) fn lock(path: &Path, timeout: Duration) -> Result<WriterLock, Error> {
    let name = lock_path(path);
    hold_lock(&name, open_lock_file(&name)?, timeout, false)
}

/// Creates a lock exclusively. A competing file must never get a holder record.
pub(crate) fn create_lock(path: &Path, timeout: Duration) -> Result<WriterLock, Error> {
    let lock_path = lock_path(path);
    let file = keymason::create_restricted_file(&lock_path, false).map_err(|error| {
        if matches!(
            error.kind(),
            keymason::ErrorKind::Io(std::io::ErrorKind::AlreadyExists)
        ) {
            Error::Exists {
                name: lock_path.display().to_string(),
            }
        } else {
            error.into()
        }
    })?;
    hold_lock(&lock_path, file, timeout, true).inspect_err(|_| report_retained_lock(path))
}

pub(crate) fn report_retained_lock(path: &Path) {
    tracing::warn!(
        name: "keystore.lock_file_left",
        target: "keymason_keystore",
        { file.path = %lock_path(path).display() },
        "creation failed. Check the lock file and use a fresh keystore path."
    );
}

fn hold_lock(
    lock_path: &Path,
    mut file: File,
    timeout: Duration,
    creating: bool,
) -> Result<WriterLock, Error> {
    let deadline = Instant::now() + timeout;
    loop {
        if try_lock(&file)? {
            if still_points_to(lock_path, &file) {
                break;
            }
            if creating {
                return Err(Error::rejected(
                    "The new lock file changed during creation.",
                ));
            }
            file = open_lock_file(lock_path)?;
            continue;
        }
        if Instant::now() >= deadline {
            let holder = read_holder(lock_path);
            return Err(Error::LockTimeout {
                holder_pid: holder.as_ref().map(|holder| holder.pid),
                since: holder.map(|holder| holder.since),
            });
        }
        std::thread::sleep(LOCK_POLL);
    }
    let record = format::to_json(&Holder {
        pid: std::process::id(),
        since: crate::store::now(),
    });
    file.set_len(0)?;
    file.rewind()?;
    file.write_all(&record)?;
    file.sync_all()?;
    Ok(WriterLock { _file: file })
}

/// To prevent a lock update from truncating another file, check the
/// handle used for writing. [`keymason::open_restricted_read_write`]
/// requires an owner-only regular file with a single link and rejects
/// symbolic links. Create a private file if the lock is missing.
fn open_lock_file(lock_path: &Path) -> Result<File, Error> {
    if std::fs::symlink_metadata(lock_path).is_err() {
        match keymason::create_restricted_file(lock_path, false) {
            Ok(file) => return Ok(file),
            // Another writer made it first.
            Err(_) if std::fs::symlink_metadata(lock_path).is_ok() => {}
            Err(error) => return Err(error.into()),
        }
    }
    keymason::open_restricted_read_write(lock_path, false).map_err(|error| {
        Error::rejected(format!(
            "The keystore's lock file {} can't be used: {} Move it away.",
            lock_path.display(),
            error.message()
        ))
    })
}

fn read_holder(lock_path: &Path) -> Option<Holder> {
    let mut bytes = Vec::new();
    keymason::open_restricted_file(lock_path, false)
        .ok()?
        .take(4096)
        .read_to_end(&mut bytes)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Locks `file` without waiting. Unix uses `flock` through the standard
/// library.
#[cfg(not(windows))]
fn try_lock(file: &File) -> Result<bool, Error> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Locks `file` without waiting. Windows locks a byte range far past the
/// holder record, so a waiting writer can still read the record.
#[cfg(windows)]
fn try_lock(file: &File) -> Result<bool, Error> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::{OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0};
    let mut overlapped = OVERLAPPED {
        Internal: 0,
        InternalHigh: 0,
        Anonymous: OVERLAPPED_0 {
            Anonymous: OVERLAPPED_0_0 {
                Offset: 0,
                OffsetHigh: 0x7fff_0000,
            },
        },
        hEvent: std::ptr::null_mut(),
    };
    // SAFETY: the handle is an open file this function borrows, and the
    // `OVERLAPPED` structure outlives the synchronous call.
    let locked = unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &raw mut overlapped,
        )
    };
    if locked != 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == i32::try_from(ERROR_LOCK_VIOLATION).ok() {
        Ok(false)
    } else {
        Err(error.into())
    }
}

/// Replace the secondary copy first so a failed primary replacement can
/// restore the old state. Each replacement is atomic.
///
/// A flush can fail after the rename. If the primary already contains `bytes`,
/// keep both new copies and log the error.
pub(crate) fn publish(path: &Path, bytes: &[u8], old: &[u8]) -> Result<(), Error> {
    let secondary = secondary_path(path);
    replace(&secondary, bytes)?;
    #[cfg(test)]
    crate::store::hooks::crash_point("between-copies")?;
    match replace(path, bytes) {
        Ok(()) => Ok(()),
        Err(error) if read_file(path).is_ok_and(|disk| disk == bytes) => {
            tracing::warn!(
                name: "keystore.flush_failed",
                target: "keymason_keystore",
                {
                    exception.message = %error,
                },
                "the new keystore state is in place but its flush failed"
            );
            Ok(())
        }
        Err(error) => {
            if replace(&secondary, old).is_err() {
                tracing::warn!(
                    name: "keystore.secondary_rollback_failed",
                    target: "keymason_keystore",
                    "the secondary copy holds a write that failed; the next write repairs it"
                );
            }
            Err(error)
        }
    }
}

fn replace(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    keymason::replace_file(path, bytes).map_err(|error| match error.kind() {
        keymason::ErrorKind::Io(std::io::ErrorKind::PermissionDenied) => Error::FolderNotWritable {
            folder: folder(path),
        },
        _ => error.into(),
    })
}

/// Creates `path` and `<path>.secondary` with `bytes`, never replacing a file.
/// On failure, any published copy stays in place, because another file could
/// have replaced it since its creation.
pub(crate) fn publish_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    // Reject ordinary collisions before publishing the secondary. The
    // no-clobber rename still decides between concurrent creates.
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(Error::Exists {
                name: path.display().to_string(),
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let secondary = secondary_path(path);
    create_new(&secondary, bytes)?;
    create_new(path, bytes).inspect_err(|error| {
        tracing::warn!(
            name: "keystore.secondary_retained",
            target: "keymason_keystore",
            { exception.message = %error, file.path = %secondary.display() },
            "the primary could not be published, check the secondary copy"
        );
    })
}

/// Use the same atomic no-clobber protocol for new stores and audit exports.
pub(crate) fn create_new(target: &Path, bytes: &[u8]) -> Result<(), Error> {
    if keymason::create_new_file(target, bytes)? {
        Ok(())
    } else {
        Err(Error::Exists {
            name: target.display().to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::test_utils::{
        AES, REASON, header, new_store, open, read_copies, secret, subfolder, test_folder,
        the_key_object, usable, write_copies,
    };
    use crate::{
        Error, Keystore, NewMaterial, NewSlot, OpenOptions, SecondaryStatus, SlotKind,
        SlotSelector, Warning, WitnessFile, files, format,
    };
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    #[test]
    fn an_open_that_finds_a_write_under_way_waits_for_it() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, bytes) = the_key_object(&store);
        drop(store);
        // A writer that has made a token object and not yet written the file.
        let held = files::lock(&path, Duration::from_secs(5)).expect("lock");
        let made = object.with_file_name("made.object");
        std::fs::write(&made, &bytes).expect("made object");
        let opening = std::thread::spawn({
            let path = path.clone();
            let text = secret(&text.expose());
            move || {
                open(
                    &path,
                    &text,
                    &OpenOptions {
                        lock_timeout: Duration::from_secs(60),
                        ..OpenOptions::default()
                    },
                )
                .map(drop)
            }
        });
        std::thread::sleep(Duration::from_secs(2));
        assert!(!opening.is_finished(), "the open waits for the writer");
        std::fs::remove_file(&made).expect("the writer removes its object");
        drop(held);
        opening
            .join()
            .expect("thread")
            .expect("the open reads the file the writer left");
    }

    #[cfg(unix)]
    #[test]
    fn a_keystore_folder_with_a_backslash_in_its_name_is_rejected() {
        let folder = test_folder();
        for slashed in [false, true] {
            let base = subfolder(folder.path(), if slashed { "slashed" } else { "plain" });
            let named = base.join("a\\b");
            std::fs::create_dir(&named).expect("folder");
            // The token folder the backslash would name if it were a separator.
            let other = base
                .join("a")
                .join("b")
                .join("keys.kks.token")
                .join(crate::token::FIRST_TOKENS);
            if slashed {
                std::fs::create_dir_all(&other).expect("other folder");
            }
            let result = Keystore::create(
                &named.join("keys.kks"),
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions::default(),
                &REASON,
            );
            assert!(
                matches!(result, Err(Error::Rejected { .. })),
                "{slashed}: {:?}",
                result.as_ref().err()
            );
            if slashed {
                assert_eq!(
                    std::fs::read_dir(&other).expect("other").count(),
                    0,
                    "nothing reaches the other folder"
                );
            }
        }
    }

    const CRASH_TEST: &str = "files::tests::a_crash_at_each_publish_step_still_opens";

    #[test]
    fn a_crash_at_each_publish_step_still_opens() {
        if let Ok(point) = std::env::var(crate::store::hooks::CRASH_VARIABLE) {
            let path = PathBuf::from(std::env::var("KEYMASON_KEYSTORE_TEST_PATH").expect("path"));
            let witness = WitnessFile::new(&path.with_extension("witness"));
            let text = secret(&std::env::var("KEYMASON_KEYSTORE_TEST_KEY").expect("key"));
            let mut store = open(
                &path,
                &text,
                &OpenOptions {
                    freshness: Some(&witness),
                    ..OpenOptions::default()
                },
            )
            .expect("child open");
            store
                .create_key("crash", AES, NewMaterial::Generate, &REASON)
                .expect("child write");
            panic!("the child passed the crash point {point}");
        }
        for point in ["before-publish", "between-copies", "after-publish"] {
            let folder = test_folder();
            let path = folder.path().join("keys.kks");
            let witness = WitnessFile::new(&path.with_extension("witness"));
            let options = OpenOptions {
                freshness: Some(&witness),
                ..OpenOptions::default()
            };
            let (_, mut created) = Keystore::create(
                &path,
                &NewSlot::RecoveryKey { alias: "safe" },
                &options,
                &REASON,
            )
            .expect("create");
            let (_, text) = created.recovery_keys.pop().expect("text");
            // The copies from before the write, and a handle that holds them.
            let before = read_copies(&path);
            let mut held = open(&path, &text, &options).expect("held");
            let status = std::process::Command::new(std::env::current_exe().expect("exe"))
                .args(["--exact", CRASH_TEST, "--test-threads=1"])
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
            let expected = if point == "between-copies" {
                SecondaryStatus::Different
            } else {
                SecondaryStatus::Same
            };
            assert_eq!(
                Keystore::inspect(&path).expect("inspect").secondary,
                expected,
                "{point}"
            );
            let after = read_copies(&path);
            // Restoring both files can hide a completed write. Check rollback
            // detection on a new open and on a write through the old handle.
            write_copies(&before);
            let rolled_back = |result: Result<(), Error>| {
                assert!(
                    matches!(
                        result,
                        Err(Error::RolledBack {
                            found: 1,
                            expected: 2
                        })
                    ),
                    "{point}: {result:?}"
                );
            };
            rolled_back(open(&path, &text, &options).map(drop));
            rolled_back(
                held.create_key("late", AES, NewMaterial::Generate, &REASON)
                    .map(drop),
            );
            rolled_back(held.refresh().map(drop));
            drop(held);
            write_copies(&after);
            if point == "after-publish" {
                let store =
                    open(&path, &text, &options).unwrap_or_else(|error| panic!("{point}: {error}"));
                assert!(usable(&store, "crash"), "{point}");
                drop(store);
                // Once an open has finished the record, opens still reject the
                // older copies.
                write_copies(&before);
                rolled_back(open(&path, &text, &options).map(drop));
                continue;
            }
            // The write was not published: the primary still holds the state it
            // started from, which only a restore accepts.
            rolled_back(open(&path, &text, &options).map(drop));
            let mut restored = open(
                &path,
                &text,
                &OpenOptions {
                    restore: true,
                    ..options
                },
            )
            .unwrap_or_else(|error| panic!("{point}: {error}"));
            restored.accept_restore(&REASON).expect("accept");
            drop(restored);
            let store =
                open(&path, &text, &options).unwrap_or_else(|error| panic!("{point}: {error}"));
            assert!(!usable(&store, "crash"), "{point}");
        }
    }

    #[test]
    fn a_damaged_copy_falls_back_to_the_secondary_copy() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        std::fs::write(&path, b"damaged").expect("damage");
        let mut reopened = open(&path, &text, &OpenOptions::default()).expect("secondary");
        assert!(usable(&reopened, "k"));
        reopened
            .create_key("repair", AES, NewMaterial::Generate, &REASON)
            .expect("repairing write");
        assert_eq!(
            Keystore::inspect(&path).expect("inspect").secondary,
            SecondaryStatus::Same
        );
    }

    #[test]
    fn two_writers_conflict_and_a_lock_timeout_identifies_the_holder() {
        let folder = test_folder();
        let (path, mut first, text) = new_store(folder.path());
        let mut second = open(&path, &text, &OpenOptions::default()).expect("second");
        first
            .create_key("a", AES, NewMaterial::Generate, &REASON)
            .expect("first write");
        assert!(matches!(
            second.create_key("b", AES, NewMaterial::Generate, &REASON),
            Err(Error::Conflict)
        ));
        assert!(second.refresh().expect("refresh"));
        assert!(usable(&second, "a"));
        second
            .create_key("b", AES, NewMaterial::Generate, &REASON)
            .expect("after refresh");
        let _held = files::lock(&path, Duration::from_secs(1)).expect("lock");
        let mut waiting = open(
            &path,
            &text,
            &OpenOptions {
                lock_timeout: Duration::from_millis(200),
                ..OpenOptions::default()
            },
        )
        .expect("open while locked");
        match waiting.create_key("c", AES, NewMaterial::Generate, &REASON) {
            Err(Error::LockTimeout {
                holder_pid: Some(pid),
                since: Some(_),
            }) => assert_eq!(pid, std::process::id()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_reader_takes_no_lock_and_inspect_reports_the_file() {
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        let identity = store.anchor().identity;
        // A process opens one keystore at a time.
        drop(store);
        let copied = subfolder(folder.path(), "copy").join("keys.kks");
        std::fs::copy(&path, &copied).expect("copy");
        std::fs::copy(files::secondary_path(&path), files::secondary_path(&copied)).expect("copy");
        crate::token::copy_tokens(&path, &copied).expect("copy the token");
        open(&copied, &text, &OpenOptions::default()).expect("open");
        assert!(!files::lock_path(&copied).exists());
        let info = Keystore::inspect(&path).expect("inspect");
        assert_eq!(info.identity, identity);
        assert_eq!(info.generation, 1);
        assert!(info.checksum_ok);
        assert_eq!(info.slots[0].kind, SlotKind::RecoveryKey);
        assert!(info.temporary_files.is_empty());
    }

    #[test]
    fn a_file_with_extra_readers_opens_with_a_warning() {
        let folder = test_folder();
        let (path, _store, text) = new_store(folder.path());
        #[cfg(windows)]
        {
            let status = std::process::Command::new("icacls")
                .arg(&path)
                .args(["/grant", "*S-1-1-0:R"])
                .stdout(std::process::Stdio::null())
                .status()
                .expect("icacls");
            assert!(status.success());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        }
        let store = open(&path, &text, &OpenOptions::default()).expect("open");
        let report = store.verify().expect("verify");
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| matches!(warning, Warning::Permissions { .. })),
            "{:?}",
            report.warnings
        );
    }

    const SYNC_TEST: &str = "files::tests::cloud_sync_storage_rejects_writes_unless_allowed";

    #[test]
    fn cloud_sync_storage_rejects_writes_unless_allowed() {
        if let Ok(root) = std::env::var("KEYMASON_KEYSTORE_TEST_SYNC_ROOT") {
            let path = Path::new(&root).join("keys.kks");
            let refused = Keystore::create(
                &path,
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions::default(),
                &REASON,
            );
            assert!(
                matches!(refused, Err(Error::NetworkStorage { .. })),
                "{refused:?}"
            );
            let (mut store, _) = Keystore::create(
                &path,
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions {
                    allow_network_storage: true,
                    ..OpenOptions::default()
                },
                &REASON,
            )
            .expect("allowed");
            let report = store.verify().expect("verify");
            assert!(
                report
                    .warnings
                    .iter()
                    .any(|warning| matches!(warning, Warning::Storage { .. }))
            );
            store
                .create_key("k", AES, NewMaterial::Generate, &REASON)
                .expect("allowed write");
            return;
        }
        let folder = test_folder();
        // Only the keystore belongs to the simulated sync folder. The
        // provider cache must stay local even with `allow_network_storage`.
        let sync = subfolder(folder.path(), "sync");
        let mut command = std::process::Command::new(std::env::current_exe().expect("exe"));
        command
            .args(["--exact", SYNC_TEST, "--test-threads=1"])
            .env("KEYMASON_KEYSTORE_TEST_SYNC_ROOT", &sync);
        if cfg!(windows) {
            command.env("OneDrive", &sync);
        } else {
            let home = subfolder(folder.path(), "home");
            let dropbox = subfolder(&home, ".dropbox");
            std::fs::write(
                dropbox.join("info.json"),
                serde_json::json!({"personal": {"path": sync}}).to_string(),
            )
            .expect("dropbox info");
            command.env("HOME", &home);
        }
        let output = command.output().expect("child");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_reader_handle_on_windows_lets_a_write_through_and_one_without_delete_sharing_is_reported()
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_SHARE_READ` alone.
        const SHARE_READ: u32 = 1;
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        let reader = std::fs::File::open(&path).expect("reader");
        store
            .create_key("a", AES, NewMaterial::Generate, &REASON)
            .expect("write past a reader");
        drop(reader);
        let blocking = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ)
            .open(&path)
            .expect("blocking reader");
        let before = std::fs::read(&path).expect("before");
        let started = std::time::Instant::now();
        let result = store.create_key("b", AES, NewMaterial::Generate, &REASON);
        // The sharing violation is retried for about a second, then reported as
        // a file error.
        assert!(
            matches!(&result, Err(Error::Keymason(error)) if matches!(error.kind(), keymason::ErrorKind::Io(_))),
            "{result:?}"
        );
        assert!(started.elapsed() >= Duration::from_millis(500), "retried");
        drop(blocking);
        assert_eq!(std::fs::read(&path).expect("after"), before);
        open(&path, &text, &OpenOptions::default()).expect("still opens");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_full_file_system_preserves_both_copies_and_reports_private_residue() {
        use crate::KeyState;
        use crate::test_utils::token_lock;
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;

        // Never try to fill the user's ordinary test volume. Require a separate,
        // empty private tmpfs mount, and bound even a misconfigured run to 4 MiB.
        let root = PathBuf::from(
            std::env::var_os("KEYMASON_TEST_FULL_FS_DIR")
                .expect("Set KEYMASON_TEST_FULL_FS_DIR to an empty private 4 MiB tmpfs mount."),
        );
        assert!(root.is_absolute());
        let mount = std::fs::symlink_metadata(&root).expect("mount point");
        assert!(mount.is_dir());
        assert_ne!(
            mount.dev(),
            std::fs::metadata(root.parent().expect("mount parent"))
                .expect("mount parent")
                .dev(),
            "expected a separate mount"
        );
        keymason::ensure_private_directory(&root).expect("private mount");
        let stat = std::process::Command::new("/usr/bin/stat")
            .args(["--file-system", "--format=%T", "--"])
            .arg(&root)
            .output()
            .expect("stat");
        assert!(stat.status.success());
        assert_eq!(stat.stdout, b"tmpfs\n");
        assert!(
            std::fs::read_dir(&root)
                .expect("empty mount")
                .next()
                .is_none()
        );

        let _token = token_lock();
        let (path, mut store, text) = new_store(&root);
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("first write");
        let original = std::fs::read(&path).expect("primary");
        let mut filler =
            keymason::create_restricted_file(&root.join("filler"), true).expect("filler");
        let full = filler.write_all(&vec![0; 4 << 20]).unwrap_err();
        assert_eq!(full.kind(), std::io::ErrorKind::StorageFull);

        // Changing state writes the keystore without allocating a token object.
        let result = store.set_key_state("k", 1, KeyState::Compromised, &REASON);
        assert!(matches!(result, Err(Error::StorageFull)), "{result:?}");
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(
            std::fs::read(files::secondary_path(&path)).unwrap(),
            original
        );
        let info = Keystore::inspect(&path).expect("inspect");
        assert_eq!(info.temporary_files.len(), 1);
        let residue = keymason::open_restricted_file(&info.temporary_files[0], true)
            .expect("private staging file");
        assert_eq!(residue.metadata().unwrap().len(), 0);
        let reopened =
            open(&path, &text, &OpenOptions::default()).expect("the last good file opens");
        assert_eq!(reopened.anchor(), store.anchor());
        assert!(usable(&reopened, "k"));
    }

    #[test]
    fn a_keystore_under_a_folder_other_accounts_can_change_is_rejected() {
        let folder = test_folder();
        let shared = subfolder(folder.path(), "shared");
        let private = subfolder(&shared, "private");
        let (path, store, text) = new_store(&private);
        drop(store);
        // Write access to the parent alone lets another account rename the
        // keystore directory and its token directory together.
        #[cfg(windows)]
        {
            let status = std::process::Command::new("icacls")
                .arg(&shared)
                .args(["/grant", "*S-1-1-0:M"])
                .stdout(std::process::Stdio::null())
                .status()
                .expect("icacls");
            assert!(status.success());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777))
                .expect("chmod");
        }
        let refused = open(&path, &text, &OpenOptions::default());
        assert!(
            matches!(refused, Err(Error::Rejected { .. })),
            "{:?}",
            refused.err()
        );
        let created = Keystore::create(
            &private.join("other.kks"),
            &NewSlot::RecoveryKey { alias: "safe" },
            &OpenOptions::default(),
            &REASON,
        );
        assert!(
            matches!(created, Err(Error::Rejected { .. })),
            "{:?}",
            created.err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_keystore_under_a_sticky_folder_root_owns_opens() {
        use crate::test_utils::token_lock;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // On macOS, `/tmp` links to `/private/tmp`. Protected paths reject links.
        let root = std::fs::canonicalize("/tmp").expect("resolve /tmp");
        let metadata = std::fs::symlink_metadata(&root).expect("temporary directory");
        assert!(
            metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o1000 != 0,
            "expected a root-owned sticky directory at {}",
            root.display()
        );
        let _token = token_lock();
        let folder = tempfile::Builder::new()
            .prefix("keymason-keystore-test-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .disable_cleanup(true)
            .tempdir_in(root)
            .expect("folder");
        let (path, store, text) = new_store(folder.path());
        drop(store);
        open(&path, &text, &OpenOptions::default()).expect("open");
    }

    #[test]
    fn a_restored_primary_opens_with_its_own_credential_and_never_falls_back_on_a_wrong_one() {
        let folder = test_folder();
        let (path, mut store, old_text) = new_store(folder.path());
        let restored = std::fs::read(&path).expect("backup");
        let mut created = store
            .add_slot(&NewSlot::RecoveryKey { alias: "new" }, &REASON)
            .expect("slot");
        let (_, new_text) = created.recovery_keys.pop().expect("text");
        store
            .kill_slot(SlotSelector::Alias("safe"), true, &REASON)
            .expect("kill the old slot");
        std::fs::write(&path, &restored).expect("restore the primary only");
        let opened = open(&path, &old_text, &OpenOptions::default()).expect("the restored primary");
        assert_eq!(opened.anchor().generation, 1);
        assert!(matches!(
            open(&path, &new_text, &OpenOptions::default()),
            Err(Error::WrongCredential)
        ));
    }

    #[test]
    fn a_planted_secondary_with_a_higher_generation_blocks_no_write() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let mut planted = header(&path);
        planted.generation = 99;
        std::fs::write(
            files::secondary_path(&path),
            format::file_bytes(&format::to_json(&planted)).expect("bytes"),
        )
        .expect("plant");
        let mut reopened = open(&path, &text, &OpenOptions::default()).expect("the primary opens");
        assert!(!reopened.refresh().expect("refresh reads the primary"));
        reopened
            .create_key("after", AES, NewMaterial::Generate, &REASON)
            .expect("the write repairs the secondary");
        assert_eq!(
            Keystore::inspect(&path).expect("inspect").secondary,
            SecondaryStatus::Same
        );
    }

    #[test]
    fn a_failed_create_leaves_no_secondary_and_no_temporary_file() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        std::fs::write(&path, b"another file").expect("existing file");
        assert!(matches!(
            files::publish_new(&path, b"new keystore"),
            Err(Error::Exists { .. })
        ));
        let names: Vec<String> = std::fs::read_dir(folder.path())
            .expect("list")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, ["keys.kks"]);
    }

    #[test]
    fn a_conflicting_archive_writes_no_archive_file() {
        let folder = test_folder();
        let (path, mut first, text) = new_store(folder.path());
        let mut second = open(&path, &text, &OpenOptions::default()).expect("second");
        second
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let out = folder.path().join("audit-1.jsonl");
        assert!(matches!(
            first.archive_audit(&out, &REASON),
            Err(Error::Conflict)
        ));
        assert!(!out.exists());
    }

    #[test]
    fn a_reader_opens_a_keystore_in_a_folder_it_cannot_write() {
        let folder = test_folder();
        let (path, _store, text) = new_store(folder.path());
        let set_writable = |writable: bool| {
            #[cfg(windows)]
            {
                let user = std::env::var("USERNAME").expect("USERNAME");
                let mut command = std::process::Command::new("icacls");
                command.arg(folder.path());
                if writable {
                    command.args(["/remove:d", &user]);
                } else {
                    command.args(["/deny", &format!("{user}:(WD,AD,DC)")]);
                }
                let status = command
                    .stdout(std::process::Stdio::null())
                    .status()
                    .expect("icacls");
                assert!(status.success());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if writable { 0o700 } else { 0o500 };
                std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(mode))
                    .expect("chmod");
            }
        };
        set_writable(false);
        let result = open(&path, &text, &OpenOptions::default()).map(drop);
        set_writable(true);
        result.expect("a reader needs no write access");
    }

    #[test]
    fn a_secondary_copy_of_an_unknown_version_is_a_damaged_copy() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        drop(store);
        let mut planted = header(&path);
        planted.version = 3;
        std::fs::write(
            files::secondary_path(&path),
            format::file_bytes(&format::to_json(&planted)).expect("bytes"),
        )
        .expect("plant");
        assert_eq!(
            Keystore::inspect(&path).expect("inspect").secondary,
            SecondaryStatus::Damaged
        );
        let mut reopened =
            open(&path, &text, &OpenOptions::default()).expect("the primary decides");
        reopened
            .create_key("after", AES, NewMaterial::Generate, &REASON)
            .expect("the write repairs the secondary");
        assert_eq!(
            Keystore::inspect(&path).expect("inspect").secondary,
            SecondaryStatus::Same
        );
        drop(reopened);
        let mut newer = header(&path);
        newer.version = 3;
        std::fs::write(
            &path,
            format::file_bytes(&format::to_json(&newer)).expect("bytes"),
        )
        .expect("newer primary");
        let result = open(&path, &text, &OpenOptions::default());
        assert!(
            matches!(result, Err(Error::UnsupportedVersion { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn only_the_creator_can_write_the_first_lock_record() {
        let folder = test_folder();
        let path = folder.path().join("new.kks");
        let lock = files::lock_path(&path);
        let held = files::create_lock(&path, Duration::ZERO).expect("initial lock");
        let record = std::fs::read(&lock).expect("holder");
        assert!(!record.is_empty());
        drop(held);
        assert!(matches!(
            files::create_lock(&path, Duration::ZERO),
            Err(Error::Exists { .. })
        ));
        assert_eq!(std::fs::read(&lock).unwrap(), record);
        files::lock(&path, Duration::ZERO).expect("an ordinary writer can reuse the lock");
    }

    #[test]
    fn a_lock_file_with_a_second_link_is_rejected_and_left_unchanged() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        let other = folder.path().join("other");
        std::fs::write(&other, b"other data").expect("other file");
        std::fs::hard_link(&other, files::lock_path(&path)).expect("link");
        let result = files::lock(&path, Duration::from_millis(100));
        assert!(
            matches!(result, Err(Error::Rejected { .. })),
            "{:?}",
            result.err()
        );
        assert_eq!(std::fs::read(&other).expect("read"), b"other data");
    }

    #[cfg(unix)]
    const UMASK_TEST: &str = "files::tests::a_keystore_made_under_an_open_umask_is_still_private";

    #[cfg(unix)]
    #[test]
    fn a_keystore_made_under_an_open_umask_is_still_private() {
        use std::os::unix::fs::PermissionsExt;
        if let Some(path) = std::env::var_os("KEYMASON_KEYSTORE_TEST_UMASK") {
            let (mut store, _) = Keystore::create(
                Path::new(&path),
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions::default(),
                &REASON,
            )
            .expect("child create");
            store
                .create_key("k", AES, NewMaterial::Generate, &REASON)
                .expect("child key");
            return;
        }
        let folder = test_folder();
        let made = subfolder(folder.path(), "made");
        // The child makes the keystore with a zero `umask`, so only the modes
        // that the code sets protect it.
        let status = std::process::Command::new("sh")
            .args([
                "-c",
                "umask 000 && exec \"$0\" --exact \"$1\" --test-threads=1",
            ])
            .arg(std::env::current_exe().expect("exe"))
            .arg(UMASK_TEST)
            .env("KEYMASON_KEYSTORE_TEST_UMASK", made.join("keys.kks"))
            .stdout(std::process::Stdio::null())
            .status()
            .expect("child");
        assert!(status.success(), "{status}");
        let mut pending = vec![made];
        let mut entries = 0;
        while let Some(next) = pending.pop() {
            for entry in std::fs::read_dir(&next).expect("folder") {
                let path = entry.expect("entry").path();
                let metadata = std::fs::symlink_metadata(&path).expect("metadata");
                let mode = metadata.permissions().mode() & 0o777;
                if metadata.is_dir() {
                    assert_eq!(mode, 0o700, "{}", path.display());
                    pending.push(path);
                } else {
                    assert_eq!(mode & 0o077, 0, "{} has mode {mode:o}", path.display());
                }
                entries += 1;
            }
        }
        assert!(entries > 4, "{entries} entries");
    }

    #[cfg(unix)]
    #[test]
    fn a_keystore_in_a_folder_others_can_rename_in_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let folder = test_folder();
        let shared = subfolder(folder.path(), "shared");
        let (path, store, text) = new_store(&shared);
        drop(store);
        // Another account could swap the token folder for another folder after
        // the check.
        let mode = |mode| {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).expect("mode");
        };
        mode(0o777);
        let opened = open(&path, &text, &OpenOptions::default());
        mode(0o700);
        assert!(
            matches!(opened, Err(Error::Rejected { .. })),
            "{:?}",
            opened.as_ref().err()
        );
        open(&path, &text, &OpenOptions::default()).expect("open");
    }

    #[test]
    fn a_keystore_path_that_is_a_companion_file_name_is_rejected() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        for suffix in [".lock", ".secondary", ".token"] {
            let companion = PathBuf::from(format!("{}{suffix}", path.display()));
            let result = Keystore::create(
                &companion,
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions::default(),
                &REASON,
            );
            assert!(
                matches!(result, Err(Error::Rejected { .. })),
                "{suffix}: {:?}",
                result.err()
            );
        }
        let lock = files::lock_path(&path);
        std::fs::write(&lock, b"another file").expect("another file");
        let result = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &OpenOptions::default(),
            &REASON,
        );
        assert!(
            matches!(&result, Err(Error::Exists { name }) if *name == lock.display().to_string()),
            "{:?}",
            result.err()
        );
        assert_eq!(std::fs::read(&lock).expect("read"), b"another file");
    }
}
