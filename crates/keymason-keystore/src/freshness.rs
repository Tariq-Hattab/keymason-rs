// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::format::{self, Hex};
use crate::types::fixed;
use crate::{Anchor, Error, FreshnessStore, StoreIdentity, Witness};

const MAX_WITNESS_BYTES: u64 = 1 << 20;
/// How long an update waits for another process's update of the same file.
const WITNESS_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A [`FreshnessStore`] that records each keystore's identity, path and
/// latest state in one owner-only JSON file. Restoring the file alongside
/// a keystore would hide a rollback. Back it up separately.
///
/// Writers lock `<path>.lock` and replace the file atomically so concurrent
/// updates cannot overwrite one another. Paths use hexadecimal UTF-8 bytes
/// on Unix and hexadecimal UTF-16LE bytes on Windows.
///
/// Before each read or write, Keymason checks that other accounts cannot
/// modify the parent directory or its ancestors.
#[derive(Clone, Debug)]
pub struct WitnessFile {
    path: PathBuf,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorRecord {
    commitment: Hex,
    generation: u64,
    head: Hex,
    store_id: Hex,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreRecord {
    current: AnchorRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<AnchorRecord>,
    store_id: Hex,
}

/// The keystore last seen at one path.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathRecord {
    commitment: Hex,
    path: Hex,
    store_id: Hex,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Records {
    format: String,
    paths: Vec<PathRecord>,
    stores: Vec<StoreRecord>,
}

fn path_bytes(path: &Path) -> Vec<u8> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    }
}

const WITNESS_FORMAT: &str = "keymason-keystore-witness";

impl From<&Anchor> for AnchorRecord {
    fn from(anchor: &Anchor) -> Self {
        Self {
            commitment: Hex(anchor.identity.commitment.to_vec()),
            generation: anchor.generation,
            head: Hex(anchor.head.to_vec()),
            store_id: Hex(anchor.identity.store_id.to_vec()),
        }
    }
}

impl AnchorRecord {
    /// Whether `other` is a state of the same keystore identity.
    fn same_identity(&self, other: &Self) -> bool {
        self.store_id == other.store_id && self.commitment == other.commitment
    }

    fn anchor(&self) -> Result<Anchor, Error> {
        Ok(Anchor {
            identity: StoreIdentity {
                store_id: fixed(&self.store_id)?,
                commitment: fixed(&self.commitment)?,
            },
            generation: self.generation,
            head: fixed(&self.head)?,
        })
    }
}

impl WitnessFile {
    /// The first write creates the file at `path`.
    #[must_use]
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }

    /// Resolves the parent after checking that no other account can replace
    /// entries in it or redirect any folder above it. Operations use the
    /// resolved parent, so a link in the caller's spelling is not reopened.
    fn protected_path(&self) -> Result<PathBuf, Error> {
        let name = self
            .path
            .file_name()
            .ok_or_else(|| Error::rejected("The witness path has no file name."))?;
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Ok(keymason::check_search_folder(parent)?.join(name))
    }

    fn read(&self) -> Result<Records, Error> {
        let path = self.protected_path()?;
        Self::read_at(&path)
    }

    fn read_at(path: &Path) -> Result<Records, Error> {
        let empty = || Records {
            format: WITNESS_FORMAT.to_owned(),
            paths: Vec::new(),
            stores: Vec::new(),
        };
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(empty()),
            Err(error) => return Err(error.into()),
        }
        let file = keymason::open_restricted_file(path, false)?;
        let bytes = read_limited(file)?;
        let records: Records =
            format::parse_canonical(bytes.strip_suffix(b"\n").ok_or(Error::Corrupted)?)?;
        if records.format != WITNESS_FORMAT {
            return Err(Error::Corrupted);
        }
        Ok(records)
    }

    fn write_at(path: &Path, records: &Records) -> Result<(), Error> {
        let mut bytes = format::to_json(records);
        bytes.push(b'\n');
        keymason::replace_file(path, &bytes)?;
        Ok(())
    }

    /// Reads, changes and writes the records under the lock.
    fn modify(&self, change: impl FnOnce(&mut Records)) -> Result<(), Error> {
        let path = self.protected_path()?;
        let _lock = crate::files::lock(&path, WITNESS_LOCK_TIMEOUT)?;
        let mut records = Self::read_at(&path)?;
        change(&mut records);
        Self::write_at(&path, &records)
    }

    fn update(
        &self,
        store_id: &[u8],
        change: impl FnOnce(Option<StoreRecord>) -> StoreRecord,
    ) -> Result<(), Error> {
        self.modify(|records| {
            let position = records
                .stores
                .iter()
                .position(|store| store.store_id.0 == store_id);
            let old = position.map(|position| records.stores.remove(position));
            records.stores.push(change(old));
            records
                .stores
                .sort_by(|left, right| left.store_id.0.cmp(&right.store_id.0));
        })
    }
}

fn read_limited(file: std::fs::File) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(MAX_WITNESS_BYTES + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_WITNESS_BYTES {
        return Err(std::io::Error::other("The witness file is too large."));
    }
    Ok(bytes)
}

impl FreshnessStore for WitnessFile {
    fn load(&self, store_id: &[u8; 16]) -> Result<Option<Witness>, Error> {
        let records = self.read()?;
        let Some(store) = records
            .stores
            .iter()
            .find(|store| store.store_id.0 == store_id)
        else {
            return Ok(None);
        };
        Ok(Some(Witness {
            current: store.current.anchor()?,
            pending: store
                .pending
                .as_ref()
                .map(AnchorRecord::anchor)
                .transpose()?,
        }))
    }

    fn store_at(&self, path: &Path) -> Result<Option<StoreIdentity>, Error> {
        let key = path_bytes(path);
        self.read()?
            .paths
            .iter()
            .find(|record| record.path.0 == key)
            .map(|record| {
                Ok(StoreIdentity {
                    store_id: fixed(&record.store_id)?,
                    commitment: fixed(&record.commitment)?,
                })
            })
            .transpose()
    }

    fn bind(&self, path: &Path, identity: &StoreIdentity) -> Result<(), Error> {
        let key = path_bytes(path);
        self.modify(|records| {
            records.paths.retain(|record| record.path.0 != key);
            records.paths.push(PathRecord {
                commitment: Hex(identity.commitment.to_vec()),
                path: Hex(key),
                store_id: Hex(identity.store_id.to_vec()),
            });
            records
                .paths
                .sort_by(|left, right| left.path.0.cmp(&right.path.0));
        })
    }

    fn accept_new(&self, anchor: &Anchor, replace: bool) -> Result<(), Error> {
        let record = AnchorRecord::from(anchor);
        self.update(&anchor.identity.store_id, |old| match old {
            // A writer recorded this keystore meanwhile. Its record stays.
            Some(old)
                if old.current.same_identity(&record)
                    || old
                        .pending
                        .as_ref()
                        .is_some_and(|pending| pending.same_identity(&record)) =>
            {
                old
            }
            // Another caller may have registered a different keystore during
            // the first open. Preserve that record unless the caller
            // authorized replacement.
            Some(old) if !replace => old,
            _ => StoreRecord {
                current: record,
                pending: None,
                store_id: Hex(anchor.identity.store_id.to_vec()),
            },
        })
    }

    fn begin(&self, from: &Anchor, to: &Anchor) -> Result<(), Error> {
        let from = AnchorRecord::from(from);
        let mut refused = false;
        self.update(&to.identity.store_id, |old| match old {
            // Starting a write from the pending state proves it reached disk.
            // Promote it to current before recording the next write.
            Some(old) if old.current != from && old.pending.as_ref() != Some(&from) => {
                refused = true;
                old
            }
            _ => StoreRecord {
                current: from,
                pending: Some(to.into()),
                store_id: Hex(to.identity.store_id.to_vec()),
            },
        })?;
        if refused {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn finish(&self, to: &Anchor) -> Result<(), Error> {
        let record = AnchorRecord::from(to);
        self.update(&to.identity.store_id, |old| match old {
            // A late completion could overwrite a newer record. Advance only
            // if the completed write still matches the pending state.
            Some(old) if old.pending.as_ref() != Some(&record) => old,
            _ => StoreRecord {
                current: record,
                pending: None,
                store_id: Hex(to.identity.store_id.to_vec()),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::test_utils::{
        AES, REASON, move_store, new_store, open, read_copies, subfolder, test_folder, usable,
        write_both, write_copies,
    };
    use crate::{Error, KeyState, Keystore, NewMaterial, NewSlot, OpenOptions, WitnessFile};
    use std::path::Path;

    #[cfg(unix)]
    #[test]
    fn a_witness_parent_other_accounts_can_change_is_rejected_before_read_or_write() {
        use std::os::unix::fs::PermissionsExt as _;

        let folder = test_folder();
        let shared = folder.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = shared.join("witness.json");
        let witness = WitnessFile::new(&path);

        assert!(crate::FreshnessStore::load(&witness, &[1; 16]).is_err());
        let anchor = test_anchor(1, 1, 1);
        assert!(crate::FreshnessStore::begin(&witness, &anchor, &anchor).is_err());
        assert!(!path.exists());
        assert!(!crate::files::lock_path(&path).exists());
    }

    #[test]
    fn an_older_copy_is_rolled_back_two_edited_copies_diverge_and_a_restore_moves_the_witness() {
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        let path = folder.path().join("keys.kks");
        let (mut store, mut created) = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &options,
            &REASON,
        )
        .expect("create");
        let (_, text) = created.recovery_keys.pop().expect("text");
        let old = std::fs::read(&path).expect("old");
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        write_both(&path, &old);
        assert!(matches!(
            open(&path, &text, &options),
            Err(Error::RolledBack {
                found: 1,
                expected: 2
            })
        ));
        // Another copy edited from the old state: same generation, other head.
        let mut copy = open(&path, &text, &OpenOptions::default()).expect("open without witness");
        copy.create_key("other", AES, NewMaterial::Generate, &REASON)
            .expect("edit copy");
        assert!(matches!(open(&path, &text, &options), Err(Error::Diverged)));
        let mut restoring = open(
            &path,
            &text,
            &OpenOptions {
                restore: true,
                ..options
            },
        )
        .expect("restore handle");
        assert!(matches!(
            restoring.encrypt("other", b"", b""),
            Err(Error::Rejected { .. })
        ));
        restoring.accept_restore(&REASON).expect("accept");
        let reopened = open(&path, &text, &options).expect("open after restore");
        assert_eq!(
            reopened
                .audit()
                .expect("audit")
                .last()
                .expect("row")
                .event_name,
            "restored"
        );
    }

    /// Fail `finish` while `fail` is set.
    struct FinishFails {
        witness: WitnessFile,
        fail: std::sync::atomic::AtomicBool,
    }

    impl crate::FreshnessStore for FinishFails {
        fn load(&self, store_id: &[u8; 16]) -> Result<Option<crate::Witness>, Error> {
            self.witness.load(store_id)
        }

        fn store_at(&self, path: &Path) -> Result<Option<crate::StoreIdentity>, Error> {
            self.witness.store_at(path)
        }

        fn bind(&self, path: &Path, identity: &crate::StoreIdentity) -> Result<(), Error> {
            self.witness.bind(path, identity)
        }

        fn accept_new(&self, anchor: &crate::Anchor, replace: bool) -> Result<(), Error> {
            self.witness.accept_new(anchor, replace)
        }

        fn begin(&self, from: &crate::Anchor, to: &crate::Anchor) -> Result<(), Error> {
            self.witness.begin(from, to)
        }

        fn finish(&self, to: &crate::Anchor) -> Result<(), Error> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Error::rejected("The test failed the witness update."));
            }
            self.witness.finish(to)
        }
    }

    #[test]
    fn a_failed_witness_finish_after_a_published_write_keeps_the_write_and_the_handle() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        let fresh = FinishFails {
            witness: WitnessFile::new(&folder.path().join("witness.json")),
            fail: std::sync::atomic::AtomicBool::new(true),
        };
        let options = OpenOptions {
            freshness: Some(&fresh),
            ..OpenOptions::default()
        };
        let (mut store, mut created) = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &options,
            &REASON,
        )
        .expect("create returns its recovery key");
        let (_, text) = created.recovery_keys.pop().expect("text");
        store
            .create_key("a", AES, NewMaterial::Generate, &REASON)
            .expect("the published write succeeds");
        store
            .create_key("b", AES, NewMaterial::Generate, &REASON)
            .expect("the handle is current");
        fresh.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        let reopened = open(&path, &text, &options).expect("open finishes the pending record");
        assert!(usable(&reopened, "b"));
        assert!(open(&path, &text, &options).is_ok());
    }

    #[test]
    fn a_handle_opened_before_a_rollback_neither_writes_nor_refreshes_onto_it() {
        use crate::FreshnessStore;
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        let (mut setup, mut created) = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &options,
            &REASON,
        )
        .expect("create");
        let (_, text) = created.recovery_keys.pop().expect("text");
        setup
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        drop(setup);
        // A long-lived handle, and the copies it holds.
        let mut service = open(&path, &text, &options).expect("service");
        let older = read_copies(&path);
        // Another handle marks the version compromised.
        open(&path, &text, &options)
            .expect("admin")
            .set_key_state("k", 1, KeyState::Compromised, &REASON)
            .expect("compromise");
        let newest = witness
            .load(&service.anchor().identity.store_id)
            .expect("load")
            .expect("record");
        // Simulate a rollback by restoring both older copies.
        write_copies(&older);
        let rolled_back = |result: Result<(), Error>| {
            assert!(
                matches!(
                    result,
                    Err(Error::RolledBack {
                        found: 2,
                        expected: 3
                    })
                ),
                "{result:?}"
            );
        };
        rolled_back(open(&path, &text, &options).map(drop));
        rolled_back(service.refresh().map(drop));
        rolled_back(
            service
                .create_key("other", AES, NewMaterial::Generate, &REASON)
                .map(drop),
        );
        let record = witness
            .load(&service.anchor().identity.store_id)
            .expect("load")
            .expect("record");
        assert_eq!(record, newest, "the record still holds the compromise");
    }

    fn test_anchor(store: u8, generation: u64, head: u8) -> crate::Anchor {
        crate::Anchor {
            identity: crate::StoreIdentity {
                store_id: [store; 16],
                commitment: [store; 48],
            },
            generation,
            head: [head; 48],
        }
    }

    #[test]
    fn a_first_open_keeps_another_keystores_record_unless_the_caller_accepted_it() {
        use crate::FreshnessStore;
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let theirs = test_anchor(1, 1, 7);
        // The same `store_id` under another master key, as a racing first open
        // of another keystore would record it.
        let ours = crate::Anchor {
            identity: crate::StoreIdentity {
                store_id: [1; 16],
                commitment: [2; 48],
            },
            ..test_anchor(1, 1, 8)
        };
        witness.accept_new(&theirs, false).expect("first record");
        witness.accept_new(&ours, false).expect("compare and set");
        let record = witness.load(&[1; 16]).expect("load").expect("record");
        assert_eq!(record.current, theirs, "the other open's record stays");
        witness.accept_new(&ours, true).expect("accepted");
        let record = witness.load(&[1; 16]).expect("load").expect("record");
        assert_eq!(record.current, ours, "an accepted keystore replaces it");
    }

    #[test]
    fn a_late_witness_finish_never_moves_the_record_back() {
        use crate::FreshnessStore;
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let [first, second, third] = [1, 2, 3].map(|generation| test_anchor(1, generation, 7));
        witness.begin(&first, &first).expect("begin");
        witness.finish(&first).expect("finish");
        witness.begin(&first, &second).expect("begin");
        // A reader loads the pending record here, then a writer goes on.
        witness.begin(&second, &third).expect("begin");
        witness.finish(&third).expect("finish");
        witness.finish(&second).expect("the reader's late finish");
        let record = witness.load(&[1; 16]).expect("load").expect("record");
        assert_eq!(record.current, third);
        assert_eq!(record.pending, None);
        // A write from a state outside the record, and a finish of a state
        // that no write began, change nothing.
        assert!(matches!(
            witness.begin(&second, &test_anchor(1, 4, 7)),
            Err(Error::Conflict)
        ));
        witness
            .finish(&test_anchor(1, 9, 8))
            .expect("a finish no write began");
        let other = crate::Anchor {
            identity: crate::StoreIdentity {
                store_id: [1; 16],
                commitment: [2; 48],
            },
            ..test_anchor(1, 9, 8)
        };
        witness
            .finish(&other)
            .expect("a finish of another identity");
        assert_eq!(
            witness.load(&[1; 16]).expect("load").expect("record"),
            record
        );
    }

    #[test]
    fn two_stores_sharing_a_witness_file_lose_no_update() {
        use crate::FreshnessStore;
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        std::thread::scope(|scope| {
            for store in [1, 2] {
                let witness = &witness;
                scope.spawn(move || {
                    for generation in 1..=50 {
                        let from = test_anchor(store, generation.max(2) - 1, 7);
                        let to = test_anchor(store, generation, 7);
                        witness.begin(&from, &to).expect("begin");
                        witness.finish(&to).expect("finish");
                    }
                });
            }
        });
        for store in [1, 2] {
            let record = witness.load(&[store; 16]).expect("load").expect("record");
            assert_eq!(record.current.generation, 50, "store {store}");
        }
    }

    #[test]
    fn a_file_at_the_pending_generation_with_another_head_is_diverged() {
        use crate::FreshnessStore;
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        let path = folder.path().join("keys.kks");
        let (store, mut created) = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &options,
            &REASON,
        )
        .expect("create");
        let (_, text) = created.recovery_keys.pop().expect("text");
        let mut other = open(&path, &text, &OpenOptions::default()).expect("open without witness");
        other
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("write without witness");
        let mut pending = other.anchor();
        pending.head = [0x55; 48];
        witness.begin(&store.anchor(), &pending).expect("begin");
        let result = open(&path, &text, &options);
        assert!(matches!(result, Err(Error::Diverged)), "{result:?}");
    }

    #[test]
    fn another_store_at_a_known_path_is_rejected_until_the_caller_accepts_it() {
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        let path = folder.path().join("keys.kks");
        let (store, mut created) = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &options,
            &REASON,
        )
        .expect("create");
        let (_, text) = created.recovery_keys.pop().expect("text");
        drop(store);
        open(&path, &text, &options)
            .map(drop)
            .expect("the known store opens");
        // A store made elsewhere takes the path, with its own token folder.
        let (other_path, other, other_text) = new_store(&subfolder(folder.path(), "other"));
        let other_identity = other.anchor().identity;
        drop(other);
        move_store(&path, &subfolder(folder.path(), "moved").join("keys.kks"));
        move_store(&other_path, &path);
        let refused = open(&path, &other_text, &options);
        assert!(
            matches!(&refused, Err(Error::StoreChanged { path: named, .. }) if *named == path),
            "{refused:?}"
        );
        let accepting = OpenOptions {
            expected: Some(&other_identity),
            ..options
        };
        open(&path, &other_text, &accepting)
            .map(drop)
            .expect("the caller accepts the new store");
        open(&path, &other_text, &options)
            .map(drop)
            .expect("the accepted store is the known one now");
    }

    #[test]
    fn a_keystore_with_the_known_store_id_and_another_master_key_is_rejected() {
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        // The first open must record a keystore created without rollback checks.
        let (path, store, text) = new_store(folder.path());
        let store_id = store.anchor().identity.store_id;
        drop(store);
        open(&path, &text, &options)
            .map(drop)
            .expect("the first open records the keystore");
        // Anyone who can write the folder can make a keystore with the same
        // `store_id` under a master key of their own.
        crate::store::hooks::NEXT_STORE_ID.with(|next| next.set(Some(store_id)));
        let (forged_path, forged, forged_text) = new_store(&subfolder(folder.path(), "forged"));
        let forged_identity = forged.anchor().identity;
        drop(forged);
        assert_eq!(forged_identity.store_id, store_id);
        move_store(&path, &subfolder(folder.path(), "moved").join("keys.kks"));
        move_store(&forged_path, &path);
        for restore in [false, true] {
            let result = open(&path, &forged_text, &OpenOptions { restore, ..options });
            assert!(
                matches!(&result, Err(Error::StoreChanged { path: named, found, .. })
                    if *named == path && *found == forged_identity),
                "restore {restore}: {result:?}"
            );
        }
        let accepting = OpenOptions {
            expected: Some(&forged_identity),
            ..options
        };
        open(&path, &forged_text, &accepting)
            .map(drop)
            .expect("the caller accepts the other keystore");
        open(&path, &forged_text, &options)
            .map(drop)
            .expect("the accepted keystore is the known one now");
    }
}
