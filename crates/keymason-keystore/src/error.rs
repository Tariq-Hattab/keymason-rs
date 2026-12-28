// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::PathBuf;

use crate::StoreIdentity;

/// Match these variants to distinguish an invalid credential from a missing
/// token, a damaged file or a conflicting write.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// None of the attempted slots accepted this credential.
    #[error(
        "The credential does not open this keystore. Check it and try again, or use another slot."
    )]
    WrongCredential,
    /// No slot supports this credential type.
    #[error(
        "The keystore has no slot of this kind for this credential. Use a credential of a slot the keystore lists."
    )]
    NoSlotOfKind,
    /// Multiple slots match. Select one by alias or index.
    #[error("More than one slot fits this credential. Choose a slot with a slot selector.")]
    SlotSelectorRequired,
    /// No connected token matches the enrolled serial number.
    #[error("No token with serial {serial} is present. Insert that token and try again.")]
    TokenNotFound {
        /// Expected token serial number.
        serial: String,
    },
    /// Could not load or initialize the Public-Key Cryptography Standards
    /// (PKCS) #11 module.
    #[error(
        "The PKCS #11 module {path} could not be loaded. Give the absolute path of the token's module, which only administrators can change."
    )]
    ModuleLoad {
        /// Path of the module that failed to load.
        path: PathBuf,
    },
    /// No matching token in the keystore's token directory.
    #[error(
        "The token folder {folder} holds no token for this keystore. Restore the folder from the backup made with the keystore file."
    )]
    TokenMissing {
        /// Directory searched for the token.
        folder: PathBuf,
    },
    /// A version listed in the keystore has missing or mismatched token objects.
    #[error(
        "The token holds no key material for {name}: its files are missing or were changed. Restore the token folder from the backup made with the keystore file."
    )]
    KeyMaterialMissing {
        /// Key with missing or mismatched objects.
        name: String,
    },
    /// Incorrect token PIN. Another attempt may lock the token.
    #[error("The token refused the PIN{}. Check the PIN before you try again.", retries_text(*.retries_left))]
    PinIncorrect {
        /// Remaining attempts if known. PKCS #11 reports only the final attempt.
        retries_left: Option<u32>,
    },
    /// Unlock the PIN with the token's own tools before retrying.
    #[error("The token's PIN is locked. Unblock it with the token's own tool, then try again.")]
    PinLocked,
    /// Timed out waiting for a touch.
    #[error("The token was not touched in time. Try again and touch the token when it blinks.")]
    TouchTimeout,
    /// Cloud provider or command failure.
    #[cfg(feature = "cloud")]
    #[error("The cloud key failed: {detail}")]
    Cloud {
        /// Failure class.
        kind: keymason_cloud::ErrorKind,
        /// Diagnostic summary without raw command output.
        detail: String,
    },
    /// Invalid checksum, encoding or file structure.
    #[error(
        "The keystore file is damaged. Restore it from a backup, or recover its keys with salvage, given the same expected identity and freshness store as an open."
    )]
    Corrupted,
    /// File authentication failed or the slots disagree on the master key.
    #[error(
        "The keystore file was changed without its master key. Restore it from a backup you trust."
    )]
    Altered,
    /// Keystore identity differs from the caller's expected identity.
    #[error(
        "This is not the expected keystore. Check the path, or restore the keystore from a backup."
    )]
    NotExpectedStore,
    /// The keystore at this path has a different identity than the one recorded.
    #[error(
        "The keystore at {path} is not the keystore the freshness store saw there. Restore the keystore you had there, or, if you replaced it on purpose, open it with `expected` set to its identity."
    )]
    StoreChanged {
        /// Path where the identity changed.
        path: PathBuf,
        /// Identity found on disk. Verify that the replacement was intentional
        /// before supplying this value as `expected`.
        found: StoreIdentity,
    },
    /// File predates the last recorded write.
    #[error(
        "The keystore file is an older copy: generation {found}, expected {expected}. Use the newest copy, or open with restore to accept this one."
    )]
    RolledBack {
        /// Write count in the file.
        found: u64,
        /// Last recorded write count.
        expected: u64,
    },
    /// Two copies disagree at the same write count or the file contains
    /// an unrecorded write.
    #[error(
        "Two copies of the keystore were changed separately. Keep one writable copy, then open it with restore to accept it."
    )]
    Diverged,
    /// Reading this file requires a newer crate version.
    #[error(
        "The keystore uses {found}, which this program does not support (it supports format versions up to {supported}). Update the program{}.",
        minimum_text(minimum_crate.as_deref())
    )]
    UnsupportedVersion {
        /// Unsupported format, version or feature.
        found: String,
        /// Latest format this crate can read.
        supported: u32,
        /// Earliest compatible crate version if known.
        minimum_crate: Option<String>,
    },
    /// Another write changed the file. Reopen it before retrying.
    #[error("The keystore changed since it was opened. Open it again and repeat the change.")]
    Conflict,
    /// Unlock again after a change to the master key or the slot used to open this handle.
    #[error(
        "The keystore's master key or the slot that opened it changed. Open it again with a credential."
    )]
    ReunlockRequired,
    /// Timed out waiting for another writer to release the lock.
    #[error(
        "Another program is changing the keystore{}. Wait for it to finish, then try again.",
        holder_text(*.holder_pid, since.as_deref())
    )]
    LockTimeout {
        /// Lock holder's process ID if recorded.
        holder_pid: Option<u32>,
        /// Lock acquisition time if recorded.
        since: Option<String>,
    },
    /// The keystore is on network, cloud-sync or unclassified storage.
    #[error(
        "The keystore is on {kind:?} storage, where two computers can write it at once. Move it to a local disk, or allow network storage for a single writer."
    )]
    NetworkStorage {
        /// Detected storage type.
        kind: keymason::StorageKind,
    },
    /// Replacing the file requires permission to create and rename files in its directory.
    #[error(
        "The keystore is unchanged. A write replaces the file by a rename, which needs write access to the folder {folder}. Grant it, or move the keystore."
    )]
    FolderNotWritable {
        /// Directory where the replacement file must be created.
        folder: PathBuf,
    },
    /// Another account owns the keystore file.
    #[error(
        "The keystore is unchanged. Its file belongs to another account. Change it as that account."
    )]
    NotOwner,
    /// Insufficient space to save the change.
    #[error("The keystore is unchanged. The disk is full. Free space in its folder and try again.")]
    StorageFull,
    /// Proposed write exceeds the file size limit.
    #[error(
        "The keystore is unchanged. The new file would hold {size} bytes, over the cap of {cap}. Archive the audit trail or destroy unused key versions."
    )]
    SizeCap {
        /// Size in bytes of the rejected write.
        size: usize,
        /// Maximum file size in bytes for this change.
        cap: usize,
    },
    /// Requested name conflicts with an existing entry.
    #[error("The name {name} is already in use. Choose another name.")]
    Exists {
        /// Requested name that conflicts with an existing entry.
        name: String,
    },
    /// No matching name or version in this keystore.
    #[error("{name} is not in the keystore. Check the name and the version.")]
    NotFound {
        /// Requested key name and optional version.
        name: String,
    },
    /// The keystore rejects operations with the destroyed version.
    #[error("{name} version {version} was destroyed. Earlier backups may still contain it.")]
    Destroyed {
        /// Name shared by the key's versions.
        name: String,
        /// Number of the destroyed version.
        version: u32,
    },
    /// Request violates a keystore rule.
    #[error("The keystore rejected the request: {rule}")]
    Rejected {
        /// Reason for rejecting the request.
        rule: String,
    },
    /// Unmet system or process requirement.
    #[error("{fix}")]
    Environment {
        /// Requirement that prevented the operation.
        requirement: keymason::Requirement,
        /// Suggested configuration change.
        fix: String,
    },
    /// Local cryptographic operation failed.
    #[error(transparent)]
    Keymason(keymason::Error),
    /// PKCS #11 module error.
    #[error("The PKCS #11 module failed: {0}. Check the token and its module.")]
    Pkcs11(#[from] cryptoki::error::Error),
    /// Smart-card service error.
    #[cfg(feature = "yubikey")]
    #[error("The smart-card service failed: {0}. Check that the YubiKey is plugged in.")]
    SmartCard(#[from] pcsc::Error),
    /// Underlying file error.
    #[error("A file operation failed: {0}")]
    Io(#[from] std::io::Error),
}

fn retries_text(retries_left: Option<u32>) -> String {
    retries_left.map_or_else(String::new, |left| format!(" ({left} tries left)"))
}

fn minimum_text(minimum_crate: Option<&str>) -> String {
    minimum_crate.map_or_else(String::new, |version| format!(" to version {version}"))
}

fn holder_text(holder_pid: Option<u32>, since: Option<&str>) -> String {
    match (holder_pid, since) {
        (Some(pid), Some(since)) => format!(" (process {pid}, since {since})"),
        (Some(pid), None) => format!(" (process {pid})"),
        _ => String::new(),
    }
}

impl Error {
    pub(crate) fn rejected(rule: impl Into<String>) -> Self {
        Self::Rejected { rule: rule.into() }
    }
}

impl From<keymason::Error> for Error {
    fn from(error: keymason::Error) -> Self {
        match error.kind() {
            keymason::ErrorKind::Environment(requirement) => Self::Environment {
                requirement,
                fix: error.message().to_owned(),
            },
            keymason::ErrorKind::NotOwner => Self::NotOwner,
            keymason::ErrorKind::Io(std::io::ErrorKind::StorageFull) => Self::StorageFull,
            _ => Self::Keymason(error),
        }
    }
}

#[cfg(feature = "cloud")]
impl From<keymason_cloud::Error> for Error {
    fn from(error: keymason_cloud::Error) -> Self {
        let kind = match &error {
            keymason_cloud::Error::ToolFailed { kind, .. } => *kind,
            _ => keymason_cloud::ErrorKind::Other,
        };
        Self::Cloud {
            kind,
            detail: error.to_string(),
        }
    }
}
