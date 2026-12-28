// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! An audit row stores event fields in nested `kvlistValue` groups under
//! `keystore`. Omit empty groups to keep the serialized record canonical.

/// Fields recorded for one keystore audit event.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keystore {
    /// Archived row count and file hash.
    pub archive: Archive,
    /// Audit key changes and chain boundaries.
    pub audit: Audit,
    /// Link to the preceding entry. Present on every row.
    pub chain: Chain,
    /// Caller-supplied reason for the change.
    pub change: Change,
    /// File format version.
    pub format: Format,
    /// Key version affected by the event.
    pub key: Key,
    /// Damage detected during recovery.
    pub problem: Problem,
    /// Last recorded state before a restore.
    pub restore: Restore,
    /// Unlock slot affected by the event.
    pub slot: Slot,
    /// Origin of an imported or recovered key.
    pub source: Source,
    /// Identity recorded when the keystore was created.
    pub store: Store,
}

/// Identifies an archive by its row count and file hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Archive {
    /// Number of entries moved into the archive.
    pub rows: Option<u64>,
    /// SHA-384 hash of the archive file in hex.
    pub sha384: Option<String>,
}

/// Marks an audit key change or the end of a chain segment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Audit {
    /// Number assigned to the new audit key.
    pub key_number: Option<u32>,
    /// Final `record_mac` of a closed or archived chain segment.
    pub last_record_mac: Option<String>,
}

/// Links an entry to the audit chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    /// Identifies the audit key used to authenticate this row.
    pub key_number: u32,
    /// Previous row's `record_mac` in hex. Empty for the first row.
    pub previous_mac: String,
    /// Hex HMAC-SHA-384 over this row with `record_mac` omitted.
    pub record_mac: Option<String>,
    /// Zero-based position in the chain.
    pub sequence: u64,
}

/// Why the change was made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Change {
    /// Reason supplied by the caller.
    pub reason: Option<String>,
}

/// File format recorded by the event.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Format {
    /// On-disk format version.
    pub version: Option<u32>,
}

/// Identifies the key version affected by a change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Key {
    /// Application label for this key type.
    pub kind: Option<String>,
    /// Key name shared across versions.
    pub name: Option<String>,
    /// State after the change.
    pub state: Option<String>,
    /// Version number within the named key.
    pub version: Option<u32>,
    /// Version identifier in hex.
    pub version_id: Option<String>,
}

/// Damage reported on a `recovery.problem` row. For a damaged key,
/// the `key` group identifies the affected version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Problem {
    /// Failure category from [`crate::SalvageProblem`] or `material_missing`
    /// when recovery skipped a version whose token objects were missing.
    pub kind: Option<String>,
}

/// Records which state a restored backup replaced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restore {
    /// Last known head before the restore in hex.
    pub previous_head: Option<String>,
}

/// Identifies the unlock slot affected by a change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Slot {
    /// User-assigned label.
    pub alias: Option<String>,
    /// Numeric selector within the keystore.
    pub index: Option<u32>,
    /// Credential type.
    pub kind: Option<String>,
}

/// Origin of imported or recovered records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Source {
    /// Last audit entry reported by the source.
    pub audit_head: Option<String>,
    /// Commitment to the source master key in hex on a `recovered` row.
    pub commitment: Option<String>,
    /// Write count at the source.
    pub generation: Option<u64>,
    /// Original keystore ID.
    pub store_id: Option<String>,
}

/// Identifies the keystore whose operations this audit trail records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Store {
    /// Keystore ID in hex on the first row.
    pub id: Option<String>,
}
