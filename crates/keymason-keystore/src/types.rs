// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};
use std::time::Duration;

use keymason::{SecretBytes, SecretString};

use crate::Error;
use crate::format::Hex;

/// Unlocks a keystore through an existing slot.
#[derive(Debug)]
#[non_exhaustive]
pub enum Credential<'a> {
    /// Passphrase used to derive the slot key.
    Password(&'a SecretString),
    /// Recovery key returned by [`Created`].
    RecoveryKey(&'a SecretString),
    /// Only try slots enrolled with this cloud key.
    #[cfg(feature = "cloud")]
    Cloud(&'a keymason_cloud::WrappingKey),
    /// Unlock with a Public-Key Cryptography Standards (PKCS) #11 token.
    #[cfg(feature = "pkcs11")]
    Pkcs11 {
        /// Absolute path to the token's PKCS #11 module.
        module: &'a std::path::Path,
        /// User PIN for the selected token.
        pin: &'a SecretString,
    },
    /// The YubiKey of a YubiKey slot, reached through the system's smart-card
    /// service. Only slots of a YubiKey present are tried.
    #[cfg(feature = "yubikey")]
    YubiKey {
        /// The YubiKey's Personal Identity Verification (PIV) PIN.
        pin: &'a SecretString,
        /// Called when the YubiKey waits for a touch.
        on_touch: Option<TouchPrompt<'a>>,
    },
}

/// Prompts the user before a YubiKey operation that may require a touch.
///
/// With a cached touch policy, a touch within the last 15 seconds may
/// still count when the prompt appears.
#[cfg(feature = "yubikey")]
#[derive(Clone, Copy)]
pub struct TouchPrompt<'a>(
    /// Callback invoked before using a key with an `always` or `cached` touch policy.
    pub &'a dyn Fn(),
);

#[cfg(feature = "yubikey")]
impl std::fmt::Debug for TouchPrompt<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TouchPrompt")
    }
}

/// A new way to unlock the same master key. Each slot works independently.
#[derive(Debug)]
#[non_exhaustive]
pub enum NewSlot<'a> {
    /// Derive the slot key from a new passphrase and a random salt.
    Password {
        /// A label of 1 to 64 printable ASCII characters.
        alias: &'a str,
        /// The passphrase must pass [`keymason::validate_new_passphrase`].
        password: &'a SecretString,
    },
    /// The recovery key is bound to the keystore ID and slot index. [`Created`] returns the key text once.
    RecoveryKey {
        /// A label of 1 to 64 printable ASCII characters.
        alias: &'a str,
    },
    /// Wrap the slot's entry key with a cloud key.
    #[cfg(feature = "cloud")]
    Cloud {
        /// A label of 1 to 64 printable ASCII characters.
        alias: &'a str,
        /// Use this same key to reopen the slot.
        key: &'a keymason_cloud::WrappingKey,
    },
    /// A PKCS #11 slot on an elliptic curve Diffie-Hellman (ECDH) P-384 key
    /// that the user made on the token.
    #[cfg(feature = "pkcs11")]
    Pkcs11 {
        /// A label of 1 to 64 printable ASCII characters.
        alias: &'a str,
        /// Absolute path to the token's PKCS #11 module.
        module: &'a std::path::Path,
        /// Serial number used to select the device.
        token_serial: &'a str,
        /// PKCS #11 object ID shared by the key pair.
        key_id: &'a [u8],
        /// Supply a PIN to verify access during enrollment.
        pin: Option<&'a SecretString>,
    },
    /// Use an existing `ECCP384` key in a YubiKey PIV slot. The system
    /// smart-card service works without Yubico software. Requires firmware 5.3
    /// or later.
    #[cfg(feature = "yubikey")]
    YubiKey {
        /// A label of 1 to 64 printable ASCII characters.
        alias: &'a str,
        /// The YubiKey's serial number, or `None` for the only YubiKey
        /// present.
        serial: Option<&'a str>,
        /// The PIV slot of the key: 9a, 9c, 9d, 9e or 82 to 95.
        piv_slot: u8,
        /// The PIV PIN, to prove the slot once at enrollment.
        pin: Option<&'a SecretString>,
        /// Called when the YubiKey waits for a touch while it proves the slot.
        on_touch: Option<TouchPrompt<'a>>,
    },
}

/// Chooses one slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotSelector<'a> {
    /// The slot with this alias. Aliases are sealed, so this works only on an
    /// open keystore.
    Alias(&'a str),
    /// The numeric index is available before the keystore opens.
    Index(u32),
}

/// Selects which slots retain access after [`crate::Keystore::reencrypt`].
#[derive(Clone, Copy, Debug)]
pub enum ExistingSlot<'a> {
    /// Preserve access under the new master key. A token can be enrolled
    /// again using its stored public key.
    Keep {
        /// Index of the slot to retain.
        index: u32,
        /// Required for password, recovery and cloud slots. For a token,
        /// supply a credential to verify access during enrollment.
        credential: Option<&'a Credential<'a>>,
    },
    /// Removes the slot.
    Drop(u32),
}

/// Selects who retains access after [`crate::Keystore::reencrypt`].
/// Mark each existing slot once for retention or removal and list any
/// new slots to create under the replacement master key.
#[derive(Clone, Copy, Debug)]
pub struct MasterKeyPlan<'a> {
    /// One decision per existing slot.
    pub existing: &'a [ExistingSlot<'a>],
    /// Additional ways to unlock the new master key.
    pub new: &'a [NewSlot<'a>],
}

/// Determines whether a version can protect new data or read existing data.
///
/// See [key states, section 7](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf#page=93).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyState {
    /// Used for new operations.
    Active,
    /// Still permits reading existing data after rotation.
    Deactivated,
    /// Known or suspected exposure. Existing data remains readable.
    Compromised,
    /// This keystore blocks use of the version even if token cleanup is pending.
    Destroyed,
}

impl KeyState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deactivated => "deactivated",
            Self::Compromised => "compromised",
            Self::Destroyed => "destroyed",
        }
    }

    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        Ok(match text {
            "active" => Self::Active,
            "deactivated" => Self::Deactivated,
            "compromised" => Self::Compromised,
            "destroyed" => Self::Destroyed,
            _ => return Err(Error::Corrupted),
        })
    }
}

/// Determines how the token can use a key. Only AES and HMAC keys
/// can be imported. The token generates signing keys internally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// New ciphertexts use extended-nonce AES-GCM (XAES-256-GCM) with a
    /// 24-byte nonce and a 128-bit tag.
    ///
    /// The token uses the first 12 bytes to derive a per-message key.
    /// The last 12 bytes supply the 96-bit nonce for Galois/Counter Mode (GCM).
    /// Format 1 ciphertexts use AES-256-GCM with a 12-byte nonce.
    Aes256Gcm,
    /// HMAC with SHA-384 and a 384-bit key.
    HmacSha384,
    /// [Request for Comments (RFC) 10073](https://datatracker.ietf.org/doc/html/rfc10073)
    /// requires both signatures to verify.
    ///
    /// - Module-Lattice-Based Digital Signature Algorithm (ML-DSA-65)
    /// - Elliptic Curve Digital Signature Algorithm (ECDSA) over P-384 with SHA-384
    MlDsa65EcdsaP384,
}

impl KeyAlgorithm {
    /// Name used in the keystore file and audit trail.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::HmacSha384 => "hmac-sha-384",
            Self::MlDsa65EcdsaP384 => "ml-dsa-65-ecdsa-p-384",
        }
    }

    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        Ok(match text {
            "aes-256-gcm" => Self::Aes256Gcm,
            "hmac-sha-384" => Self::HmacSha384,
            "ml-dsa-65-ecdsa-p-384" => Self::MlDsa65EcdsaP384,
            _ => return Err(Error::Corrupted),
        })
    }

    /// The token objects of one version.
    pub(crate) fn parts(self) -> &'static [crate::token::Part] {
        use crate::token::Part;
        match self {
            Self::Aes256Gcm => &[Part::Aes256],
            Self::HmacSha384 => &[Part::HmacSha384],
            Self::MlDsa65EcdsaP384 => &[
                Part::MlDsa65Private,
                Part::MlDsa65Public,
                Part::P384Private,
                Part::P384Public,
            ],
        }
    }
}

/// Why a change is made. The reason goes into the audit row.
#[derive(Clone, Copy, Debug, Default)]
pub struct Change<'a> {
    /// The reason, at most 1024 printable ASCII characters.
    pub reason: Option<&'a str>,
}

/// Identifies a keystore even if a replacement file copies its store ID.
///
/// To detect substitution, save this value separately at creation and
/// require a match with [`OpenOptions::expected`]. To detect an older copy
/// of the same keystore, use a [`FreshnessStore`] as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoreIdentity {
    /// Random ID assigned at creation.
    pub store_id: [u8; 16],
    /// Binds the store ID to the master key so copying the ID alone is insufficient.
    pub commitment: [u8; 48],
}

/// Identifies one saved state of a keystore. Each write changes the
/// generation and the header's message authentication code (MAC).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Anchor {
    /// Store identity shared by all writes under the same master key.
    pub identity: StoreIdentity,
    /// Write count for this saved state.
    pub generation: u64,
    /// Header MAC covering the entire saved state.
    pub head: [u8; 48],
}

/// Detects replacement of a keystore at a known path and rollback to
/// an older state of the same store.
///
/// The first open records the [`StoreIdentity`] at that path and saves a
/// [`Witness`] for the store. A different identity at the same path causes
/// [`Error::StoreChanged`] unless the caller supplies the new identity
/// through [`OpenOptions::expected`]. Changing the master key changes
/// the identity even if the store ID stays the same.
///
/// A successful unlock alone cannot identify the keystore. For example,
/// anyone with a token's public key can enroll it in a different
/// keystore that the same token can unlock.
pub trait FreshnessStore {
    /// Last recorded state for `store_id`, if present.
    ///
    /// # Errors
    /// Returns an error when the record can't be read.
    fn load(&self, store_id: &[u8; 16]) -> Result<Option<Witness>, Error>;
    /// The identity of the keystore last recorded at `path`, if any.
    /// `path` is the keystore file in its folder's canonical path.
    ///
    /// # Errors
    /// Returns an error when the record can't be read.
    fn store_at(&self, path: &Path) -> Result<Option<StoreIdentity>, Error>;
    /// Records that the keystore at `path` is `identity`. This replaces any
    /// earlier record of `path`.
    ///
    /// # Errors
    /// Returns an error when the record can't be written. The open then
    /// fails. A create, which binds the path only after the file is
    /// written, logs it.
    fn bind(&self, path: &Path, identity: &StoreIdentity) -> Result<(), Error>;
    /// Records the first state seen for a store ID. Concurrent first opens
    /// must preserve whichever record was saved first.
    ///
    /// An existing record with the same identity stays unchanged. A different
    /// identity may replace it only when `replace` is set after the caller
    /// confirms the new identity through [`OpenOptions::expected`].
    ///
    /// # Errors
    /// Returns an error when the record can't be written. The open then
    /// fails.
    fn accept_new(&self, anchor: &Anchor, replace: bool) -> Result<(), Error>;
    /// Records that a write from `from` to `to` is about to be published:
    /// `from` becomes the current state and `to` the pending one. `from`
    /// must be the current or the pending state of the record, if there is
    /// one. The keystore checks that before it calls this, and an
    /// implementation should reject any other `from` as well.
    ///
    /// # Errors
    /// Returns an error when the record can't be written, or when it holds
    /// states other than `from`. The write then doesn't happen.
    fn begin(&self, from: &Anchor, to: &Anchor) -> Result<(), Error>;
    /// Records that `to` was published, when `to` is the pending state. It
    /// leaves any other record as it is.
    ///
    /// # Errors
    /// Returns an error when the record can't be written.
    fn finish(&self, to: &Anchor) -> Result<(), Error>;
}

/// Records the latest saved copy and any write in progress.
///
/// Keep this record outside backups. Restoring it with the keystore
/// would hide a rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Witness {
    /// Last confirmed write.
    pub current: Anchor,
    /// A crash may have occurred after the new file replaced the old one.
    /// While a write is pending, accepting `current` requires a restore.
    pub pending: Option<Anchor>,
}

/// Settings for [`crate::Keystore::open`] and creation.
#[derive(Clone, Copy)]
pub struct OpenOptions<'a> {
    /// The slot to try. Only [`SlotSelector::Index`] works before unlock.
    pub slot: Option<SlotSelector<'a>>,
    /// Select a token by serial number. If omitted, exactly one initialized
    /// token must be present so the file cannot choose among devices.
    pub token_serial: Option<&'a str>,
    /// Require this identity even if another keystore used the same path.
    pub expected: Option<&'a StoreIdentity>,
    /// Detect older copies and substitutions at a known path.
    ///
    /// A crash can interrupt a write after [`FreshnessStore`] records it.
    /// Opening the previous file then returns [`Error::RolledBack`]. Open the
    /// newer copy or use `restore` to accept the previous one.
    pub freshness: Option<&'a dyn FreshnessStore>,
    /// Allow a rejected copy to open only for
    /// [`crate::Keystore::accept_restore`]. During salvage, allow recovery
    /// from a damaged copy older than the recorded state.
    pub restore: bool,
    /// How long a writer waits for the lock.
    pub lock_timeout: Duration,
    /// Allows writes on network, cloud-sync or unclassified storage, for a
    /// setup with a single writer. Windows token folders still require
    /// ordinary local drive paths without reparse points.
    pub allow_network_storage: bool,
    /// Absolute path to a SoftHSM2 module built by keymason-sys. Only this
    /// account or administrators may change the installation, which must
    /// include its FIPS provider.
    ///
    /// Settings live in the private provider cache, so the installation can be
    /// read-only. Windows requires an ASCII provider path and a module with
    /// protected token path support.
    ///
    /// `None` installs the embedded module and its own FIPS provider in the
    /// provider cache.
    pub token_module: Option<&'a Path>,
}

impl Default for OpenOptions<'_> {
    fn default() -> Self {
        Self {
            slot: None,
            token_serial: None,
            expected: None,
            freshness: None,
            restore: false,
            lock_timeout: Duration::from_secs(30),
            allow_network_storage: false,
            token_module: None,
        }
    }
}

impl std::fmt::Debug for OpenOptions<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenOptions")
            .field("slot", &self.slot)
            .field("token_serial", &self.token_serial)
            .field("expected", &self.expected)
            .field("freshness", &self.freshness.is_some())
            .field("restore", &self.restore)
            .field("lock_timeout", &self.lock_timeout)
            .field("allow_network_storage", &self.allow_network_storage)
            .field("token_module", &self.token_module)
            .finish()
    }
}

/// The credential required to open a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlotKind {
    /// The passphrase and the slot's salt determine the slot key.
    Password,
    /// A recovery-key slot.
    RecoveryKey,
    /// The cloud provider unwraps the slot's entry key.
    Cloud,
    /// A PKCS #11 slot: ECDH P-384 on a token key.
    Pkcs11,
    /// A YubiKey slot: ECDH P-384 on a key in a YubiKey PIV slot.
    YubiKey,
}

impl SlotKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::RecoveryKey => "recovery-key",
            Self::Cloud => "cloud",
            Self::Pkcs11 => "pkcs11-ecdh-p384",
            Self::YubiKey => "yubikey-piv-ecdh-p384",
        }
    }

    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        Ok(match text {
            "password" => Self::Password,
            "recovery-key" => Self::RecoveryKey,
            "cloud" => Self::Cloud,
            "pkcs11-ecdh-p384" => Self::Pkcs11,
            "yubikey-piv-ecdh-p384" => Self::YubiKey,
            _ => return Err(Error::Corrupted),
        })
    }

    /// True when this build can use the kind.
    pub(crate) fn usable(self) -> bool {
        match self {
            Self::Password | Self::RecoveryKey => true,
            Self::Cloud => cfg!(feature = "cloud"),
            Self::Pkcs11 => cfg!(feature = "pkcs11"),
            Self::YubiKey => cfg!(feature = "yubikey"),
        }
    }
}

/// Slot metadata available without exposing credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    /// Numeric selector for this slot.
    pub index: u32,
    /// Credential type needed to unlock the slot.
    pub kind: SlotKind,
    /// Caller-assigned alias.
    pub alias: String,
    /// Creation time in Coordinated Universal Time (UTC) using RFC 3339.
    pub created: String,
    /// Last successful token verification in RFC 3339 UTC.
    pub verified_at: Option<String>,
    /// Uniform resource identifier (URI) for a cloud key.
    pub uri: Option<String>,
    /// Serial number of the enrolled token.
    pub token_serial: Option<String>,
    /// SHA-384 fingerprint in hex for comparison with the token's public key.
    pub token_key_fingerprint: Option<String>,
    /// Whether this build supports the slot's credential type.
    pub usable: bool,
    /// `kill_slot` and `change_password` return `false` because they keep
    /// the master key. A value of `true` says nothing about earlier copies.
    /// Old credentials can still unlock those copies.
    pub revocation_complete: bool,
}

/// Metadata for one version of a named key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    /// Name shared across versions.
    pub name: String,
    /// Permitted cryptographic operation and key type.
    pub algorithm: KeyAlgorithm,
    /// Version number within the named key.
    pub version: u32,
    /// Random ID that distinguishes this version from one with the same number.
    pub version_id: [u8; 16],
    /// Determines which operations can still use this version.
    pub state: KeyState,
    /// Creation or import time in RFC 3339 UTC.
    pub created: String,
    /// Time this version stopped being active.
    pub deactivated: Option<String>,
    /// When the keystore marked the version as destroyed.
    pub destroyed: Option<String>,
    /// Replacement version after rotation.
    pub superseded_by: Option<u32>,
    /// Original identifier in the source keystore.
    pub external_id: Option<String>,
    /// Whether this version came from an import.
    pub imported: bool,
}

/// Selects how to obtain the key for a new version.
#[derive(Debug)]
pub enum NewMaterial<'a> {
    /// Generate the key inside the token.
    Generate,
    /// Import 32 bytes for AES-256-GCM or 48 for HMAC-SHA-384.
    /// Signing keys must be generated on the token.
    Import(&'a SecretBytes),
}

/// One version of a key from another keystore.
#[derive(Debug)]
pub struct ImportedVersion<'a> {
    /// Version number from the source keystore.
    pub version: u32,
    /// Preserve the original ID or pass `None` to generate one.
    pub version_id: Option<[u8; 16]>,
    /// Only symmetric keys can be imported.
    pub algorithm: KeyAlgorithm,
    /// State to preserve during import.
    pub state: KeyState,
    /// When the version was made, RFC 3339 UTC.
    pub created: &'a str,
    /// When the version stopped being active.
    pub deactivated: Option<&'a str>,
    /// The version that replaced this one.
    pub superseded_by: Option<u32>,
    /// The source identifier used to recognize a repeated import of this version.
    pub external_id: &'a str,
    /// The source keystore's identifier, which the `key.imported` row
    /// records: 1 to 128 printable ASCII characters.
    pub source_store_id: &'a str,
    /// Identifies the last entry in the source audit chain. The
    /// `key.imported` row records up to 128 printable ASCII characters.
    /// Leave it empty when the source has no audit trail.
    pub source_audit_head: &'a str,
    /// Secret key bytes. Use `None` for a destroyed version.
    pub material: Option<&'a SecretBytes>,
}

/// New unlock slots and any recovery keys returned at creation or rekeying.
#[derive(Debug)]
pub struct Created {
    /// The new state, after the change is written. `None` inside
    /// [`crate::Keystore::edit`], whose result is known after it returns.
    pub anchor: Option<Anchor>,
    /// Slots added by this operation.
    pub slots: Vec<SlotInfo>,
    /// Save each recovery key now. These values are indexed by slot and
    /// cannot be retrieved later.
    pub recovery_keys: Vec<(u32, SecretString)>,
    /// From [`crate::Salvaged::write_new`]: each salvaged version left out
    /// of the new keystore because its token objects are gone. Empty for
    /// every other call.
    pub left_out: Vec<KeyInfo>,
}

/// One row of the audit trail: an OpenTelemetry log record, stored in the
/// OpenTelemetry Protocol (OTLP) JSON encoding of `LogRecord`.
///
/// It serializes to the fields `attributes`, `eventName`, `severityNumber`,
/// `severityText` and `timeUnixNano`, and a read rejects any other field.
/// `attributes` holds `keystore`, a `kvlistValue` of the groups in
/// [`crate::attributes`], then `process.owner` and `process.pid`. Strings
/// are `stringValue`, integers are `intValue` as a decimal string, and
/// groups are `kvlistValue`. Unset fields and empty groups are left out.
///
/// The chain's `record_mac` is the HMAC-SHA-384 of the row's canonical JSON,
/// without the `record_mac` entry of the `chain` group. Its key is the chain
/// key of the row's audit key. Canonical JSON here is compact JSON with these
/// rules:
///
/// - no whitespace
/// - only the escapes that JSON requires
/// - object fields sorted by name
/// - every attribute list sorted by key
///
/// The top level is
/// `keystore`, `process.owner`, `process.pid`. The groups are `archive`,
/// `audit`, `chain`, `change`, `format`, `key`, `restore`, `slot`, `source`,
/// `store`. Each group's fields are sorted by name. The stored row must be
/// in this form too.
///
/// # Examples
/// ```
/// use keymason_keystore::{AuditAttributes, AuditRow};
///
/// let mut row = AuditRow {
///     time_unix_nano: 1_765_400_000_000_000_000,
///     severity_number: 9,
///     severity_text: "INFO".into(),
///     event_name: "upgraded".into(),
///     attributes: AuditAttributes::default(),
/// };
/// row.attributes.keystore.format.version = Some(1);
/// row.attributes.process_pid = Some(42);
/// let json = serde_json::to_string(&row)?;
/// assert_eq!(
///     json,
///     concat!(
///         r#"{"attributes":[{"key":"keystore","value":{"kvlistValue":{"values":["#,
///         r#"{"key":"chain","value":{"kvlistValue":{"values":["#,
///         r#"{"key":"key_number","value":{"intValue":"0"}},"#,
///         r#"{"key":"previous_mac","value":{"stringValue":""}},"#,
///         r#"{"key":"sequence","value":{"intValue":"0"}}]}}},"#,
///         r#"{"key":"format","value":{"kvlistValue":{"values":["#,
///         r#"{"key":"version","value":{"intValue":"1"}}]}}}]}}},"#,
///         r#"{"key":"process.pid","value":{"intValue":"42"}}],"#,
///         r#""eventName":"upgraded","severityNumber":9,"severityText":"INFO","#,
///         r#""timeUnixNano":"1765400000000000000"}"#,
///     )
/// );
/// assert_eq!(serde_json::from_str::<AuditRow>(&json)?, row);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRow {
    /// When the row was written, in nanoseconds since the Unix epoch.
    /// Informational only.
    pub time_unix_nano: u64,
    /// OpenTelemetry severity number 9 (`INFO`).
    pub severity_number: i32,
    /// OpenTelemetry severity label `INFO`.
    pub severity_text: String,
    /// Event name such as `key.created`.
    pub event_name: String,
    /// Structured details for this event.
    pub attributes: AuditAttributes,
}

/// Only attributes relevant to the event are populated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditAttributes {
    /// The keystore fields, stored as the attribute `keystore`.
    pub keystore: crate::attributes::Keystore,
    /// The account that made the change, stored as the OpenTelemetry
    /// attribute `process.owner`.
    pub process_owner: Option<String>,
    /// The process that made the change, stored as the OpenTelemetry
    /// attribute `process.pid`.
    pub process_pid: Option<u32>,
}

/// Unauthenticated metadata available through [`crate::Keystore::inspect`]
/// before unlocking the keystore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// On-disk format version.
    pub version: u32,
    /// Features needed to open this file.
    pub requires: Vec<String>,
    /// Identity claimed by the header.
    pub identity: StoreIdentity,
    /// Write count reported by the file.
    pub generation: u64,
    /// Header MAC to verify after unlocking.
    pub head: [u8; 48],
    /// File size in bytes.
    pub size: u64,
    /// Slot metadata visible before unlocking.
    pub slots: Vec<ClearSlotInfo>,
    /// True when line 2's checksum matches line 1.
    pub checksum_ok: bool,
    /// Condition of the secondary copy.
    pub secondary: SecondaryStatus,
    /// Temporary files left after an interrupted write.
    pub temporary_files: Vec<PathBuf>,
}

/// Slot information visible without a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearSlotInfo {
    /// Numeric selector within the keystore.
    pub index: u32,
    /// Credential type advertised by this slot.
    pub kind: SlotKind,
    /// Cloud key URI when applicable.
    pub uri: Option<String>,
    /// Hardware token serial number when applicable.
    pub token_serial: Option<String>,
}

/// Compares `<path>.secondary` with the primary file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondaryStatus {
    /// No secondary file exists.
    Missing,
    /// Both files contain identical bytes.
    Same,
    /// Intact copy with a different generation or header MAC.
    Different,
    /// Damaged copy or unsupported format.
    Damaged,
}

/// A risk that [`crate::Keystore::verify`] reports. The application decides
/// whether to reject it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Warning {
    /// The keystore has only one slot.
    OneSlot,
    /// Every slot is of one kind.
    OneKind,
    /// Every slot needs the network.
    AllNeedNetwork,
    /// Every slot uses one token.
    OneToken,
    /// No recovery-key slot exists.
    NoRecoveryKey,
    /// A token slot was never proved with its token.
    TokenNotVerified {
        /// Index of the unverified token slot.
        index: u32,
    },
    /// The token holds objects that no key version lists. They come from one
    /// of these:
    ///
    /// - a write that failed
    /// - a destroy that the next write finishes
    /// - a newer copy of the file than the one opened, which lists them
    ///
    /// The keystore removes only the objects of versions that its file
    /// records as destroyed, because a newer copy may need the others.
    TokenOrphans {
        /// Hex identifiers for objects matching Keymason's `CKA_ID` format.
        ids: Vec<String>,
        /// The number of other objects, whose ID has another form or could
        /// not be read. Their IDs stay hidden. SoftHSM2 decrypts an ID without
        /// checking what it was, so a planted object file can make one
        /// decrypt to a stored key.
        others: usize,
    },
    /// The file is over 8 MiB.
    Large {
        /// Current file size in bytes.
        size: u64,
    },
    /// Another account can read or change the file, or doesn't own it.
    Permissions {
        /// Suggested command to repair permissions.
        repair: String,
    },
    /// The file is on network, cloud-sync or unclassified storage.
    Storage {
        /// Storage type detected for the keystore path.
        kind: keymason::StorageKind,
    },
    /// A crashed write left temporary files.
    TemporaryFiles {
        /// Paths left by the interrupted write.
        paths: Vec<PathBuf>,
    },
    /// The secondary copy is missing, damaged or older. The next write
    /// repairs it.
    SecondaryStale,
}

/// Checks performed by [`crate::Keystore::verify`] and any remaining risks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// Write count at verification.
    pub generation: u64,
    /// Number of unlock slots.
    pub slots: usize,
    /// Key versions with matching token objects.
    pub key_versions: usize,
    /// Entries in the verified audit chain.
    pub audit_rows: usize,
    /// Risks that remain after verification.
    pub warnings: Vec<Warning>,
}

/// Damage detected by [`crate::Keystore::salvage`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SalvageProblem {
    /// Line 2's checksum does not match line 1.
    Checksum,
    /// The header MAC failed or the commitment does not match the unlocked
    /// master key. The reported generation cannot be trusted.
    Mac,
    /// The body failed authentication. Only individual version envelopes can
    /// still be verified. Recovered versions count as compromised.
    Tag,
    /// The audit chain does not verify.
    Chain,
    /// The body failed to parse or violated a rule that
    /// [`crate::Keystore::open`] enforces, such as requiring printable
    /// strings.
    Body,
    /// The version failed authentication or an unverified body marked it
    /// destroyed or omitted its envelope.
    Entry {
        /// Name of the affected key.
        name: String,
        /// Version that failed validation.
        version: u32,
    },
}

/// Converts a fixed-size field, failing as [`Error::Corrupted`].
pub(crate) fn fixed<const N: usize>(bytes: &Hex) -> Result<[u8; N], Error> {
    bytes.0.as_slice().try_into().map_err(|_| Error::Corrupted)
}
