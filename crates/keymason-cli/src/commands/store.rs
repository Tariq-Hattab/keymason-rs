// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::PathBuf;
use std::time::Duration;

use clap::ValueEnum;
use keymason::SecretString;
use keymason_keystore::{
    Anchor, Change, Created, Credential, FreshnessStore, KeyInfo, KeyState, Keystore, NewSlot,
    OpenOptions, SlotInfo, SlotKind, SlotSelector, StoreIdentity, WitnessFile,
};

use crate::error::Failure;
use crate::output::Record;
use crate::{input, secret};

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Kind {
    Password,
    /// Save the recovery key when it appears. Keymason shows it only once.
    RecoveryKey,
    /// Choose a cloud key by its uniform resource identifier (URI).
    #[cfg(feature = "cloud")]
    Cloud,
    /// Use a Public-Key Cryptography Standards (PKCS) #11 token.
    #[cfg(feature = "pkcs11")]
    Pkcs11,
    /// Use a YubiKey Personal Identity Verification (PIV) slot.
    #[cfg(feature = "yubikey")]
    #[value(name = "yubikey")]
    YubiKey,
}

impl Kind {
    /// Infer the slot kind from the credential only when the caller omits it.
    fn choose(given: Option<Self>, spec: Option<&str>) -> Result<Self, Failure> {
        match given {
            Some(kind) => Ok(kind),
            None if secret::is_cloud(spec) => Self::cloud(),
            None => Ok(Self::Password),
        }
    }

    #[cfg(feature = "cloud")]
    fn cloud() -> Result<Self, Failure> {
        Ok(Self::Cloud)
    }

    #[cfg(not(feature = "cloud"))]
    fn cloud() -> Result<Self, Failure> {
        Err(Failure::usage(
            "This build has no cloud support. Build it with the cloud feature.",
        ))
    }

    pub(crate) fn of(slot: SlotKind) -> Result<Self, Failure> {
        match slot {
            SlotKind::Password => Ok(Self::Password),
            SlotKind::RecoveryKey => Ok(Self::RecoveryKey),
            #[cfg(feature = "cloud")]
            SlotKind::Cloud => Ok(Self::Cloud),
            #[cfg(feature = "pkcs11")]
            SlotKind::Pkcs11 => Ok(Self::Pkcs11),
            #[cfg(feature = "yubikey")]
            SlotKind::YubiKey => Ok(Self::YubiKey),
            #[cfg(not(all(feature = "cloud", feature = "pkcs11", feature = "yubikey")))]
            _ => Err(Failure::failed(format!(
                "This build cannot use a slot of the kind {}.",
                slot_kind(slot)
            ))),
        }
    }
}

#[cfg(feature = "cloud")]
fn cloud_key(spec: Option<&str>) -> Result<keymason_cloud::WrappingKey, Failure> {
    let uri = spec.ok_or_else(|| Failure::usage("A cloud slot needs a cloud key URI."))?;
    Ok(keymason_cloud::WrappingKey::parse(uri)?)
}

#[cfg(feature = "yubikey")]
fn touch() {
    eprintln!("Touch the YubiKey.");
}

pub(crate) enum Held {
    Password(SecretString),
    RecoveryKey(SecretString),
    #[cfg(feature = "cloud")]
    Cloud(keymason_cloud::WrappingKey),
    #[cfg(feature = "pkcs11")]
    Pkcs11 {
        module: PathBuf,
        pin: SecretString,
    },
    #[cfg(feature = "yubikey")]
    YubiKey(SecretString),
}

impl Held {
    pub(crate) fn credential(&self) -> Credential<'_> {
        match self {
            Self::Password(text) => Credential::Password(text),
            Self::RecoveryKey(text) => Credential::RecoveryKey(text),
            #[cfg(feature = "cloud")]
            Self::Cloud(key) => Credential::Cloud(key),
            #[cfg(feature = "pkcs11")]
            Self::Pkcs11 { module, pin } => Credential::Pkcs11 { module, pin },
            #[cfg(feature = "yubikey")]
            Self::YubiKey(pin) => Credential::YubiKey {
                pin,
                on_touch: Some(keymason_keystore::TouchPrompt(&touch)),
            },
        }
    }
}

pub(crate) enum NewHeld {
    Password(SecretString),
    /// Keymason generates the recovery key during enrollment.
    RecoveryKey,
    #[cfg(feature = "cloud")]
    Cloud(keymason_cloud::WrappingKey),
    #[cfg(feature = "pkcs11")]
    Pkcs11 {
        module: PathBuf,
        serial: String,
        /// PKCS #11 `CKA_ID`.
        key_id: Vec<u8>,
        /// Verify the slot during enrollment.
        pin: SecretString,
    },
    #[cfg(feature = "yubikey")]
    YubiKey {
        /// Omit the serial number only when one YubiKey is present.
        serial: Option<String>,
        piv_slot: u8,
        /// Verify the slot during enrollment.
        pin: SecretString,
    },
}

impl NewHeld {
    pub(crate) fn slot<'a>(&'a self, alias: &'a str) -> NewSlot<'a> {
        match self {
            Self::Password(password) => NewSlot::Password { alias, password },
            Self::RecoveryKey => NewSlot::RecoveryKey { alias },
            #[cfg(feature = "cloud")]
            Self::Cloud(key) => NewSlot::Cloud { alias, key },
            #[cfg(feature = "pkcs11")]
            Self::Pkcs11 {
                module,
                serial,
                key_id,
                pin,
            } => NewSlot::Pkcs11 {
                alias,
                module,
                token_serial: serial,
                key_id,
                pin: Some(pin),
            },
            #[cfg(feature = "yubikey")]
            Self::YubiKey {
                serial,
                piv_slot,
                pin,
            } => NewSlot::YubiKey {
                alias,
                serial: serial.as_deref(),
                piv_slot: *piv_slot,
                pin: Some(pin),
                on_touch: Some(keymason_keystore::TouchPrompt(&touch)),
            },
        }
    }
}

#[derive(clap::Args)]
pub(crate) struct Slot {
    /// A cloud key URI selects a cloud slot. Otherwise the default is a
    /// password slot. Create the first slot before adding a recovery key.
    #[arg(long, value_enum, value_name = "KIND")]
    new_slot_kind: Option<Kind>,
    /// Name the slot using 1 to 64 printable ASCII characters.
    #[arg(long, value_name = "NAME")]
    pub(crate) alias: Option<String>,
    /// Supply a cloud key URI or read a new passphrase or PIN from
    /// `file:PATH` or `stdin`. Omit this option for an interactive prompt.
    #[arg(long, value_name = "SPEC")]
    pub(crate) new_wrapping_key: Option<String>,
    /// Select the hardware token or YubiKey to enroll by serial number.
    #[cfg(any(feature = "pkcs11", feature = "yubikey"))]
    #[arg(long, value_name = "SERIAL")]
    token_serial: Option<String>,
    /// Identify the PKCS #11 key pair by its hex `CKA_ID`.
    #[cfg(feature = "pkcs11")]
    #[arg(long, value_name = "HEX")]
    token_key_id: Option<String>,
    /// Select a YubiKey PIV slot in hex. Use 9a, 9c, 9d, 9e or 82 through 95.
    #[cfg(feature = "yubikey")]
    #[arg(long, value_name = "HEX")]
    piv_slot: Option<String>,
}

impl Slot {
    /// A broken pipe could lose the only recovery key. Require a first slot
    /// that works without command output.
    pub(crate) fn require_independent_unlock(&self) -> Result<(), Failure> {
        if matches!(self.new_slot_kind, Some(Kind::RecoveryKey)) {
            return Err(Failure::usage(
                "Choose a first slot you can open without command output. Add the recovery key with --add-slot afterwards.",
            ));
        }
        Ok(())
    }

    /// A new slot requires `--alias`.
    ///
    /// # Errors
    /// Returns a usage failure without `--alias`.
    pub(crate) fn new_alias(&self) -> Result<&str, Failure> {
        self.alias
            .as_deref()
            .ok_or_else(|| Failure::usage("A new slot needs --alias."))
    }
}

#[derive(clap::Args)]
pub(crate) struct Open {
    /// Path to the keystore to create or open.
    #[arg(long, value_name = "KEYSTORE")]
    pub(crate) keystore: PathBuf,
    /// Supply a cloud key URI or read the passphrase, recovery key or PIN
    /// from `file:PATH` or `stdin`. Omit this option for an interactive prompt.
    #[arg(long, value_name = "SPEC")]
    wrapping_key: Option<String>,
    /// Select the credential type. A cloud key URI selects a cloud slot.
    /// Otherwise the default is a password.
    #[arg(long, value_enum, value_name = "KIND")]
    slot_kind: Option<Kind>,
    /// Try only this slot index. By default Keymason tries all slots of the selected kind.
    #[arg(long, value_name = "INDEX")]
    open_index: Option<u32>,
    /// Serial number of the token to unlock. Required with multiple tokens.
    #[arg(long, value_name = "SERIAL")]
    open_token_serial: Option<String>,
    /// Load the PKCS #11 module from this absolute path.
    #[cfg(feature = "pkcs11")]
    #[arg(long, value_name = "PATH")]
    pkcs11_module: Option<PathBuf>,
    /// Load a SoftHSM2 module built by `keymason-sys` from this absolute
    /// path. Omit this option to use the bundled module.
    #[arg(long, value_name = "PATH")]
    token_module: Option<PathBuf>,
    /// Detect a rollback or a different keystore at this path. Keep this
    /// file outside keystore backups so a restore preserves the last write count.
    #[arg(long, value_name = "FILE")]
    witness: Option<PathBuf>,
    /// Require the identity printed by `--create`. Supply the store ID and
    /// commitment in hex separated by a colon.
    #[arg(long, value_name = "STORE_ID:COMMITMENT")]
    expect_identity: Option<String>,
    /// Allow `--accept-restore` or `--salvage` on a copy that failed the rollback check.
    #[arg(long)]
    pub(crate) restore: bool,
    /// Seconds to wait for another writer to release the keystore lock.
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    lock_timeout: u64,
    /// Allow writes on network, cloud-synced or unclassified storage.
    /// Use only when one writer has exclusive access.
    #[arg(long)]
    allow_network_storage: bool,
    /// Record why you made the change in the audit trail.
    #[arg(long, value_name = "TEXT")]
    reason: Option<String>,
}

/// Own the values borrowed by `OpenOptions`.
pub(crate) struct Settings {
    witness: Option<WitnessFile>,
    expected: Option<StoreIdentity>,
}

fn fixed<const N: usize>(text: &str, label: &str) -> Result<[u8; N], Failure> {
    input::decode_hex(text.as_bytes(), label)?
        .as_slice()
        .try_into()
        .map_err(|_| Failure::usage(format!("{label} needs {N} bytes of hex.")))
}

impl Open {
    pub(crate) fn has_credential(&self) -> bool {
        self.wrapping_key.is_some() || self.slot_kind.is_some() || self.open_index.is_some()
    }

    /// Parse `--expect-identity` and configure the rollback check.
    ///
    /// # Errors
    /// Returns a usage failure for an identity of another form.
    pub(crate) fn settings(&self) -> Result<Settings, Failure> {
        let expected = match &self.expect_identity {
            Some(text) => {
                let (store_id, commitment) = text.split_once(':').ok_or_else(|| {
                    Failure::usage("--expect-identity needs STORE_ID:COMMITMENT.")
                })?;
                Some(StoreIdentity {
                    store_id: fixed(store_id, "The store ID")?,
                    commitment: fixed(commitment, "The commitment")?,
                })
            }
            None => None,
        };
        Ok(Settings {
            witness: self.witness.as_deref().map(WitnessFile::new),
            expected,
        })
    }

    pub(crate) fn options<'a>(&'a self, settings: &'a Settings) -> OpenOptions<'a> {
        OpenOptions {
            slot: self.open_index.map(SlotSelector::Index),
            token_serial: self.open_token_serial.as_deref(),
            expected: settings.expected.as_ref(),
            freshness: settings
                .witness
                .as_ref()
                .map(|witness| witness as &dyn FreshnessStore),
            restore: self.restore,
            lock_timeout: Duration::from_secs(self.lock_timeout),
            allow_network_storage: self.allow_network_storage,
            token_module: self.token_module.as_deref(),
        }
    }

    pub(crate) fn change(&self) -> Change<'_> {
        Change {
            reason: self.reason.as_deref(),
        }
    }

    #[cfg(feature = "pkcs11")]
    fn module(&self) -> Result<PathBuf, Failure> {
        self.pkcs11_module
            .clone()
            .ok_or_else(|| Failure::usage("A PKCS #11 slot needs --pkcs11-module."))
    }

    /// Reads the selected credential from a file, standard input or a prompt.
    ///
    /// # Errors
    /// Returns a failure when the secret cannot be read, or the cloud key URI
    /// has another form.
    pub(crate) fn read(&self, kind: Kind, spec: Option<&str>) -> Result<Held, Failure> {
        Ok(match kind {
            Kind::Password => Held::Password(secret::passphrase(spec, "Passphrase", false)?),
            Kind::RecoveryKey => {
                Held::RecoveryKey(secret::passphrase(spec, "Recovery key", false)?)
            }
            #[cfg(feature = "cloud")]
            Kind::Cloud => Held::Cloud(cloud_key(spec)?),
            #[cfg(feature = "pkcs11")]
            Kind::Pkcs11 => Held::Pkcs11 {
                module: self.module()?,
                pin: secret::passphrase(spec, "Token PIN", false)?,
            },
            #[cfg(feature = "yubikey")]
            Kind::YubiKey => Held::YubiKey(secret::passphrase(spec, "YubiKey PIN", false)?),
        })
    }

    /// Reads the credential that opens the keystore.
    ///
    /// # Errors
    /// Returns the failures of [`Open::read`].
    pub(crate) fn held(&self) -> Result<Held, Failure> {
        let spec = self.wrapping_key.as_deref();
        self.read(Kind::choose(self.slot_kind, spec)?, spec)
    }

    /// Collects the credentials needed to enroll a new slot.
    ///
    /// # Errors
    /// Returns a usage failure when an option the kind needs is missing, and
    /// a failure when a secret cannot be read.
    pub(crate) fn new_slot(&self, slot: &Slot) -> Result<NewHeld, Failure> {
        let spec = slot.new_wrapping_key.as_deref();
        Ok(match Kind::choose(slot.new_slot_kind, spec)? {
            Kind::Password => NewHeld::Password(secret::passphrase(spec, "New passphrase", true)?),
            Kind::RecoveryKey => NewHeld::RecoveryKey,
            #[cfg(feature = "cloud")]
            Kind::Cloud => NewHeld::Cloud(cloud_key(spec)?),
            #[cfg(feature = "pkcs11")]
            Kind::Pkcs11 => {
                let (Some(serial), Some(key_id)) = (&slot.token_serial, &slot.token_key_id) else {
                    return Err(Failure::usage(
                        "A PKCS #11 slot needs --token-serial and --token-key-id.",
                    ));
                };
                NewHeld::Pkcs11 {
                    module: self.module()?,
                    serial: serial.clone(),
                    key_id: input::decode_hex(key_id.as_bytes(), "--token-key-id")?.to_vec(),
                    pin: secret::passphrase(spec, "Token PIN", false)?,
                }
            }
            #[cfg(feature = "yubikey")]
            Kind::YubiKey => {
                let piv_slot = slot
                    .piv_slot
                    .as_deref()
                    .and_then(|text| u8::from_str_radix(text, 16).ok())
                    .ok_or_else(|| Failure::usage("A YubiKey slot needs --piv-slot in hex."))?;
                NewHeld::YubiKey {
                    serial: slot.token_serial.clone(),
                    piv_slot,
                    pin: secret::passphrase(spec, "YubiKey PIN", false)?,
                }
            }
        })
    }

    /// Keeps the opening credential available to `run` so it can reuse it
    /// when changing the master key.
    ///
    /// # Errors
    /// Returns a failure when the keystore does not open, and the failures of
    /// `run`.
    pub(crate) fn with_store<T>(
        &self,
        run: impl FnOnce(&mut Keystore<'_>, &Credential<'_>) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let settings = self.settings()?;
        let options = self.options(&settings);
        let held = self.held()?;
        let credential = held.credential();
        let mut store = Keystore::open(&self.keystore, &credential, &options)?;
        run(&mut store, &credential)
    }
}

/// Slot kind as stored on disk.
pub(crate) fn slot_kind(kind: SlotKind) -> &'static str {
    match kind {
        SlotKind::Password => "password",
        SlotKind::RecoveryKey => "recovery-key",
        SlotKind::Cloud => "cloud",
        SlotKind::Pkcs11 => "pkcs11-ecdh-p384",
        SlotKind::YubiKey => "yubikey-piv-ecdh-p384",
    }
}

pub(crate) fn slot_record(slot: &SlotInfo) -> Record {
    Record::new()
        .number("index", u64::from(slot.index))
        .text("kind", slot_kind(slot.kind))
        .text("alias", &slot.alias)
        .text("created", &slot.created)
        .text_if("verified_at", slot.verified_at.as_deref())
        .text_if("uri", slot.uri.as_deref())
        .text_if("token_serial", slot.token_serial.as_deref())
        .text_if(
            "token_key_fingerprint",
            slot.token_key_fingerprint.as_deref(),
        )
        .flag("usable", slot.usable)
        .flag("revocation_complete", slot.revocation_complete)
}

fn key_state(state: KeyState) -> &'static str {
    match state {
        KeyState::Active => "active",
        KeyState::Deactivated => "deactivated",
        KeyState::Compromised => "compromised",
        KeyState::Destroyed => "destroyed",
    }
}

pub(crate) fn key_record(key: &KeyInfo) -> Record {
    Record::new()
        .text("name", &key.name)
        .text("algorithm", key.algorithm.as_str())
        .number("version", u64::from(key.version))
        .hex("version_id", &key.version_id)
        .text("state", key_state(key.state))
        .text("created", &key.created)
        .text_if("deactivated", key.deactivated.as_deref())
        .text_if("destroyed", key.destroyed.as_deref())
        .number_if("superseded_by", key.superseded_by.map(u64::from))
        .text_if("external_id", key.external_id.as_deref())
        .flag("imported", key.imported)
}

/// Adds a keystore's identity, generation and audit head to `record`.
pub(crate) fn with_anchor(record: Record, anchor: &Anchor) -> Record {
    record
        .hex("store_id", &anchor.identity.store_id)
        .hex("commitment", &anchor.identity.commitment)
        .number("generation", anchor.generation)
        .hex("head", &anchor.head)
}

/// Include a new recovery key in the response because it cannot be retrieved later.
pub(crate) fn with_created(record: Record, created: &Created) -> Record {
    let record = match &created.anchor {
        Some(anchor) => with_anchor(record, anchor),
        None => record,
    };
    record
        .records("slots", created.slots.iter().map(slot_record).collect())
        .records(
            "recovery_keys",
            created
                .recovery_keys
                .iter()
                .map(|(index, text)| {
                    Record::new()
                        .number("index", u64::from(*index))
                        .text("recovery_key", &text.expose())
                })
                .collect(),
        )
        .records(
            "left_out",
            created.left_out.iter().map(key_record).collect(),
        )
}
