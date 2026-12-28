// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Manages named keys in a local [SoftHSM2 token](#the-token). The keystore
//! file holds unlock slots and an encrypted audit trail.
//!
//! Verifying the audit chain checks the records in this copy. To detect
//! replacement with an older copy, keep a separate [rollback record](#substitution-and-rollback).
//!
//! # Slots
//!
//! An unlock slot protects a copy of the master key with a [`Credential`].
//! Any one slot grants access to the whole store.
//!
//! - a password
//! - a recovery key
//! - a cloud key (feature `cloud`)
//! - an elliptic curve Diffie-Hellman (ECDH) P-384 key on a YubiKey (feature
//!   `yubikey`, on by default)
//! - an ECDH P-384 key on a Public-Key Cryptography Standards (PKCS) #11
//!   token (feature `pkcs11`)
//!
//! # The token
//!
//! A token stores keys and performs operations with them. Keymason uses
//! [SoftHSM2](https://www.softhsm.org/) as a software token. For a keystore
//! named `keys.kks`, the keys live under `keys.kks.token/` even when a
//! hardware device unlocks the store.
//!
//! The token can encrypt, decrypt, sign or compute a message authentication
//! code (MAC) without returning the key to the application.
//! The sealed body holds both random 256-bit token PINs wrapped under
//! the master key.
//!
//! Keymason installs the embedded `keymason-sys` build of SoftHSM2 and
//! the FIPS provider in its private provider cache. The cache also holds
//! the provider settings and SoftHSM2 error log while the module runs.
//! Startup errors include the end of that log.
//!
//! SoftHSM2 does not authenticate its object files. Before each use,
//! Keymason checks the object's security attributes against a fingerprint
//! in the sealed body. For secret keys it also checks the result of a
//! fixed operation to detect changes to the encrypted key material.
//!
//! SoftHSM2 can rewrite files in its token directory. Before starting it,
//! Keymason rejects symbolic links, hard links, special files and paths
//! other accounts can modify. A shared parent such as `/tmp` is acceptable
//! when other accounts cannot replace the entry.
//!
//! The sealed body records the fingerprint of each token file. A second
//! authenticated list beside the keystore covers changes made before the
//! new keystore file is published. This lets an older copy recognize token
//! files after an interrupted write.
//!
//! If a write stops during object creation, neither list may include the
//! new file. The error identifies the unrecognized file so you can move it
//! aside. Format 1 has no file list until the first write records the
//! current contents.
//!
//! Back up the keystore and token directory together. Restoring an older
//! matching pair can pass the integrity checks. A process can open only
//! one keystore at a time because SoftHSM2 uses one token directory per
//! process.
//!
//! # The audit trail
//!
//! Each [`AuditRow`] uses the OpenTelemetry Protocol (OTLP) JSON encoding
//! of `LogRecord`. The [`attributes`] module groups keystore fields under
//! `keystore`. The fields `process.owner` and `process.pid` retain their
//! OpenTelemetry names. [`AuditRow`] defines which bytes `record_mac` covers.
//!
//! # The file
//!
//! The first JSON line contains the document and the second contains its
//! SHA-384 checksum. Keymason writes `<path>.secondary` first. A crash
//! between replacements can leave the copies at different generations.
//!
//! Keymason seals the key records, aliases and audit trail with AES in
//! Galois/Counter Mode (AES-256-GCM). It pads the body to a multiple of
//! 4 KiB. File size can still reveal approximate key and audit row counts.
//!
//! Opening a keystore depends on [`keymason::set_secret_memory_locking`],
//! the Linux `memfd_secret` requirement and the provider cache directory.
//!
//! # Revoking access
//!
//! Changing a password or removing a slot leaves the master key intact.
//! An old credential can still open an old copy of the file.
//!
//! Use [`Keystore::reencrypt`] to replace the master key. It copies the
//! token directory and assigns a new token key and PINs. If removal of
//! old objects fails, the next write retries. Copies made before the
//! change may still work with the old PINs.
//! Rotate exposed keys after a credential leak. Destroying a key version
//! cannot remove it from earlier backups.
//!
//! # Substitution and rollback
//!
//! A token can unlock any keystore enrolled with its public key. That key
//! is visible in the file. Someone with write access to the directory can
//! substitute a different keystore that the same token will unlock.
//!
//! To detect substitution, supply the [`StoreIdentity`] you saved at
//! creation through [`OpenOptions::expected`]. To detect rollback to an
//! older copy as well, use a [`FreshnessStore`]. It records the identity
//! at each path and the latest state of each keystore. [`Keystore::salvage`]
//! applies the same checks to damaged files.
//!
//! Opening starts with the primary copy. Salvage starts with the highest
//! generation. Without either identity check, salvage can select a copy
//! of another keystore that accepts the same credential.
//!
//! # Examples
//! ```no_run
//! use keymason_keystore::{
//!     Change, Credential, KeyAlgorithm, Keystore, NewMaterial, NewSlot, OpenOptions,
//! };
//!
//! let path = std::path::Path::new("keys.kks");
//! let options = OpenOptions::default();
//! let change = Change { reason: Some("first setup") };
//! let (mut store, created) =
//!     Keystore::create(path, &NewSlot::RecoveryKey { alias: "safe" }, &options, &change)?;
//! let (_, text) = &created.recovery_keys[0];
//! store.create_key("backup", KeyAlgorithm::Aes256Gcm, NewMaterial::Generate, &change)?;
//! let store = Keystore::open(path, &Credential::RecoveryKey(text), &options)?;
//! let sealed = store.encrypt("backup", b"record", b"context")?;
//! let (_info, plain) = store.decrypt("backup", &sealed, b"context")?;
//! assert_eq!(&*plain.expose(), b"record");
//! # Ok::<(), keymason_keystore::Error>(())
//! ```

pub mod attributes;
mod crypto;
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
mod ecdh;
mod error;
mod files;
mod format;
mod freshness;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
mod otlp;
#[cfg(feature = "pkcs11")]
mod pkcs11;
mod salvage;
mod secrets;
mod slots;
mod store;
#[cfg(test)]
mod test_utils;
mod token;
mod types;
#[cfg(feature = "yubikey")]
mod yubikey;

pub use error::Error;
pub use freshness::WitnessFile;
pub use salvage::Salvaged;
pub use store::{Edit, Keystore};
#[cfg(feature = "yubikey")]
pub use types::TouchPrompt;
pub use types::{
    Anchor, AuditAttributes, AuditRow, Change, ClearSlotInfo, Created, Credential, ExistingSlot,
    FileInfo, FreshnessStore, ImportedVersion, KeyAlgorithm, KeyInfo, KeyState, MasterKeyPlan,
    NewMaterial, NewSlot, OpenOptions, SalvageProblem, SecondaryStatus, SlotInfo, SlotKind,
    SlotSelector, StoreIdentity, VerifyReport, Warning, Witness,
};
