// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};

use keymason::SecretBytes;

use crate::format::{self, Body, ClearSlot, Header, Hex, ObjectRecord, TokenEntry};
use crate::store::{
    check_salvage_source, open_body, recorded_token_files, verify_chain, write_salvaged,
};
use crate::token::{self, Pins, Token};
use crate::{
    Change, Created, Credential, Error, KeyAlgorithm, KeyInfo, KeyState, Keystore, MasterKeyPlan,
    OpenOptions, SalvageProblem, StoreIdentity, crypto, files, slots,
};

/// Debug output could expose a valid HMAC tag through the key's check value.
/// Keep the recovered object records out of `Debug`.
pub(crate) struct Entry {
    pub(crate) info: KeyInfo,
    /// Token object records authenticated by this version's envelope.
    pub(crate) objects: Vec<ObjectRecord>,
    /// Stored commitment used to recognize a repeated import.
    pub(crate) material_commitment: Option<Hex>,
    /// Format 1 stores an unkeyed commitment.
    pub(crate) format_version: u32,
    /// Whether this version accepts format 1 ciphertexts.
    pub(crate) legacy_ciphertexts: bool,
}

/// Directory, label and PINs needed to reopen the source token.
struct SalvagedToken {
    /// Expected directory contents from the last authenticated write.
    files: Option<Vec<TokenEntry>>,
    /// Use the fingerprint key only when the body containing it passed authentication.
    fingerprint_key: Option<SecretBytes>,
    folder: String,
    label: String,
    pins: Pins,
}

/// Records which versions [`Keystore::salvage`] could recover.
///
/// Keep the source token directory until recovery finishes. It still holds
/// the keys. Debug output lists the source, problems and recovered key
/// names while omitting token object records.
pub struct Salvaged {
    /// ID of the damaged keystore.
    pub source_store_id: [u8; 16],
    /// Highest write count found in either copy. The primary wins a tie.
    /// If [`SalvageProblem::Mac`] is present, the count and the choice of
    /// copy are unverified. The new audit trail records this count in
    /// the `recovered` entry.
    pub source_generation: u64,
    /// Damage detected in the selected copy.
    pub problems: Vec<SalvageProblem>,
    entries: Vec<Entry>,
    source: PathBuf,
    /// Selected store ID and commitment derived from the recovered master key.
    identity: StoreIdentity,
    /// Header message authentication code (MAC) if verification succeeded.
    head: Option<[u8; crypto::MAC_BYTES]>,
    token: Option<SalvagedToken>,
}

impl std::fmt::Debug for Salvaged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let versions: Vec<(&str, u32)> = self
            .entries
            .iter()
            .map(|entry| (entry.info.name.as_str(), entry.info.version))
            .collect();
        formatter
            .debug_struct("Salvaged")
            .field("source_store_id", &hex::encode(self.source_store_id))
            .field("source_generation", &self.source_generation)
            .field("problems", &self.problems)
            .field("versions", &versions)
            .finish_non_exhaustive()
    }
}

impl Salvaged {
    /// Checks applied to the source before recovery.
    pub(crate) fn check_source(&self, options: &OpenOptions<'_>) -> Result<(), Error> {
        check_salvage_source(
            &self.source,
            self.identity,
            self.source_generation,
            self.head,
            options,
        )
    }

    /// List authenticated versions from the main copy first. Add versions
    /// unique to the other copy unless the main copy marks them destroyed.
    /// Only the highest active version of each key stays active.
    ///
    /// A [`SalvageProblem::Tag`] means only the token object records can be
    /// trusted. Treat affected versions as compromised and rotate the key
    /// before encrypting again.
    ///
    /// A destroy marker or missing envelope still blocks recovery from either
    /// copy. See [`Salvaged::problems`] for the corresponding
    /// [`SalvageProblem::Entry`].
    ///
    /// The source generation and the problems report what the salvage found.
    /// An empty problem list does not mean that [`Keystore::open`] accepts
    /// the file.
    #[must_use]
    pub fn keys(&self) -> Vec<KeyInfo> {
        self.entries
            .iter()
            .map(|entry| entry.info.clone())
            .collect()
    }

    /// The main copy's identity. The new keystore's `recovered` row records
    /// its commitment.
    pub(crate) fn identity(&self) -> StoreIdentity {
        self.identity
    }

    pub(crate) fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The damaged keystore's token label.
    pub(crate) fn token_label(&self) -> Result<&str, Error> {
        self.token
            .as_ref()
            .map(|token| token.label.as_str())
            .ok_or_else(|| {
                Error::rejected(
                    "The token record of the damaged keystore did not authenticate, so its keys can't be recovered.",
                )
            })
    }

    /// Old PINs and a saved `token.object` could unlock a direct copy. Give
    /// the copy at `new_path` a new token key and `new_pins` before checking
    /// each recovered version.
    ///
    /// Return the copied token and the indices of versions whose objects are
    /// missing. Log and omit those versions. Leave the source directory
    /// intact.
    pub(crate) fn adopt_token(
        &self,
        module: &Path,
        new_path: &Path,
        new_pins: &Pins,
    ) -> Result<(Token, Vec<usize>), Error> {
        let label = self.token_label()?;
        let Some(salvaged) = &self.token else {
            return Err(Error::Corrupted);
        };
        let from = token::tokens_folder(&self.source, &salvaged.folder)?;
        // As on open: no other account may change what is copied, or swap
        // a folder of it for a link while it is copied.
        token::check_token_folder(&token::folder(&self.source))?;
        let mut listed = salvaged.files.clone();
        if let (Some(listed), Some(key)) = (&mut listed, &salvaged.fingerprint_key) {
            listed.extend(recorded_token_files(
                &from,
                &salvaged.folder,
                key,
                &self.source_store_id,
            )?);
        }
        token::new_folder(&token::folder(new_path))?;
        // The copy is made under the new keystore's lock, and no file names
        // it before the new keystore is published.
        let token = token::rekey_copy(
            module,
            &from,
            &token::tokens_folder(new_path, token::FIRST_TOKENS)?,
            listed.as_deref(),
            label,
            &salvaged.pins,
            new_pins,
        )?;
        let mut gone = Vec::new();
        for (position, entry) in self.entries.iter().enumerate() {
            let info = &entry.info;
            match token.check(&info.name, &info.version_id, &entry.objects) {
                Ok(()) => {}
                Err(Error::KeyMaterialMissing { .. }) => {
                    tracing::warn!(
                        name: "keystore.salvage_material_missing",
                        target: "keymason_keystore",
                        {
                            keystore.key.name = %info.name,
                            keystore.key.version = info.version,
                        },
                        "the token holds no material for a salvaged version; it is left out"
                    );
                    gone.push(position);
                }
                Err(error) => return Err(error),
            }
        }
        Ok((token, gone))
    }

    /// Writes a new keystore at `new_path`. It holds the plan's new slots,
    /// every recovered key whose token objects are still there, and a
    /// `recovered` audit row that identifies the source.
    ///
    /// A version whose objects are gone is left out. It is logged as
    /// `keystore.salvage_material_missing`, and listed in the returned
    /// [`Created::left_out`]. The new keystore's token folder is a copy of
    /// the damaged one's, under new PINs. Every slot is enrolled before the
    /// keystore is published, in one write, so a slot that fails publishes
    /// nothing. If configured, [`FreshnessStore`][crate::FreshnessStore] records
    /// the new keystore as in [`Keystore::create`].
    ///
    /// Recovery rechecks the source before writing anything. Pass the same
    /// `expected`, `freshness` and `restore` settings as in
    /// [`Keystore::salvage`].
    ///
    /// # Errors
    /// - [`Error::Rejected`] for a plan that keeps old slots or adds none
    /// - the errors of [`Keystore::salvage`] for a damaged keystore that
    ///   `options` don't accept
    /// - [`Error::Altered`] when a token object doesn't match its record
    /// - the errors of [`Keystore::create`]
    pub fn write_new<'a>(
        &self,
        new_path: &Path,
        plan: &MasterKeyPlan<'_>,
        options: &OpenOptions<'a>,
        change: &Change<'_>,
    ) -> Result<(Keystore<'a>, Created), Error> {
        write_salvaged(self, new_path, plan, options, change)
    }
}

/// Replaces every byte outside printable ASCII with `0`, so a damaged byte
/// inside a hex string keeps the JSON readable.
fn mend(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| {
            if (0x20..0x7f).contains(byte) {
                *byte
            } else {
                b'0'
            }
        })
        .collect()
}

fn lenient<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    serde_json::from_slice(bytes)
        .ok()
        .or_else(|| serde_json::from_slice(&mend(bytes)).ok())
}

struct CopyResult {
    /// Store identity derived from the key that unlocked this copy.
    identity: StoreIdentity,
    generation: u64,
    /// Present only when both the header MAC and commitment verified.
    head: Option<[u8; crypto::MAC_BYTES]>,
    problems: Vec<SalvageProblem>,
    keys: Vec<Entry>,
    /// Key names and version numbers marked as destroyed.
    destroyed: Vec<(String, u32)>,
    token: Option<SalvagedToken>,
}

pub(crate) fn salvage(
    path: &Path,
    credential: &Credential<'_>,
    options: &OpenOptions<'_>,
) -> Result<Salvaged, Error> {
    let mut unlocked: Option<(ClearSlot, SecretBytes)> = None;
    let mut results = Vec::new();
    let mut first_error = None;
    for (position, copy) in [path.to_path_buf(), files::secondary_path(path)]
        .into_iter()
        .enumerate()
    {
        match salvage_copy(&copy, credential, options, &mut unlocked) {
            Ok(result) => results.push(result),
            // As on open: a primary of a format that this crate doesn't read
            // is a newer file. It is an error, without a salvage.
            Err(error @ Error::UnsupportedVersion { .. }) if position == 0 => return Err(error),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    // The newest copy leads, so a crash between copies salvages the new
    // state. The primary leads on a tie.
    let Some(newest) = (0..results.len())
        .max_by_key(|position| (results[*position].generation, std::cmp::Reverse(*position)))
    else {
        return Err(first_error.unwrap_or(Error::Corrupted));
    };
    let main = results.remove(newest);
    // As on open, before any key of the file reaches the caller.
    check_salvage_source(path, main.identity, main.generation, main.head, options)?;
    let mut keys = main.keys;
    let mut token = main.token;
    // A copy of another keystore adds nothing: its keys are not this
    // keystore's, whatever credential opens both.
    for other in results
        .into_iter()
        .filter(|other| other.identity == main.identity)
    {
        for entry in other.keys {
            let same =
                |name: &str, version: u32| name == entry.info.name && version == entry.info.version;
            // A destroy the main copy recorded stays, even when an older
            // copy still holds the version.
            if !keys
                .iter()
                .any(|known| same(&known.info.name, known.info.version))
                && !main
                    .destroyed
                    .iter()
                    .any(|(name, version)| same(name, *version))
            {
                keys.push(entry);
            }
        }
        if token.is_none() {
            token = other.token;
        }
    }
    keys.sort_by(|left, right| {
        (left.info.name.as_str(), left.info.version)
            .cmp(&(right.info.name.as_str(), right.info.version))
    });
    // Newest version first, so the highest active version of a name stays
    // active.
    let mut active: Vec<String> = Vec::new();
    for entry in keys.iter_mut().rev() {
        let info = &mut entry.info;
        if info.state == KeyState::Active {
            if active.contains(&info.name) {
                info.state = KeyState::Deactivated;
            } else {
                active.push(info.name.clone());
            }
        }
    }
    Ok(Salvaged {
        source_store_id: main.identity.store_id,
        source_generation: main.generation,
        problems: main.problems,
        entries: keys,
        source: path.to_path_buf(),
        identity: main.identity,
        head: main.head,
        token,
    })
}

fn salvage_copy(
    path: &Path,
    credential: &Credential<'_>,
    options: &OpenOptions<'_>,
    unlocked: &mut Option<(ClearSlot, SecretBytes)>,
) -> Result<CopyResult, Error> {
    let bytes = files::read_file(path)?;
    let mut problems = Vec::new();
    if format::split_file(&bytes).is_err() {
        problems.push(SalvageProblem::Checksum);
    }
    let line1 = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    format::check_header_budget(line1)?;
    let header: Header = lenient(line1).ok_or(Error::Corrupted)?;
    // As on open: a format that this crate doesn't read is rejected, and the
    // generation stays within the format.
    format::check_version(&header)?;
    if header.generation > format::MAX_INTEGER {
        return Err(Error::Corrupted);
    }
    // As on open, every slot field and the slot cap are checked before any
    // costly unlock.
    slots::validate(&header)?;
    let store_id: [u8; 16] = header
        .store_id
        .0
        .as_slice()
        .try_into()
        .map_err(|_| Error::Corrupted)?;
    let reuse = unlocked.as_ref().and_then(|(slot, master_key)| {
        header
            .slots
            .contains(slot)
            .then(|| SecretBytes::from_slice(&master_key.expose()))
    });
    let master_key = match reuse {
        Some(master_key) => master_key?,
        None => {
            let (index, master_key) = slots::unlock(&header, credential, options)?;
            if let Some(slot) = header.slots.iter().find(|slot| slot.index == index) {
                *unlocked = Some((slot.clone(), SecretBytes::from_slice(&master_key.expose())?));
            }
            master_key
        }
    };
    // The identity is the one this master key gives. The header's own
    // commitment field only has to agree with it, as on open.
    let commitment = crypto::commitment(&master_key, &header.store_id.0)?;
    let identity = StoreIdentity {
        store_id,
        commitment: commitment
            .as_slice()
            .try_into()
            .map_err(|_| Error::Corrupted)?,
    };
    let head = header
        .mac
        .as_ref()
        .and_then(|mac| <[u8; crypto::MAC_BYTES]>::try_from(mac.0.as_slice()).ok())
        .filter(|_| {
            crypto::check_header(&master_key, &header).is_ok()
                && crypto::same(&commitment, &header.commitment.0)
        });
    if head.is_none() {
        problems.push(SalvageProblem::Mac);
    }
    let plain = match crypto::open_body(&master_key, &header) {
        Ok(plain) => plain,
        Err(_) => {
            problems.push(SalvageProblem::Tag);
            crypto::salvage_body(&master_key, &header)?
        }
    };
    // An authenticated body still has to pass the checks that an open makes,
    // such as printable strings only. Otherwise the empty problem list would
    // claim that the file opens.
    if head.is_some()
        && !problems.contains(&SalvageProblem::Tag)
        && open_body(&master_key, &header).is_err()
    {
        problems.push(SalvageProblem::Body);
    }
    let exposed = plain.expose();
    let json = format::unpad_body(&exposed).ok().map_or_else(
        || {
            let rest = exposed.get(4..).unwrap_or_default();
            let end = rest
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(rest.len());
            rest[..end].to_vec()
        },
        <[u8]>::to_vec,
    );
    let json = zeroize::Zeroizing::new(json);
    if let Some(body) = lenient::<Body>(&json) {
        if verify_chain(&master_key, &header.store_id.0, &body).is_err() {
            problems.push(SalvageProblem::Chain);
        }
    } else {
        problems.push(SalvageProblem::Chain);
    }
    let Some(value) = lenient::<serde_json::Value>(&json) else {
        problems.push(SalvageProblem::Body);
        return Ok(CopyResult {
            identity,
            generation: header.generation,
            head,
            problems,
            keys: Vec::new(),
            destroyed: Vec::new(),
            token: None,
        });
    };
    let (keys, destroyed) = recover_keys(
        &value,
        &header.store_id.0,
        &master_key,
        header.version,
        &mut problems,
    );
    let authenticated = !problems.contains(&SalvageProblem::Tag);
    let token = recover_token(&value, &header.store_id.0, &master_key, authenticated);
    Ok(CopyResult {
        identity,
        generation: header.generation,
        head,
        problems,
        keys,
        destroyed,
        token,
    })
}

fn text(value: &serde_json::Value, field: &str) -> Option<String> {
    value.get(field)?.as_str().map(str::to_owned)
}

/// The token folder, label and PINs, and the folder's entries and the
/// fingerprint key from an `authenticated` body. The PINs authenticate by
/// their envelope. A wrong label only fails to find the token. A wrong
/// folder is rejected, or lacks such a token.
fn recover_token(
    body: &serde_json::Value,
    store_id: &[u8],
    master_key: &SecretBytes,
    authenticated: bool,
) -> Option<SalvagedToken> {
    let token = body.get("token")?;
    let unwrap = |field: &str| -> Option<Pins> {
        Pins::unwrap(
            &Hex(hex::decode(text(token, field)?).ok()?),
            master_key,
            store_id,
        )
        .ok()
    };
    let fingerprint_key = text(body, "fingerprint_key")
        .filter(|_| authenticated)
        .and_then(|wrapped| hex::decode(wrapped).ok())
        .and_then(|wrapped| {
            keymason::unwrap_key(
                &master_key.expose(),
                &crypto::fingerprint_key_context(store_id),
                &wrapped,
            )
            .ok()
        });
    Some(SalvagedToken {
        files: token
            .get("files")
            .filter(|_| authenticated)
            .and_then(|files| serde_json::from_value(files.clone()).ok()),
        fingerprint_key,
        folder: text(token, "folder").unwrap_or_else(|| crate::token::FIRST_TOKENS.to_owned()),
        label: text(token, "label")?,
        pins: unwrap("pins")?,
    })
}

/// Collect authenticated versions and track destroyed versions separately.
fn recover_keys(
    body: &serde_json::Value,
    store_id: &[u8],
    master_key: &SecretBytes,
    format_version: u32,
    problems: &mut Vec<SalvageProblem>,
) -> (Vec<Entry>, Vec<(String, u32)>) {
    let mut keys = Vec::new();
    let mut destroyed = Vec::new();
    let authenticated = !problems.contains(&SalvageProblem::Tag);
    let Some(records) = body.get("keys").and_then(serde_json::Value::as_array) else {
        problems.push(SalvageProblem::Body);
        return (keys, destroyed);
    };
    for record in records {
        let (Some(name), Some(kind)) = (text(record, "name"), text(record, "kind")) else {
            problems.push(SalvageProblem::Body);
            continue;
        };
        let versions = record
            .get("versions")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        for version in versions {
            let number = version
                .get("version")
                .and_then(serde_json::Value::as_u64)
                .and_then(|number| u32::try_from(number).ok())
                .unwrap_or(0);
            let wrapped = text(&version, "wrapped");
            if text(&version, "state").as_deref() == Some(KeyState::Destroyed.as_str())
                || version.get("destroyed").is_some()
                || (wrapped.is_none() && !authenticated)
            {
                // Never restore a destroyed version from the other copy. If
                // the body failed authentication, report which versions a
                // missing envelope or destroy marker excluded.
                if !authenticated {
                    problems.push(SalvageProblem::Entry {
                        name: name.clone(),
                        version: number,
                    });
                }
                destroyed.push((name.clone(), number));
                continue;
            }
            let Some(wrapped) = wrapped else {
                continue;
            };
            let recovered = (|| {
                let version_id: [u8; 16] = hex::decode(text(&version, "version_id")?)
                    .ok()?
                    .try_into()
                    .ok()?;
                let algorithm = KeyAlgorithm::parse(&kind).ok()?;
                let context = crypto::key_context(store_id, &name, number, &version_id, &kind);
                let plain = keymason::unwrap_key(
                    &master_key.expose(),
                    &context,
                    &hex::decode(&wrapped).ok()?,
                )
                .ok()?;
                let objects: Vec<ObjectRecord> = format::parse_canonical(&plain.expose()).ok()?;
                let info = KeyInfo {
                    name: name.clone(),
                    algorithm,
                    version: number,
                    version_id,
                    // An unauthenticated state could make a compromised key
                    // appear active. Require rotation before reuse.
                    state: match text(&version, "state")
                        .and_then(|state| KeyState::parse(&state).ok())
                    {
                        Some(state) if authenticated => state,
                        _ => KeyState::Compromised,
                    },
                    created: text(&version, "created").unwrap_or_default(),
                    deactivated: text(&version, "deactivated"),
                    destroyed: None,
                    superseded_by: version
                        .get("superseded_by")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|number| u32::try_from(number).ok()),
                    external_id: text(&version, "external_id"),
                    imported: version
                        .get("imported")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false),
                };
                let material_commitment = text(&version, "material_commitment")
                    .and_then(|commitment| hex::decode(commitment).ok())
                    .map(Hex);
                // An unverified flag must not prevent recovery of older AES
                // ciphertexts.
                let legacy_ciphertexts = algorithm == KeyAlgorithm::Aes256Gcm
                    && (format_version == 1
                        || !authenticated
                        || version.get("legacy_ciphertexts")
                            == Some(&serde_json::Value::Bool(true)));
                Some(Entry {
                    info,
                    objects,
                    material_commitment,
                    format_version,
                    legacy_ciphertexts,
                })
            })();
            match recovered {
                Some(found) => keys.push(found),
                None => problems.push(SalvageProblem::Entry {
                    name: name.clone(),
                    version: number,
                }),
            }
        }
    }
    (keys, destroyed)
}

#[cfg(test)]
mod tests {
    use crate::format::Header;
    use crate::test_utils::{
        AES, REASON, SALVAGE_PLAN, as_format_1, copy_token_files, header, keep_slot_1, line1,
        move_store, new_store, open, position_after, salvage, subfolder, test_folder,
        the_key_object, usable, with_record, write_both,
    };
    use crate::{
        Credential, Error, ImportedVersion, KeyAlgorithm, KeyState, Keystore, MasterKeyPlan,
        NewMaterial, NewSlot, OpenOptions, SalvageProblem, SlotSelector, WitnessFile, files,
        format,
    };
    use keymason::SecretBytes;
    use std::path::{Path, PathBuf};

    /// Where the padded body starts in the sealed body: after the derivation ID
    /// and the nonce.
    const SEALED_BODY_START: usize =
        keymason::Aead::DERIVATION_ID_BYTES + keymason::Aead::NONCE_BYTES;

    /// Flips the lowest bit of the byte whose two hex digits start at
    /// `position` of line 1, and writes both copies with a new checksum. A hex
    /// digit stays printable after the flip, so salvage can't mend it back.
    fn flip_byte(path: &Path, line: &[u8], position: usize) {
        let mut damaged = line.to_vec();
        let digits = std::str::from_utf8(&line[position..position + 2]).expect("hex");
        let byte = u8::from_str_radix(digits, 16).expect("hex") ^ 1;
        damaged[position..position + 2].copy_from_slice(format!("{byte:02x}").as_bytes());
        write_both(path, &format::file_bytes(&damaged).expect("bytes"));
    }

    #[test]
    fn a_planted_value_that_does_not_decrypt_changes_no_salvage_or_new_master_key() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, bytes) = the_key_object(&store);
        as_format_1(&store);
        drop(store);
        // A 17-byte ciphertext cannot contain a whole number of blocks.
        let planted = with_record(&bytes, 0x102, &[0x5a; 17]);
        std::fs::write(object.with_file_name("planted.object"), &planted).expect("plant");
        let salvaged = salvage(&path, &text).expect("salvage");
        salvaged
            .write_new(
                &subfolder(folder.path(), "new").join("keys.kks"),
                &MasterKeyPlan {
                    existing: &[],
                    new: &[NewSlot::RecoveryKey { alias: "new" }],
                },
                &OpenOptions::default(),
                &REASON,
            )
            .map(drop)
            .expect("the salvage does not depend on the planted value");
        let mut store = open(&path, &text, &OpenOptions::default()).expect("open");
        let credential = Credential::RecoveryKey(&text);
        store
            .reencrypt(
                &MasterKeyPlan {
                    existing: &keep_slot_1(&credential),
                    new: &[],
                },
                &REASON,
            )
            .map(drop)
            .expect("the new master key does not depend on the planted value");
        assert!(usable(&store, "k"));
    }

    #[test]
    fn salvage_releases_every_key_past_one_damaged_byte() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .edit(&REASON, |edit| {
                for name in ["a", "b", "c"] {
                    edit.create_key(name, AES, NewMaterial::Generate)?;
                }
                Ok(())
            })
            .expect("keys");
        let line = line1(&path);
        let body_start = position_after(&line, "\"body\":\"");
        let body = String::from_utf8(store.body_json()).expect("body");
        let sealed = store.encrypt("b", b"data", b"").expect("encrypt");
        let identity = store.anchor().identity;
        // A salvage writes a new keystore, and a process opens one at a time.
        drop(store);
        let entry = body.find("\"name\":\"b\"").expect("key b");
        let wrapped = entry + body[entry..].find("\"wrapped\":\"").expect("wrapped") + 11;
        // Body JSON byte j sits after the derivation ID, the nonce and the
        // 4-byte length.
        let in_entry = body_start + 2 * (SEALED_BODY_START + 4 + wrapped + 4);
        let body_end = body_start
            + line[body_start..]
                .iter()
                .position(|byte| *byte == b'"')
                .expect("end");
        let cases = [
            (
                in_entry,
                SalvageProblem::Entry {
                    name: "b".into(),
                    version: 1,
                },
            ),
            (position_after(&line, "\"mac\":\"") + 2, SalvageProblem::Mac),
            (body_end - 2, SalvageProblem::Tag),
        ];
        for (position, expected) in cases {
            flip_byte(&path, &line, position);
            let salvaged = salvage(&path, &text).expect("salvage");
            assert!(
                salvaged.problems.contains(&expected),
                "{expected:?}: {:?}",
                salvaged.problems
            );
            let keys = salvaged.keys();
            let names: Vec<&str> = keys.iter().map(|info| info.name.as_str()).collect();
            let entry_damaged = matches!(expected, SalvageProblem::Entry { .. });
            assert_eq!(
                names.contains(&"b"),
                !entry_damaged,
                "{expected:?}: {names:?}"
            );
            assert!(
                names.contains(&"a") && names.contains(&"c"),
                "{expected:?}: {names:?}"
            );
            if expected == SalvageProblem::Tag {
                let recovered = folder.path().join("recovered.kks");
                let (new_store, created) = salvaged
                    .write_new(
                        &recovered,
                        &MasterKeyPlan {
                            existing: &[],
                            new: &[NewSlot::RecoveryKey { alias: "new" }],
                        },
                        &OpenOptions::default(),
                        &REASON,
                    )
                    .expect("write new");
                assert_eq!(created.recovery_keys.len(), 1);
                // A body that failed its check gives no state better than
                // compromised. b decrypts, and encrypts again once rotated.
                assert!(!usable(&new_store, "b"));
                let (_, plain) = new_store.decrypt("b", &sealed, b"").expect("decrypt");
                assert_eq!(&*plain.expose(), b"data");
                let rows = new_store.audit().expect("audit");
                let last = rows
                    .iter()
                    .rev()
                    .find(|row| row.event_name != "recovery.problem")
                    .expect("row");
                assert_eq!(last.event_name, "recovered");
                let source = &last.attributes.keystore.source;
                assert_eq!(
                    source.store_id.as_deref(),
                    Some(hex::encode(identity.store_id).as_str())
                );
                assert_eq!(
                    source.commitment.as_deref(),
                    Some(hex::encode(identity.commitment).as_str())
                );
                new_store.verify().expect("verify");
            }
        }
    }

    #[test]
    fn salvage_starts_from_the_newest_copy_and_keeps_one_active_version() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let older = std::fs::read(&path).expect("older");
        store
            .rotate_key("k", NewMaterial::Generate, &REASON)
            .expect("rotate");
        // A crash between copies: the secondary is new, the primary old.
        std::fs::write(&path, &older).expect("old primary");
        let salvaged = salvage(&path, &text).expect("salvage");
        assert_eq!(salvaged.source_generation, 3);
        let active: Vec<u32> = salvaged
            .keys()
            .iter()
            .filter(|info| info.name == "k" && info.state == KeyState::Active)
            .map(|info| info.version)
            .collect();
        assert_eq!(active, [2]);
    }

    #[test]
    fn salvage_rejects_a_header_with_more_slots_than_the_cap() {
        let folder = test_folder();
        let (path, _store, text) = new_store(folder.path());
        let mut crowded = header(&path);
        let slot = crowded.slots[0].clone();
        for index in 2..=33 {
            let mut extra = slot.clone();
            extra.index = index;
            crowded.slots.push(extra);
        }
        write_both(
            &path,
            &format::file_bytes(&format::to_json(&crowded)).expect("bytes"),
        );
        let result = salvage(&path, &text);
        assert!(matches!(result, Err(Error::Corrupted)), "{result:?}");
    }

    #[test]
    fn salvage_reports_every_unauthenticated_state_as_compromised() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        store
            .edit(&REASON, |edit| {
                edit.set_key_state("k", 1, KeyState::Compromised).map(drop)
            })
            .expect("compromise");
        drop(store);
        // "active" ends the string early. The spaces keep the JSON readable.
        for (to, versions) in [
            (&b"deactivated\""[..], 1),
            (&b"active\"     "[..], 1),
            (&b"active\"     "[..], 2),
        ] {
            let mut store = open(&path, &text, &OpenOptions::default()).expect("open");
            if versions == 2 {
                store
                    .rotate_key("k", NewMaterial::Generate, &REASON)
                    .expect("rotate");
            }
            let body = String::from_utf8(store.body_json()).expect("body");
            let original = std::fs::read(&path).expect("file");
            drop(store);
            let state = body.find("\"state\":\"compromised\"").expect("state") + 9;
            let damaged = changed_body(&path, state, b"compromised\"", to);
            write_both(&path, &damaged);
            let salvaged = salvage(&path, &text).expect("salvage");
            assert!(
                salvaged.problems.contains(&SalvageProblem::Tag),
                "{:?}",
                salvaged.problems
            );
            // No state of an unauthenticated body is better than compromised.
            assert!(
                salvaged
                    .keys()
                    .iter()
                    .all(|info| info.state == KeyState::Compromised),
                "{:?}",
                salvaged.keys()
            );
            write_both(&path, &original);
        }
    }

    /// The keystore file at `path`, with the sealed body's plaintext bytes at
    /// `at` changed from `from` to `to`, and line 2 recomputed. The change is
    /// an exclusive or (XOR) on the ciphertext of AES in counter mode
    /// (AES-CTR). Anyone who can write to the file can do this without the
    /// master key. The body's tag then fails.
    fn changed_body(path: &Path, at: usize, from: &[u8], to: &[u8]) -> Vec<u8> {
        let mut line = line1(path);
        let body_start = position_after(&line, "\"body\":\"");
        for (offset, (from, to)) in from.iter().zip(to).enumerate() {
            let position = body_start + 2 * (SEALED_BODY_START + 4 + at + offset);
            let digits = std::str::from_utf8(&line[position..position + 2]).expect("hex");
            let byte = u8::from_str_radix(digits, 16).expect("hex") ^ from ^ to;
            line[position..position + 2].copy_from_slice(format!("{byte:02x}").as_bytes());
        }
        format::file_bytes(&line).expect("bytes")
    }

    #[test]
    fn salvage_reports_a_version_an_unauthenticated_destroy_mark_withholds() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        store
            .rotate_key("k", NewMaterial::Generate, &REASON)
            .expect("rotate");
        let body = String::from_utf8(store.body_json()).expect("body");
        drop(store);
        // The first version record is k/1. Only the primary changes: the
        // secondary still holds k/1 under a body that authenticates.
        let at = body.find("\"imported\":false").expect("imported");
        let damaged = changed_body(&path, at, b"\"imported\":false", b"\"destroyed\":true");
        std::fs::write(&path, damaged).expect("primary");
        let salvaged = salvage(&path, &text).expect("salvage");
        let versions: Vec<u32> = salvaged.keys().iter().map(|info| info.version).collect();
        assert_eq!(versions, [2], "a destroy mark stays");
        assert!(
            salvaged.problems.contains(&SalvageProblem::Entry {
                name: "k".to_owned(),
                version: 1
            }),
            "the withheld version is named: {:?}",
            salvaged.problems
        );
    }

    #[test]
    fn the_debug_text_of_a_salvage_holds_no_check_value_or_commitment() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key(
                "m",
                KeyAlgorithm::HmacSha384,
                NewMaterial::Generate,
                &REASON,
            )
            .expect("generated");
        // Only a version imported from another store keeps a commitment.
        let material = SecretBytes::from_slice(&[7; 32]).expect("material");
        store
            .import_version(
                "k",
                ImportedVersion {
                    version: 1,
                    version_id: None,
                    algorithm: AES,
                    state: KeyState::Active,
                    created: "2025-01-01T00:00:00Z",
                    deactivated: None,
                    superseded_by: None,
                    external_id: "old-1",
                    source_store_id: "00112233445566778899aabbccddeeff",
                    source_audit_head: "",
                    material: Some(&material),
                },
                &REASON,
            )
            .expect("imported");
        let objects: serde_json::Value =
            serde_json::from_slice(&store.objects_json("m", 1)).expect("objects");
        let check_value =
            hex::decode(objects[0]["check_value"].as_str().expect("check value")).expect("hex");
        let body: serde_json::Value = serde_json::from_slice(&store.body_json()).expect("body");
        let commitment = body["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .find_map(|key| key["versions"][0]["material_commitment"].as_str())
            .map(|commitment| hex::decode(commitment).expect("hex"))
            .expect("commitment");
        drop(store);
        let shown = format!("{:?}", salvage(&path, &text).expect("salvage"));
        for secret in [check_value, commitment] {
            assert!(
                !shown.contains(&format!("{secret:?}")) && !shown.contains(&hex::encode(&secret)),
                "{shown}"
            );
        }
    }

    #[test]
    fn salvage_keeps_a_version_the_newest_copy_destroyed_destroyed() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        store
            .rotate_key("k", NewMaterial::Generate, &REASON)
            .expect("rotate");
        let older = std::fs::read(&path).expect("older");
        store.destroy_key("k", 1, "k/1", &REASON).expect("destroy");
        drop(store);
        // A crash between copies: the secondary holds the destroy, the primary
        // the state before it.
        std::fs::write(&path, &older).expect("old primary");
        let salvaged = salvage(&path, &text).expect("salvage");
        let versions: Vec<u32> = salvaged
            .keys()
            .iter()
            .filter(|info| info.name == "k")
            .map(|info| info.version)
            .collect();
        assert_eq!(versions, [2]);
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        let (recovered, _) = salvaged
            .write_new(&new_path, &SALVAGE_PLAN, &OpenOptions::default(), &REASON)
            .expect("write");
        assert!(usable(&recovered, "k"));
    }

    /// The files in the token folder of the keystore at `path`.
    fn token_files(path: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let tokens = crate::token::folder(path).join("tokens");
        for token in std::fs::read_dir(&tokens).expect("tokens") {
            for file in std::fs::read_dir(token.expect("token").path()).expect("files") {
                found.push(file.expect("file").path());
            }
        }
        found
    }

    #[test]
    fn salvage_leaves_out_a_version_whose_token_objects_are_gone() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("keep", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let before = token_files(&path);
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let gone: Vec<PathBuf> = token_files(&path)
            .into_iter()
            .filter(|file| !before.contains(file))
            .collect();
        assert_eq!(
            gone.iter()
                .filter(|file| file
                    .extension()
                    .is_some_and(|extension| extension == "object"))
                .count(),
            1,
            "{gone:?}"
        );
        store
            .rotate_key("k", NewMaterial::Generate, &REASON)
            .expect("rotate");
        let kept = store.encrypt("keep", b"kept", b"").expect("encrypt");
        drop(store);
        // Model object loss in a separate copy. Never unlink objects selected
        // by comparing two directory listings.
        let partial = subfolder(folder.path(), "partial").join("keys.kks");
        std::fs::copy(&path, &partial).expect("copy keystore");
        let tokens = crate::token::folder(&path).join("tokens");
        let dest = crate::token::folder(&partial).join("tokens");
        for token in std::fs::read_dir(&tokens).unwrap() {
            let token = token.unwrap();
            let omitted: Vec<_> = gone
                .iter()
                .filter(|file| file.parent() == Some(token.path().as_path()))
                .map(|file| file.file_name().unwrap().to_str().unwrap())
                .collect();
            copy_token_files(&token.path(), &dest.join(token.file_name()), &omitted);
        }
        let path = partial;
        let salvaged = salvage(&path, &text).expect("salvage");
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        let (recovered, created) = salvaged
            .write_new(&new_path, &SALVAGE_PLAN, &OpenOptions::default(), &REASON)
            .expect("the other versions are recovered");
        let versions: Vec<(String, u32)> = recovered
            .keys()
            .into_iter()
            .map(|info| (info.name, info.version))
            .collect();
        assert_eq!(versions, [("k".to_owned(), 2), ("keep".to_owned(), 1)]);
        let left_out: Vec<(String, u32)> = created
            .left_out
            .into_iter()
            .map(|info| (info.name, info.version))
            .collect();
        assert_eq!(left_out, [("k".to_owned(), 1)]);
        let (_, plain) = recovered.decrypt("keep", &kept, b"").expect("decrypt");
        assert_eq!(&*plain.expose(), b"kept");
    }

    #[test]
    fn a_salvage_whose_later_slot_fails_writes_nothing() {
        use crate::FreshnessStore;
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        drop(store);
        let salvaged = salvage(&path, &text).expect("salvage");
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        let failing = MasterKeyPlan {
            existing: &[],
            new: &[
                NewSlot::RecoveryKey { alias: "new" },
                NewSlot::RecoveryKey { alias: "" },
            ],
        };
        let result = salvaged.write_new(&new_path, &failing, &OpenOptions::default(), &REASON);
        assert!(
            matches!(result, Err(Error::Rejected { .. })),
            "{:?}",
            result.err()
        );
        assert!(!new_path.exists());
        assert!(!crate::token::folder(&new_path).exists());
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        let (recovered, _) = salvaged
            .write_new(&new_path, &SALVAGE_PLAN, &options, &REASON)
            .expect("a second try writes the keystore");
        assert!(usable(&recovered, "k"));
        let identity = recovered.anchor().identity;
        assert_eq!(
            witness
                .store_at(&crate::store::known_path(&new_path).expect("path"))
                .expect("record"),
            Some(identity),
            "the freshness store records the new keystore"
        );
    }

    /// Corrupt both checksums so the reader rejects the file before
    /// comparing it with other copies.
    fn damage_checksum(path: &Path) {
        for copy in [path.to_path_buf(), files::secondary_path(path)] {
            let mut bytes = std::fs::read(&copy).expect("copy");
            let line2 = bytes
                .iter()
                .position(|byte| *byte == b'\n')
                .expect("line 1")
                + 1;
            let at = line2 + position_after(&bytes[line2..], "\"sha384\":\"");
            bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
            std::fs::write(&copy, &bytes).expect("damaged copy");
            assert!(matches!(format::split_file(&bytes), Err(Error::Corrupted)));
        }
    }

    #[test]
    fn a_salvage_rejects_an_older_copy_than_the_freshness_store_saw() {
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        drop(store);
        let mut store = open(&path, &text, &options).expect("witnessed open");
        let old = [path.clone(), files::secondary_path(&path)].map(|copy| {
            let bytes = std::fs::read(&copy).expect("copy");
            (copy, bytes)
        });
        store
            .set_key_state("k", 1, KeyState::Compromised, &REASON)
            .expect("compromise");
        drop(store);
        // The older copy comes back with a damaged checksum line, which makes an
        // open fail before it compares the file with the record.
        for (copy, bytes) in &old {
            std::fs::write(copy, bytes).expect("older copy");
        }
        damage_checksum(&path);
        let opened = open(&path, &text, &options);
        assert!(
            matches!(opened, Err(Error::Corrupted)),
            "{:?}",
            opened.err()
        );
        let credential = Credential::RecoveryKey(&text);
        let refused = Keystore::salvage(&path, &credential, &options);
        assert!(
            matches!(refused, Err(Error::RolledBack { .. })),
            "{:?}",
            refused.err()
        );
        // Check for rollback even if only the second call has a record.
        let salvaged = salvage(&path, &text).expect("nothing to compare with");
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        let refused = salvaged.write_new(&new_path, &SALVAGE_PLAN, &options, &REASON);
        assert!(
            matches!(refused, Err(Error::RolledBack { .. })),
            "{:?}",
            refused.err()
        );
        assert!(!new_path.exists());
        assert!(!crate::token::folder(&new_path).exists());
        // The caller accepts the older copy by name.
        let restore = OpenOptions {
            restore: true,
            ..options
        };
        let salvaged = Keystore::salvage(&path, &credential, &restore).expect("restore accepts it");
        assert_eq!(salvaged.problems, [SalvageProblem::Checksum]);
        salvaged
            .write_new(&new_path, &SALVAGE_PLAN, &restore, &REASON)
            .expect("write new");
    }

    #[test]
    fn a_salvage_rejects_another_keystore_at_a_known_path() {
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        let (path, store, text) = new_store(folder.path());
        let identity = store.anchor().identity;
        drop(store);
        open(&path, &text, &options)
            .map(drop)
            .expect("the first open records the keystore");
        // Another keystore, under its own master key, takes the place, with a
        // damaged checksum line.
        let (other_path, other, other_text) = new_store(&subfolder(folder.path(), "other"));
        drop(other);
        move_store(&path, &subfolder(folder.path(), "moved").join("keys.kks"));
        move_store(&other_path, &path);
        damage_checksum(&path);
        let credential = Credential::RecoveryKey(&other_text);
        let refused = Keystore::salvage(&path, &credential, &options);
        assert!(
            matches!(refused, Err(Error::StoreChanged { .. })),
            "{:?}",
            refused.err()
        );
        let pinned = OpenOptions {
            expected: Some(&identity),
            ..OpenOptions::default()
        };
        let refused = Keystore::salvage(&path, &credential, &pinned);
        assert!(
            matches!(refused, Err(Error::NotExpectedStore)),
            "{:?}",
            refused.err()
        );
        let salvaged = salvage(&path, &other_text).expect("nothing to compare with");
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        for guard in [&options, &pinned] {
            let refused = salvaged.write_new(&new_path, &SALVAGE_PLAN, guard, &REASON);
            assert!(
                matches!(
                    refused,
                    Err(Error::StoreChanged { .. } | Error::NotExpectedStore)
                ),
                "{:?}",
                refused.err()
            );
            assert!(!new_path.exists());
            assert!(!crate::token::folder(&new_path).exists());
        }
    }

    #[test]
    fn a_salvage_of_a_header_that_does_not_verify_needs_restore_under_a_freshness_store() {
        let folder = test_folder();
        let witness = WitnessFile::new(&folder.path().join("witness.json"));
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        let (path, store, text) = new_store(folder.path());
        drop(store);
        open(&path, &text, &options)
            .map(drop)
            .expect("the first open records the keystore");
        let line = line1(&path);
        flip_byte(&path, &line, position_after(&line, "\"mac\":\"") + 2);
        let credential = Credential::RecoveryKey(&text);
        let refused = Keystore::salvage(&path, &credential, &options);
        // The reason names both generations, so an older copy shows as one.
        assert!(
            matches!(&refused, Err(Error::Rejected { rule })
                if rule.contains("unverified generation is 1 and the store saw generation 1")),
            "{:?}",
            refused.err()
        );
        let restore = OpenOptions {
            restore: true,
            ..options
        };
        let salvaged = Keystore::salvage(&path, &credential, &restore).expect("restore accepts it");
        assert!(salvaged.problems.contains(&SalvageProblem::Mac));
    }

    #[cfg(unix)]
    #[test]
    fn a_salvage_rejects_a_token_folder_another_account_can_change() {
        use crate::test_utils::token_directory;
        use std::os::unix::fs::PermissionsExt;
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let token = token_directory(&store.test_tokens_folder());
        drop(store);
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o770)).expect("open up");
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        let plan = MasterKeyPlan {
            existing: &[],
            new: &[NewSlot::RecoveryKey { alias: "new" }],
        };
        let salvaged = salvage(&path, &text).expect("salvage");
        let refused = salvaged.write_new(&new_path, &plan, &OpenOptions::default(), &REASON);
        assert!(
            matches!(refused, Err(Error::Rejected { .. })),
            "{:?}",
            refused.err()
        );
        assert!(!new_path.exists());
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o700)).expect("close");
        // The rejected create leaves its lock file, so the retry takes a new path.
        let retry = subfolder(folder.path(), "retry").join("keys.kks");
        salvaged
            .write_new(&retry, &plan, &OpenOptions::default(), &REASON)
            .map(drop)
            .expect("the private folder is salvaged");
    }

    #[test]
    fn a_salvage_rejects_a_copy_of_a_newer_format_or_a_generation_past_the_format() {
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        drop(store);
        let original = header(&path);
        let newer = Header {
            version: 3,
            ..original.clone()
        };
        // One past the largest integer the format holds.
        let past = Header {
            generation: 1 << 53,
            ..original
        };
        for changed in [newer, past] {
            write_both(
                &path,
                &format::file_bytes(&format::to_json(&changed)).expect("bytes"),
            );
            let result = salvage(&path, &text);
            let expected = if changed.version == 3 {
                matches!(result, Err(Error::UnsupportedVersion { .. }))
            } else {
                matches!(result, Err(Error::Corrupted))
            };
            assert!(expected, "{:?}", result.as_ref().err());
        }
    }

    #[test]
    fn a_salvage_never_writes_a_keystore_that_would_not_open() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        let material = SecretBytes::from_slice(&[1; 32]).expect("material");
        store
            .import_version(
                "k",
                ImportedVersion {
                    version: 1,
                    version_id: None,
                    algorithm: AES,
                    state: KeyState::Active,
                    created: "2025-01-01T00:00:00Z",
                    deactivated: None,
                    superseded_by: None,
                    external_id: "old-1",
                    source_store_id: "00112233445566778899aabbccddeeff",
                    source_audit_head: "",
                    material: Some(&material),
                },
                &REASON,
            )
            .expect("import");
        let body = String::from_utf8(store.body_json()).expect("body");
        drop(store);
        // A control character that the lenient reader takes and the format
        // rejects, in the primary's body only, which then fails its tag.
        let marker = "\"external_id\":\"old";
        let at = body.find(marker).expect("external id") + marker.len();
        std::fs::write(&path, changed_body(&path, at, b"-", b"\x7f")).expect("primary");
        let salvaged = salvage(&path, &text).expect("salvage");
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        let refused = salvaged.write_new(
            &new_path,
            &MasterKeyPlan {
                existing: &[],
                new: &[NewSlot::RecoveryKey { alias: "new" }],
            },
            &OpenOptions::default(),
            &REASON,
        );
        assert!(
            matches!(refused, Err(Error::Rejected { .. })),
            "{:?}",
            refused.err()
        );
        assert!(!new_path.exists());
    }

    #[test]
    fn salvage_takes_the_slot_option_as_open_does() {
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        drop(store);
        let credential = Credential::RecoveryKey(&text);
        for slot in [SlotSelector::Index(99), SlotSelector::Alias("safe")] {
            let options = OpenOptions {
                slot: Some(slot),
                ..OpenOptions::default()
            };
            let opened = Keystore::open(&path, &credential, &options).map(drop);
            let salvaged = Keystore::salvage(&path, &credential, &options).map(drop);
            assert!(opened.is_err(), "{slot:?}");
            assert_eq!(
                format!("{:?}", salvaged.err()),
                format!("{:?}", opened.err()),
                "{slot:?}"
            );
        }
        let options = OpenOptions {
            slot: Some(SlotSelector::Index(1)),
            ..OpenOptions::default()
        };
        Keystore::salvage(&path, &credential, &options).expect("the slot the key opens");
    }

    #[test]
    fn salvage_reports_a_body_problem_that_open_rejects() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        // Sealed with the master key, so the tag and the chain verify. DEL is
        // outside the printable strings the format allows.
        store
            .forge(|_, body| body.keys[0].versions[0].created = "\u{7f}".to_owned())
            .expect("forge");
        drop(store);
        let opened = open(&path, &text, &OpenOptions::default());
        assert!(
            matches!(opened, Err(Error::Corrupted)),
            "{:?}",
            opened.err()
        );
        let salvaged = salvage(&path, &text).expect("salvage");
        assert!(
            salvaged.problems.contains(&SalvageProblem::Body),
            "{:?}",
            salvaged.problems
        );
    }

    #[test]
    fn a_recovery_drill_records_the_keystore_as_an_open_does_and_never_writes_its_file() {
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        drop(store);
        let file = std::fs::read(&path).expect("file");
        let witness_path = folder.path().join("witness.json");
        let witness = WitnessFile::new(&witness_path);
        let options = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        Keystore::check_slot(&path, &Credential::RecoveryKey(&text), &options).expect("drill");
        assert_eq!(std::fs::read(&path).expect("file"), file);
        assert!(
            witness_path.exists(),
            "the drill recorded the keystore in the freshness store"
        );
    }

    #[test]
    fn a_salvaged_keystore_records_each_problem_in_its_audit_trail() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("gone", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, _) = the_key_object(&store);
        drop(store);
        std::fs::remove_file(&object).expect("remove the key's object");
        damage_checksum(&path);
        let salvaged = salvage(&path, &text).expect("salvage");
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        let (recovered, created) = salvaged
            .write_new(&new_path, &SALVAGE_PLAN, &OpenOptions::default(), &REASON)
            .expect("write");
        assert_eq!(created.left_out.len(), 1);
        let rows: Vec<String> = recovered
            .audit()
            .expect("audit")
            .iter()
            .filter(|row| row.event_name == "recovery.problem")
            .map(|row| String::from_utf8(format::to_json(row)).expect("JSON"))
            .collect();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows[0].contains("\"checksum\""), "{}", rows[0]);
        assert!(
            rows[1].contains("\"material_missing\"") && rows[1].contains("\"gone\""),
            "{}",
            rows[1]
        );
    }
}
