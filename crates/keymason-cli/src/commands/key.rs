// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use clap::ValueEnum;
use keymason::SecretBytes;
use keymason_keystore::{ImportedVersion, KeyAlgorithm, KeyState, Keystore, NewMaterial};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::commands::store::{self, Open};
use crate::error::Failure;
use crate::input::{self, Hex};
use crate::output::Record;

#[derive(Clone, Copy, ValueEnum, Deserialize)]
enum Algorithm {
    /// Encrypt and decrypt messages.
    #[value(name = "aes-256-gcm")]
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    /// Generate and verify authentication tags.
    #[value(name = "hmac-sha-384")]
    #[serde(rename = "hmac-sha-384")]
    HmacSha384,
    /// Sign with both the Module-Lattice-Based Digital Signature Algorithm
    /// (ML-DSA-65) and the Elliptic Curve Digital Signature Algorithm
    /// (ECDSA) over P-384.
    #[value(name = "ml-dsa-65-ecdsa-p-384")]
    #[serde(rename = "ml-dsa-65-ecdsa-p-384")]
    MlDsa65EcdsaP384,
}

impl Algorithm {
    fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::Aes256Gcm => KeyAlgorithm::Aes256Gcm,
            Self::HmacSha384 => KeyAlgorithm::HmacSha384,
            Self::MlDsa65EcdsaP384 => KeyAlgorithm::MlDsa65EcdsaP384,
        }
    }
}

#[derive(Clone, Copy, ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum State {
    /// Use this version for new operations.
    Active,
    /// Keep existing data readable after rotation.
    Deactivated,
    /// Mark a known or suspected key exposure.
    Compromised,
    /// Only `--destroy` can set this state.
    Destroyed,
}

impl State {
    fn key_state(self) -> KeyState {
        match self {
            Self::Active => KeyState::Active,
            Self::Deactivated => KeyState::Deactivated,
            Self::Compromised => KeyState::Compromised,
            Self::Destroyed => KeyState::Destroyed,
        }
    }
}

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct Mode {
    /// List all keys and their versions.
    #[arg(long)]
    list: bool,
    /// Create a key with `--name` and `--algorithm`.
    #[arg(long)]
    create: bool,
    /// Make a new version active under the same name.
    #[arg(long)]
    rotate: bool,
    /// Import a version from the JSON file supplied with `--input`.
    #[arg(long)]
    import_version: bool,
    /// Apply `--state` to the selected key version.
    #[arg(long)]
    set_state: bool,
    /// Disable this version permanently in this keystore and remove its token objects.
    /// Earlier backups may still contain the key. Confirm with `--confirm NAME/VERSION`.
    #[arg(long)]
    destroy: bool,
    /// Print the public key for the selected signing key version.
    #[arg(long)]
    public_key: bool,
    /// Encrypt with the active version.
    #[arg(long)]
    encrypt: bool,
    /// Decrypt with the version recorded in the ciphertext.
    #[arg(long)]
    decrypt: bool,
    /// Compute an HMAC-SHA-384 tag.
    #[arg(long)]
    mac: bool,
    /// Check `--tag` against the input.
    #[arg(long)]
    verify_mac: bool,
    /// Sign with the active version.
    #[arg(long)]
    sign: bool,
}

#[derive(Clone, Copy)]
enum Action {
    List,
    Create,
    Rotate,
    ImportVersion,
    SetState,
    Destroy,
    PublicKey,
    Encrypt,
    Decrypt,
    Mac,
    VerifyMac,
    Sign,
}

impl Mode {
    fn action(&self) -> Result<Action, Failure> {
        [
            (self.list, Action::List),
            (self.create, Action::Create),
            (self.rotate, Action::Rotate),
            (self.import_version, Action::ImportVersion),
            (self.set_state, Action::SetState),
            (self.destroy, Action::Destroy),
            (self.public_key, Action::PublicKey),
            (self.encrypt, Action::Encrypt),
            (self.decrypt, Action::Decrypt),
            (self.mac, Action::Mac),
            (self.verify_mac, Action::VerifyMac),
            (self.sign, Action::Sign),
        ]
        .into_iter()
        .find_map(|(set, action)| set.then_some(action))
        .ok_or_else(|| Failure::usage("Give one action."))
    }
}

#[derive(clap::Args)]
pub(crate) struct Options {
    #[command(flatten)]
    mode: Mode,
    #[command(flatten)]
    open: Open,
    /// Select a key by name across versions.
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
    /// Select one version by number.
    #[arg(long, value_name = "NUMBER")]
    key_version: Option<u32>,
    /// Choose how the new key can be used.
    #[arg(long, value_enum)]
    algorithm: Option<Algorithm>,
    /// Import one line of hex from a file only your account can read.
    /// Use 32 bytes for `aes-256-gcm` or 48 for `hmac-sha-384`.
    /// Omit this option to generate the key on the token.
    #[arg(long, value_name = "KEY_FILE")]
    key_file: Option<PathBuf>,
    /// New state for the selected version.
    #[arg(long, value_enum)]
    state: Option<State>,
    /// Confirm destruction by repeating the name and version as `NAME/VERSION`.
    #[arg(long, value_name = "NAME/VERSION")]
    confirm: Option<String>,
    /// Input file or `-` to read from standard input. `--import-version` expects JSON.
    #[arg(short, long, value_name = "FILE")]
    input: Option<String>,
    /// Authenticate extra bytes supplied as hex. Decryption requires the same value.
    #[arg(long, value_name = "HEX")]
    aad: Option<String>,
    /// Hex tag to check with `--verify-mac`.
    #[arg(long, value_name = "HEX")]
    tag: Option<String>,
}

impl Options {
    fn name(&self) -> Result<&str, Failure> {
        self.name
            .as_deref()
            .ok_or_else(|| Failure::usage("Give the key's --name."))
    }

    fn version(&self) -> Result<u32, Failure> {
        self.key_version
            .ok_or_else(|| Failure::usage("Give the --key-version."))
    }

    fn data(&self) -> Result<Zeroizing<Vec<u8>>, Failure> {
        self.read_data(0)
    }

    fn read_data(&self, overhead: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let path = self
            .input
            .as_deref()
            .ok_or_else(|| Failure::usage("Give the --input."))?;
        input::read_with_overhead(path, overhead)
    }

    fn aad(&self) -> Result<Zeroizing<Vec<u8>>, Failure> {
        match &self.aad {
            Some(text) => input::decode_hex(text.as_bytes(), "--aad"),
            None => Ok(Zeroizing::new(Vec::new())),
        }
    }

    fn material(&self) -> Result<Option<SecretBytes>, Failure> {
        self.key_file
            .as_deref()
            .map(input::read_key_file)
            .transpose()
    }
}

/// One version of a key from another keystore, as `--import-version` reads
/// it. `material_hex` is absent for a destroyed version.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Imported {
    version: u32,
    version_id_hex: Option<Hex>,
    algorithm: Algorithm,
    state: State,
    created: String,
    deactivated: Option<String>,
    superseded_by: Option<u32>,
    external_id: String,
    source_store_id: String,
    source_audit_head: String,
    material_hex: Option<Hex>,
}

fn import(options: &Options, keystore: &mut Keystore<'_>) -> Result<Record, Failure> {
    let imported: Imported = serde_json::from_slice(&options.data()?)
        .map_err(|error| input::json_failure("The version", &error))?;
    let version_id = match &imported.version_id_hex {
        Some(id) => Some(
            id.0.as_slice()
                .try_into()
                .map_err(|_| Failure::usage("version_id_hex needs 16 bytes of hex."))?,
        ),
        None => None,
    };
    let material = match &imported.material_hex {
        Some(material) => Some(SecretBytes::from_slice(&material.0)?),
        None => None,
    };
    let info = keystore.import_version(
        options.name()?,
        ImportedVersion {
            version: imported.version,
            version_id,
            algorithm: imported.algorithm.key_algorithm(),
            state: imported.state.key_state(),
            created: &imported.created,
            deactivated: imported.deactivated.as_deref(),
            superseded_by: imported.superseded_by,
            external_id: &imported.external_id,
            source_store_id: &imported.source_store_id,
            source_audit_head: &imported.source_audit_head,
            material: material.as_ref(),
        },
        &options.open.change(),
    )?;
    Ok(Record::ok("key-import-version").record("key", store::key_record(&info)))
}

/// Use the PEM format accepted by `pkeyutl --public-key`.
fn public_pem(der: &[u8]) -> String {
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----");
    for (position, character) in STANDARD.encode(der).chars().enumerate() {
        if position.is_multiple_of(64) {
            pem.push('\n');
        }
        pem.push(character);
    }
    pem.push_str("\n-----END PUBLIC KEY-----\n");
    pem
}

/// Keep tag validity separate so the caller can print the result before
/// returning a failure status.
fn opened(
    action: Action,
    options: &Options,
    keystore: &mut Keystore<'_>,
) -> Result<(Record, bool), Failure> {
    let change = options.open.change();
    let record = match action {
        Action::List => Record::ok("key-list").records(
            "keys",
            keystore.keys().iter().map(store::key_record).collect(),
        ),
        Action::Create => {
            let algorithm = options
                .algorithm
                .ok_or_else(|| Failure::usage("--create needs --algorithm."))?;
            let material = options.material()?;
            let info = keystore.create_key(
                options.name()?,
                algorithm.key_algorithm(),
                material
                    .as_ref()
                    .map_or(NewMaterial::Generate, NewMaterial::Import),
                &change,
            )?;
            Record::ok("key-create").record("key", store::key_record(&info))
        }
        Action::Rotate => {
            if change.reason.is_none() {
                return Err(Failure::usage("--rotate needs --reason TEXT."));
            }
            let material = options.material()?;
            let info = keystore.rotate_key(
                options.name()?,
                material
                    .as_ref()
                    .map_or(NewMaterial::Generate, NewMaterial::Import),
                &change,
            )?;
            Record::ok("key-rotate").record("key", store::key_record(&info))
        }
        Action::ImportVersion => import(options, keystore)?,
        Action::SetState => {
            let state = options
                .state
                .ok_or_else(|| Failure::usage("--set-state needs --state."))?;
            let info = keystore.set_key_state(
                options.name()?,
                options.version()?,
                state.key_state(),
                &change,
            )?;
            Record::ok("key-set-state").record("key", store::key_record(&info))
        }
        Action::Destroy => {
            let confirm = options
                .confirm
                .as_deref()
                .ok_or_else(|| Failure::usage("--destroy needs --confirm NAME/VERSION."))?;
            let info =
                keystore.destroy_key(options.name()?, options.version()?, confirm, &change)?;
            Record::ok("key-destroy").record("key", store::key_record(&info))
        }
        Action::PublicKey => {
            let name = options.name()?;
            let version = options.version()?;
            let key = keystore.public_key(name, version)?;
            Record::ok("key-public-key")
                .text("name", name)
                .number("version", u64::from(version))
                .text("keyId", &key.key_id()?)
                .text("public_key_pem", &public_pem(&key.public_key_der()?))
        }
        Action::Encrypt => {
            let data = options.data()?;
            let output = keystore.encrypt(options.name()?, &data, &options.aad()?)?;
            Record::ok("key-encrypt")
                .hex("output", &output)
                .number("bytes", data.len() as u64)
        }
        Action::Decrypt => {
            let data = options.read_data(Keystore::CIPHERTEXT_OVERHEAD)?;
            let (info, output) = keystore.decrypt(options.name()?, &data, &options.aad()?)?;
            Record::ok("key-decrypt")
                .hex("output", &output.expose())
                .number("bytes", data.len() as u64)
                .record("key", store::key_record(&info))
        }
        Action::Mac => {
            let tag = keystore.mac(options.name()?, &options.data()?)?;
            Record::ok("key-mac").hex("tag", &tag)
        }
        Action::VerifyMac => {
            let tag = options
                .tag
                .as_deref()
                .ok_or_else(|| Failure::usage("--verify-mac needs --tag."))?;
            let tag = input::decode_hex(tag.as_bytes(), "--tag")?;
            let (info, valid) = keystore.verify_mac(options.name()?, &options.data()?, &tag)?;
            let record = Record::new()
                .text("status", if valid { "ok" } else { "error" })
                .text("operation", "key-verify-mac")
                .flag("valid", valid)
                .record("key", store::key_record(&info));
            return Ok((record, valid));
        }
        Action::Sign => {
            let (info, signature) = keystore.sign(options.name()?, &options.data()?)?;
            Record::ok("key-sign")
                .base64("signature", &signature)
                .record("key", store::key_record(&info))
        }
    };
    Ok((record, true))
}

/// A mismatched tag still produces a JSON record with `"valid":false`.
///
/// # Errors
/// Return a failure if the keystore cannot open, rejects the operation
/// or reports a tag mismatch.
pub(crate) fn run(options: &Options) -> Result<(), Failure> {
    let action = options.mode.action()?;
    let (record, valid) = options
        .open
        .with_store(|keystore, _| opened(action, options, keystore))?;
    record.emit()?;
    if valid {
        Ok(())
    } else {
        Err(Failure::reported())
    }
}
