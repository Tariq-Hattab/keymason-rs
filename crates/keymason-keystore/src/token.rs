// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Changing a PIN with `C_SetPIN` leaves the token key intact. Anyone with
//! the old PIN and a copy of `token.object` could still read later writes.
//!
//! When the master key changes, copy the token folder and call
//! `C_SoftHSM2_RekeyToken` to give the copy a new token key. Remove the
//! old objects only after the keystore records the new folder. The first
//! folder is `tokens` under `<path>.token`. Both random PINs are wrapped
//! under the master key.
//!
//! SoftHSM2 leaves attributes such as `CKA_EXTRACTABLE` in plaintext and
//! does not authenticate its files. Before each use, compare the object's
//! security attributes with their SHA-384 fingerprint in the sealed body.
//!
//! Before startup, [`check_files`] compares the token folder with the file
//! lists in the sealed body and [`record_path`]. [`checked_folder`] rejects
//! links, hard-linked files, special files and paths other accounts can
//! modify. New folders are private to the current account.
//!
//! SoftHSM2 needs writable settings and a log. Keep those three files in
//! the private provider cache so they change neither the token folder nor
//! the verified installation. The settings select the token folder and
//! require Keymason's FIPS provider.

use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as CryptokiError, Rv, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
use cryptoki::object::{
    Attribute, AttributeType, KeyType, MlDsaParameterSetType, ObjectClass, ObjectHandle,
};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use keymason::SecretBytes;

use crate::Error;
use crate::crypto;
use crate::format::{Hex, ObjectRecord, TokenEntry};

pub(crate) const FOLDER_SUFFIX: &str = ".token";
/// The SoftHSM2 token folder a new keystore starts with.
pub(crate) const FIRST_TOKENS: &str = "tokens";
/// The prefix of the SoftHSM2 token folder a new master key makes.
const NEXT_TOKENS_PREFIX: &str = "tokens-";
/// The random bytes that follow [`NEXT_TOKENS_PREFIX`], in hexadecimal.
const NEXT_TOKENS_RANDOM_BYTES: usize = 8;
/// Windows path limit in UTF-16 code units without the long-path prefix.
#[cfg(windows)]
const WINDOWS_PATH_UNITS: usize = 259;
/// Reserve space for two separators, a 36-character token directory name,
/// a 36-character object ID and the `.object` extension.
#[cfg(windows)]
const SOFTHSM2_DEEPEST_NAME: usize = 1 + 36 + 1 + 36 + ".object".len();
/// Keep the end of the log because SoftHSM2 reports startup failures there.
const LOG_QUOTE_BYTES: u64 = 4096;
/// SoftHSM2 treats overflow from its 1024-byte buffer as a new setting.
/// Reserve space for the longest setting name and the line ending.
const SETTING_VALUE_BYTES: usize = 960;
/// Bound file sizes before SoftHSM2 allocates memory for their contents.
const MAX_TOKEN_FILE_BYTES: u64 = 1 << 20;
/// PIN length in bytes before hex encoding.
const PIN_BYTES: usize = 32;
/// DER encoding of secp384r1 for `CKA_EC_PARAMS`.
const SECP384R1_PARAMS: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// Nonce length in bytes for AES in Galois/Counter Mode (AES-GCM).
pub(crate) const NONCE_BYTES: usize = 12;
/// Nonce length in bytes for extended-nonce AES-GCM (XAES-256-GCM).
pub(crate) const XAES_NONCE_BYTES: usize = 24;
pub(crate) const TAG_BYTES: usize = 16;
const TAG_BITS: cryptoki_sys::CK_ULONG = (TAG_BYTES * 8) as cryptoki_sys::CK_ULONG;
/// Encrypting the zero block from Public-Key Cryptography Standards
/// (PKCS) #11 would expose the GCM hash subkey. Use a nonzero block.
/// See National Institute of Standards and
/// Technology (NIST) Special Publication (SP) 800-38D section 6.4.
const AES_CHECK_BLOCK: [u8; 16] = *b"keymason-check-1";
/// Format 1 stores the HMAC of this fixed message as the check value.
const HMAC_CHECK_MESSAGE_1: &[u8] = b"keymason-keystore check value 1";
/// Format 2 uses NIST SP 800-108r1 counter mode with an empty context
/// and a 256-bit output. Keeping only the first 32 bytes prevents the
/// check value from passing [`Token::verify_mac`] as a full tag.
const HMAC_CHECK_INPUT: &[u8] =
    b"\x00\x00\x00\x01keymason-keystore check value 2\x00\x00\x00\x01\x00";
const HMAC_CHECK_BYTES: usize = 32;
const COUNTER_BYTES: usize = 8;

/// One part of a key version, and the last byte of its `CKA_ID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    /// An AES-256 secret key.
    Aes256 = 1,
    /// An HMAC-SHA-384 generic secret key.
    HmacSha384 = 2,
    /// The Module-Lattice-Based Digital Signature Algorithm (ML-DSA) private
    /// key, with parameter set ML-DSA-65, of a composite signing key.
    MlDsa65Private = 3,
    /// The ML-DSA-65 public key of a composite signing key.
    MlDsa65Public = 4,
    /// The P-384 private key of a composite signing key.
    P384Private = 5,
    /// The P-384 public key of a composite signing key.
    P384Public = 6,
}

impl Part {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Aes256 => "aes-256",
            Self::HmacSha384 => "hmac-sha-384",
            Self::MlDsa65Private => "ml-dsa-65-private",
            Self::MlDsa65Public => "ml-dsa-65-public",
            Self::P384Private => "ecdsa-p-384-private",
            Self::P384Public => "ecdsa-p-384-public",
        }
    }

    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        Ok(match text {
            "aes-256" => Self::Aes256,
            "hmac-sha-384" => Self::HmacSha384,
            "ml-dsa-65-private" => Self::MlDsa65Private,
            "ml-dsa-65-public" => Self::MlDsa65Public,
            "ecdsa-p-384-private" => Self::P384Private,
            "ecdsa-p-384-public" => Self::P384Public,
            _ => return Err(Error::Corrupted),
        })
    }

    fn class(self) -> ObjectClass {
        match self {
            Self::Aes256 | Self::HmacSha384 => ObjectClass::SECRET_KEY,
            Self::MlDsa65Private | Self::P384Private => ObjectClass::PRIVATE_KEY,
            Self::MlDsa65Public | Self::P384Public => ObjectClass::PUBLIC_KEY,
        }
    }

    /// The attributes the fingerprint covers.
    fn fingerprinted(self) -> &'static [AttributeType] {
        use AttributeType as A;
        match self {
            Self::Aes256 | Self::HmacSha384 => &[
                A::Class,
                A::KeyType,
                A::Id,
                A::Label,
                A::Token,
                A::Private,
                A::Modifiable,
                A::Copyable,
                A::Sensitive,
                A::AlwaysSensitive,
                A::Extractable,
                A::NeverExtractable,
                A::Encrypt,
                A::Decrypt,
                A::Sign,
                A::Verify,
                A::Wrap,
                A::Unwrap,
                A::Derive,
                A::ValueLen,
                A::CheckValue,
            ],
            Self::MlDsa65Private => &[
                A::Class,
                A::KeyType,
                A::Id,
                A::Label,
                A::Token,
                A::Private,
                A::Modifiable,
                A::Copyable,
                A::Sensitive,
                A::AlwaysSensitive,
                A::Extractable,
                A::NeverExtractable,
                A::Sign,
                A::Decrypt,
                A::Unwrap,
                A::Derive,
                A::ParameterSet,
            ],
            Self::P384Private => &[
                A::Class,
                A::KeyType,
                A::Id,
                A::Label,
                A::Token,
                A::Private,
                A::Modifiable,
                A::Copyable,
                A::Sensitive,
                A::AlwaysSensitive,
                A::Extractable,
                A::NeverExtractable,
                A::Sign,
                A::Decrypt,
                A::Unwrap,
                A::Derive,
                A::EcParams,
            ],
            Self::MlDsa65Public => &[
                A::Class,
                A::KeyType,
                A::Id,
                A::Label,
                A::Token,
                A::Private,
                A::Modifiable,
                A::Copyable,
                A::Verify,
                A::Encrypt,
                A::Wrap,
                A::Derive,
                A::ParameterSet,
                A::Value,
            ],
            Self::P384Public => &[
                A::Class,
                A::KeyType,
                A::Id,
                A::Label,
                A::Token,
                A::Private,
                A::Modifiable,
                A::Copyable,
                A::Verify,
                A::Encrypt,
                A::Wrap,
                A::Derive,
                A::EcParams,
                A::EcPoint,
            ],
        }
    }
}

/// The token folder of the keystore at `path`.
pub(crate) fn folder(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(FOLDER_SUFFIX);
    PathBuf::from(name)
}

/// Changing the working directory must not redirect SoftHSM2 after the path
/// check. Use an absolute path and accept only [`FIRST_TOKENS`] or a name from
/// [`next_tokens_name`].
pub(crate) fn tokens_folder(path: &Path, name: &str) -> Result<PathBuf, Error> {
    let next = name.strip_prefix(NEXT_TOKENS_PREFIX).is_some_and(|tail| {
        tail.len() == 16
            && tail
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    if name != FIRST_TOKENS && !next {
        return Err(Error::Corrupted);
    }
    Ok(std::path::absolute(folder(path).join(name))?)
}

/// A new random name for the SoftHSM2 token folder of a new master key.
pub(crate) fn next_tokens_name() -> Result<String, Error> {
    Ok(format!(
        "{NEXT_TOKENS_PREFIX}{}",
        hex::encode(keymason::random_bytes(NEXT_TOKENS_RANDOM_BYTES)?)
    ))
}

pub(crate) fn new_folder(path: &Path) -> Result<(), Error> {
    Ok(keymason::create_private_directory(path)?)
}

/// SoftHSM2 reads every token it finds and rewrites files by name.
/// Create missing directories and check the entire tree for links and
/// files another account can change before letting SoftHSM2 open it.
///
/// # Errors
/// Returns [`Error::Rejected`] identifying the unsafe entry.
pub(crate) fn checked_folder(tokens: &Path) -> Result<(), Error> {
    let folder = tokens.parent().ok_or(Error::Corrupted)?;
    #[cfg(windows)]
    fits_windows_path_limit(folder)?;
    for path in [folder, tokens] {
        match new_folder(path) {
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            made => made?,
        }
    }
    check_token_folder(folder)
}

/// SoftHSM2 opens files without Windows long paths. Reserve room under
/// [`WINDOWS_PATH_UNITS`] for the longest path a future master key change
/// could create.
#[cfg(windows)]
fn fits_windows_path_limit(folder: &Path) -> Result<(), Error> {
    use std::os::windows::ffi::OsStrExt;
    let absolute = std::path::absolute(folder)?;
    let tokens = NEXT_TOKENS_PREFIX.len() + 2 * NEXT_TOKENS_RANDOM_BYTES;
    let longest = absolute.as_os_str().encode_wide().count() + 1 + tokens + SOFTHSM2_DEEPEST_NAME;
    if longest > WINDOWS_PATH_UNITS {
        return Err(Error::rejected(format!(
            "The token folder {} is too deep: SoftHSM2's files in it would be longer than the {WINDOWS_PATH_UNITS} characters the Windows file functions open. Choose a shorter path.",
            absolute.display()
        )));
    }
    Ok(())
}

/// Another account could redirect SoftHSM2 by replacing a parent directory.
/// Check each ancestor with [`keymason::check_folder`] and reject links along
/// the path.
///
/// Use [`keymason::walk_unshared_tree`] to check the contents and enforce
/// [`MAX_TOKEN_FILE_BYTES`]. On Windows, old handles can survive permission
/// changes. The module must reject reparse points on every open.
///
/// # Errors
/// Returns [`Error::Rejected`], with the entry, when a check fails.
pub(crate) fn check_token_folder(folder: &Path) -> Result<(), Error> {
    let refused = |error: &dyn std::fmt::Display| {
        Error::rejected(format!(
            "The token folder {} is not safe to use ({error}). It may hold only folders and files with a single name, no file over {MAX_TOKEN_FILE_BYTES} bytes, and no other account may be able to change them, the keystore's folder or a folder above it, unless that is a shared folder where only an entry's owner may rename it, such as /tmp. Move anything else out of it, take away other accounts' write access, and give the keystore's path without links.",
            folder.display()
        ))
    };
    let absolute = std::path::absolute(folder)?;
    for above in absolute.ancestors().skip(1) {
        keymason::check_folder(above).map_err(|error| refused(&error))?;
    }
    // Each file's size is read through the handle the checks ran on.
    keymason::walk_unshared_tree(folder, |relative, entry| {
        let keymason::UnsharedEntry::File(file) = entry else {
            return Ok(());
        };
        let path = folder.join(relative);
        let length = file
            .metadata()
            .map_err(|error| format!("{}: {error}", path.display()))?
            .len();
        if length > MAX_TOKEN_FILE_BYTES {
            return Err(format!("{} is {length} bytes", path.display()).into());
        }
        Ok(())
    })
    .map_err(|error: keymason::Error| refused(&error))
}

/// Copy only regular files and directories into the empty destination after
/// [`keymason::walk_unshared_tree`] checks the source.
fn copy_into(from: &Path, to: &Path) -> Result<(), Error> {
    keymason::walk_unshared_tree(from, |relative, entry| {
        let target = to.join(relative);
        match entry {
            keymason::UnsharedEntry::Folder => new_folder(&target),
            keymason::UnsharedEntry::File(mut source) => {
                let mut copy = keymason::create_restricted_file(&target, false)?;
                std::io::copy(&mut source, &mut copy)?;
                Ok(())
            }
        }
    })
}

/// Copies the whole token folder of the keystore at `from` to the keystore
/// at `to`, for tests.
#[cfg(test)]
pub(crate) fn copy_tokens(from: &Path, to: &Path) -> Result<(), Error> {
    new_folder(&folder(to))?;
    copy_into(&folder(from), &folder(to))
}

/// Logs a token folder copy that a new master key or a salvage made and
/// left.
pub(crate) fn copy_left(folder: &Path) {
    tracing::warn!(
        name: "keystore.token_folder_left",
        target: "keymason_keystore",
        {
            file.path = %folder.display(),
        },
        "a token folder copy that no file names was left; move it aside"
    );
}

/// Exclude the write counter from the SHA-384 fingerprint. Logging in
/// can change that counter without changing the token data. Return `None`
/// if an `.object` or `generation` file is too short to contain the counter.
fn fingerprint(name: &str, mut file: &std::fs::File) -> Result<Option<Vec<u8>>, Error> {
    let mut contents = zeroize::Zeroizing::new(Vec::new());
    std::io::Read::read_to_end(
        &mut std::io::Read::take(&mut file, MAX_TOKEN_FILE_BYTES + 1),
        &mut contents,
    )?;
    let read = if name == "generation" || name.ends_with(".object") {
        contents.get(COUNTER_BYTES..)
    } else {
        Some(&contents[..])
    };
    read.map(crate::format::sha384).transpose()
}

/// The path of a token folder entry, `relative` to it, as the body lists it.
fn entry_path(relative: &Path) -> String {
    relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Record the complete directory listing in the sealed body after
/// [`keymason::walk_unshared_tree`] checks it.
///
/// # Errors
/// Returns [`Error::Rejected`] for an entry whose name is not printable
/// ASCII, which SoftHSM2 never writes. The same holds for a counted file
/// without its counter. Also returns the errors of the walk.
pub(crate) fn list_files(tokens: &Path) -> Result<Vec<TokenEntry>, Error> {
    let mut entries = Vec::new();
    keymason::walk_unshared_tree(tokens, |relative, entry| {
        let path = entry_path(relative);
        if !crate::format::is_printable(&path, 4096) {
            return Err(Error::rejected(format!(
                "The token folder {} holds an entry SoftHSM2 never makes: {}. Move it out of the folder.",
                tokens.display(),
                relative.display()
            )));
        }
        let sha384 = match entry {
            keymason::UnsharedEntry::Folder => None,
            keymason::UnsharedEntry::File(file) => {
                let name = relative.file_name().unwrap_or_default().to_string_lossy();
                Some(Hex(fingerprint(&name, file)?.ok_or_else(|| {
                    Error::rejected(format!(
                        "The token file {} is too short for SoftHSM2 to have written it. Move it out of the folder.",
                        tokens.join(relative).display()
                    ))
                })?))
            }
        };
        entries.push(TokenEntry { path, sha384 });
        Ok(())
    })?;
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(entries)
}

/// An interrupted write can leave two valid fingerprints for a path. Require
/// each file on disk to match a recorded fingerprint. Allow missing files
/// because SoftHSM2 removes objects when a version is destroyed.
///
/// # Errors
/// Returns [`Error::Rejected`] with the entries that are not listed or that
/// changed. Also returns the errors of the walk.
pub(crate) fn check_files(tokens: &Path, listed: &[TokenEntry]) -> Result<(), Error> {
    let mut found = Vec::new();
    keymason::walk_unshared_tree(tokens, |relative, entry| {
        let path = entry_path(relative);
        let hash = match entry {
            keymason::UnsharedEntry::Folder => None,
            keymason::UnsharedEntry::File(file) => {
                let name = relative.file_name().unwrap_or_default().to_string_lossy();
                match fingerprint(&name, file)? {
                    Some(hash) => Some(hash),
                    None => {
                        found.push(format!("{path:?}"));
                        return Ok(());
                    }
                }
            }
        };
        let matches = listed.iter().any(|listed| {
            listed.path == path
                && listed.sha384.as_ref().map(|hash| hash.0.as_slice()) == hash.as_deref()
        });
        if !matches {
            found.push(format!("{path:?}"));
        }
        Ok::<(), Error>(())
    })?;
    if found.is_empty() {
        return Ok(());
    }
    Err(Error::rejected(format!(
        "The token folder {} holds {} that the keystore's last write did not leave there, or that changed since: {}. SoftHSM2 was not started on it. A write that stopped part way can leave such a file. Move each one out of the folder, then try again.",
        tokens.display(),
        if found.len() == 1 {
            "an entry"
        } else {
            "entries"
        },
        found.join(", ")
    )))
}

/// A write can stop after changing token files but before publishing the
/// keystore. Keep the latest listing beside the token directory to cover that
/// gap.
pub(crate) fn record_path(tokens: &Path) -> PathBuf {
    tokens.with_extension("files")
}

/// The final byte distinguishes parts of the same key version.
pub(crate) fn object_id(version_id: &[u8], part: Part) -> Vec<u8> {
    let mut id = version_id.to_vec();
    id.push(part as u8);
    id
}

/// Object IDs contain a 16-byte version ID followed by one part number.
pub(crate) fn is_object_id(id: &[u8]) -> bool {
    id.len() == 17
        && id
            .last()
            .is_some_and(|part| (Part::Aes256 as u8..=Part::P384Public as u8).contains(part))
}

/// Generate independent 256-bit random PINs for the user and Security
/// Officer (SO). Wrapping both under the master key avoids relying on
/// SoftHSM2's PIN derivation alone.
#[derive(Debug)]
pub(crate) struct Pins(SecretBytes);

impl Pins {
    /// New random PINs.
    pub(crate) fn random() -> Result<Self, Error> {
        Ok(Self(keymason::random_key(2 * PIN_BYTES)?))
    }

    fn context(store_id: &[u8]) -> Vec<u8> {
        crypto::context(&["token-pins".into(), hex::encode(store_id).into()])
    }

    /// The PINs wrapped under `master_key`.
    pub(crate) fn wrap(&self, master_key: &SecretBytes, store_id: &[u8]) -> Result<Hex, Error> {
        Ok(Hex(keymason::wrap_key(
            &master_key.expose(),
            &Self::context(store_id),
            &self.0.expose(),
        )?))
    }

    /// The PINs `wrapped` holds.
    pub(crate) fn unwrap(
        wrapped: &Hex,
        master_key: &SecretBytes,
        store_id: &[u8],
    ) -> Result<Self, Error> {
        let pins = keymason::unwrap_key(&master_key.expose(), &Self::context(store_id), &wrapped.0)
            .map_err(|_| Error::Altered)?;
        if pins.len() != 2 * PIN_BYTES {
            return Err(Error::Altered);
        }
        Ok(Self(pins))
    }

    fn text(&self, range: std::ops::Range<usize>) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(hex::encode(&self.0.expose()[range]))
    }

    fn user_text(&self) -> zeroize::Zeroizing<String> {
        self.text(0..PIN_BYTES)
    }

    fn so_text(&self) -> zeroize::Zeroizing<String> {
        self.text(PIN_BYTES..2 * PIN_BYTES)
    }

    fn user(&self) -> AuthPin {
        AuthPin::new(self.user_text().as_str().into())
    }

    fn so(&self) -> AuthPin {
        AuthPin::new(self.so_text().as_str().into())
    }

    /// The SHA-384 of the user PIN, to compare with the PIN the module is
    /// logged in with.
    fn user_digest(&self) -> Result<Vec<u8>, Error> {
        crate::format::sha384(&self.0.expose()[..PIN_BYTES])
    }
}

/// Unloading SoftHSM2 would tear down its statically linked OpenSSL. Keep the
/// library loaded until the process exits.
static LIBRARY: OnceLock<(PathBuf, libloading::Library)> = OnceLock::new();

/// SoftHSM2 can use only one token directory at a time. Finalize the module on
/// drop so the next caller can select another directory.
pub(crate) struct Module {
    context: Pkcs11,
    tokens: PathBuf,
    /// PKCS #11 shares a login across sessions. A second login cannot confirm
    /// the supplied PIN, so compare its digest with the one from the initial
    /// login.
    logged_in: Mutex<Option<Vec<u8>>>,
    /// Keep the log exclusively leased until after finalization.
    _settings: Settings,
}

impl Drop for Module {
    fn drop(&mut self) {
        if let Err(error) = self.context.clone().finalize() {
            tracing::warn!(error = %error, "SoftHSM2 did not finalize");
        }
    }
}

/// The module of this process and the token folder it serves. SoftHSM2 reads
/// one settings file per initialization.
static LOADED: Mutex<Option<Weak<Module>>> = Mutex::new(None);

/// A setting that changes during parsing can redirect SoftHSM2 to a different
/// directory. Require one line without `$` expansion and account for the
/// following parser rules.
///
/// - ends it at a second `=`
/// - drops spaces around it
/// - splits a long line
/// - skips an empty value
///
/// Any of them would make SoftHSM2 keep the token in a folder other than the
/// one given.
pub(crate) fn config_value(path: &Path) -> Result<String, Error> {
    let text = path.to_str().ok_or_else(|| {
        Error::rejected(format!(
            "The path {} is not valid Unicode. Choose a path SoftHSM2 can read.",
            path.display()
        ))
    })?;
    // Outside Windows a backslash can be part of a filename. Replacing it with
    // `/` could redirect SoftHSM2 to a different directory.
    if !cfg!(windows) && text.contains('\\') {
        return Err(Error::rejected(format!(
            "The path {} holds a backslash, which a SoftHSM2 setting can't hold here. Choose a folder without one.",
            text.escape_debug()
        )));
    }
    let text = text.replace('\\', "/");
    // SoftHSM2 skips a setting with an empty value and uses its default.
    if text.is_empty() {
        return Err(Error::rejected(
            "A SoftHSM2 or OpenSSL setting can't hold an empty path. Name a folder.",
        ));
    }
    if text
        .chars()
        .any(|character| character.is_control() || "$#\"'=".contains(character))
        || text.trim() != text
    {
        return Err(Error::rejected(format!(
            "The path {} holds a character a SoftHSM2 or OpenSSL setting can't hold, or starts or ends with a space. Choose another folder.",
            text.escape_debug()
        )));
    }
    if text.len() > SETTING_VALUE_BYTES {
        return Err(Error::rejected(format!(
            "The path {} is longer than the {SETTING_VALUE_BYTES} bytes a SoftHSM2 setting can hold. Choose a shorter path.",
            text.escape_debug()
        )));
    }
    Ok(text)
}

/// The FIPS provider installed with the SoftHSM2 `module`, as keymason-sys
/// lays it out: `ossl-modules/` beside the module and `ssl/fipsmodule.cnf`
/// beside its folder. SoftHSM2 needs a copy of its own: one provider file
/// can't serve the two copies of OpenSSL in this process. Returns the
/// provider and the text of `fipsmodule.cnf`.
fn module_provider(module: &Path) -> Result<(PathBuf, String), Error> {
    const NAME: &str = if cfg!(windows) {
        "fips.dll"
    } else if cfg!(target_os = "macos") {
        "fips.dylib"
    } else {
        "fips.so"
    };
    let missing = || {
        Error::rejected(format!(
            "The FIPS provider installed with the SoftHSM2 module {} is missing. Install the whole keymason-sys build.",
            module.display()
        ))
    };
    let lib = module.parent().ok_or_else(missing)?;
    let provider = lib.join("ossl-modules").join(NAME);
    let config = lib
        .parent()
        .ok_or_else(missing)?
        .join("ssl")
        .join("fipsmodule.cnf");
    for file in [&provider, &config] {
        if !file.is_file() {
            return Err(missing());
        }
        keymason::check_immutable_file(file).map_err(|error| {
            Error::rejected(format!(
                "The FIPS provider of the SoftHSM2 module can't be used: {}",
                error.message()
            ))
        })?;
    }
    let text = std::io::read_to_string(keymason::open_immutable_file(&config)?)?;
    Ok((provider, text))
}

/// The SoftHSM2 module of the keymason-sys install this program was built
/// with, embedded like keymason's FIPS provider.
static EMBEDDED_MODULE: &[u8] = include_bytes!(env!("EMBED_SOFTHSM2_MODULE_PATH"));

/// Installs the embedded SoftHSM2 module in keymason's provider cache, with
/// its own copy of the FIPS provider, and returns its path. Every call
/// checks the installed files.
pub(crate) fn embedded_module() -> Result<PathBuf, Error> {
    if cfg!(keymason_docs) {
        return Err(Error::rejected(
            "A documentation build has no token module.",
        ));
    }
    let name = if cfg!(windows) {
        "softhsm2.dll"
    } else if cfg!(target_os = "macos") {
        "libsofthsm2.dylib"
    } else {
        "libsofthsm2.so"
    };
    let checked = keymason::install_provider_companion(
        "softhsm2",
        name,
        EMBEDDED_MODULE,
        env!("EMBED_SOFTHSM2_MODULE_SHA256"),
    )?;
    // SoftHSM2 loads once per process. Retain one guard
    // for its lifetime, while still rechecking the bytes on every open.
    static MODULE: OnceLock<keymason::ProviderCompanion> = OnceLock::new();
    let path = checked.path().to_owned();
    if MODULE.get_or_init(|| checked).path() != path {
        return Err(Error::rejected("The embedded module path changed."));
    }
    Ok(path)
}

/// A process has a single SoftHSM2 library. Reuse its files only after
/// finalization. No pathname is ever reopened for truncation or deletion.
struct StartupFiles {
    openssl: keymason::ScratchFile,
    config: keymason::ScratchFile,
    log: keymason::ScratchFile,
}

enum StartupSlot {
    New,
    Active,
    Idle(Box<StartupFiles>),
}

static STARTUP: Mutex<StartupSlot> = Mutex::new(StartupSlot::New);

struct Settings(Option<Box<StartupFiles>>);

impl Settings {
    fn acquire() -> Result<Self, Error> {
        let mut slot = STARTUP.lock().map_err(|_| Error::Corrupted)?;
        if matches!(*slot, StartupSlot::New) {
            let folder = &keymason::provider_scratch_directory()?;
            *slot = StartupSlot::Idle(Box::new(StartupFiles {
                openssl: keymason::ScratchFile::new(folder)?,
                config: keymason::ScratchFile::new(folder)?,
                log: keymason::ScratchFile::new(folder)?,
            }));
        }
        let StartupSlot::Idle(files) = std::mem::replace(&mut *slot, StartupSlot::Active) else {
            return Err(Error::rejected(
                "The previous SoftHSM2 module is still closing.",
            ));
        };
        Ok(Self(Some(files)))
    }
}

impl Drop for Settings {
    fn drop(&mut self) {
        if let Some(mut files) = self.0.take() {
            for file in [&mut files.config, &mut files.openssl, &mut files.log] {
                if let Err(error) = file.write(&[]) {
                    tracing::warn!(error = %error, path = %file.path().display(), "SoftHSM2 scratch contents retained");
                }
            }
            *STARTUP
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = StartupSlot::Idle(files);
        }
    }
}

fn provider_value(path: &Path) -> Result<String, Error> {
    let value = config_value(path)?;
    // OpenSSL loads the module by a narrow Windows path. A UTF-8 setting
    // must denote the same file in the active code page.
    if cfg!(windows) && !value.is_ascii() {
        return Err(Error::rejected(
            "Use an ASCII path for the SoftHSM2 FIPS provider on Windows.",
        ));
    }
    Ok(value)
}

#[cfg(windows)]
#[test]
fn provider_paths_must_be_unambiguous_in_the_windows_code_page() {
    assert!(provider_value(Path::new(r"C:\keys\fips.dll")).is_ok());
    assert!(provider_value(Path::new(r"C:\clés\fips.dll")).is_err());
}

/// Prepare the settings and log for one SoftHSM2 initialization.
///
/// SoftHSM2 follows paths in its settings and appends to the log. Keep
/// both in the private provider cache even if a caller supplies a read-only
/// module install. The token folder passed [`checked_folder`] first, and
/// SoftHSM2 makes what it adds there for this account only.
fn write_settings(module: &Path, tokens: &Path) -> Result<(Settings, PathBuf, PathBuf), Error> {
    let (provider, provider_config) = module_provider(module)?;
    let provider_setting = provider_value(&provider)?;
    let mut settings = Settings::acquire()?;
    let files = settings.0.as_mut().ok_or(Error::Corrupted)?;
    files.log.write(&[])?;
    let log_path = files.log.path().to_owned();
    let openssl_text = format!(
        "config_diagnostics = 1\n\
         openssl_conf = openssl_init\n\
         [openssl_init]\n\
         providers = provider_sect\n\
         alg_section = algorithm_sect\n\
         [provider_sect]\n\
         fips = fips_sect\n\
         base = base_sect\n\
         [base_sect]\n\
         activate = 1\n\
         [algorithm_sect]\n\
         default_properties = fips=yes\n\
         {}\n\
         [fips_sect]\n\
         module = {}\n",
        provider_config.trim_end(),
        provider_setting
    );
    files.openssl.write(openssl_text.as_bytes())?;
    #[cfg(test)]
    let invalid_folder = crate::store::hooks::TOKEN_PATH_OVERRIDE.take();
    #[cfg(test)]
    let tokens = invalid_folder.as_deref().unwrap_or(tokens);
    let settings_text = format!(
        "directories.tokendir = {}\n\
         objectstore.backend = file\n\
         objectstore.umask = 0077\n\
         log.level = ERROR\n\
         log.file = {}\n\
         slots.removable = false\n\
         slots.mechanisms = ALL\n\
         openssl.config = {}\n\
         openssl.require_fips = true\n",
        config_value(tokens)?,
        config_value(&log_path)?,
        config_value(files.openssl.path())?
    );
    files.config.write(settings_text.as_bytes())?;
    let config = files.config.path().to_owned();
    Ok((settings, config, log_path))
}

/// Limit log excerpts to [`LOG_QUOTE_BYTES`] of printable ASCII so control
/// characters cannot alter the displayed error.
fn log_tail(path: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = keymason::open_restricted_file(path, false).ok()?;
    let length = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(length.saturating_sub(LOG_QUOTE_BYTES)))
        .ok()?;
    let mut bytes = Vec::new();
    file.take(LOG_QUOTE_BYTES).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            line.chars()
                .filter(|character| character.is_ascii_graphic() || *character == ' ')
                .collect::<String>()
                .trim()
                .to_owned()
        })
        .filter(|line| !line.is_empty())
        .collect();
    let mut quoted = lines.join(" | ");
    // ASCII only, so any length is a character boundary.
    quoted.truncate(usize::try_from(LOG_QUOTE_BYTES).unwrap_or(usize::MAX));
    (!quoted.is_empty()).then_some(quoted)
}

/// The SoftHSM2 library at `path`, loaded on first use.
fn library(path: &Path) -> Result<&'static libloading::Library, Error> {
    let failed = || Error::ModuleLoad {
        path: path.to_path_buf(),
    };
    if let Some((loaded, library)) = LIBRARY.get() {
        return if loaded == path {
            Ok(library)
        } else {
            Err(Error::rejected(
                "A process loads one SoftHSM2 module. Give every keystore the same module path.",
            ))
        };
    }
    if !path.is_absolute() {
        return Err(Error::rejected(
            "The SoftHSM2 module path must be absolute. Give the full path of the module.",
        ));
    }
    keymason::check_immutable_file(path).map_err(|error| {
        Error::rejected(format!(
            "The SoftHSM2 module can't be used: {}",
            error.message()
        ))
    })?;
    // SAFETY: loading a library runs its initializers. The module is the
    // SoftHSM2 build that only this account or administrators can change,
    // as checked above. On Windows the search flags keep its imports to its
    // own folder and System32.
    #[cfg(windows)]
    let library: libloading::Library = unsafe {
        libloading::os::windows::Library::load_with_flags(
            path,
            libloading::os::windows::LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
                | libloading::os::windows::LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(|_| failed())?
    .into();
    // SAFETY: as above.
    #[cfg(not(windows))]
    let library = unsafe { libloading::Library::new(path) }.map_err(|_| failed())?;
    let (loaded, library) = LIBRARY.get_or_init(|| (path.to_path_buf(), library));
    if loaded == path {
        Ok(library)
    } else {
        Err(failed())
    }
}

/// Require the Windows module that opens each token path relative to a drive
/// handle and rejects reparse points. This check also rejects paths the
/// SoftHSM2 module cannot represent. The module repeats the protection
/// on each operation, even after initialization.
#[cfg(windows)]
fn windows_token_handoff(library: &libloading::Library, tokens: &Path) -> Result<(), Error> {
    type CheckDirectory = unsafe extern "C" fn(*const std::ffi::c_char) -> std::ffi::c_ulong;
    let name = CString::new(config_value(tokens)?).map_err(|_| Error::Corrupted)?;
    // SAFETY: the signature matches the Windows token-handles patch. The
    // library and terminated UTF-8 argument stay live throughout the call.
    let check = unsafe { library.get::<CheckDirectory>(b"SoftHSM_CheckTokenDirectory\0") }
        .map_err(|_| Error::rejected(
            "This SoftHSM2 module lacks protected Windows token paths. Install the current keymason-sys build.",
        ))?;
    if unsafe { check(name.as_ptr()) } != 1 {
        return Err(Error::rejected(
            "SoftHSM2 requires a local drive path to the token folder without reparse points.",
        ));
    }
    Ok(())
}

impl Module {
    /// The module for the SoftHSM2 token folder `tokens`, initialized on
    /// first use.
    pub(crate) fn get(path: &Path, tokens: &Path) -> Result<Arc<Self>, Error> {
        let absolute = std::path::absolute(tokens)?;
        let tokens = absolute.as_path();
        let mut loaded = LOADED.lock().map_err(|_| Error::Corrupted)?;
        if let Some(module) = loaded.as_ref().and_then(Weak::upgrade) {
            if module.tokens != tokens {
                return Err(Error::rejected(
                    "A process opens one keystore at a time: SoftHSM2 serves one token folder. Close the other keystore first.",
                ));
            }
            // The folder may have changed since the module started.
            checked_folder(tokens)?;
            return Ok(module);
        }
        let module = Arc::new(Self::initialize(path, tokens)?);
        *loaded = Some(Arc::downgrade(&module));
        Ok(module)
    }

    fn initialize(path: &Path, tokens: &Path) -> Result<Self, Error> {
        let library = library(path)?;
        checked_folder(tokens)?;
        #[cfg(windows)]
        windows_token_handoff(library, tokens)?;
        let (mut settings, settings_path, log_path) = write_settings(path, tokens)?;
        let failed = || Error::ModuleLoad {
            path: path.to_path_buf(),
        };
        #[cfg(test)]
        crate::store::hooks::run(
            &crate::store::hooks::BEFORE_INITIALIZE,
            tokens.parent().unwrap_or(tokens),
        );
        let settings_text = CString::new(config_value(&settings_path)?).map_err(|_| failed())?;
        // SAFETY: the symbol is the patched SoftHSM2's
        // `CK_RV SoftHSM_SetConfigFile(const char*)`, which copies the
        // string. The module is not initialized at this point.
        let rv = unsafe {
            let set: libloading::Symbol<
                '_,
                unsafe extern "C" fn(*const std::ffi::c_char) -> std::ffi::c_ulong,
            > = library
                .get(b"SoftHSM_SetConfigFile\0")
                .map_err(|_| failed())?;
            set(settings_text.as_ptr())
        };
        if rv != 0 {
            return Err(failed());
        }
        let context = Pkcs11::new(path).map_err(|_| failed())?;
        context
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|_| {
                let reason = log_tail(&log_path).unwrap_or_else(|| "no reason logged".to_owned());
                Error::rejected(format!("SoftHSM2 did not start ({reason})."))
            })?;
        // Neither file contains key material. Keep the log available until
        // finalization, and release the token path as soon as possible.
        if let Some(files) = settings.0.as_mut() {
            for file in [&mut files.config, &mut files.openssl] {
                if let Err(error) = file.write(&[]) {
                    tracing::warn!(error = %error, path = %file.path().display(), "SoftHSM2 settings retained");
                }
            }
        }
        Ok(Self {
            context,
            tokens: tokens.to_path_buf(),
            logged_in: Mutex::new(None),
            _settings: settings,
        })
    }

    /// Reject extra tokens even if one label matches. Another token could
    /// reuse the expected label or change the slot numbering.
    fn find(&self, label: &str) -> Result<Option<Slot>, Error> {
        let slots = self.context.get_slots_with_initialized_token()?;
        if slots.len() > 1 {
            return Err(Error::rejected(format!(
                "The token folder {} holds {} tokens, and a keystore's holds one. Move the others out of it.",
                self.tokens.display(),
                slots.len()
            )));
        }
        for slot in slots {
            if self.context.get_token_info(slot)?.label().trim() == label {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    /// The first slot without a token.
    fn empty_slot(&self) -> Result<Slot, Error> {
        for slot in self.context.get_slots_with_token()? {
            if !self.context.get_token_info(slot)?.token_initialized() {
                return Ok(slot);
            }
        }
        Err(Error::Corrupted)
    }

    /// Close all sessions before calling `C_InitToken`. Use the first accepted
    /// SO PIN. SoftHSM2 deletes the objects but retains the directory and the
    /// now unused token key.
    fn wipe(&self, slot: Slot, label: &str, pins: &[&Pins]) -> Result<(), Error> {
        for candidate in pins {
            match self.context.init_token(slot, &candidate.so(), label) {
                Ok(()) => return Ok(()),
                Err(CryptokiError::Pkcs11(RvError::PinIncorrect, _)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(Error::Altered)
    }
}

/// An open session on the keystore's token, logged in as the user.
pub(crate) struct Token {
    session: Session,
    /// Keeps the module initialized while the session is open. Declared
    /// after the session, so the session closes first.
    module: Arc<Module>,
}

/// The token label of a new store `store_id`: 32 hex characters fit the
/// 32-byte label field.
pub(crate) fn label_for(store_id: &[u8]) -> String {
    hex::encode(store_id).chars().take(32).collect()
}

/// `C_SoftHSM2_RekeyToken`, which keymason-sys's SoftHSM2 build exports.
type RekeyToken = unsafe extern "C" fn(
    cryptoki_sys::CK_SESSION_HANDLE,
    cryptoki_sys::CK_UTF8CHAR_PTR,
    cryptoki_sys::CK_ULONG,
    cryptoki_sys::CK_UTF8CHAR_PTR,
    cryptoki_sys::CK_ULONG,
) -> cryptoki_sys::CK_RV;

/// The token rekey call of the SoftHSM2 module at `path`.
///
/// # Errors
/// Returns [`Error::Rejected`] when the module lacks it: a PIN change alone
/// would leave the old PINs a way into new objects.
fn rekey_function(path: &Path) -> Result<RekeyToken, Error> {
    let library = library(path)?;
    // SAFETY: the symbol is keymason-sys's `C_SoftHSM2_RekeyToken`, with the
    // signature its `cryptoki.h` declares. The library stays loaded for the
    // life of the process, so the pointer stays valid.
    let rekey = unsafe { library.get::<RekeyToken>(b"C_SoftHSM2_RekeyToken\0") }.map_err(|_| {
        Error::rejected(format!(
            "The SoftHSM2 module {} lacks C_SoftHSM2_RekeyToken, which gives the token a new key for a new master key or a salvage. Install a keymason-sys build with the SoftHSM2 token rekey patch.",
            path.display()
        ))
    })?;
    Ok(*rekey)
}

/// Rekey a copy so an interrupted update leaves the original token usable.
///
/// 1. Copies the token labeled `label` from the SoftHSM2 token folder `from`
///    into the new folder `to`.
/// 2. Checks the copy against `listed`, the entries that the body lists for
///    `from`, if any.
/// 3. Logs in with `current`, and gives the copy a new token key and the
///    PINs `new` with the module's rekey call.
///
/// A crash during rekeying can leave some objects under the old key.
/// Work on a separate copy until the keystore records it. If rekeying
/// or verification fails, SoftHSM2 removes the copied objects. Report
/// any remaining copy as `keystore.token_folder_left`. On success the
/// new token is already unlocked with the replacement credentials.
///
/// # Errors
/// - [`Error::Altered`] when the token rejects `current`
/// - [`Error::TokenMissing`] when `from` lacks that token
/// - [`Error::Rejected`] when the module lacks the rekey call
/// - [`Error::Rejected`] when the copy holds an entry that `listed` lacks or
///   that changed
/// - [`Error::Rejected`] when SoftHSM2 fails, or when the copy doesn't take
///   both new PINs afterwards
/// - [`Error::Io`] when `to` exists or the copy fails
pub(crate) fn rekey_copy(
    module_path: &Path,
    from: &Path,
    to: &Path,
    listed: Option<&[TokenEntry]>,
    label: &str,
    current: &Pins,
    new: &Pins,
) -> Result<Token, Error> {
    let rekey = rekey_function(module_path)?;
    new_folder(to)?;
    let module = copy_into(from, to)
        .and_then(|()| listed.map_or(Ok(()), |listed| check_files(to, listed)))
        .and_then(|()| Module::get(module_path, to))
        .inspect_err(|_| copy_left(to))?;
    let slot = match module.find(label) {
        Ok(Some(slot)) => slot,
        Ok(None) => {
            copy_left(to);
            return Err(Error::TokenMissing {
                folder: from.to_path_buf(),
            });
        }
        Err(error) => {
            copy_left(to);
            return Err(error);
        }
    };
    let rekeyed = module
        .context
        .open_rw_session(slot)
        .map_err(Error::from)
        .and_then(|session| {
            let token = Token {
                session,
                module: Arc::clone(&module),
            };
            token.rekey(rekey, current, new).map(|()| token)
        });
    rekeyed.inspect_err(|_| {
        // The copy's session closed with its token, so the copy can be
        // wiped. Its new PINs or the current ones open it.
        if let Err(error) = module.wipe(slot, label, &[new, current]) {
            wipe_failed(to, &error);
        }
        copy_left(to);
    })
}

/// Clear the token identified by `label` using its SO PIN. A missing directory
/// or token already satisfies the request.
///
/// # Errors
/// Returns [`Error::Altered`] when the token rejects the SO PIN, and the
/// module's errors.
pub(crate) fn wipe(
    module_path: &Path,
    tokens: &Path,
    label: &str,
    pins: &Pins,
) -> Result<(), Error> {
    match std::fs::symlink_metadata(tokens) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let module = Module::get(module_path, tokens)?;
    match module.find(label)? {
        Some(slot) => module.wipe(slot, label, &[pins]),
        None => Ok(()),
    }
}

/// Logs a token folder whose objects SoftHSM2 did not remove.
pub(crate) fn wipe_failed(tokens: &Path, error: &Error) {
    tracing::warn!(
        name: "keystore.token_wipe_failed",
        target: "keymason_keystore",
        {
            exception.message = %error,
            file.path = %tokens.display(),
        },
        "a token folder the keystore no longer uses keeps its objects"
    );
}

impl Token {
    pub(crate) fn create(
        module_path: &Path,
        path: &Path,
        label: &str,
        pins: &Pins,
    ) -> Result<Self, Error> {
        let tokens = folder(path).join(FIRST_TOKENS);
        let module = Module::get(module_path, &tokens)?;
        if module.find(label)?.is_some() {
            return Err(Error::rejected(format!(
                "The token folder {} already holds this store's token. Move it before creating the keystore.",
                tokens.display()
            )));
        }
        let slot = module.empty_slot()?;
        module.context.init_token(slot, &pins.so(), label)?;
        // SoftHSM2 moves an initialized token to a new slot.
        let slot = module.find(label)?.ok_or(Error::Corrupted)?;
        let session = module.context.open_rw_session(slot)?;
        session.login(UserType::So, Some(&pins.so()))?;
        session.init_pin(&pins.user())?;
        session.logout()?;
        let token = Self { session, module };
        if !token.login(pins)? {
            return Err(Error::Corrupted);
        }
        Ok(token)
    }

    /// Opens the token labeled `label` in the SoftHSM2 token folder `tokens`
    /// and logs in with `pins`.
    pub(crate) fn open(
        module_path: &Path,
        tokens: &Path,
        label: &str,
        pins: &Pins,
    ) -> Result<Self, Error> {
        let module = Module::get(module_path, tokens)?;
        let slot = module.find(label)?.ok_or_else(|| Error::TokenMissing {
            folder: tokens.to_path_buf(),
        })?;
        let session = module.context.open_rw_session(slot)?;
        let token = Self { session, module };
        if token.login(pins)? {
            Ok(token)
        } else {
            Err(Error::Altered)
        }
    }

    /// Changing token directories requires exclusive use of the process-wide
    /// module.
    pub(crate) fn alone(&self) -> bool {
        Arc::strong_count(&self.module) == 1
    }

    /// Logs in as the user. False when the token rejects the PIN, or has
    /// none, as a token whose objects a new master key removed.
    fn login(&self, pins: &Pins) -> Result<bool, Error> {
        let digest = pins.user_digest()?;
        let mut logged_in = self.module.logged_in.lock().map_err(|_| Error::Corrupted)?;
        match self.session.login(UserType::User, Some(&pins.user())) {
            Ok(()) => {
                *logged_in = Some(digest);
                Ok(true)
            }
            Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {
                Ok(logged_in.as_deref() == Some(digest.as_slice()))
            }
            Err(CryptokiError::Pkcs11(
                RvError::PinIncorrect | RvError::UserPinNotInitialized,
                _,
            )) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn log_out(&self) -> Result<(), Error> {
        match self.session.logout() {
            Ok(()) | Err(CryptokiError::Pkcs11(RvError::UserNotLoggedIn, _)) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Logs in as `user` with `pin`. False when the token rejects the PIN.
    fn try_login(&self, user: UserType, pin: &AuthPin) -> Result<bool, Error> {
        match self.session.login(user, Some(pin)) {
            Ok(()) => Ok(true),
            Err(CryptokiError::Pkcs11(RvError::PinIncorrect, _)) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Authenticate with the current PINs before rekeying. Verify both new
    /// PINs and leave the session logged in as the user.
    fn rekey(&self, rekey: RekeyToken, current: &Pins, new: &Pins) -> Result<(), Error> {
        if !self.login(current)? {
            return Err(Error::Altered);
        }
        let so = new.so_text();
        let user = new.user_text();
        let length =
            |pin: &str| cryptoki_sys::CK_ULONG::try_from(pin.len()).map_err(|_| Error::Corrupted);
        let (so_length, user_length) = (length(&so)?, length(&user)?);
        // SAFETY: `rekey` is this module's `C_SoftHSM2_RekeyToken`, and the
        // session is open on this module. It reads each PIN only during the
        // call, for its length.
        let rv = unsafe {
            rekey(
                self.session.handle(),
                so.as_ptr().cast_mut(),
                so_length,
                user.as_ptr().cast_mut(),
                user_length,
            )
        };
        let mut logged_in = self.module.logged_in.lock().map_err(|_| Error::Corrupted)?;
        *logged_in = None;
        if let Rv::Error(error) = Rv::from(rv) {
            return Err(Error::rejected(format!(
                "SoftHSM2 did not give the token copy a new key ({error})."
            )));
        }
        self.log_out()?;
        let so_taken = self.try_login(UserType::So, &new.so())?;
        self.log_out()?;
        if !(so_taken && self.try_login(UserType::User, &new.user())?) {
            return Err(Error::rejected(
                "The token copy did not take both new PINs after its new key.",
            ));
        }
        *logged_in = Some(new.user_digest()?);
        Ok(())
    }

    /// A random value from the token's generator.
    pub(crate) fn random(&self, bytes: usize) -> Result<Vec<u8>, Error> {
        let bytes = u32::try_from(bytes).map_err(|_| Error::Corrupted)?;
        Ok(self.session.generate_random_vec(bytes)?)
    }

    fn common(name: &str, id: Vec<u8>) -> Vec<Attribute> {
        vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Modifiable(false),
            Attribute::Copyable(false),
            Attribute::Label(name.as_bytes().to_vec()),
            Attribute::Id(id),
        ]
    }

    fn secret(part: Part) -> Vec<Attribute> {
        let (key_type, encrypt, sign) = match part {
            Part::Aes256 => (KeyType::AES, true, false),
            _ => (KeyType::GENERIC_SECRET, false, true),
        };
        vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(key_type),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(encrypt),
            Attribute::Decrypt(encrypt),
            Attribute::Sign(sign),
            Attribute::Verify(sign),
            Attribute::Wrap(false),
            Attribute::Unwrap(false),
            Attribute::Derive(false),
        ]
    }

    pub(crate) fn generate(
        &self,
        name: &str,
        version_id: &[u8],
        parts: &[Part],
        import: Option<&SecretBytes>,
    ) -> Result<Vec<ObjectRecord>, Error> {
        let mut made = Vec::new();
        let result = self.generate_parts(name, version_id, parts, import, &mut made);
        if result.is_err() {
            for handle in made {
                // The partial version is unusable. Its error is the one to report.
                let _ = self.session.destroy_object(handle);
            }
        }
        result
    }

    fn generate_parts(
        &self,
        name: &str,
        version_id: &[u8],
        parts: &[Part],
        import: Option<&SecretBytes>,
        made: &mut Vec<ObjectHandle>,
    ) -> Result<Vec<ObjectRecord>, Error> {
        match parts {
            [part @ (Part::Aes256 | Part::HmacSha384)] => {
                let mut template = Self::common(name, object_id(version_id, *part));
                template.extend(Self::secret(*part));
                let (length, value_len): (usize, cryptoki_sys::CK_ULONG) = match part {
                    Part::Aes256 => (32, 32),
                    _ => (48, 48),
                };
                let handle = match import {
                    Some(material) => {
                        if material.len() != length {
                            return Err(Error::rejected(format!(
                                "An imported {} key is {length} bytes.",
                                part.as_str()
                            )));
                        }
                        template.push(Attribute::Value(material.expose().to_vec()));
                        let created = self.session.create_object(&template);
                        // The template's copy of the material is wiped before
                        // it is freed.
                        for attribute in &mut template {
                            if let Attribute::Value(value) = attribute {
                                zeroize::Zeroize::zeroize(value);
                            }
                        }
                        created?
                    }
                    None => {
                        template.push(Attribute::ValueLen(value_len.into()));
                        let mechanism = match part {
                            Part::Aes256 => Mechanism::AesKeyGen,
                            _ => Mechanism::GenericSecretKeyGen,
                        };
                        self.session.generate_key(&mechanism, &template)?
                    }
                };
                made.push(handle);
            }
            [
                Part::MlDsa65Private,
                Part::MlDsa65Public,
                Part::P384Private,
                Part::P384Public,
            ] if import.is_none() => {
                for (mechanism, private, public, extra) in [
                    (
                        Mechanism::MlDsaKeyPairGen,
                        Part::MlDsa65Private,
                        Part::MlDsa65Public,
                        Attribute::ParameterSet(MlDsaParameterSetType::ML_DSA_65.into()),
                    ),
                    (
                        Mechanism::EccKeyPairGen,
                        Part::P384Private,
                        Part::P384Public,
                        Attribute::EcParams(SECP384R1_PARAMS.to_vec()),
                    ),
                ] {
                    let mut public_template = Self::common(name, object_id(version_id, public));
                    public_template.extend([
                        Attribute::Private(false),
                        Attribute::Verify(true),
                        Attribute::Encrypt(false),
                        Attribute::Wrap(false),
                        Attribute::Derive(false),
                    ]);
                    let mut private_template = Self::common(name, object_id(version_id, private));
                    private_template.extend([
                        Attribute::Sensitive(true),
                        Attribute::Extractable(false),
                        Attribute::Sign(true),
                        Attribute::Decrypt(false),
                        Attribute::Unwrap(false),
                        Attribute::Derive(false),
                    ]);
                    // The domain parameters go in the public template. The
                    // private key takes them from the generation.
                    public_template.push(extra);
                    let (public_handle, private_handle) = self.session.generate_key_pair(
                        &mechanism,
                        &dedupe(public_template),
                        &dedupe(private_template),
                    )?;
                    made.extend([public_handle, private_handle]);
                }
            }
            _ => {
                return Err(Error::rejected(
                    "Only AES-256 and HMAC-SHA-384 keys can be imported.",
                ));
            }
        }
        parts
            .iter()
            .map(|part| {
                let handle = self.handle(name, version_id, *part)?;
                Ok(ObjectRecord {
                    check_value: self.check_value(handle, *part, None)?.map(Hex),
                    fingerprint: Hex(self.fingerprint(handle, *part)?),
                    part: part.as_str().to_owned(),
                })
            })
            .collect()
    }

    /// Looks up one object by `CKA_ID`. Patched SoftHSM2 skips attributes
    /// it cannot decrypt, so [`Error::KeyMaterialMissing`] can indicate a
    /// missing or altered object. A failed search or multiple matches
    /// produce [`Error::Altered`].
    fn handle(&self, name: &str, version_id: &[u8], part: Part) -> Result<ObjectHandle, Error> {
        let found = self
            .session
            .find_objects(&[
                Attribute::Class(part.class()),
                Attribute::Id(object_id(version_id, part)),
            ])
            .map_err(|_| Error::Altered)?;
        match found.as_slice() {
            [handle] => Ok(*handle),
            [] => Err(Error::KeyMaterialMissing {
                name: name.to_owned(),
            }),
            _ => Err(Error::Altered),
        }
    }

    fn fingerprint(&self, handle: ObjectHandle, part: Part) -> Result<Vec<u8>, Error> {
        fingerprint_of(&self.fingerprinted(handle, part)?)
    }

    /// The attributes the fingerprint of `part` covers, read once.
    fn fingerprinted(&self, handle: ObjectHandle, part: Part) -> Result<Vec<Attribute>, Error> {
        let attributes = self.session.get_attributes(handle, part.fingerprinted())?;
        if attributes.len() != part.fingerprinted().len() {
            return Err(Error::Altered);
        }
        Ok(attributes)
    }

    /// The fingerprint omits the encrypted `CKA_VALUE`. Check the key against
    /// a fixed input to detect substituted key material.
    ///
    /// A 48-byte HMAC check value identifies format 1. Verify it against
    /// [`HMAC_CHECK_MESSAGE_1`].
    fn check_value(
        &self,
        handle: ObjectHandle,
        part: Part,
        recorded: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, Error> {
        Ok(match part {
            Part::Aes256 => Some(self.session.encrypt(
                &Mechanism::AesEcb,
                handle,
                &AES_CHECK_BLOCK,
            )?),
            Part::HmacSha384 if recorded.map(<[u8]>::len) == Some(crypto::MAC_BYTES) => Some(
                self.session
                    .sign(&Mechanism::Sha384Hmac, handle, HMAC_CHECK_MESSAGE_1)?,
            ),
            Part::HmacSha384 => {
                let mut block =
                    self.session
                        .sign(&Mechanism::Sha384Hmac, handle, HMAC_CHECK_INPUT)?;
                block.truncate(HMAC_CHECK_BYTES);
                Some(block)
            }
            Part::MlDsa65Private | Part::MlDsa65Public | Part::P384Private | Part::P384Public => {
                None
            }
        })
    }

    /// Only return the handle after both the fingerprint and check value
    /// match.
    ///
    /// SoftHSM2 stores `CKA_VALUE` using unauthenticated AES in cipher block
    /// chaining mode (AES-CBC). To keep padding errors indistinguishable
    /// from a wrong key, map every load or comparison failure to
    /// [`Error::Altered`].
    fn checked(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
        part: Part,
    ) -> Result<ObjectHandle, Error> {
        self.checked_attributes(name, version_id, objects, part)
            .map(|(handle, _)| handle)
    }

    /// [`Token::checked`], with the attributes the fingerprint covers, from
    /// the one read that was compared.
    fn checked_attributes(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
        part: Part,
    ) -> Result<(ObjectHandle, Vec<Attribute>), Error> {
        let record = objects
            .iter()
            .find(|object| object.part == part.as_str())
            .ok_or(Error::Corrupted)?;
        let handle = self.handle(name, version_id, part)?;
        let recorded = record.check_value.as_ref().map(|value| value.0.as_slice());
        let check_value = self
            .check_value(handle, part, recorded)
            .map_err(|_| Error::Altered)?;
        let check_matches = match (&check_value, &record.check_value) {
            (Some(value), Some(recorded)) => crypto::same(value, &recorded.0),
            (None, None) => true,
            _ => false,
        };
        let attributes = self
            .fingerprinted(handle, part)
            .map_err(|_| Error::Altered)?;
        let fingerprint = fingerprint_of(&attributes).map_err(|_| Error::Altered)?;
        if !check_matches || !crypto::same(&fingerprint, &record.fingerprint.0) {
            return Err(Error::Altered);
        }
        Ok((handle, attributes))
    }

    /// Verify the existing records before recomputing their check values. This
    /// upgrades format 1 HMAC records to format 2.
    pub(crate) fn renewed(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
    ) -> Result<Vec<ObjectRecord>, Error> {
        objects
            .iter()
            .map(|object| {
                let part = Part::parse(&object.part)?;
                let handle = self.checked(name, version_id, objects, part)?;
                Ok(ObjectRecord {
                    check_value: self.check_value(handle, part, None)?.map(Hex),
                    ..object.clone()
                })
            })
            .collect()
    }

    /// Checks every object of a version.
    pub(crate) fn check(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
    ) -> Result<(), Error> {
        for object in objects {
            self.checked(name, version_id, objects, Part::parse(&object.part)?)?;
        }
        Ok(())
    }

    /// Destroys every object of a version that still exists.
    pub(crate) fn destroy(&self, version_id: &[u8], parts: &[Part]) -> Result<(), Error> {
        #[cfg(test)]
        crate::store::hooks::fail_once(&crate::store::hooks::DESTROY_FAILS)?;
        for part in parts {
            for handle in self.session.find_objects(&[
                Attribute::Class(part.class()),
                Attribute::Id(object_id(version_id, *part)),
            ])? {
                self.session.destroy_object(handle)?;
            }
        }
        Ok(())
    }

    /// Return an empty ID for unreadable attributes so callers cannot
    /// distinguish padding failures from other decryption failures.
    pub(crate) fn objects(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut found = Vec::new();
        for handle in self.session.find_objects(&[])? {
            match self
                .session
                .get_attributes(handle, &[AttributeType::Id])
                .as_deref()
            {
                Ok([Attribute::Id(id)]) => found.push(id.clone()),
                _ => found.push(Vec::new()),
            }
        }
        Ok(found)
    }

    /// The XAES-256-GCM key and nonce for the 24-byte `nonce`, derived from
    /// `key`. The XAES-256-GCM specification of the Community Cryptography
    /// Specification Project (C2SP) describes the derivation. Request removal
    /// of the session key after each message.
    fn xaes_key<'t>(
        &'t self,
        key: ObjectHandle,
        nonce: &[u8],
    ) -> Result<(SessionKey<'t>, Vec<u8>), Error> {
        let (prefix, tail) = nonce
            .split_at_checked(XAES_NONCE_BYTES - NONCE_BYTES)
            .filter(|(_, tail)| tail.len() == NONCE_BYTES)
            .ok_or(Error::Altered)?;
        let zero =
            zeroize::Zeroizing::new(self.session.encrypt(&Mechanism::AesEcb, key, &[0; 16])?);
        if zero.len() != 16 {
            return Err(Error::Corrupted);
        }
        // K1 is L, the encrypted zero block, doubled in the Galois field (GF)
        // of 2^128 elements. The cipher-based message authentication code
        // (CMAC) derives its subkey the same way.
        let mut subkey = zeroize::Zeroizing::new([0; 16]);
        for (at, byte) in subkey.iter_mut().enumerate() {
            *byte = (zero[at] << 1) | zero.get(at + 1).map_or(0, |next| next >> 7);
        }
        subkey[15] ^= (zero[0] >> 7) * 0x87;
        let mut blocks = zeroize::Zeroizing::new([0; 32]);
        for (block, counter) in blocks.as_chunks_mut::<16>().0.iter_mut().zip([1, 2]) {
            block[..4].copy_from_slice(&[0, counter, b'X', 0]);
            block[4..].copy_from_slice(prefix);
            for (byte, mask) in block.iter_mut().zip(subkey.iter()) {
                *byte ^= mask;
            }
        }
        let mut template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::AES),
            Attribute::Token(false),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
            Attribute::Value(self.session.encrypt(&Mechanism::AesEcb, key, &*blocks)?),
        ];
        let created = self.session.create_object(&template);
        for attribute in &mut template {
            if let Attribute::Value(value) = attribute {
                zeroize::Zeroize::zeroize(value);
            }
        }
        Ok((
            SessionKey {
                session: &self.session,
                handle: created?,
            },
            tail.to_vec(),
        ))
    }

    /// XAES-256-GCM encryption under the 24-byte `nonce`.
    pub(crate) fn encrypt(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let key = self.checked(name, version_id, objects, Part::Aes256)?;
        let (key, mut nonce) = self.xaes_key(key, nonce)?;
        let params = GcmParams::new(&mut nonce, aad, TAG_BITS.into())?;
        Ok(self
            .session
            .encrypt(&Mechanism::AesGcm(params), key.handle, plaintext)?)
    }

    /// Decryption with XAES-256-GCM for a 24-byte `nonce`, or with the
    /// AES-256-GCM of format 1 for a 12-byte one. A wrong tag is
    /// [`Error::Altered`].
    pub(crate) fn decrypt(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
        nonce: &[u8],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<SecretBytes, Error> {
        let key = self.checked(name, version_id, objects, Part::Aes256)?;
        let (session_key, mut nonce) = if nonce.len() == NONCE_BYTES {
            (None, nonce.to_vec())
        } else {
            let (session_key, nonce) = self.xaes_key(key, nonce)?;
            (Some(session_key), nonce)
        };
        let key = session_key
            .as_ref()
            .map_or(key, |session_key| session_key.handle);
        let params = GcmParams::new(&mut nonce, aad, TAG_BITS.into())?;
        let plain = zeroize::Zeroizing::new(
            self.session
                .decrypt(&Mechanism::AesGcm(params), key, sealed)
                .map_err(|error| match error {
                    CryptokiError::Pkcs11(
                        RvError::EncryptedDataInvalid | RvError::EncryptedDataLenRange,
                        _,
                    ) => Error::Altered,
                    other => other.into(),
                })?,
        );
        Ok(SecretBytes::from_slice(&plain)?)
    }

    /// HMAC-SHA-384 of `data`.
    pub(crate) fn mac(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
        data: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let key = self.checked(name, version_id, objects, Part::HmacSha384)?;
        Ok(self.session.sign(&Mechanism::Sha384Hmac, key, data)?)
    }

    /// Verify HMAC-SHA-384 inside the token.
    pub(crate) fn verify_mac(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
        data: &[u8],
        tag: &[u8],
    ) -> Result<bool, Error> {
        let key = self.checked(name, version_id, objects, Part::HmacSha384)?;
        match self.session.verify(&Mechanism::Sha384Hmac, key, data, tag) {
            Ok(()) => Ok(true),
            Err(CryptokiError::Pkcs11(
                RvError::SignatureInvalid | RvError::SignatureLenRange,
                _,
            )) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// The composite public key of a signing version.
    pub(crate) fn public_key(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
    ) -> Result<keymason::VerifyingKey, Error> {
        // The values come from the read whose fingerprint matched, so a file
        // changed after that read can't give another key.
        let (_, ml_dsa) =
            self.checked_attributes(name, version_id, objects, Part::MlDsa65Public)?;
        let (_, p384) = self.checked_attributes(name, version_id, objects, Part::P384Public)?;
        let ml_dsa = ml_dsa
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::Value(value) => Some(value),
                _ => None,
            })
            .ok_or(Error::Altered)?;
        let point = p384
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::EcPoint(value) => der_octet_string(value),
                _ => None,
            })
            .ok_or(Error::Altered)?;
        Ok(keymason::VerifyingKey::from_hybrid_parts(
            &ml_dsa_spki(ml_dsa),
            &p384_spki(point),
        )?)
    }

    /// A composite signature of `message`, as Request for Comments (RFC)
    /// 10073 defines it. The signature is
    /// checked against the public key before it is returned.
    pub(crate) fn sign(
        &self,
        name: &str,
        version_id: &[u8],
        objects: &[ObjectRecord],
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let ml_dsa = self.checked(name, version_id, objects, Part::MlDsa65Private)?;
        let p384 = self.checked(name, version_id, objects, Part::P384Private)?;
        let representative = keymason::composite_message_representative(message)?;
        // Private keys lack check values, so this may be the first attempt to
        // decrypt the key. Report decryption and verification failures
        // identically for the reason in [`Token::checked`].
        let ml_dsa_signature = self
            .session
            .sign(
                &Mechanism::MlDsa(SignAdditionalContext::new(
                    HedgeType::Preferred,
                    Some(keymason::COMPOSITE_ML_DSA_CONTEXT),
                )),
                ml_dsa,
                &representative,
            )
            .map_err(|_| Error::Altered)?;
        let raw = self
            .session
            .sign(&Mechanism::EcdsaSha384, p384, &representative)
            .map_err(|_| Error::Altered)?;
        let signature = [ml_dsa_signature, ecdsa_der(&raw)?].concat();
        let public = self.public_key(name, version_id, objects)?;
        if !public.verify(message, &signature)? {
            return Err(Error::Altered);
        }
        Ok(signature)
    }
}

/// On drop, request removal of the session key. If removal fails,
/// the key can remain until the session closes.
struct SessionKey<'t> {
    session: &'t Session,
    handle: ObjectHandle,
}

impl Drop for SessionKey<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.session.destroy_object(self.handle) {
            tracing::debug!(error = %error, "a session key stays until the session closes");
        }
    }
}

/// The fingerprint of a part: SHA-384 over each attribute's type number,
/// value length and value.
pub(crate) fn fingerprint_of(attributes: &[Attribute]) -> Result<Vec<u8>, Error> {
    let mut data = Vec::new();
    for attribute in attributes {
        let (kind, value) = encode(attribute)?;
        data.extend_from_slice(&kind.to_be_bytes());
        data.extend_from_slice(&(value.len() as u64).to_be_bytes());
        data.extend_from_slice(&value);
    }
    crate::format::sha384(&data)
}

/// Keeps the last of each attribute type, so a part-specific value replaces
/// a common default.
fn dedupe(template: Vec<Attribute>) -> Vec<Attribute> {
    let mut kept: Vec<Attribute> = Vec::new();
    for attribute in template {
        let kind = attribute.attribute_type();
        kept.retain(|existing| existing.attribute_type() != kind);
        kept.push(attribute);
    }
    kept
}

/// A `CK_ULONG` as 8 big-endian bytes, so a fingerprint is the same on every
/// platform. The type is 32 bits on Windows and 64 bits elsewhere.
fn wide(value: cryptoki_sys::CK_ULONG) -> [u8; 8] {
    let bytes = value.to_be_bytes();
    let mut wide = [0; 8];
    wide[8 - bytes.len()..].copy_from_slice(&bytes);
    wide
}

/// The type number and value bytes of a fingerprinted attribute.
fn encode(attribute: &Attribute) -> Result<(u64, Vec<u8>), Error> {
    let kind = u64::from_be_bytes(wide(attribute.attribute_type().into()));
    let flag = |value: bool| vec![u8::from(value)];
    let value = match attribute {
        Attribute::Class(class) => wide((*class).into()).to_vec(),
        Attribute::KeyType(key_type) => wide((*key_type).into()).to_vec(),
        Attribute::ValueLen(length) => wide((*length).into()).to_vec(),
        Attribute::ParameterSet(set) => wide(cryptoki::types::Ulong::from(*set).into()).to_vec(),
        Attribute::Id(value)
        | Attribute::Label(value)
        | Attribute::CheckValue(value)
        | Attribute::EcParams(value)
        | Attribute::EcPoint(value)
        | Attribute::Value(value) => value.clone(),
        Attribute::Token(value)
        | Attribute::Private(value)
        | Attribute::Modifiable(value)
        | Attribute::Copyable(value)
        | Attribute::Sensitive(value)
        | Attribute::AlwaysSensitive(value)
        | Attribute::Extractable(value)
        | Attribute::NeverExtractable(value)
        | Attribute::Encrypt(value)
        | Attribute::Decrypt(value)
        | Attribute::Sign(value)
        | Attribute::Verify(value)
        | Attribute::Wrap(value)
        | Attribute::Unwrap(value)
        | Attribute::Derive(value) => flag(*value),
        _ => return Err(Error::Corrupted),
    };
    Ok((kind, value))
}

/// The contents of a DER OCTET STRING, as `CKA_EC_POINT` holds a point.
pub(crate) fn der_octet_string(der: &[u8]) -> Option<&[u8]> {
    match der {
        [0x04, length, rest @ ..] if usize::from(*length) == rest.len() && *length < 0x80 => {
            Some(rest)
        }
        // DER takes the long form only for a length the short one can't hold.
        [0x04, 0x81, length, rest @ ..]
            if usize::from(*length) == rest.len() && *length >= 0x80 =>
        {
            Some(rest)
        }
        _ => None,
    }
}

fn der_length(length: usize, out: &mut Vec<u8>) {
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
        out.push(0x80 | (bytes.len() - start) as u8);
        out.extend_from_slice(&bytes[start..]);
    }
}

/// A DER element with `tag` and `contents`.
pub(crate) fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_length(contents.len(), &mut out);
    out.extend_from_slice(contents);
    out
}

/// The SubjectPublicKeyInfo of an ML-DSA-65 public key (RFC 9881).
pub(crate) fn ml_dsa_spki(public: &[u8]) -> Vec<u8> {
    // id-ml-dsa-65: 2.16.840.1.101.3.4.3.18
    let oid = der(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
    );
    let algorithm = der(0x30, &oid);
    let key = der(0x03, &[&[0x00], public].concat());
    der(0x30, &[algorithm, key].concat())
}

/// The SubjectPublicKeyInfo of a P-384 public point (RFC 5480).
pub(crate) fn p384_spki(point: &[u8]) -> Vec<u8> {
    // id-ecPublicKey: 1.2.840.10045.2.1
    let ec = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    let algorithm = der(0x30, &[ec, SECP384R1_PARAMS.to_vec()].concat());
    let key = der(0x03, &[&[0x00], point].concat());
    der(0x30, &[algorithm, key].concat())
}

/// A DER INTEGER of the unsigned big-endian `value`.
fn der_unsigned(value: &[u8]) -> Vec<u8> {
    let start = value
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(value.len());
    let mut contents = value[start..].to_vec();
    if contents.first().is_none_or(|byte| byte & 0x80 != 0) {
        contents.insert(0, 0);
    }
    der(0x02, &contents)
}

/// The DER `ECDSA-Sig-Value` of a PKCS #11 `r || s` signature.
fn ecdsa_der(raw: &[u8]) -> Result<Vec<u8>, Error> {
    if raw.len() != 96 {
        return Err(Error::Altered);
    }
    let (r, s) = raw.split_at(48);
    Ok(der(0x30, &[der_unsigned(r), der_unsigned(s)].concat()))
}

#[cfg(test)]
mod tests {
    use crate::format::Hex;
    use crate::test_utils::{
        AES, EventRecorder, REASON, SALVAGE_PLAN, as_format_1, byte_string_records,
        copy_token_files, keep_slot_1, key_object_files, new_store, open, salvage, secret,
        subfolder, test_folder, the_key_object, token_directory, usable, with_record, write_both,
    };
    use crate::{
        Credential, Error, KeyAlgorithm, KeyState, Keystore, MasterKeyPlan, NewMaterial, NewSlot,
        OpenOptions, Warning, files, format,
    };
    use keymason::{SecretBytes, SecretString};
    use std::path::{Path, PathBuf};

    #[cfg(windows)]
    #[test]
    fn windows_module_refuses_a_junction_above_a_token_directory() {
        let folder = test_folder();
        let root = folder.path();
        let target = subfolder(root, "target");
        let tokens = subfolder(&target, "tokens");
        let library = super::library(&super::embedded_module().unwrap()).unwrap();
        super::windows_token_handoff(library, &tokens).unwrap();
        let status = std::process::Command::new("cmd.exe")
            .current_dir(root)
            .args(["/d", "/c", "mklink", "/J", "alias", "target"])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        for path in [root.join("alias"), root.join("alias/tokens")] {
            assert!(path.is_dir());
            assert!(super::windows_token_handoff(library, &path).is_err());
        }
        // A module without the new entry point must never receive token settings.
        let other: libloading::Library = libloading::os::windows::Library::this().unwrap().into();
        let error = super::windows_token_handoff(&other, &tokens).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("lacks protected Windows token paths")
        );
    }

    #[test]
    fn rejects_a_setting_softhsm2_would_read_back_differently() {
        use std::path::Path;

        use super::{SETTING_VALUE_BYTES, config_value};

        let longest = format!("/{}", "a".repeat(SETTING_VALUE_BYTES - 1));
        assert_eq!(config_value(Path::new(&longest)).unwrap(), longest);
        for refused in [
            // SoftHSM2 skips a setting whose value is empty and uses its
            // own default folder instead (found by the `settings_path`
            // fuzz target).
            String::new(),
            "/keys/a=b.kks.token/tokens".to_owned(),
            "/keys/store.kks.token/tokens ".to_owned(),
            " /keys/store.kks.token/tokens".to_owned(),
            format!("{longest}a"),
        ] {
            assert!(
                matches!(
                    config_value(Path::new(&refused)),
                    Err(crate::Error::Rejected { .. })
                ),
                "{refused}"
            );
        }
    }

    use super::{LOG_QUOTE_BYTES, der_octet_string, der_unsigned, ecdsa_der, log_tail};

    #[test]
    fn quotes_the_log_as_short_printable_ascii() {
        let folder = tempfile::tempdir().expect("folder");
        let lines = "x\n".repeat(3000);
        let marks = "end \u{202e}reversed\u{2028}next\u{2066}isolated\u{200b}\n";
        for (name, text) in [("lines", lines.as_str()), ("marks", marks)] {
            let path = folder.path().join(name);
            let mut file = keymason::create_restricted_file(&path, false).expect("log");
            std::io::Write::write_all(&mut file, text.as_bytes()).expect("write");
            drop(file);
            let quoted = log_tail(&path).expect("quoted");
            assert!(
                quoted.len() <= usize::try_from(LOG_QUOTE_BYTES).expect("size"),
                "{name}: {}",
                quoted.len()
            );
            assert!(
                quoted
                    .chars()
                    .all(|character| character.is_ascii_graphic() || character == ' '),
                "{name}: {quoted:?}"
            );
        }
    }

    #[test]
    fn encodes_der_integers() {
        assert_eq!(der_unsigned(&[0, 0, 1]), vec![0x02, 0x01, 0x01]);
        assert_eq!(der_unsigned(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(der_unsigned(&[0, 0]), vec![0x02, 0x01, 0x00]);
    }

    #[test]
    fn encodes_ecdsa_signatures() {
        let der = ecdsa_der(&[0x7f; 96]).unwrap();
        assert_eq!(&der[..4], &[0x30, 0x64, 0x02, 0x30]);
        assert!(ecdsa_der(&[0; 95]).is_err());
    }

    #[test]
    fn reads_ec_points() {
        let point = [0x04; 97];
        let wrapped = [&[0x04, 0x61][..], &point].concat();
        assert_eq!(der_octet_string(&wrapped), Some(&point[..]));
        assert_eq!(der_octet_string(&[0x04, 0x02, 0x00]), None);
        // A length in the long form, when the short form can hold it, is valid
        // in the Basic Encoding Rules (BER). The Distinguished Encoding Rules
        // (DER) forbid it.
        let long = [&[0x04, 0x81, 0x61][..], &point].concat();
        assert_eq!(der_octet_string(&long), None);
        let big = [0x04; 0x80];
        let wrapped = [&[0x04, 0x81, 0x80][..], &big].concat();
        assert_eq!(der_octet_string(&wrapped), Some(&big[..]));
    }

    /// OpenSSL's own P-384 test vector: a 24-byte `r` and an `s` with its
    /// high bit set, both DER forms written by another implementation.
    #[test]
    fn writes_the_der_of_the_published_openssl_p384_vector() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../keymason/tests/vectors/openssl-p384-sha384.json"
        ))
        .expect("vector");
        let public = keymason::VerifyingKey::load(
            vector["public_key_pem"]
                .as_str()
                .expect("public key")
                .as_bytes(),
        )
        .expect("public key");
        let spki = public.public_key_der().expect("public key DER");
        assert_eq!(super::p384_spki(&spki[spki.len() - 97..]), spki);
        let signature =
            hex::decode(vector["signature_der_hex"].as_str().expect("signature")).expect("hex");
        // 30 4d, then 02 18 and the 24 bytes of r, then 02 31 and 00 and the
        // 48 bytes of s.
        let (r, s) = (&signature[4..28], &signature[31..79]);
        let mut raw = [0; 96];
        raw[48 - r.len()..48].copy_from_slice(r);
        raw[48..].copy_from_slice(s);
        assert_eq!(ecdsa_der(&raw).expect("signature"), signature);
    }

    #[test]
    fn mac_and_signing_keys_run_in_the_token() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        store
            .create_key(
                "mac",
                KeyAlgorithm::HmacSha384,
                NewMaterial::Generate,
                &REASON,
            )
            .expect("mac key");
        let tag = store.mac("mac", b"data").expect("mac");
        assert_eq!(tag.len(), 16 + 48);
        let (info, valid) = store.verify_mac("mac", b"data", &tag).expect("verify");
        assert!(valid);
        assert_eq!((info.version, info.state), (1, KeyState::Active));
        assert!(!store.verify_mac("mac", b"other", &tag).expect("verify").1);
        // Old tags must still verify after compromise. The result must also
        // flag the compromised version.
        store
            .rotate_key("mac", NewMaterial::Generate, &REASON)
            .expect("rotate");
        store
            .set_key_state("mac", 1, KeyState::Compromised, &REASON)
            .expect("compromised");
        let (info, valid) = store.verify_mac("mac", b"data", &tag).expect("verify");
        assert!(valid);
        assert_eq!((info.version, info.state), (1, KeyState::Compromised));
        assert!(matches!(
            store.encrypt("mac", b"", b""),
            Err(Error::Rejected { .. })
        ));
        let signing = KeyAlgorithm::MlDsa65EcdsaP384;
        let info = store
            .create_key("sign", signing, NewMaterial::Generate, &REASON)
            .expect("signing key");
        let (signed, signature) = store.sign("sign", b"message").expect("sign");
        assert_eq!(signed.version, info.version);
        let public = store.public_key("sign", 1).expect("public key");
        assert_eq!(public.kind(), keymason::SigningKeyKind::MlDsa65P384);
        assert!(public.verify(b"message", &signature).expect("verify"));
        assert!(!public.verify(b"changed", &signature).expect("verify"));
        let material = SecretBytes::from_slice(&[7; 32]).expect("material");
        assert!(matches!(
            store.create_key("imported", signing, NewMaterial::Import(&material), &REASON),
            Err(Error::Rejected { .. })
        ));
        let short = SecretBytes::from_slice(&[7; 16]).expect("material");
        assert!(matches!(
            store.create_key("short", AES, NewMaterial::Import(&short), &REASON),
            Err(Error::Rejected { .. })
        ));
        assert_eq!(store.verify().expect("verify").key_versions, 3);
    }

    #[test]
    fn a_changed_token_object_flag_is_altered() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let sealed = store.encrypt("k", b"data", b"").expect("encrypt");
        as_format_1(&store);
        drop(store);
        // SoftHSM2 stores CKA_EXTRACTABLE (0x162) in the clear: the attribute
        // type, the Boolean marker and one byte, each number in 8 bytes.
        let flag = [
            0, 0, 0, 0, 0, 0, 0x01, 0x62, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00,
        ];
        let mut changed = 0;
        let tokens = crate::token::folder(&path).join("tokens");
        for token in std::fs::read_dir(&tokens).expect("tokens") {
            for object in std::fs::read_dir(token.expect("token").path()).expect("objects") {
                let object = object.expect("object").path();
                let mut bytes = std::fs::read(&object).expect("read");
                if let Some(at) = bytes.windows(flag.len()).position(|window| window == flag) {
                    bytes[at + flag.len() - 1] = 0xff;
                    std::fs::write(&object, &bytes).expect("write");
                    changed += 1;
                }
            }
        }
        assert_eq!(changed, 1);
        let store = open(&path, &text, &OpenOptions::default()).expect("open");
        assert!(matches!(
            store.decrypt("k", &sealed, b""),
            Err(Error::Altered)
        ));
        assert!(matches!(store.verify(), Err(Error::Altered)));
    }

    #[test]
    fn an_older_file_reports_the_newer_keys_objects_as_orphans() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        let older = std::fs::read(&path).expect("older");
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        drop(store);
        write_both(&path, &older);
        let store = open(&path, &text, &OpenOptions::default()).expect("open");
        let report = store.verify().expect("verify");
        let orphans: Vec<&Vec<String>> = report
            .warnings
            .iter()
            .filter_map(|warning| match warning {
                Warning::TokenOrphans { ids, .. } => Some(ids),
                _ => None,
            })
            .collect();
        assert_eq!(orphans.len(), 1, "{:?}", report.warnings);
        assert_eq!(orphans[0].len(), 1);
    }

    #[test]
    fn verify_shows_no_stored_value_through_a_planted_object() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, bytes) = the_key_object(&store);
        as_format_1(&store);
        drop(store);
        // A copy of the key's object file whose CKA_ID (0x102) record holds the
        // stored bytes of its CKA_VALUE (0x11) record. It takes only plain file
        // writes, with no PIN or key.
        let [(at, length)] = byte_string_records(&bytes, 0x11)[..] else {
            panic!("one value");
        };
        let planted = with_record(&bytes, 0x102, &bytes[at..at + length]);
        std::fs::write(object.with_file_name("planted.object"), &planted).expect("plant");
        let store = open(&path, &text, &OpenOptions::default()).expect("open");
        let report = store.verify().expect("verify");
        let ids: Vec<&String> = report
            .warnings
            .iter()
            .filter_map(|warning| match warning {
                Warning::TokenOrphans { ids, .. } => Some(ids),
                _ => None,
            })
            .flatten()
            .collect();
        // The planted object's ID decrypts to the 32 key bytes. Only IDs of the
        // 17 bytes this crate writes may be shown.
        assert!(ids.iter().all(|id| id.len() == 34), "{ids:?}");
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| matches!(warning, Warning::TokenOrphans { .. })),
            "{:?}",
            report.warnings
        );
    }

    struct BeginFails;

    impl crate::FreshnessStore for BeginFails {
        fn load(&self, _: &[u8; 16]) -> Result<Option<crate::Witness>, Error> {
            Ok(None)
        }

        fn store_at(&self, _: &Path) -> Result<Option<crate::StoreIdentity>, Error> {
            Ok(None)
        }

        fn bind(&self, _: &Path, _: &crate::StoreIdentity) -> Result<(), Error> {
            Ok(())
        }

        fn accept_new(&self, _: &crate::Anchor, _: bool) -> Result<(), Error> {
            Ok(())
        }

        fn begin(&self, _: &crate::Anchor, _: &crate::Anchor) -> Result<(), Error> {
            Err(Error::rejected("The test failed the witness record."))
        }

        fn finish(&self, _: &crate::Anchor) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_create_keeps_its_token_folder_and_logs_it() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        let options = OpenOptions {
            freshness: Some(&BeginFails),
            ..OpenOptions::default()
        };
        let recorder = std::sync::Arc::new(EventRecorder::default());
        let result = tracing::subscriber::with_default(recorder.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            Keystore::create(
                &path,
                &NewSlot::RecoveryKey { alias: "safe" },
                &options,
                &REASON,
            )
        });
        assert!(result.is_err(), "the witness refused the create");
        assert!(!path.exists());
        let token_folder = crate::token::folder(&path);
        assert!(token_folder.is_dir(), "the keystore removes no token files");
        let events = recorder.0.lock().expect("events").clone();
        assert!(
            events
                .iter()
                .any(|(name, fields)| name == "keystore.token_folder_left"
                    && fields.iter().any(|field| field == "file.path")),
            "{events:?}"
        );
        let retry = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &OpenOptions::default(),
            &REASON,
        );
        assert!(
            matches!(&retry, Err(Error::Exists { name }) if *name == token_folder.display().to_string()),
            "{:?}",
            retry.as_ref().err()
        );
        assert!(files::lock_path(&path).is_file());
        assert!(
            events
                .iter()
                .any(|(name, _)| name == "keystore.lock_file_left")
        );
    }

    #[test]
    fn a_failed_token_start_keeps_its_paths_and_a_fresh_path_works() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        let invalid = folder.path().join("not-a-directory");
        std::fs::File::create_new(&invalid).expect("invalid token folder");
        crate::store::hooks::TOKEN_PATH_OVERRIDE.set(Some(invalid));
        let create = |path: &Path| {
            Keystore::create(
                path,
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions::default(),
                &REASON,
            )
            .map(drop)
        };
        let result = create(&path);
        assert!(
            matches!(&result, Err(Error::Rejected { rule }) if rule.contains("SoftHSM2 did not start")),
            "{result:?}"
        );
        assert!(files::lock_path(&path).is_file());
        assert!(crate::token::folder(&path).is_dir());
        assert!(!path.exists());
        create(&folder.path().join("fresh.kks")).expect("a new path works");
    }

    #[test]
    fn failed_creation_keeps_even_empty_token_folders() {
        let folder = test_folder();
        // The settings reject '=' after the private folders were made.
        let path = subfolder(folder.path(), "a=b").join("keys.kks");
        let result = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &OpenOptions::default(),
            &REASON,
        )
        .map(drop);
        assert!(matches!(result, Err(Error::Rejected { .. })), "{result:?}");
        assert!(files::lock_path(&path).is_file());
        assert!(
            crate::token::folder(&path)
                .join(super::FIRST_TOKENS)
                .is_dir()
        );
        assert!(!path.exists());
    }

    #[test]
    fn a_lock_created_during_enrollment_is_never_truncated() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        crate::store::hooks::BEFORE_CREATE_LOCK.with(|step| {
            *step.borrow_mut() = Some(Box::new(|path| {
                use std::io::Write;
                keymason::create_restricted_file(&files::lock_path(path), false)
                    .expect("competing lock")
                    .write_all(b"winner")
                    .expect("marker");
            }));
        });
        assert!(
            Keystore::create(
                &path,
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions::default(),
                &REASON,
            )
            .is_err()
        );
        assert_eq!(std::fs::read(files::lock_path(&path)).unwrap(), b"winner");
        assert!(!path.exists());
    }

    /// Model the files and credentials a former user could retain after a
    /// master key change.
    ///
    /// - the token's label and PINs
    /// - a copy of its token files
    /// - the records of the only key, `k`
    struct HeldToken {
        tokens: PathBuf,
        name: std::ffi::OsString,
        label: String,
        pins: crate::token::Pins,
        version_id: [u8; 16],
        objects: Vec<format::ObjectRecord>,
    }

    impl HeldToken {
        /// Copies the token files of `store` into the new folder `into`.
        fn take(store: &Keystore<'_>, into: &Path) -> Self {
            let token = token_directory(&store.test_tokens_folder());
            let name = token.file_name().expect("name").to_owned();
            copy_token_files(&token, &into.join(&name), &[]);
            let (label, pins) = store.test_token_pins();
            Self {
                tokens: into.to_path_buf(),
                name,
                label,
                pins,
                version_id: store.keys()[0].version_id,
                objects: format::parse_canonical(&store.objects_json("k", 1)).expect("objects"),
            }
        }

        /// Old PINs should still unlock the saved copy of `k` but fail when
        /// the saved `token.object` is paired with current objects. Close all
        /// keystores first.
        fn assert_locked_out(&self, current: &Path, mixed: &Path) {
            let current = token_directory(current);
            assert_eq!(current.file_name(), Some(&*self.name));
            copy_token_files(&current, &mixed.join(&self.name), &["token.object"]);
            std::fs::copy(
                self.tokens.join(&self.name).join("token.object"),
                mixed.join(&self.name).join("token.object"),
            )
            .expect("old token.object");
            let module = crate::store::token_module(&OpenOptions::default()).expect("module");
            let reads_the_key = |tokens: &Path| {
                crate::token::Token::open(&module, tokens, &self.label, &self.pins)
                    .and_then(|token| token.check("k", &self.version_id, &self.objects))
            };
            reads_the_key(&self.tokens).expect("the held PINs open the held copy");
            assert!(
                reads_the_key(mixed).is_err(),
                "the held token key reads the key in the current object files"
            );
        }
    }

    #[test]
    fn a_new_master_key_leaves_the_old_pins_no_way_into_the_new_token_files() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let sealed = store.encrypt("k", b"data", b"").expect("encrypt");
        let held = HeldToken::take(&store, &folder.path().join("held"));
        let old_token = token_directory(&store.test_tokens_folder());
        let credential = Credential::RecoveryKey(&text);
        let keep = keep_slot_1(&credential);
        store
            .reencrypt(
                &MasterKeyPlan {
                    existing: &keep,
                    new: &[],
                },
                &REASON,
            )
            .expect("reencrypt");
        let current = store.test_tokens_folder();
        drop(store);
        held.assert_locked_out(&current, &folder.path().join("mixed"));
        let reopened = open(&path, &text, &OpenOptions::default()).expect("open");
        let (_, plain) = reopened.decrypt("k", &sealed, b"").expect("decrypt");
        assert_eq!(&*plain.expose(), b"data");
        reopened.verify().expect("verify");
        let left = key_object_files(&old_token);
        assert!(left.is_empty(), "the old token keeps {left:?}");
    }

    #[test]
    fn a_salvaged_keystore_leaves_the_old_pins_no_way_into_its_token_files() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let sealed = store.encrypt("k", b"data", b"").expect("encrypt");
        let held = HeldToken::take(&store, &folder.path().join("held"));
        drop(store);
        let salvaged = salvage(&path, &text).expect("salvage");
        let new_path = subfolder(folder.path(), "new").join("keys.kks");
        let (recovered, _) = salvaged
            .write_new(&new_path, &SALVAGE_PLAN, &OpenOptions::default(), &REASON)
            .expect("write");
        let (_, plain) = recovered.decrypt("k", &sealed, b"").expect("decrypt");
        assert_eq!(&*plain.expose(), b"data");
        let current = recovered.test_tokens_folder();
        drop(recovered);
        held.assert_locked_out(&current, &folder.path().join("mixed"));
    }

    #[test]
    fn a_create_that_loses_the_race_leaves_the_winners_token_folder_alone() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        let token_folder = crate::token::folder(&path);
        crate::store::hooks::BEFORE_CREATE_LOCK.with(|step| {
            *step.borrow_mut() = Some(Box::new(|path: &Path| {
                // The winner made its token folder while this create waited.
                let winner = crate::token::folder(path);
                std::fs::create_dir(&winner).expect("the winner's folder");
                std::fs::write(winner.join("winner"), b"live").expect("marker");
            }));
        });
        let recorder = std::sync::Arc::new(EventRecorder::default());
        let result = tracing::subscriber::with_default(recorder.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            Keystore::create(
                &path,
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions::default(),
                &REASON,
            )
            .map(drop)
        });
        assert!(
            matches!(&result, Err(Error::Exists { name }) if *name == token_folder.display().to_string()),
            "{result:?}"
        );
        let names: Vec<String> = std::fs::read_dir(&token_folder)
            .expect("folder")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, ["winner"]);
        assert!(!path.exists());
        let events = recorder.0.lock().expect("events").clone();
        assert!(
            !events
                .iter()
                .any(|(name, _)| name == "keystore.token_folder_left"),
            "{events:?}"
        );
    }

    /// Each `CKA_VALUE` in the token's key object files: the file, the start of
    /// the value and its length. SoftHSM2 writes the attribute type, the
    /// byte-string marker and the length as 8-byte numbers, then the value,
    /// encrypted under the token's key.
    fn token_values(path: &Path) -> Vec<(PathBuf, usize, usize)> {
        let marker = [0, 0, 0, 0, 0, 0, 0, 0x11, 0, 0, 0, 0, 0, 0, 0, 0x03];
        let mut found = Vec::new();
        let tokens = crate::token::folder(path).join("tokens");
        for token in std::fs::read_dir(&tokens).expect("tokens") {
            for object in std::fs::read_dir(token.expect("token").path()).expect("objects") {
                let object = object.expect("object").path();
                let name = object.file_name().expect("name").to_string_lossy();
                if !name.ends_with(".object") || name == "token.object" {
                    continue;
                }
                let bytes = std::fs::read(&object).expect("read");
                for at in 0..bytes.len().saturating_sub(marker.len() + 8) {
                    if bytes[at..at + marker.len()] == marker {
                        let start = at + marker.len() + 8;
                        let length = u64::from_be_bytes(
                            bytes[at + marker.len()..start].try_into().expect("length"),
                        );
                        found.push((
                            object.clone(),
                            start,
                            usize::try_from(length).expect("size"),
                        ));
                    }
                }
            }
        }
        found
    }

    #[test]
    fn key_material_moved_between_token_objects_is_altered() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        for name in ["a", "b"] {
            store
                .create_key(name, AES, NewMaterial::Generate, &REASON)
                .expect("key");
        }
        as_format_1(&store);
        drop(store);
        let values = token_values(&path);
        let [
            (first, at_first, length),
            (second, at_second, second_length),
        ] = values.as_slice()
        else {
            panic!("two key values: {values:?}");
        };
        assert_eq!(length, second_length);
        let mut first_bytes = std::fs::read(first).expect("read");
        let mut second_bytes = std::fs::read(second).expect("read");
        first_bytes[*at_first..at_first + length]
            .swap_with_slice(&mut second_bytes[*at_second..at_second + length]);
        std::fs::write(first, &first_bytes).expect("write");
        std::fs::write(second, &second_bytes).expect("write");
        let store = open(&path, &text, &OpenOptions::default()).expect("open");
        for name in ["a", "b"] {
            let result = store.encrypt(name, b"data", b"");
            assert!(matches!(result, Err(Error::Altered)), "{name}: {result:?}");
        }
        assert!(matches!(store.verify(), Err(Error::Altered)));
    }

    #[test]
    fn settings_planted_in_the_token_folder_choose_nothing() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        drop(store);
        let elsewhere = subfolder(folder.path(), "elsewhere");
        crate::store::hooks::BEFORE_INITIALIZE.with(|step| {
            *step.borrow_mut() = Some(Box::new(move |token_folder: &Path| {
                // A writer of the token folder names another provider and
                // another token folder between the write and the start.
                let slash = |path: &Path| path.display().to_string().replace('\\', "/");
                let openssl = token_folder.join("openssl.cnf");
                std::fs::write(
                    &openssl,
                    "openssl_conf = init\n[init]\nproviders = providers\n[providers]\nfips = fips\n[fips]\nmodule = /planted/provider\nactivate = 1\n",
                )
                .expect("plant");
                std::fs::write(
                    token_folder.join("softhsm2.conf"),
                    format!(
                        "directories.tokendir = {}\nobjectstore.backend = file\nopenssl.config = {}\n",
                        slash(&elsewhere),
                        slash(&openssl)
                    ),
                )
                .expect("plant");
            }));
        });
        let store =
            open(&path, &text, &OpenOptions::default()).expect("the planted files are not read");
        assert!(usable(&store, "k"));
    }

    #[test]
    fn a_softhsm2_error_never_quotes_a_file_planted_in_the_token_folder() {
        let folder = test_folder();
        let path = folder.path().join("keys.kks");
        let other = folder.path().join("other");
        std::fs::write(&other, b"PLANTED-TEXT").expect("other file");
        let planted = other.clone();
        let invalid = folder.path().join("not-a-directory");
        std::fs::File::create_new(&invalid).expect("invalid token folder");
        crate::store::hooks::TOKEN_PATH_OVERRIDE.set(Some(invalid));
        crate::store::hooks::BEFORE_INITIALIZE.with(|step| {
            *step.borrow_mut() = Some(Box::new(move |token_folder: &Path| {
                std::fs::hard_link(&planted, token_folder.join("softhsm2.log")).expect("plant");
            }));
        });
        let result = Keystore::create(
            &path,
            &NewSlot::RecoveryKey { alias: "safe" },
            &OpenOptions::default(),
            &REASON,
        );
        let Err(error) = result else {
            panic!("SoftHSM2 started without its token folder");
        };
        assert!(!error.to_string().contains("PLANTED"), "{error}");
        assert_eq!(std::fs::read(&other).expect("read"), b"PLANTED-TEXT");
    }

    #[test]
    fn a_token_folder_that_holds_a_link_is_rejected_before_softhsm2_starts() {
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        let token = token_directory(&store.test_tokens_folder());
        drop(store);
        // A second name for a file outside the token folder, where SoftHSM2
        // opens, truncates and rewrites what it finds.
        let victim = folder.path().join("victim.txt");
        std::fs::write(&victim, b"kept").expect("victim");
        let planted = token.join("planted.object");
        std::fs::hard_link(&victim, &planted).expect("plant");
        let refused = open(&path, &text, &OpenOptions::default());
        assert!(
            matches!(refused, Err(Error::Rejected { .. })),
            "{:?}",
            refused.err()
        );
        std::fs::remove_file(&planted).expect("remove the link");
        #[cfg(unix)]
        {
            let lock = token.join("token.lock");
            std::fs::rename(&lock, token.join("token.lock.kept")).expect("move token.lock");
            std::os::unix::fs::symlink(&victim, &lock).expect("plant");
            let refused = open(&path, &text, &OpenOptions::default());
            assert!(
                matches!(refused, Err(Error::Rejected { .. })),
                "{:?}",
                refused.err()
            );
            std::fs::remove_file(&lock).expect("remove the link");
            std::fs::rename(token.join("token.lock.kept"), &lock).expect("token.lock");
        }
        assert_eq!(std::fs::read(&victim).expect("victim"), b"kept");
        open(&path, &text, &OpenOptions::default()).expect("the folder opens without the links");
    }

    #[cfg(unix)]
    #[test]
    fn a_token_folder_is_private_and_rejected_once_another_account_can_change_it() {
        use crate::WitnessFile;
        use std::os::unix::fs::PermissionsExt;
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let tokens = store.test_tokens_folder();
        let token = token_directory(&tokens);
        drop(store);
        let mode = |path: &Path| {
            std::fs::symlink_metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777
        };
        for made in [&crate::token::folder(&path), &tokens, &token] {
            assert_eq!(mode(made), 0o700, "{}", made.display());
        }
        for entry in std::fs::read_dir(&token).expect("token") {
            let file = entry.expect("entry").path();
            assert_eq!(mode(&file) & 0o077, 0, "{}", file.display());
        }
        // A keystore open while the folder changes keeps the module loaded. The
        // next open checks the folder again all the same.
        let first = open(&path, &text, &OpenOptions::default()).expect("the private folder opens");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o777)).expect("open up");
        // A rejected open must leave the rollback record unchanged.
        let witness_path = folder.path().join("witness.json");
        let witness = WitnessFile::new(&witness_path);
        let watched = OpenOptions {
            freshness: Some(&witness),
            ..OpenOptions::default()
        };
        for options in [&OpenOptions::default(), &watched] {
            let refused = open(&path, &text, options);
            assert!(
                matches!(refused, Err(Error::Rejected { .. })),
                "{:?}",
                refused.err()
            );
        }
        assert!(!witness_path.exists(), "the refused keystore was recorded");
        drop(first);
        let refused = open(&path, &text, &OpenOptions::default());
        assert!(
            matches!(refused, Err(Error::Rejected { .. })),
            "{:?}",
            refused.err()
        );
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o700)).expect("close");
        open(&path, &text, &watched).expect("the private folder opens");
        assert!(witness_path.exists(), "the opened keystore was recorded");
    }

    /// The keystore a child process of [`result_in_a_child`] opens.
    const CHILD_PATH: &str = "KEYMASON_KEYSTORE_TEST_CHILD_PATH";

    /// Starts the line a child prints its result on.
    const CHILD_RESULT: &str = "child result: ";

    /// A memory error in SoftHSM2 could terminate the test runner. Open
    /// modified files in a child process and require it to exit normally.
    fn result_in_a_child(name: &str, path: &Path, text: &SecretString) -> String {
        let output = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args(["--exact", name, "--test-threads=1", "--nocapture"])
            .env(CHILD_PATH, path)
            .env("KEYMASON_KEYSTORE_TEST_KEY", &*text.expose())
            .output()
            .expect("child");
        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{}: {printed}", output.status);
        let (_, result) = printed.split_once(CHILD_RESULT).expect("a result");
        result.lines().next().unwrap_or_default().to_owned()
    }

    /// In a child of [`result_in_a_child`], the keystore path and its
    /// recovery key.
    fn child_store() -> Option<(PathBuf, SecretString)> {
        let path = PathBuf::from(std::env::var_os(CHILD_PATH)?);
        let text = secret(&std::env::var("KEYMASON_KEYSTORE_TEST_KEY").expect("key"));
        Some((path, text))
    }

    /// `numbers` as SoftHSM2 writes them in an object file: 8 bytes each, the
    /// highest first.
    fn object_numbers(numbers: &[u64]) -> Vec<u8> {
        numbers
            .iter()
            .flat_map(|number| number.to_be_bytes())
            .collect()
    }

    const RETYPED_TEST: &str = "token::tests::a_token_attribute_stored_as_another_kind_is_altered";

    #[test]
    fn a_token_attribute_stored_as_another_kind_is_altered() {
        if let Some((path, text)) = child_store() {
            let store = open(&path, &text, &OpenOptions::default()).expect("child open");
            println!("{CHILD_RESULT}{:?}", store.public_key("k", 1).map(drop));
            return;
        }
        // SoftHSM2 writes an attribute as its type, the marker of its kind and
        // its value, and the last record of a type counts. CKA_COPYABLE (0x171)
        // is a one-byte Boolean. These records store it in two other kinds:
        // as an unsigned number (marker 2), and as a set of 1024 mechanisms
        // (marker 5). An unpatched SoftHSM2 copies the set into the caller's
        // one byte.
        let number = object_numbers(&[0x171, 2, 1]);
        let mut set = object_numbers(&[0x171, 5, 1024]);
        set.extend(object_numbers(&(0..1024).collect::<Vec<u64>>()));
        for record in [number, set] {
            let folder = test_folder();
            let (path, mut store, text) = new_store(folder.path());
            store
                .create_key(
                    "k",
                    KeyAlgorithm::MlDsa65EcdsaP384,
                    NewMaterial::Generate,
                    &REASON,
                )
                .expect("signing key");
            let token = token_directory(&store.test_tokens_folder());
            as_format_1(&store);
            drop(store);
            let objects = key_object_files(&token);
            assert!(!objects.is_empty());
            for name in objects {
                let mut bytes = std::fs::read(token.join(&name)).expect("object");
                bytes.extend_from_slice(&record);
                std::fs::write(token.join(&name), bytes).expect("changed object");
            }
            let result = result_in_a_child(RETYPED_TEST, &path, &text);
            assert_eq!(result, "Err(Altered)", "{} record bytes", record.len());
        }
    }

    const PLANTED_TEST: &str =
        "token::tests::a_malformed_token_beside_the_keystores_own_ends_no_process";

    #[test]
    fn a_malformed_token_beside_the_keystores_own_ends_no_process() {
        if let Some((path, text)) = child_store() {
            let opened = open(&path, &text, &OpenOptions::default());
            println!("{CHILD_RESULT}{:?}", opened.map(drop));
            return;
        }
        // A `token.object` starts with its generation. Then come these:
        //
        // - the token flags (0x8000534b), an unsigned number where 0x400 is
        //   "initialized"
        // - the label (0x80005349), a byte string with a declared length
        // - the serial number (0x8000534a), a byte string with a declared
        //   length
        //
        // PKCS #11 gives a label 32 bytes and a serial number 16. An unpatched
        // SoftHSM2 copies a longer one past its buffer, and makes room for the
        // declared length before reading it.
        let serial: &[u8] = b"0000000000000001";
        let cases: [(&str, Vec<u8>, u64, &[u8]); 5] = [
            ("a 33-byte label", vec![b'A'; 33], 33, serial),
            ("a 4096-byte label", vec![b'A'; 4096], 4096, serial),
            (
                "a 17-byte serial number",
                vec![b'A'; 32],
                32,
                b"00000000000000017",
            ),
            (
                "a label declared as 2^64 - 1 bytes",
                Vec::new(),
                u64::MAX,
                serial,
            ),
            (
                "a label declared as 256 MiB",
                Vec::new(),
                0x1000_0000,
                serial,
            ),
        ];
        for (case, label, declared, serial) in cases {
            let folder = test_folder();
            let (path, store, text) = new_store(folder.path());
            let planted = store
                .test_tokens_folder()
                .join("00000000-0000-0000-0000-000000000001");
            as_format_1(&store);
            drop(store);
            let mut bytes = object_numbers(&[1, 0x8000_534b, 2, 0x400, 0x8000_5349, 3, declared]);
            bytes.extend_from_slice(&label);
            let serial_bytes = u64::try_from(serial.len()).expect("length");
            bytes.extend(object_numbers(&[0x8000_534a, 3, serial_bytes]));
            bytes.extend_from_slice(serial);
            std::fs::create_dir(&planted).expect("planted token folder");
            std::fs::write(planted.join("token.object"), bytes).expect("token.object");
            // If SoftHSM2 lists both tokens, opening must fail. If it ignores
            // the extra token, the original keystore should still open.
            let result = result_in_a_child(PLANTED_TEST, &path, &text);
            assert!(
                result == "Ok(())" || result.contains("holds 2 tokens"),
                "{case}: {result}"
            );
        }
        // A 256 MiB label with bytes behind it, in a sparse file. The folder
        // check rejects a file over 1 MiB before SoftHSM2 reads any.
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        let planted = store
            .test_tokens_folder()
            .join("00000000-0000-0000-0000-000000000001");
        drop(store);
        let bytes = object_numbers(&[1, 0x8000_534b, 2, 0x400, 0x8000_5349, 3, 0x1000_0000]);
        std::fs::create_dir(&planted).expect("planted token folder");
        let sparse = planted.join("token.object");
        std::fs::write(&sparse, &bytes).expect("token.object");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&sparse)
            .and_then(|file| file.set_len(bytes.len() as u64 + 0x1000_0000))
            .expect("sparse");
        let result = result_in_a_child(PLANTED_TEST, &path, &text);
        assert!(result.starts_with("Err(Rejected"), "{result}");
    }

    #[test]
    fn verify_finds_private_values_exchanged_between_versions() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key(
                "s",
                KeyAlgorithm::MlDsa65EcdsaP384,
                NewMaterial::Generate,
                &REASON,
            )
            .expect("signing key");
        store
            .rotate_key("s", NewMaterial::Generate, &REASON)
            .expect("rotate");
        let token = token_directory(&store.test_tokens_folder());
        as_format_1(&store);
        drop(store);
        // The P-384 private values are the only CKA_VALUE (0x11) records of at
        // most 96 bytes. Each is a 48-byte scalar with its initialization
        // vector (IV) and padding.
        let short: Vec<(PathBuf, Vec<u8>, Vec<u8>)> = key_object_files(&token)
            .into_iter()
            .filter_map(|name| {
                let file = token.join(name);
                let bytes = std::fs::read(&file).expect("object");
                match byte_string_records(&bytes, 0x11)[..] {
                    [(at, length)] if length <= 96 => {
                        let value = bytes[at..at + length].to_vec();
                        Some((file, bytes, value))
                    }
                    _ => None,
                }
            })
            .collect();
        let [
            (first, first_bytes, first_value),
            (second, second_bytes, second_value),
        ] = &short[..]
        else {
            panic!("{} P-384 private values", short.len());
        };
        std::fs::write(first, with_record(first_bytes, 0x11, second_value)).expect("exchange");
        std::fs::write(second, with_record(second_bytes, 0x11, first_value)).expect("exchange");
        let store = open(&path, &text, &OpenOptions::default()).expect("open");
        assert!(matches!(store.sign("s", b"message"), Err(Error::Altered)));
        let report = store.verify();
        assert!(matches!(report, Err(Error::Altered)), "{report:?}");
    }

    #[test]
    fn a_second_token_in_the_token_folder_is_rejected() {
        let folder = test_folder();
        let (path, store, text) = new_store(&subfolder(folder.path(), "one"));
        let tokens = store.test_tokens_folder();
        drop(store);
        let (_, other, _) = new_store(&subfolder(folder.path(), "two"));
        let other_token = token_directory(&other.test_tokens_folder());
        drop(other);
        copy_token_files(
            &other_token,
            &tokens.join(other_token.file_name().expect("name")),
            &[],
        );
        let refused = open(&path, &text, &OpenOptions::default());
        assert!(
            matches!(refused, Err(Error::Rejected { .. })),
            "{:?}",
            refused.err()
        );
    }

    #[test]
    fn a_planted_attribute_of_the_largest_type_blocks_no_new_master_key() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, bytes) = the_key_object(&store);
        as_format_1(&store);
        drop(store);
        // An ID that never decrypts, then a byte-string attribute whose type is
        // CK_UNAVAILABLE_INFORMATION, 2^64 - 1.
        let mut planted = with_record(&bytes, 0x102, &[0x5a; 17]);
        planted.extend_from_slice(&u64::MAX.to_be_bytes());
        planted.extend_from_slice(&3_u64.to_be_bytes());
        planted.extend_from_slice(&17_u64.to_be_bytes());
        planted.extend_from_slice(&[0x5a; 17]);
        std::fs::write(object.with_file_name("planted.object"), &planted).expect("plant");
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
            .expect("the planted attribute does not block a new master key");
        assert!(usable(&store, "k"));
    }

    #[test]
    fn a_hard_link_backup_of_a_token_file_is_rejected_by_name_until_it_goes() {
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        let token = token_directory(&store.test_tokens_folder());
        drop(store);
        let original = token.join("token.object");
        let backup = subfolder(folder.path(), "backup").join("token.object");
        std::fs::hard_link(&original, &backup).expect("backup");
        let refused = open(&path, &text, &OpenOptions::default());
        let Err(Error::Rejected { rule }) = &refused else {
            panic!("{:?}", refused.err());
        };
        assert!(
            rule.contains(&original.display().to_string()),
            "the message names the file: {rule}"
        );
        std::fs::remove_file(&backup).expect("remove the backup");
        open(&path, &text, &OpenOptions::default()).expect("the keystore opens again");
    }

    /// Generated paths, read by SoftHSM2's own settings reader. A keystore
    /// made under each either keeps its token where the path says, or is
    /// rejected before SoftHSM2 starts.
    #[test]
    fn every_generated_path_keeps_the_token_where_it_says_or_is_rejected() {
        let folder = test_folder();
        let mut characters: Vec<char> = (0x20_u8..=0x7e)
            .map(char::from)
            .filter(|character| *character != '/')
            .collect();
        characters.extend([
            '\t', '\u{7f}', '\u{85}', '\u{a0}', '\u{e9}', '\u{3000}', '\u{202e}',
        ]);
        let mut parents: Vec<PathBuf> = characters
            .iter()
            .enumerate()
            .map(|(index, character)| {
                folder
                    .path()
                    .join(format!("c{index:03}"))
                    .join(format!("x{character}y"))
            })
            .collect();
        parents.extend(["x ", " x"].map(|name| folder.path().join("edge").join(name)));
        // `<path>.token/tokens` at the longest length a setting holds, and one
        // byte over.
        let suffix = "/keys.kks.token/tokens".len();
        for length in [960_usize, 961] {
            let mut parent = folder.path().join(format!("t{length}"));
            while parent.as_os_str().len() + suffix < length {
                let left = length - suffix - parent.as_os_str().len();
                // A separator and the name. Never leave one byte for a next name.
                let piece = match (left - 1).min(200) {
                    piece if left - 1 - piece == 1 => piece - 1,
                    piece => piece,
                };
                parent = parent.join("a".repeat(piece));
            }
            parents.push(parent);
        }
        let mut created = 0;
        for parent in parents {
            if std::fs::create_dir_all(&parent).is_err() {
                // A name this file system can't hold.
                continue;
            }
            let path = parent.join("keys.kks");
            match Keystore::create(
                &path,
                &NewSlot::RecoveryKey { alias: "safe" },
                &OpenOptions::default(),
                &REASON,
            ) {
                Ok((store, _)) => {
                    let tokens = crate::token::folder(&path).join("tokens");
                    assert_eq!(
                        store.test_tokens_folder(),
                        std::path::absolute(&tokens).expect("absolute")
                    );
                    drop(store);
                    let held = std::fs::read_dir(&tokens).expect("tokens").count();
                    assert_eq!(held, 1, "{}", tokens.display());
                    created += 1;
                }
                // On Windows, Keymason's path check also rejects a name that
                // ends with a space or a dot. The same holds for a path longer
                // than the Windows file functions open.
                Err(error) => assert!(
                    matches!(error, Error::Rejected { .. })
                        || (cfg!(windows) && error.to_string().contains("Protected Windows paths")),
                    "{}: {error}",
                    path.display()
                ),
            }
        }
        assert!(created > 80, "{created} keystores made");
    }

    #[test]
    fn a_file_planted_in_the_token_folder_is_rejected_before_softhsm2_starts() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, bytes) = the_key_object(&store);
        drop(store);
        let planted = object.with_file_name("planted.object");
        std::fs::write(&planted, &bytes).expect("plant");
        let refused = open(&path, &text, &OpenOptions::default());
        let Err(Error::Rejected { rule }) = &refused else {
            panic!("{:?}", refused.err());
        };
        assert!(rule.contains("planted.object"), "{rule}");
        std::fs::remove_file(&planted).expect("remove the planted file");
        open(&path, &text, &OpenOptions::default()).expect("the keystore opens again");
    }

    #[test]
    fn a_token_file_changed_since_the_last_write_is_rejected_before_softhsm2_starts() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, bytes) = the_key_object(&store);
        drop(store);
        std::fs::write(&object, with_record(&bytes, 0x11, &[0x5a; 17])).expect("change");
        let refused = open(&path, &text, &OpenOptions::default());
        let Err(Error::Rejected { rule }) = &refused else {
            panic!("{:?}", refused.err());
        };
        let name = object.file_name().expect("name").to_string_lossy();
        assert!(rule.contains(&*name), "{rule}");
    }

    #[test]
    fn a_token_file_record_that_fails_its_mac_lists_nothing() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, bytes) = the_key_object(&store);
        let tokens = store.test_tokens_folder();
        drop(store);
        let planted = object.with_file_name("planted.object");
        std::fs::write(&planted, &bytes).expect("plant");
        // The record lists the planted file, but its message authentication
        // code (MAC) covers the list
        // without it.
        let record_path = crate::token::record_path(&tokens);
        let mut record: format::TokenFileRecord =
            format::parse_canonical(&std::fs::read(&record_path).expect("record")).expect("parse");
        let relative = planted
            .strip_prefix(&tokens)
            .expect("below the token folder")
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        record.files.push(format::TokenEntry {
            path: relative,
            sha384: Some(Hex(format::sha384(&bytes[8..]).expect("hash"))),
        });
        record
            .files
            .sort_by(|left, right| left.path.cmp(&right.path));
        std::fs::write(&record_path, format::to_json(&record)).expect("record");
        let result = open(&path, &text, &OpenOptions::default());
        assert!(
            matches!(&result, Err(Error::Rejected { rule }) if rule.contains("planted.object")),
            "{:?}",
            result.as_ref().err()
        );
    }

    #[test]
    fn a_write_rejects_a_token_file_planted_after_the_open() {
        let folder = test_folder();
        let (_, mut store, _) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let (object, bytes) = the_key_object(&store);
        std::fs::write(object.with_file_name("planted.object"), &bytes).expect("plant");
        let refused = store.create_key("next", AES, NewMaterial::Generate, &REASON);
        assert!(
            matches!(refused, Err(Error::Rejected { .. })),
            "{:?}",
            refused.err()
        );
    }
}
