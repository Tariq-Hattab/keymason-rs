// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The unit tests run the same targets as the fuzzer on fixed inputs.
//! A panic can indicate that the reader accepted a modified value.
//!
//! Restore the original keystore files before each input so earlier inputs
//! cannot affect the result. Keep the shared test files in a private directory
//! under `KEYMASON_TEST_DIRECTORY` or beside the executable.
//!
//! `KEYMASON_FUZZ_SOFTHSM2_MODULE` selects an instrumented SoftHSM2 build
//! for the token file tests. Other runs use the embedded module.

use std::path::PathBuf;
use std::sync::OnceLock;

use cryptoki::object::Attribute;
use keymason::{SecretBytes, SecretString};
use zeroize::Zeroizing;

use crate::format::{self, Header, Hex};
use crate::{
    Change, Credential, KeyAlgorithm, Keystore, NewMaterial, NewSlot, OpenOptions, crypto, files,
    token,
};

/// Use the same plaintext for the AES ciphertext and the message
/// authentication code (MAC) so both checks have a known input.
const MESSAGE: &[u8] = b"keymason-keystore fuzz";

/// Original files and keys used to reset the keystore between inputs.
struct Fixture {
    path: PathBuf,
    /// Restore both copies from these bytes between inputs.
    file: Vec<u8>,
    /// Format 1 omits the token file list so modified files reach SoftHSM2.
    format_1_file: Vec<u8>,
    recovery_key: Zeroizing<String>,
    master_key: Zeroizing<Vec<u8>>,
    header: Header,
    /// The canonical JSON of the body.
    body: Zeroizing<Vec<u8>>,
    /// `encrypt("aes", MESSAGE, b"")`.
    ciphertext: Vec<u8>,
    /// `mac("mac", MESSAGE)`.
    tag: Vec<u8>,
    /// Every file of the SoftHSM2 token folder, as made.
    token_files: Vec<(PathBuf, Vec<u8>)>,
    module: Option<PathBuf>,
}

/// The shared keystore, made on first use.
fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| make_fixture().expect("the fuzz keystore"))
}

fn make_fixture() -> Result<Fixture, crate::Error> {
    let root = std::env::var_os("KEYMASON_TEST_DIRECTORY").map_or_else(
        || {
            std::env::current_exe()
                .ok()
                .and_then(|program| program.parent().map(|folder| folder.join("fuzz-inputs")))
                .unwrap_or_else(|| PathBuf::from("fuzz-inputs"))
        },
        PathBuf::from,
    );
    keymason::ensure_private_directory(&root)?;
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let folder = root.join(format!("fuzz-{}-{started}", std::process::id()));
    keymason::ensure_private_directory(&folder)?;
    let path = folder.join("keys.kks");
    let module = std::env::var_os("KEYMASON_FUZZ_SOFTHSM2_MODULE").map(PathBuf::from);
    let change = Change {
        reason: Some("fuzz"),
    };
    let options = OpenOptions {
        token_module: module.as_deref(),
        ..OpenOptions::default()
    };
    let (mut store, mut created) = Keystore::create(
        &path,
        &NewSlot::RecoveryKey { alias: "fuzz" },
        &options,
        &change,
    )?;
    let (_, recovery_key) = created.recovery_keys.pop().ok_or(crate::Error::Corrupted)?;
    for (name, algorithm) in [
        ("aes", KeyAlgorithm::Aes256Gcm),
        ("mac", KeyAlgorithm::HmacSha384),
        ("sign", KeyAlgorithm::MlDsa65EcdsaP384),
    ] {
        store.create_key(name, algorithm, NewMaterial::Generate, &change)?;
    }
    let ciphertext = store.encrypt("aes", MESSAGE, b"")?;
    let tag = store.mac("mac", MESSAGE)?;
    let master_key = Zeroizing::new(store.test_master_key().expose().to_vec());
    let body = Zeroizing::new(store.body_json());
    let tokens = store.test_tokens_folder();
    drop(store);
    let file = std::fs::read(&path)?;
    let line = format::split_file(&file)?;
    format::check_header_budget(line)?;
    let header = format::parse_canonical::<Header>(line)?;
    let mut format_1 = format::parse_canonical::<format::Body>(&body)?;
    format_1.token.files = None;
    let format_1_file = sealed(
        &master_key,
        Header {
            version: 1,
            ..header.clone()
        },
        &format::to_json(&format_1),
    )?;
    let mut token_files = Vec::new();
    let mut pending = vec![tokens];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next)? {
            let entry = entry?.path();
            if entry.is_dir() {
                pending.push(entry);
            } else {
                let bytes = std::fs::read(&entry)?;
                token_files.push((entry, bytes));
            }
        }
    }
    token_files.sort();
    Ok(Fixture {
        path,
        file,
        format_1_file,
        recovery_key: Zeroizing::new(recovery_key.expose().to_string()),
        master_key,
        header,
        body,
        ciphertext,
        tag,
        token_files,
        module,
    })
}

impl Fixture {
    fn options(&self) -> OpenOptions<'_> {
        OpenOptions {
            token_module: self.module.as_deref(),
            ..OpenOptions::default()
        }
    }

    fn recovery_key(&self) -> SecretString {
        SecretString::new(self.recovery_key.to_string()).expect("recovery key")
    }

    /// Writes `bytes` as both copies of the keystore.
    fn write_file(&self, bytes: &[u8]) {
        for copy in [self.path.clone(), files::secondary_path(&self.path)] {
            std::fs::write(&copy, bytes).expect("write a copy");
        }
    }

    /// Puts the token folder's files back as they were made.
    fn restore_token(&self) {
        for (path, bytes) in &self.token_files {
            std::fs::write(path, bytes).expect("restore a token file");
        }
    }

    /// The keystore file with `body` sealed and signed under the master
    /// key and the header as made.
    fn sealed(&self, body: &[u8]) -> Result<Vec<u8>, crate::Error> {
        sealed(&self.master_key, self.header.clone(), body)
    }

    /// The keystore file an input of [`open_file`] or [`salvage`] stands
    /// for: its first byte picks how the rest is used.
    fn file_of(&self, data: &[u8]) -> Option<Vec<u8>> {
        let (mode, payload) = data.split_first()?;
        match mode % 3 {
            // A whole file, line 2 included.
            0 => Some(payload.to_vec()),
            // Recompute the checksum for the supplied first line.
            1 => format::file_bytes(payload).ok(),
            // A body, sealed under the master key, so that it reaches the
            // body's parser and checks.
            _ => self.sealed(payload).ok(),
        }
    }
}

/// The keystore file with `body` sealed and signed under `master_key` and
/// `header`.
fn sealed(master_key: &[u8], mut header: Header, body: &[u8]) -> Result<Vec<u8>, crate::Error> {
    let master_key = SecretBytes::from_slice(master_key)?;
    header.mac = None;
    header.body = Hex(crypto::seal_body(&master_key, &header, body)?);
    crypto::sign_header(&master_key, &mut header)?;
    format::file_bytes(&format::to_json(&header))
}

/// Seeds [`open_file`] and [`salvage`] with a valid file, first line and body.
///
/// # Panics
/// Panics if the shared keystore can't be made.
#[must_use]
pub fn keystore_seeds() -> Vec<Vec<u8>> {
    let fixture = fixture();
    let line1 = format::split_file(&fixture.file).expect("line 1");
    vec![
        [&[0][..], &fixture.file].concat(),
        [&[1][..], line1].concat(),
        [&[2][..], &fixture.body].concat(),
    ]
}

/// Seeds [`sealed_values`] with a valid ciphertext and tag.
#[must_use]
pub fn sealed_seeds() -> Vec<Vec<u8>> {
    let fixture = fixture();
    vec![
        [&[0][..], &fixture.ciphertext].concat(),
        [&[1][..], &fixture.tag].concat(),
    ]
}

/// Seeds [`token_files`] with each original token file in both keystore formats.
///
/// # Panics
/// Panics if the shared keystore can't be made.
#[must_use]
pub fn token_seeds() -> Vec<Vec<u8>> {
    let files = &fixture().token_files;
    [0, 0x80]
        .into_iter()
        .flat_map(|format| {
            files.iter().enumerate().map(move |(index, (_, bytes))| {
                let index = u8::try_from(index)
                    .ok()
                    .filter(|index| *index < 0x80)
                    .expect("few token files");
                [&[index | format][..], bytes].concat()
            })
        })
        .collect()
}

/// Tests inspection and unlocking with whole files, headers and bodies.
///
/// Recomputing the header checksum or sealing the body with the test master
/// key lets the fuzzer reach the code that parses the contents.
pub fn open_file(data: &[u8]) {
    let fixture = fixture();
    let Some(bytes) = fixture.file_of(data) else {
        return;
    };
    fixture.write_file(&bytes);
    let _ = Keystore::inspect(&fixture.path);
    let recovery_key = fixture.recovery_key();
    if let Ok(store) = Keystore::open(
        &fixture.path,
        &Credential::RecoveryKey(&recovery_key),
        &fixture.options(),
    ) {
        let _ = store.keys();
        let _ = store.verify();
    }
    fixture.write_file(&fixture.file);
}

/// Tries to recover keys from the same input formats as [`open_file`].
pub fn salvage(data: &[u8]) {
    let fixture = fixture();
    let Some(bytes) = fixture.file_of(data) else {
        return;
    };
    fixture.write_file(&bytes);
    let recovery_key = fixture.recovery_key();
    if let Ok(salvaged) = Keystore::salvage(
        &fixture.path,
        &Credential::RecoveryKey(&recovery_key),
        &fixture.options(),
    ) {
        let _ = format!("{salvaged:?}");
        let _ = salvaged.keys();
    }
    fixture.write_file(&fixture.file);
}

/// Opens the shared keystore for repeated calls to [`sealed_values`].
///
/// # Panics
/// Panics if the shared keystore can't be made or opened.
#[must_use]
pub fn open_shared() -> Keystore<'static> {
    let fixture = fixture();
    fixture.write_file(&fixture.file);
    let recovery_key = fixture.recovery_key();
    Keystore::open(
        &fixture.path,
        &Credential::RecoveryKey(&recovery_key),
        &fixture.options(),
    )
    .expect("the fuzz keystore opens")
}

/// Checks that only the original ciphertext decrypts and only the original
/// tag verifies.
///
/// An even first byte selects decryption and an odd one selects tag
/// verification. The remaining bytes supply the entire value.
///
/// # Panics
/// Panics if a changed ciphertext decrypts or a changed tag verifies.
pub fn sealed_values(store: &Keystore<'_>, data: &[u8]) {
    let fixture = fixture();
    let Some((mode, payload)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        if let Ok((_, plain)) = store.decrypt("aes", payload, b"") {
            assert_eq!(
                payload, fixture.ciphertext,
                "a changed ciphertext decrypted"
            );
            assert_eq!(&*plain.expose(), MESSAGE);
        }
    } else if let Ok((_, true)) = store.verify_mac("mac", MESSAGE, payload) {
        assert_eq!(payload, fixture.tag, "a changed tag verified");
    }
}

/// Checks token attribute fingerprints and the encoding of public keys.
///
/// # Panics
///
/// Panics if any of these checks fail.
///
/// - An elliptic curve (EC) point must round-trip as a byte string under
///   the Distinguished Encoding Rules (DER).
/// - Moving a byte between an ID and a label must change the fingerprint.
/// - The Module-Lattice-Based Digital Signature Algorithm (ML-DSA) part
///   of a hybrid key must be 1952 bytes for ML-DSA-65. The P-384 point
///   must be 97 bytes.
pub fn token_values(data: &[u8]) {
    if let Some(point) = token::der_octet_string(data) {
        assert_eq!(token::der(0x04, point), data, "a point not in DER was read");
    }
    // Splitting the same bytes at different offsets must change the
    // fingerprint because each attribute includes its length.
    if let Some((first, rest)) = data.split_first() {
        let at = usize::from(*first).min(rest.len());
        let fingerprint = |at: usize| {
            token::fingerprint_of(&[
                Attribute::Id(rest[..at].to_vec()),
                Attribute::Sensitive(first % 2 == 0),
                Attribute::Label(rest[at..].to_vec()),
            ])
            .expect("fingerprint")
        };
        if at < rest.len() {
            assert_ne!(
                fingerprint(at),
                fingerprint(at + 1),
                "two splits, one fingerprint"
            );
        }
    }
    let (ml_dsa, rest) = data.split_at(data.len().min(1952));
    if let Some(point) = token::der_octet_string(rest)
        && keymason::VerifyingKey::from_hybrid_parts(
            &token::ml_dsa_spki(ml_dsa),
            &token::p384_spki(point),
        )
        .is_ok()
    {
        assert_eq!(ml_dsa.len(), 1952, "an ML-DSA-65 key of another length");
        assert_eq!(point.len(), 97, "a P-384 point in another encoding");
    }
}

/// How SoftHSM2's settings reader reads the value of `name` from `text`:
///
/// - It reads at most 1023 bytes at a time, up to a line feed.
/// - It cuts each line at the first `#`, line feed, carriage return or zero
///   byte.
/// - It splits the line at `=` as C's `strtok` splits.
/// - It trims both parts of C's spaces, and skips a part that trims to
///   nothing.
///
/// The last line that sets `name` wins.
fn softhsm2_reads(text: &[u8], name: &str) -> Option<Vec<u8>> {
    let space = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let trim = |part: &[u8]| -> Option<Vec<u8>> {
        let start = part.iter().position(|byte| !space(byte))?;
        let end = part.iter().rposition(|byte| !space(byte))?;
        Some(part[start..=end].to_vec())
    };
    let mut found = None;
    let mut rest = text;
    while !rest.is_empty() {
        let take = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(rest.len(), |end| end + 1)
            .min(1023);
        let (chunk, after) = rest.split_at(take);
        rest = after;
        let end = chunk
            .iter()
            .position(|byte| matches!(byte, b'#' | b'\n' | b'\r' | 0))
            .unwrap_or(chunk.len());
        let mut parts = chunk[..end]
            .split(|byte| *byte == b'=')
            .filter(|part| !part.is_empty());
        let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Some(key), Some(value)) = (trim(key), trim(value))
            && key == name.as_bytes()
        {
            found = Some(value);
        }
    }
    found
}

/// Checks that SoftHSM2 reads back every path accepted by `config_value`
/// without changing the token directory.
///
/// # Panics
/// Panics if SoftHSM2 would read another folder than the path.
pub fn settings_path(data: &[u8]) {
    #[cfg(unix)]
    let path = PathBuf::from(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(data));
    #[cfg(not(unix))]
    let path = PathBuf::from(String::from_utf8_lossy(data).into_owned());
    if let Ok(text) = token::config_value(&path) {
        let line = format!("directories.tokendir = {text}\nobjectstore.backend = file\n");
        assert_eq!(
            softhsm2_reads(line.as_bytes(), "directories.tokendir").as_deref(),
            Some(text.as_bytes()),
            "SoftHSM2 would read another folder than {path:?}"
        );
    }
}

/// Exercises opening, verification and key operations after replacing one
/// token file. The low seven bits of the first byte select the file.
///
/// Clear the high bit to exercise SoftHSM2's file reader with format 1.
/// Set it to exercise the file list check in format 2. Neither path
/// should terminate the process on malformed input.
///
/// # Panics
/// Panics if the unchanged token file fails to open or verify. Also panics
/// if the shared keystore can't be made, or a token file can't be written.
pub fn token_files(data: &[u8]) {
    let fixture = fixture();
    let Some((first, contents)) = data.split_first() else {
        return;
    };
    let Some((target, original)) = fixture
        .token_files
        .get(usize::from(first & 0x7f) % fixture.token_files.len())
    else {
        return;
    };
    fixture.write_file(if first & 0x80 == 0 {
        &fixture.format_1_file
    } else {
        &fixture.file
    });
    fixture.restore_token();
    std::fs::write(target, contents).expect("write a token file");
    let recovery_key = fixture.recovery_key();
    let opened = Keystore::open(
        &fixture.path,
        &Credential::RecoveryKey(&recovery_key),
        &fixture.options(),
    );
    let unchanged = contents == original.as_slice();
    match opened {
        Ok(store) => {
            let verified = store.verify();
            assert!(
                !unchanged || verified.is_ok(),
                "the unchanged token verifies"
            );
            let _ = store.decrypt("aes", &fixture.ciphertext, b"");
            let _ = store.verify_mac("mac", MESSAGE, &fixture.tag);
            let _ = store.sign("sign", MESSAGE);
            let _ = store.public_key("sign", 1);
        }
        Err(error) => assert!(!unchanged, "the unchanged token opens: {error}"),
    }
    fixture.restore_token();
}

#[cfg(test)]
mod tests {
    //! Replay regression cases alongside fixed seeds, truncated inputs,
    //! single-bit mutations and reproducible random inputs.

    /// A fixed-seed source of bytes, so a failure repeats.
    struct Bytes(u64);

    impl Bytes {
        fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        /// `count` inputs of up to `longest` bytes.
        fn inputs(&mut self, count: usize, longest: u64) -> Vec<Vec<u8>> {
            (0..count)
                .map(|_| {
                    let length = self.next() % (longest + 1);
                    (0..length).map(|_| self.next().to_be_bytes()[0]).collect()
                })
                .collect()
        }
    }

    /// With `KEYMASON_FUZZ_INPUTS` set, writes `inputs` to the folder
    /// `<KEYMASON_FUZZ_INPUTS>/<target>`, one file each, as the fuzz
    /// target's starting inputs.
    fn keep(target: &str, inputs: &[Vec<u8>]) {
        let Some(root) = std::env::var_os("KEYMASON_FUZZ_INPUTS") else {
            return;
        };
        let folder = std::path::Path::new(&root).join(target);
        std::fs::create_dir_all(&folder).expect("corpus folder");
        for (index, input) in inputs.iter().enumerate() {
            std::fs::write(folder.join(format!("{index:05}")), input).expect("corpus input");
        }
    }

    /// `seed` with one bit flipped at each of `flips` places spread over
    /// it, and cut at `cuts` lengths spread over it. The first byte, which
    /// picks the input's use, stays.
    fn mutations(seed: &[u8], flips: usize, cuts: usize) -> Vec<Vec<u8>> {
        let span = seed.len() - 1;
        let mut inputs = Vec::new();
        for step in 0..flips.min(span * 8) {
            let at = 1 + step * span / flips.min(span * 8);
            let mut changed = seed.to_vec();
            changed[at] ^= 1 << (step % 8);
            inputs.push(changed);
        }
        for step in 0..cuts.min(span) {
            inputs.push(seed[..1 + step * span / cuts.min(span)].to_vec());
        }
        inputs
    }

    /// Put DEL in the first `created` value and authenticate the modified body
    /// so only the printable-string check rejects it.
    fn non_printable_body() -> Vec<u8> {
        let body = super::fixture().body.to_vec();
        let field = b"\"created\":\"";
        let at = body
            .windows(field.len())
            .position(|window| window == field)
            .expect("a created field")
            + field.len();
        let mut crafted = body;
        crafted[at] = 0x7f;
        [&[2][..], &crafted].concat()
    }

    #[test]
    fn open_file_takes_the_audit_inputs() {
        let _token = crate::test_utils::token_lock();
        let mut inputs = super::keystore_seeds();
        for seed in super::keystore_seeds() {
            inputs.extend(mutations(&seed, 96, 24));
        }
        inputs.push(non_printable_body());
        inputs.extend([b"\x02{}".to_vec(), b"\x01{}".to_vec(), Vec::new()]);
        inputs.extend(Bytes(0x6f70_656e).inputs(300, 2048));
        keep("open_file", &inputs);
        for input in &inputs {
            super::open_file(input);
        }
    }

    #[test]
    fn salvage_takes_the_audit_inputs() {
        let _token = crate::test_utils::token_lock();
        let mut inputs = super::keystore_seeds();
        for seed in super::keystore_seeds() {
            inputs.extend(mutations(&seed, 96, 24));
        }
        inputs.push(non_printable_body());
        inputs.extend(Bytes(0x7361_6c76).inputs(300, 2048));
        keep("salvage", &inputs);
        for input in &inputs {
            super::salvage(input);
        }
    }

    #[test]
    fn sealed_values_accept_only_the_unchanged_ciphertext_and_tag() {
        let _token = crate::test_utils::token_lock();
        let store = super::open_shared();
        let mut inputs = super::sealed_seeds();
        // Test every single-bit change and every truncation.
        for seed in super::sealed_seeds() {
            let span = seed.len() - 1;
            inputs.extend(mutations(&seed, span * 8, span));
            inputs.push([&seed[..], &[0]].concat());
        }
        inputs.extend(Bytes(0x7365_616c).inputs(300, 128));
        keep("sealed_values", &inputs);
        for input in &inputs {
            super::sealed_values(&store, input);
        }
        let (_, plain) = store
            .decrypt("aes", &super::fixture().ciphertext, b"")
            .expect("the seed decrypts");
        assert_eq!(&*plain.expose(), super::MESSAGE);
    }

    #[test]
    fn token_values_take_the_audit_inputs() {
        let point = [&[4][..], &[0x11; 96]].concat();
        let mut inputs = vec![
            [&[0x04, 97][..], &point].concat(),
            [&[0x04, 0x81, 97][..], &point].concat(),
            vec![0x04, 0x81, 0x7f],
            vec![0x04, 0x82, 0x00, 0x01, 0x00],
            [&[0x11; 1952][..], &[0x04, 97], &point].concat(),
            [&[0x11; 1952][..], &[0x04, 0x81, 97], &point].concat(),
        ];
        inputs.extend(Bytes(0x746f_6b65).inputs(2000, 300));
        keep("token_values", &inputs);
        for input in &inputs {
            super::token_values(input);
        }
    }

    #[test]
    fn settings_path_takes_every_path_character_of_the_audit() {
        let mut characters: Vec<char> = (0x20_u8..=0x7e)
            .map(char::from)
            .filter(|character| *character != '/')
            .collect();
        characters.extend([
            '\t', '\u{7f}', '\u{85}', '\u{a0}', '\u{e9}', '\u{3000}', '\u{202e}',
        ]);
        let mut inputs: Vec<Vec<u8>> = characters
            .iter()
            .map(|character| format!("/srv/keys/x{character}y/keys.kks.token/tokens").into_bytes())
            .collect();
        for edge in [
            "",
            "/srv/x /tokens",
            "/srv/ x/tokens",
            " /srv",
            "/srv ",
            "/a=b",
            "/a#b",
            "/a\nb",
        ] {
            inputs.push(edge.as_bytes().to_vec());
        }
        for length in [940, 960, 961, 1001, 1070] {
            inputs.push(format!("/{}", "a".repeat(length - 1)).into_bytes());
        }
        inputs.extend(Bytes(0x7365_7474).inputs(2000, 1100));
        keep("settings_path", &inputs);
        for input in &inputs {
            super::settings_path(input);
        }
    }

    #[test]
    fn the_settings_reader_model_reads_as_softhsm2_does() {
        let read = super::softhsm2_reads;
        assert_eq!(read(b"a = b\n", "a").as_deref(), Some(&b"b"[..]));
        assert_eq!(read(b"a = b c # d\n", "a").as_deref(), Some(&b"b c"[..]));
        assert_eq!(read(b"a = b=c\n", "a").as_deref(), Some(&b"b"[..]));
        assert_eq!(read(b"= a = b\n", "a").as_deref(), Some(&b"b"[..]));
        assert_eq!(read(b"a = \n", "a"), None);
        assert_eq!(read(b"a = b\na = c\n", "a").as_deref(), Some(&b"c"[..]));
        let long = [&b"a = "[..], &[b'x'; 1100], b"\n"].concat();
        assert_eq!(read(&long, "a").map(|value| value.len()), Some(1019));
    }

    #[test]
    fn token_files_take_the_audit_inputs() {
        let _token = crate::test_utils::token_lock();
        let mut inputs = super::token_seeds();
        for seed in super::token_seeds() {
            inputs.extend(mutations(&seed, 16, 6));
            // An appended attribute of the largest type, and one whose
            // length runs past the end of the file.
            for (kind, length) in [(u64::MAX, 17_u64), (0x11, u64::MAX)] {
                let mut crafted = seed.clone();
                crafted.extend_from_slice(&kind.to_be_bytes());
                crafted.extend_from_slice(&3_u64.to_be_bytes());
                crafted.extend_from_slice(&length.to_be_bytes());
                crafted.extend_from_slice(&[0x5a; 17]);
                inputs.push(crafted);
            }
        }
        keep("token_files", &inputs);
        for input in &inputs {
            super::token_files(input);
        }
    }
}
