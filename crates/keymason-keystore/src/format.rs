// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keep struct fields in name order and sort attribute lists by key.
//! For the strings and integers this format allows, compact `serde_json`
//! output then matches Request for Comments (RFC) 8785.
//!
//! Each audit row is an OpenTelemetry Protocol (OTLP) JSON `LogRecord`.
//! Authenticate its canonical bytes with HMAC-SHA-384 under the chain key.
//! Omit `record_mac` from the `keystore` chain group during that calculation.
//!
//! An `intValue` is an unsigned decimal string with no leading zeros.
//! Integers are limited to 2^53 - 1. The `timeUnixNano` string can represent
//! any `u64`.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Error;

pub(crate) const FORMAT: &str = "keymason-keystore";
/// Current output format and highest readable version.
pub(crate) const VERSION: u32 = 2;
/// Oldest readable version. The next write upgrades the file.
pub(crate) const OLDEST_VERSION: u32 = 1;
/// Maximum integer that the file format permits (2^53 - 1).
pub(crate) const MAX_INTEGER: u64 = (1 << 53) - 1;

/// Bytes stored as lowercase hex.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Hex(pub(crate) Vec<u8>);

impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        hex::decode(&text)
            .map(Hex)
            .map_err(|_| serde::de::Error::custom("a binary value is not hex"))
    }
}

/// Include only the fields required to unlock this slot. Omit fields
/// specific to other credential types.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClearSlot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) context_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ephemeral_public: Option<Hex>,
    pub(crate) index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) iterations: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key_id: Option<Hex>,
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) prf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) salt: Option<Hex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) token_public: Option<Hex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) token_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wrapped_entry_key: Option<Hex>,
    pub(crate) wrapped_master: Hex,
}

/// Line 1 of the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Header {
    pub(crate) body: Hex,
    pub(crate) commitment: Hex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ext: Option<serde_json::Map<String, serde_json::Value>>,
    pub(crate) format: String,
    pub(crate) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mac: Option<Hex>,
    pub(crate) requires: Vec<String>,
    pub(crate) slots: Vec<ClearSlot>,
    pub(crate) store_id: Hex,
    pub(crate) version: u32,
}

/// Line 2 of the file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checksum {
    sha384: Hex,
}

/// The slot data that lives in the sealed body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SlotRecord {
    pub(crate) alias: String,
    pub(crate) created: String,
    pub(crate) index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) verified_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VersionRecord {
    pub(crate) created: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) deactivated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) destroyed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) external_id: Option<String>,
    pub(crate) imported: bool,
    /// Format 1 ciphertexts carry no version binding. Accept them only for
    /// versions from format 1 or an import.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) legacy_ciphertexts: bool,
    /// Detect repeat imports without storing key material. Format 1 stores the
    /// SHA-384 digest of the version context and material. Format 2
    /// authenticates that digest with HMAC-SHA-384 under the fingerprint key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) material_commitment: Option<Hex>,
    pub(crate) state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) superseded_by: Option<u32>,
    pub(crate) version: u32,
    pub(crate) version_id: Hex,
    /// The version's token object records, as canonical JSON wrapped under
    /// the master key with the version's context. `None` once destroyed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wrapped: Option<Hex>,
}

/// One token object of a key version, inside its envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObjectRecord {
    /// A fixed input lets the token prove that the key still matches this
    /// record. HMAC check values occupy 32 bytes in format 2 and 48 bytes in
    /// format 1.
    ///
    /// Signing keys omit this field. Verify each signature against the
    /// recorded public key instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) check_value: Option<Hex>,
    /// SHA-384 of the object's security attributes.
    pub(crate) fingerprint: Hex,
    pub(crate) part: String,
}

/// Token location and label with both PINs wrapped under the master key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenRecord {
    /// Directory listing at the last write. Format 1 omits this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) files: Option<Vec<TokenEntry>>,
    /// Directory under `<path>.token`. An omitted field selects the original
    /// token directory.
    #[serde(default = "first_tokens", skip_serializing_if = "is_first_tokens")]
    pub(crate) folder: String,
    pub(crate) label: String,
    /// Destroyed versions whose token objects still need a removal check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_destroys: Vec<Hex>,
    /// The user PIN and the Security Officer (SO) PIN.
    pub(crate) pins: Hex,
    /// Retired token directories that still need a check for remaining
    /// objects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) retired: Vec<RetiredToken>,
}

/// Retain the old directory and PINs until SoftHSM2 finishes removing its
/// objects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetiredToken {
    /// Directory listing at retirement. Format 1 omitted this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) files: Option<Vec<TokenEntry>>,
    pub(crate) folder: String,
    /// The user PIN and the SO PIN, wrapped under the master key.
    pub(crate) pins: Hex,
}

/// An older keystore or an interrupted write can leave the token directory
/// ahead of the sealed listing. Keep the latest listing beside the directory.
///
/// Derive the HMAC-SHA-384 key from the fingerprint key. Authenticate the
/// directory name, a zero byte and the canonical JSON encoding of `files` in
/// that order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenFileRecord {
    pub(crate) files: Vec<TokenEntry>,
    pub(crate) mac: Hex,
}

/// One entry of a SoftHSM2 token folder: a folder, or a file and its
/// fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenEntry {
    /// The path below the token folder, with `/` between names.
    pub(crate) path: String,
    /// For a file, the SHA-384 of what SoftHSM2 reads from it beyond its
    /// write counter: see `crate::token::fingerprint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sha384: Option<Hex>,
}

fn first_tokens() -> String {
    crate::token::FIRST_TOKENS.to_owned()
}

fn is_first_tokens<T: AsRef<str>>(folder: &T) -> bool {
    folder.as_ref() == crate::token::FIRST_TOKENS
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyRecord {
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) versions: Vec<VersionRecord>,
}

/// An audit key wrapped under the master key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuditKeyRecord {
    pub(crate) number: u32,
    pub(crate) wrapped: Hex,
}

/// A record of an archived part of the audit trail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchiveRecord {
    pub(crate) last_record_mac: Hex,
    pub(crate) rows: u64,
    pub(crate) sha384: Hex,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Body {
    pub(crate) archives: Vec<ArchiveRecord>,
    pub(crate) audit: Vec<crate::AuditRow>,
    pub(crate) audit_key: AuditKeyRecord,
    /// Recomputing the fingerprint key would invalidate existing
    /// `material_commitment` values. Derive it once and rewrap it when the
    /// master key changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fingerprint_key: Option<Hex>,
    pub(crate) keys: Vec<KeyRecord>,
    pub(crate) retired_audit_keys: Vec<AuditKeyRecord>,
    pub(crate) slot_info: Vec<SlotRecord>,
    pub(crate) token: TokenRecord,
}

/// Compact JSON of `value`.
pub(crate) fn to_json<T: Serialize>(value: &T) -> Vec<u8> {
    // Serializing these plain structs to a `Vec` cannot fail.
    serde_json::to_vec(value).unwrap_or_default()
}

/// Parses `bytes` into `T`, and requires that `bytes` is its canonical form:
///
/// - sorted fields
/// - no whitespace
/// - only the required escapes
/// - one form for each number
/// - no duplicate fields
pub(crate) fn parse_canonical<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, Error> {
    let value: T = serde_json::from_slice(bytes).map_err(|_| Error::Corrupted)?;
    let generic: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Error::Corrupted)?;
    if to_json(&value) != bytes || to_json(&generic) != bytes || !printable_strings(&generic) {
        return Err(Error::Corrupted);
    }
    Ok(value)
}

/// True when every string and field name is printable ASCII and every number
/// is an integer up to 2^53 - 1.
fn printable_strings(value: &serde_json::Value) -> bool {
    let printable = |text: &str| text.bytes().all(|byte| (0x20..0x7f).contains(&byte));
    match value {
        serde_json::Value::String(text) => printable(text),
        serde_json::Value::Number(number) => number.as_u64().is_some_and(|n| n <= MAX_INTEGER),
        serde_json::Value::Array(items) => items.iter().all(printable_strings),
        serde_json::Value::Object(map) => map
            .iter()
            .all(|(name, item)| printable(name) && printable_strings(item)),
        serde_json::Value::Bool(_) | serde_json::Value::Null => true,
    }
}

/// True when `text` is 1 to `max` printable ASCII characters.
pub(crate) fn is_printable(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len()) && text.bytes().all(|byte| (0x20..0x7f).contains(&byte))
}

pub(crate) fn sha384(data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut digest = keymason::Digest::new(keymason::DigestAlgorithm::Sha384)?;
    digest.update(data)?;
    Ok(digest.finish()?)
}

/// Charge a slot-sized reservation for each container and separator before
/// building typed and generic trees. Use a fixed wire limit across targets.
/// One KiB is the format's wrapped master key budget per slot.
const HEADER_ITEMS: usize = crate::files::MAX_FILE_BYTES / 1024;

pub(crate) fn check_header_budget(line: &[u8]) -> Result<(), Error> {
    let mut remaining = HEADER_ITEMS;
    let mut quoted = false;
    let mut bytes = line.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'\\' if quoted => {
                bytes.next();
            }
            b'"' => quoted = !quoted,
            b',' | b'[' | b'{' if !quoted => {
                remaining = remaining.checked_sub(1).ok_or(Error::Corrupted)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// The two lines of a file holding `line1`.
pub(crate) fn file_bytes(line1: &[u8]) -> Result<Vec<u8>, Error> {
    check_header_budget(line1)?;
    let mut bytes = line1.to_vec();
    bytes.push(b'\n');
    bytes.extend_from_slice(&to_json(&Checksum {
        sha384: Hex(sha384(line1)?),
    }));
    bytes.push(b'\n');
    Ok(bytes)
}

/// Splits a file into line 1 and checks line 2's checksum.
pub(crate) fn split_file(bytes: &[u8]) -> Result<&[u8], Error> {
    let text = bytes.strip_suffix(b"\n").ok_or(Error::Corrupted)?;
    let mut lines = text.split(|byte| *byte == b'\n');
    let (Some(line1), Some(line2), None) = (lines.next(), lines.next(), lines.next()) else {
        return Err(Error::Corrupted);
    };
    let checksum: Checksum = parse_canonical(line2)?;
    if checksum.sha384.0 != sha384(line1)? {
        return Err(Error::Corrupted);
    }
    Ok(line1)
}

/// Parses line 1 and checks `format`, `version` and `requires`.
pub(crate) fn parse_header(line1: &[u8]) -> Result<Header, Error> {
    check_header_budget(line1)?;
    let header: Header = parse_canonical(line1)?;
    check_version(&header)?;
    if header.generation > MAX_INTEGER || header.mac.is_none() {
        return Err(Error::Corrupted);
    }
    Ok(header)
}

/// Reject unknown formats, versions and required features before interpreting
/// the body.
pub(crate) fn check_version(header: &Header) -> Result<(), Error> {
    let unsupported = |found: String| Error::UnsupportedVersion {
        found,
        supported: VERSION,
        minimum_crate: None,
    };
    if header.format != FORMAT {
        return Err(unsupported(format!("the format {:?}", header.format)));
    }
    if !(OLDEST_VERSION..=VERSION).contains(&header.version) {
        return Err(unsupported(format!("format version {}", header.version)));
    }
    if let Some(entry) = header.requires.first() {
        return Err(unsupported(format!("the required feature {entry:?}")));
    }
    Ok(())
}

/// The plaintext of the sealed body: a 4-byte big-endian length, the body
/// JSON, then zero bytes to the next multiple of 4096. This hides lengths
/// inside one 4096-byte step. The number of keys or rows stays visible.
pub(crate) fn pad_body(json: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    let length =
        u32::try_from(json.len()).map_err(|_| Error::rejected("The body is too large."))?;
    let padded = (4 + json.len()).div_ceil(4096) * 4096;
    let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(padded));
    plain.extend_from_slice(&length.to_be_bytes());
    plain.extend_from_slice(json);
    plain.resize(padded, 0);
    Ok(plain)
}

/// The body JSON inside a padded plaintext.
pub(crate) fn unpad_body(plain: &[u8]) -> Result<&[u8], Error> {
    let (length, rest) = plain.split_first_chunk::<4>().ok_or(Error::Altered)?;
    let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| Error::Altered)?;
    let (json, padding) = rest.split_at_checked(length).ok_or(Error::Altered)?;
    if padding.iter().any(|byte| *byte != 0) || !plain.len().is_multiple_of(4096) {
        return Err(Error::Altered);
    }
    Ok(json)
}

#[cfg(test)]
mod tests {
    use crate::format::{Body, Header, Hex};
    use crate::test_utils::{
        AES, REASON, header, imported_aes, line1, new_store, open, position_after, secret,
        subfolder, test_folder, write_both,
    };
    use crate::{
        Change, Error, ImportedVersion, KeyAlgorithm, KeyState, NewMaterial, NewSlot, OpenOptions,
        attributes, crypto, format,
    };
    use keymason::{SecretBytes, SecretString};
    use std::path::{Path, PathBuf};

    #[test]
    fn header_budget_counts_structures_outside_strings() {
        let limit = super::HEADER_ITEMS;
        let values = format!("[{}0]", "0,".repeat(limit - 1));
        super::check_header_budget(values.as_bytes()).unwrap();
        let oversized = format!(r#"{{"ext":{{"items":{values}}}}}"#);
        assert!(super::check_header_budget(oversized.as_bytes()).is_err());
        let quoted = format!(r#"{{"text":"\"{}"}}"#, "[{,".repeat(limit));
        super::check_header_budget(quoted.as_bytes()).unwrap();
    }

    #[test]
    fn every_flipped_byte_of_line_1_is_corrupted_then_rejected_after_a_new_checksum() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let original = line1(&path);
        let line2 = std::fs::read(&path).expect("read")[original.len()..].to_vec();
        // Inside these values, a flip that keeps the value's alphabet must
        // reach the commitment or message authentication code (MAC) check.
        let authenticated: Vec<std::ops::Range<usize>> =
            ["\"body\":\"", "\"commitment\":\"", "\"mac\":\""]
                .iter()
                .map(|marker| {
                    let start = position_after(&original, marker);
                    let end = start
                        + original[start..]
                            .iter()
                            .position(|byte| *byte == b'"')
                            .expect("end");
                    start..end
                })
                .chain(std::iter::once({
                    let start = position_after(&original, "\"generation\":");
                    start..start + 1
                }))
                .collect();
        for position in 0..original.len() {
            let mut damaged = original.clone();
            damaged[position] ^= 0x01;
            let mut stale = damaged.clone();
            stale.extend_from_slice(&line2);
            write_both(&path, &stale);
            assert!(
                matches!(
                    open(&path, &text, &OpenOptions::default()),
                    Err(Error::Corrupted)
                ),
                "byte {position} with the old checksum"
            );
            write_both(&path, &format::file_bytes(&damaged).expect("bytes"));
            let result = open(&path, &text, &OpenOptions::default());
            let same_alphabet =
                damaged[position].is_ascii_digit() || (b'a'..=b'f').contains(&damaged[position]);
            if same_alphabet && authenticated.iter().any(|range| range.contains(&position)) {
                assert!(
                    matches!(result, Err(Error::Altered)),
                    "byte {position} with a new checksum: {result:?}"
                );
            }
            assert!(
                matches!(
                    result,
                    Err(Error::Corrupted
                        | Error::Altered
                        | Error::WrongCredential
                        | Error::NoSlotOfKind
                        | Error::UnsupportedVersion { .. })
                ),
                "byte {position} with a new checksum: {result:?}"
            );
        }
        write_both(&path, &format::file_bytes(&original).expect("bytes"));
        open(&path, &text, &OpenOptions::default()).expect("the original opens");
    }

    #[test]
    fn an_unknown_version_field_or_requirement_is_rejected_and_ext_is_kept() {
        let folder = test_folder();
        let (path, store, text) = new_store(folder.path());
        let changes: [&dyn Fn(&mut Header); 3] = [
            &|header| header.version = 3,
            &|header| header.requires = vec!["future".into()],
            &|header| header.format = "other".into(),
        ];
        for change in changes {
            store.forge(|header, _| change(header)).expect("forge");
            assert!(matches!(
                open(&path, &text, &OpenOptions::default()),
                Err(Error::UnsupportedVersion { .. })
            ));
        }
        store.forge(|_, _| {}).expect("forge");
        let mut with_field = line1(&path);
        with_field.splice(1..1, b"\"aaa\":1,".iter().copied());
        write_both(&path, &format::file_bytes(&with_field).expect("bytes"));
        assert!(matches!(
            open(&path, &text, &OpenOptions::default()),
            Err(Error::Corrupted)
        ));
        let mut ext = serde_json::Map::new();
        ext.insert("vendor".into(), serde_json::json!({"n": 5, "note": "kept"}));
        store
            .forge(|header, _| header.ext = Some(ext.clone()))
            .expect("forge");
        let mut reopened = open(&path, &text, &OpenOptions::default()).expect("open");
        reopened
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("write");
        assert_eq!(header(&path).ext, Some(ext));
    }

    #[test]
    fn non_canonical_json_is_rejected() {
        let folder = test_folder();
        let (path, _store, text) = new_store(folder.path());
        let original = String::from_utf8(line1(&path)).expect("text");
        let variants = [
            original.replacen("\"format\":", "\"format\" :", 1),
            original.replacen('{', "{ ", 1),
            original.replacen("\"keymason-keystore\"", "\"keymason\\u002dkeystore\"", 1),
            original.replacen("\"version\":2", "\"version\":2.0", 1),
            original.replacen("\"version\":2", "\"version\":2e0", 1),
            original.replacen("\"version\":2}", "\"version\":2,\"version\":2}", 1),
            original.replacen("\"generation\":1", "\"generation\":01", 1),
        ];
        for variant in variants {
            assert_ne!(variant, original);
            write_both(
                &path,
                &format::file_bytes(variant.as_bytes()).expect("bytes"),
            );
            assert!(
                matches!(
                    open(&path, &text, &OpenOptions::default()),
                    Err(Error::Corrupted)
                ),
                "{variant}"
            );
        }
    }

    #[test]
    fn canonical_json_matches_rfc_8785_in_the_ascii_and_integer_subset() {
        // The RFC 8785 rules, restricted to ASCII strings and integers: sorted
        // fields, no whitespace, only the required escapes.
        let value: serde_json::Value = serde_json::from_str(
            r#"{ "b": 2, "a": [ 9007199254740991, 0, "A\\\"/" ], "c": { "z": true, "y": null } }"#,
        )
        .expect("json");
        assert_eq!(
            String::from_utf8(format::to_json(&value)).expect("text"),
            r#"{"a":[9007199254740991,0,"A\\\"/"],"b":2,"c":{"y":null,"z":true}}"#
        );
        let some = || Some("a".to_owned());
        let samples = vec![
            format::to_json(&crate::AuditRow {
                time_unix_nano: 1,
                severity_number: 9,
                severity_text: "a".into(),
                event_name: "a".into(),
                attributes: crate::AuditAttributes {
                    keystore: attributes::Keystore {
                        archive: attributes::Archive {
                            rows: Some(1),
                            sha384: some(),
                        },
                        audit: attributes::Audit {
                            key_number: Some(1),
                            last_record_mac: some(),
                        },
                        chain: attributes::Chain {
                            key_number: 1,
                            previous_mac: "a".into(),
                            record_mac: some(),
                            sequence: 0,
                        },
                        change: attributes::Change { reason: some() },
                        format: attributes::Format { version: Some(1) },
                        key: attributes::Key {
                            kind: some(),
                            name: some(),
                            state: some(),
                            version: Some(1),
                            version_id: some(),
                        },
                        problem: attributes::Problem { kind: some() },
                        restore: attributes::Restore {
                            previous_head: some(),
                        },
                        slot: attributes::Slot {
                            alias: some(),
                            index: Some(1),
                            kind: some(),
                        },
                        source: attributes::Source {
                            audit_head: some(),
                            commitment: some(),
                            generation: Some(1),
                            store_id: some(),
                        },
                        store: attributes::Store { id: some() },
                    },
                    process_owner: some(),
                    process_pid: Some(1),
                },
            }),
            format::to_json(&format::ClearSlot {
                context_index: Some(1),
                ephemeral_public: Some(Hex(vec![1])),
                index: 1,
                iterations: Some(1),
                key_id: Some(Hex(vec![1])),
                kind: "a".into(),
                prf: some(),
                salt: Some(Hex(vec![1])),
                token_public: Some(Hex(vec![1])),
                token_serial: some(),
                uri: some(),
                wrapped_entry_key: Some(Hex(vec![1])),
                wrapped_master: Hex(vec![1]),
            }),
            format::to_json(&format::VersionRecord {
                created: "a".into(),
                deactivated: some(),
                destroyed: some(),
                external_id: some(),
                imported: true,
                legacy_ciphertexts: true,
                material_commitment: Some(Hex(vec![1])),
                state: "a".into(),
                superseded_by: Some(1),
                version: 1,
                version_id: Hex(vec![1]),
                wrapped: Some(Hex(vec![1])),
            }),
            format::to_json(&format::ObjectRecord {
                check_value: Some(Hex(vec![1])),
                fingerprint: Hex(vec![1]),
                part: "a".into(),
            }),
            format::to_json(&format::TokenRecord {
                files: Some(vec![format::TokenEntry {
                    path: "a".into(),
                    sha384: Some(Hex(vec![1])),
                }]),
                folder: "tokens-0123456789abcdef".into(),
                label: "a".into(),
                pending_destroys: vec![Hex(vec![1])],
                pins: Hex(vec![1]),
                retired: vec![format::RetiredToken {
                    files: Some(Vec::new()),
                    folder: "tokens".into(),
                    pins: Hex(vec![1]),
                }],
            }),
        ];
        for sample in samples {
            assert_sorted_fields(&sample);
        }
    }

    fn assert_sorted_fields(sample: &[u8]) {
        let generic: serde_json::Value = serde_json::from_slice(sample).expect("json");
        assert_eq!(format::to_json(&generic), sample, "sorted fields");
    }

    #[test]
    fn archived_keystore_header_and_body_have_sorted_fields() {
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        store
            .archive_audit(&folder.path().join("archive.jsonl"), &REASON)
            .expect("archive");
        assert_sorted_fields(&line1(&path));
        assert_sorted_fields(&store.body_json());
    }

    #[test]
    fn the_padding_hides_the_length_of_names_and_reasons() {
        let folder = test_folder();
        // Measure the unpadded body length as the key name and reason grow by
        // `extra` characters.
        let store = |label: &str, extra: usize| {
            let (path, mut store, _) = new_store(&subfolder(folder.path(), label));
            let reason = "r".repeat(1 + extra);
            store
                .create_key(
                    &"k".repeat(1 + extra),
                    AES,
                    NewMaterial::Generate,
                    &Change {
                        reason: Some(&reason),
                    },
                )
                .expect("key");
            (path, 4 + store.body_json().len())
        };
        // Each store, made once for its extra length.
        let mut stores = std::collections::BTreeMap::new();
        let mut made_with = |extra: usize| {
            stores
                .entry(extra)
                .or_insert_with(|| store(&format!("extra-{extra}"), extra))
                .clone()
        };
        // The longest extra length, within the longest name, whose body pads
        // to the same 4 KiB step as the body of `low`. A longer name and
        // reason never make the body shorter, so halving finds it.
        let step = |length: usize| length.div_ceil(4096);
        let mut furthest = |low: usize| {
            let target = step(made_with(low).1);
            let (mut inside, mut outside) = (low, 128);
            while outside - inside > 1 {
                let middle = usize::midpoint(inside, outside);
                if step(made_with(middle).1) == target {
                    inside = middle;
                } else {
                    outside = middle;
                }
            }
            inside
        };
        // The first body may end its step, and then the next length starts
        // the next one.
        let low = usize::from(furthest(0) == 0);
        let high = furthest(low);
        assert!(high > low);
        let (short_path, short) = made_with(low);
        let (long_path, long) = made_with(high);
        assert!(long > short);
        assert_eq!(
            std::fs::metadata(short_path).expect("short").len(),
            std::fs::metadata(long_path).expect("long").len()
        );
        for length in [0, 1, 4091, 4092] {
            assert_eq!(
                format::pad_body(&vec![b'x'; length]).expect("pad").len(),
                4096
            );
        }
        assert_eq!(format::pad_body(&[b'x'; 4093]).expect("pad").len(), 8192);
    }

    /// The SHA-256 of each pinned file in `tests/data`, by its path there.
    ///
    /// Where the files come from: the format 1 generator of this test, run
    /// with `KEYMASON_KEYSTORE_MAKE_PINNED=format-1`. The `pinned` step of
    /// the audit fixes' sandbox script ran it on 2026-12-17 at 17:15
    /// Coordinated Universal Time (UTC). The run used these settings:
    ///
    /// - an Ubuntu 24.04 sandbox account
    /// - Rust 1.100.1
    /// - a release build with the features `pkcs11,cloud`
    /// - the test filter `pinned_format_1`, so one test and one thread
    /// - `USER=fixture` and `LOGNAME=fixture`, with `USERNAME` unset
    ///
    /// These files came from an uncommitted source tree. No commit identifies
    /// that exact version, so use the recorded hashes to identify the inputs.
    const PINNED_SHA256: [(&str, &str); 8] = [
        (
            "format-1-ciphertext.bin",
            "3af464879ae85301bba8d0d15788cd0bc42a35b7aa753ce8490cd8ecbe188b79",
        ),
        (
            "format-1-recovery-key.txt",
            "ab0e895da6d04a655d52ea0558cb40c64b1fab8d43c20f66e646367fa6fc1c3e",
        ),
        (
            "format-1.kks",
            "7878a577862c1108e981b4c2f21b20c6c9c3d620b17a29ff798ec06c3fba2ae4",
        ),
        (
            "format-1.kks.token/tokens/2a8ed19a-92cf-edf1-73cd-638067354996/4f174975-c856-e0bb-dca5-9ed2a6352672.lock",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "format-1.kks.token/tokens/2a8ed19a-92cf-edf1-73cd-638067354996/4f174975-c856-e0bb-dca5-9ed2a6352672.object",
            "dc024eff88fab1e261370c1804245414e626a75adf9be0e57d3ba34a4aeb6ddf",
        ),
        (
            "format-1.kks.token/tokens/2a8ed19a-92cf-edf1-73cd-638067354996/generation",
            "cd04a4754498e06db5a13c5f371f1f04ff6d2470f24aa9bd886540e5dce77f70",
        ),
        (
            "format-1.kks.token/tokens/2a8ed19a-92cf-edf1-73cd-638067354996/token.lock",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "format-1.kks.token/tokens/2a8ed19a-92cf-edf1-73cd-638067354996/token.object",
            "08ac89bad9e822eeaf7d8c74959482ad80ba91e0cbba2d1295b89a0081c946a7",
        ),
    ];

    /// Every file under `folder`, by its path below `data` with `/`
    /// separators, and its SHA-256 in hex.
    fn pinned_hashes(data: &Path, folder: &Path, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(folder).expect("pinned folder") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                pinned_hashes(data, &path, found);
            } else {
                let name = path
                    .strip_prefix(data)
                    .expect("below data")
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                let digest =
                    keymason::sha256(&std::fs::read(&path).expect("pinned file")).expect("SHA-256");
                found.push((name, hex::encode(digest)));
            }
        }
    }

    /// The plaintext of the pinned format 1 ciphertext.
    const PINNED_PLAINTEXT: &[u8] = b"format 1 pinned record";

    /// A copy of the pinned format 1 keystore in `folder`: its path, its
    /// recovery key and the ciphertext it made.
    fn pinned_copy(folder: &Path) -> (PathBuf, SecretString, Vec<u8>) {
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
        let file = data.join("format-1.kks");
        let key_file = data.join("format-1-recovery-key.txt");
        let text = std::fs::read_to_string(&key_file)
            .unwrap_or_else(|_| panic!("The pinned file {} is missing.", key_file.display()));
        let path = folder.join("keys.kks");
        std::fs::copy(&file, &path).expect("copy");
        crate::token::copy_tokens(&file, &path).expect("copy the token");
        let sealed =
            std::fs::read(data.join("format-1-ciphertext.bin")).expect("pinned ciphertext");
        (path, secret(text.trim()), sealed)
    }

    #[test]
    fn pinned_format_1_files_open_in_this_release() {
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
        let folder = test_folder();
        let (path, text, sealed) = pinned_copy(folder.path());
        let store = open(&path, &text, &OpenOptions::default()).expect("open");
        let (info, plain) = store.decrypt("pinned", &sealed, b"").expect("decrypt");
        assert_eq!(info.algorithm, AES);
        assert_eq!(&*plain.expose(), PINNED_PLAINTEXT);
        store.verify().expect("verify");
        // The pinned files are published with the source, so their audit rows
        // must hold a made-up account name. Make them with `USER=fixture` and
        // `USERNAME` unset.
        for row in store.audit().expect("audit") {
            assert!(
                row.attributes
                    .process_owner
                    .as_deref()
                    .is_none_or(|owner| owner == "fixture"),
                "a pinned audit row names a real account"
            );
        }
        let mut found = Vec::new();
        pinned_hashes(&data, &data, &mut found);
        found.sort();
        let recorded: Vec<(String, String)> = PINNED_SHA256
            .iter()
            .map(|(name, digest)| ((*name).to_owned(), (*digest).to_owned()))
            .collect();
        assert_eq!(
            found, recorded,
            "the pinned files are not the ones recorded in PINNED_SHA256; a new set needs its hashes and provenance recorded there"
        );
    }

    #[test]
    fn pinned_format_1_files_move_to_format_2_on_the_next_write() {
        let folder = test_folder();
        let (path, text, sealed) = pinned_copy(folder.path());
        let mut store = open(&path, &text, &OpenOptions::default()).expect("open");
        store.upgrade(&REASON).expect("upgrade");
        let written = header(&path);
        assert_eq!((written.version, written.requires.len()), (2, 0));
        let body: Body = format::parse_canonical(&store.body_json()).expect("body");
        assert!(body.token.files.is_some() && body.fingerprint_key.is_some());
        let fresh = store.encrypt("pinned", b"new", b"").expect("encrypt");
        drop(store);
        let store = open(&path, &text, &OpenOptions::default()).expect("open format 2");
        let (_, plain) = store
            .decrypt("pinned", &sealed, b"")
            .expect("old ciphertext");
        assert_eq!(&*plain.expose(), PINNED_PLAINTEXT);
        let (_, plain) = store
            .decrypt("pinned", &fresh, b"")
            .expect("new ciphertext");
        assert_eq!(&*plain.expose(), b"new");
        store.verify().expect("verify");
    }

    #[test]
    fn a_format_1_commitment_and_check_value_move_to_format_2() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        let material = SecretBytes::from_slice(&[7; 32]).expect("material");
        let imported = store
            .import_version("k", imported_aes(1, "old-1", &material, None), &REASON)
            .expect("import");
        let mac_material = SecretBytes::from_slice(&[8; 48]).expect("MAC material");
        let mac = store
            .create_key(
                "m",
                KeyAlgorithm::HmacSha384,
                NewMaterial::Import(&mac_material),
                &REASON,
            )
            .expect("MAC key");
        let tag = store.mac("m", b"data").expect("tag");
        // Format 1 stores an unkeyed commitment and uses the HMAC tag of a
        // fixed message as the check value. It omits all format 2 fields.
        let store_id = header(&path).store_id.0;
        let context = crypto::key_context(&store_id, "k", 1, &imported.version_id, AES.as_str());
        let plain = format::sha384(&[context, material.expose().to_vec()].concat()).expect("hash");
        let mut objects: Vec<format::ObjectRecord> =
            format::parse_canonical(&store.objects_json("m", 1)).expect("objects");
        objects[0].check_value = Some(Hex(crypto::hmac(
            &mac_material.expose(),
            b"keymason-keystore check value 1",
        )
        .expect("tag")));
        let mac_context = crypto::key_context(
            &store_id,
            "m",
            1,
            &mac.version_id,
            KeyAlgorithm::HmacSha384.as_str(),
        );
        let wrapped = keymason::wrap_key(
            &store.test_master_key().expose(),
            &mac_context,
            &format::to_json(&objects),
        )
        .expect("wrap");
        store
            .forge(|header, body| {
                header.version = 1;
                body.token.files = None;
                body.fingerprint_key = None;
                for key in &mut body.keys {
                    let version = &mut key.versions[0];
                    version.legacy_ciphertexts = false;
                    if key.name == "k" {
                        version.material_commitment = Some(Hex(plain.clone()));
                    } else if key.name == "m" {
                        version.wrapped = Some(Hex(wrapped.clone()));
                    }
                }
            })
            .expect("format 1");
        drop(store);
        let mut store = open(&path, &text, &OpenOptions::default()).expect("open format 1");
        store.verify().expect("the format 1 check value matches");
        store.upgrade(&REASON).expect("upgrade");
        let body: Body = format::parse_canonical(&store.body_json()).expect("body");
        let commitment = body.keys[0].versions[0]
            .material_commitment
            .clone()
            .expect("commitment");
        assert_ne!(commitment.0, plain);
        let objects: serde_json::Value =
            serde_json::from_slice(&store.objects_json("m", 1)).expect("objects");
        let check_value = objects[0]["check_value"].as_str().expect("check value");
        assert_eq!(check_value.len(), 64, "{check_value}");
        let again = store
            .import_version("k", imported_aes(1, "old-1", &material, None), &REASON)
            .expect("the same import again");
        assert_eq!(again.version_id, imported.version_id);
        assert!(store.verify_mac("m", b"data", &tag).expect("verify").1);
        store.verify().expect("verify");
    }

    #[test]
    fn the_independent_reader_opens_recovery_and_password_slots() {
        let python = std::env::var("KEYMASON_TEST_PYTHON").unwrap_or_else(|_| {
            panic!(
                "Set KEYMASON_TEST_PYTHON to a Python 3 with the pyca cryptography package to run the independent reader."
            )
        });
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/read_keystore.py");
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        let password = secret("caf\u{e9}\u{a0}with a long passphrase");
        store
            .add_slot(
                &NewSlot::Password {
                    alias: "pw",
                    password: &password,
                },
                &REASON,
            )
            .expect("slot");
        let material = SecretBytes::from_slice(&[9; 32]).expect("material");
        store
            .create_key("shared", AES, NewMaterial::Import(&material), &REASON)
            .expect("key");
        let expected = String::from_utf8(store.objects_json("shared", 1)).expect("json");
        for (kind, value) in [
            ("recovery-key", text.expose().to_string()),
            ("password", "cafe\u{301} with a long passphrase".to_owned()),
        ] {
            let output = std::process::Command::new(&python)
                .arg("-I")
                .arg(&script)
                .arg(&path)
                .arg(kind)
                .arg("shared")
                .env("KEYMASON_KEYSTORE_SECRET", value)
                .output()
                .unwrap_or_else(|error| panic!("Cannot run {python}: {error}"));
            assert!(
                output.status.success(),
                "{kind}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&output.stdout).trim(),
                expected,
                "{kind}"
            );
            assert_eq!(
                String::from_utf8_lossy(&output.stderr).trim(),
                "The audit chain verifies: 4 rows.",
                "{kind}"
            );
        }

        //  Check both directions. Python verifies the records and Rust output,
        //  then Rust verifies the ciphertext and tag generated by Python.
        let hmac_material = SecretBytes::from_slice(&[7; 48]).expect("material");
        store
            .create_key(
                "mac",
                KeyAlgorithm::HmacSha384,
                NewMaterial::Import(&hmac_material),
                &REASON,
            )
            .expect("key");
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
        let pinned_text = std::fs::read_to_string(data.join("format-1-recovery-key.txt"))
            .expect("pinned recovery key");
        let pinned_sealed = std::fs::read(data.join("format-1-ciphertext.bin")).expect("pinned");
        let fresh_sealed = store.encrypt("shared", b"plain", b"").expect("encrypt");
        let fresh_tag = store.mac("mac", b"tagged").expect("mac");
        let checks = [
            (
                data.join("format-1.kks"),
                pinned_text.trim().to_owned(),
                "pinned",
                b"format 1 pinned key material 32b".to_vec(),
                b"format 1 pinned record".to_vec(),
                pinned_sealed,
            ),
            (
                path.clone(),
                text.expose().to_string(),
                "shared",
                vec![9; 32],
                b"plain".to_vec(),
                fresh_sealed,
            ),
            (
                path.clone(),
                text.expose().to_string(),
                "mac",
                vec![7; 48],
                b"tagged".to_vec(),
                fresh_tag,
            ),
        ];
        for (file, key_text, name, material, plain, sealed) in checks {
            let output = std::process::Command::new(&python)
                .arg("-I")
                .arg(&script)
                .arg(&file)
                .arg("recovery-key")
                .arg(name)
                .env("KEYMASON_KEYSTORE_SECRET", key_text)
                .env("KEYMASON_KEYSTORE_MATERIAL", hex::encode(&material))
                .env("KEYMASON_KEYSTORE_DATA", hex::encode(&plain))
                .env("KEYMASON_KEYSTORE_SEALED", hex::encode(&sealed))
                .output()
                .unwrap_or_else(|error| panic!("Cannot run {python}: {error}"));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{name}: {stderr}");
            assert!(
                stderr.contains("The check value and the fingerprint match the material."),
                "{name}: {stderr}"
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let made =
                hex::decode(stdout.lines().nth(1).expect("the reader's own value")).expect("hex");
            if name == "mac" {
                assert!(stderr.contains("The tag verifies."), "{stderr}");
                assert!(store.verify_mac(name, &plain, &made).expect("verify").1);
            } else {
                assert!(
                    stderr.contains("The ciphertext opens to the data."),
                    "{stderr}"
                );
                if name == "shared" {
                    let (_, opened) = store.decrypt(name, &made, b"").expect("decrypt");
                    assert_eq!(&*opened.expose(), plain.as_slice());
                }
            }
        }
    }

    #[test]
    fn the_body_round_trips_and_pads_to_4_kib() {
        let body = Body {
            archives: Vec::new(),
            audit: Vec::new(),
            audit_key: format::AuditKeyRecord {
                number: 1,
                wrapped: Hex(vec![1, 2]),
            },
            fingerprint_key: None,
            keys: Vec::new(),
            retired_audit_keys: Vec::new(),
            slot_info: Vec::new(),
            token: format::TokenRecord {
                files: None,
                folder: crate::token::FIRST_TOKENS.into(),
                label: "a".into(),
                pending_destroys: Vec::new(),
                pins: Hex(vec![3]),
                retired: Vec::new(),
            },
        };
        let json = format::to_json(&body);
        let parsed: Body = format::parse_canonical(&json).expect("parse");
        assert_eq!(parsed, body);
        let padded = format::pad_body(&json).expect("pad");
        assert_eq!(padded.len(), 4096);
        assert_eq!(format::unpad_body(&padded).expect("unpad"), json.as_slice());
    }

    #[test]
    fn archived_row_counts_past_the_format_are_altered() {
        let folder = test_folder();
        let (path, store, _) = new_store(folder.path());
        let mut body: Body = format::parse_canonical(&store.body_json()).expect("body");
        // The first row follows no archive: an empty MAC and sequence 0.
        let record = format::ArchiveRecord {
            last_record_mac: Hex(Vec::new()),
            rows: 1 << 63,
            sha384: Hex(vec![0; 48]),
        };
        // Their sum overflows a u64, and wrapped it is 0, which the rows would
        // match. One alone is past the largest integer.
        for archives in [vec![record.clone(), record.clone()], vec![record]] {
            body.archives = archives;
            let result = crate::store::verify_chain(
                store.test_master_key(),
                &header(&path).store_id.0,
                &body,
            );
            assert!(matches!(result, Err(Error::Altered)), "{result:?}");
        }
    }

    #[test]
    fn a_version_number_past_the_largest_is_rejected() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        let material = SecretBytes::from_slice(&[1; 32]).expect("material");
        store
            .import_version(
                "k",
                ImportedVersion {
                    version: u32::MAX,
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
        let result = store.rotate_key("k", NewMaterial::Generate, &REASON);
        assert!(matches!(result, Err(Error::Rejected { .. })), "{result:?}");
    }
}
