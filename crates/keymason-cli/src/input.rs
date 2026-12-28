// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use keymason::{ResourceLimits, SecretBytes};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::Failure;

static STDIN_TAKEN: AtomicBool = AtomicBool::new(false);

/// Standard input, for the one option that reads it.
///
/// # Errors
/// Returns a usage failure when a second option reads standard input.
pub(crate) fn stdin() -> Result<std::io::StdinLock<'static>, Failure> {
    if STDIN_TAKEN.swap(true, Ordering::Relaxed) {
        return Err(Failure::usage(
            "Two options read standard input. Give one of them a file.",
        ));
    }
    Ok(std::io::stdin().lock())
}

/// Reads `reader` to its end into a buffer that is wiped when dropped.
///
/// # Errors
/// Returns a failure when the read fails or the input is over `limit` bytes.
pub(crate) fn read_bounded(
    mut reader: impl Read,
    limit: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut bytes = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let count = match reader.read(chunk.as_mut_slice()) {
            Ok(0) => return Ok(bytes),
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(Failure::failed(format!("Cannot read {label}: {error}"))),
        };
        if count > limit - bytes.len() {
            return Err(Failure::failed(format!(
                "The limit of {limit} bytes is too small for {label}."
            )));
        }
        if bytes.capacity() - bytes.len() < count {
            // Reallocation can free the old buffer without wiping it. Copy
            // into a new buffer so the old one is wiped on drop.
            let capacity = (bytes.len() + count)
                .max(bytes.capacity().saturating_mul(2))
                .min(limit);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&bytes);
            bytes = grown;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}

/// Accept files owned by other accounts but reject links. Use `-` for standard input.
///
/// # Errors
/// Returns a failure when the file cannot be opened.
pub(crate) fn open_input(path: &str) -> Result<Box<dyn Read>, Failure> {
    if path == "-" {
        return Ok(Box::new(stdin()?));
    }
    let file = keymason::open_regular_file(Path::new(path))
        .map_err(|error| Failure::failed(format!("Cannot open {path}: {error}")))?;
    Ok(Box::new(file))
}

/// Reads a whole input, up to the input limit of the process.
///
/// # Errors
/// Returns a failure when the input cannot be read or is over the limit.
pub(crate) fn read_input(path: &str) -> Result<Zeroizing<Vec<u8>>, Failure> {
    read_with_overhead(path, 0)
}

/// Reads at most one payload plus the fixed framing of its format.
pub(crate) fn read_with_overhead(
    path: &str,
    overhead: usize,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    read_bounded(open_input(path)?, payload_limit(overhead), "the input")
}

pub(crate) fn payload_limit(overhead: usize) -> u64 {
    ResourceLimits::active()
        .max_input_bytes
        .saturating_add(overhead as u64)
}

/// Reads a file that only this account can read or change.
///
/// # Errors
/// Returns a failure when the file is shared, missing or over `limit` bytes.
pub(crate) fn read_private(
    path: &Path,
    limit: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    read_bounded(keymason::open_restricted_file(path, true)?, limit, label)
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Decodes hex text. The failure states `label` and never repeats the text.
///
/// # Errors
/// Returns a failure for an odd length or a character that is no hex digit.
pub(crate) fn decode_hex(text: &[u8], label: &str) -> Result<Zeroizing<Vec<u8>>, Failure> {
    if !text.len().is_multiple_of(2) {
        return Err(Failure::failed(format!(
            "{label} has an odd number of hex characters."
        )));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for &[high, low] in text.as_chunks::<2>().0 {
        match (hex_value(high), hex_value(low)) {
            (Some(high), Some(low)) => bytes.push((high << 4) | low),
            _ => {
                return Err(Failure::failed(format!(
                    "{label} holds a character that is no hex digit."
                )));
            }
        }
    }
    Ok(bytes)
}

const HEX_FIELD: &str = "A hex field";

/// Treat malformed JSON as a usage error. `what` identifies the input.
///
/// Parser diagnostics can quote secret input. Report only field and value
/// names defined by the program. Use a generic message for anything else.
pub(crate) fn json_failure(what: &str, error: &serde_json::Error) -> Failure {
    use serde_json::error::Category;
    let text = error.to_string();
    // Rebuild the location from numeric fields so it cannot include quoted
    // input.
    let (message, position) = match error.line() {
        0 => (text.as_str(), String::new()),
        line => (
            text.rsplit_once(" at line ")
                .map_or(text.as_str(), |(message, _)| message),
            format!(", at line {line} column {}", error.column()),
        ),
    };
    if matches!(error.classify(), Category::Syntax | Category::Eof) {
        return Failure::usage(format!("{what} is not valid JSON{position}."));
    }
    // For unknown names, list the permitted choices without repeating the
    // caller's input.
    let field = message.split('`').nth(1).unwrap_or_default();
    let names = message
        .rsplit_once(", expected ")
        .map(|(_, names)| names.trim_start_matches("one of "));
    let detail = if message.starts_with(HEX_FIELD) {
        message.to_owned()
    } else if message.starts_with("missing field `") {
        format!("It lacks the field `{field}`.")
    } else if message.starts_with("duplicate field `") {
        format!("It gives the field `{field}` twice.")
    } else if let (true, Some(names)) = (message.starts_with("unknown field `"), names) {
        format!("It holds an unknown field. Its fields are {names}.")
    } else if let (true, Some(names)) = (message.starts_with("unknown variant `"), names) {
        format!("A field holds an unknown name. The field takes {names}.")
    } else {
        "A field holds a value of the wrong type or form.".to_owned()
    };
    Failure::usage(format!("{what} is not valid{position}. {detail}"))
}

/// Bytes that a JSON request gives as hex. They are wiped when dropped.
#[derive(Default)]
pub(crate) struct Hex(pub(crate) Zeroizing<Vec<u8>>);

struct HexVisitor;

impl serde::de::Visitor<'_> for HexVisitor {
    type Value = Hex;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("hex text")
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Hex, E> {
        decode_hex(text.as_bytes(), HEX_FIELD)
            .map(Hex)
            .map_err(|failure| E::custom(failure.message().unwrap_or_default()))
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(HexVisitor)
    }
}

/// Removes exactly one line ending from the end of `text`.
pub(crate) fn trim_line_ending(text: &[u8]) -> &[u8] {
    match text.strip_suffix(b"\n") {
        Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
        None => text,
    }
}

/// Decodes one line of hex into a key in secret memory.
///
/// # Errors
/// Returns a failure for an empty line or text that is no hex.
pub(crate) fn key_from_hex(line: &[u8]) -> Result<SecretBytes, Failure> {
    let line = trim_line_ending(line);
    if line.is_empty() {
        return Err(Failure::failed("The key is empty."));
    }
    Ok(SecretBytes::from_slice(&decode_hex(line, "The key")?)?)
}

/// Reads a hex key from a file that only this account can read or change.
///
/// # Errors
/// Returns a failure for a shared file, or a file whose content is not a
/// hex key.
pub(crate) fn read_key_file(path: &Path) -> Result<SecretBytes, Failure> {
    let limit = ResourceLimits::active().max_secret_input_bytes;
    key_from_hex(&read_private(path, limit, "the key file")?)
}
