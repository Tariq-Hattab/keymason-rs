// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A JSON record can contain plaintext or a key. Build it in a single
//! buffer that is wiped on drop and write it in one call.

use std::io::Write;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::error::Failure;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// One JSON object, printed as one line.
pub(crate) struct Record {
    buffer: Zeroizing<Vec<u8>>,
    empty: bool,
}

impl Record {
    pub(crate) fn new() -> Self {
        let mut buffer = Zeroizing::new(Vec::with_capacity(256));
        buffer.push(b'{');
        Self {
            buffer,
            empty: true,
        }
    }

    /// A record that starts with `"status":"ok"` and the operation's name.
    pub(crate) fn ok(operation: &str) -> Self {
        Self::new()
            .text("status", "ok")
            .text("operation", operation)
    }

    /// Growing the buffer can leave a plaintext copy in the old allocation.
    /// Wipe it after copying.
    fn reserve(&mut self, extra: usize) {
        let needed = self.buffer.len() + extra;
        if needed > self.buffer.capacity() {
            let capacity = needed.max(self.buffer.capacity() * 2);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.buffer);
            self.buffer = grown;
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        self.buffer.extend_from_slice(bytes);
    }

    fn push_string(&mut self, text: &str) {
        self.reserve(text.len() + 2);
        self.push(b"\"");
        for byte in text.bytes() {
            match byte {
                b'"' => self.push(b"\\\""),
                b'\\' => self.push(b"\\\\"),
                b'\n' => self.push(b"\\n"),
                b'\r' => self.push(b"\\r"),
                b'\t' => self.push(b"\\t"),
                0x00..=0x08 | 0x0b | 0x0c | 0x0e..=0x1f => self.push(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX_DIGITS[usize::from(byte >> 4)],
                    HEX_DIGITS[usize::from(byte & 0x0f)],
                ]),
                _ => self.push(&[byte]),
            }
        }
        self.push(b"\"");
    }

    fn push_name(&mut self, name: &str) {
        if !self.empty {
            self.push(b",");
        }
        self.empty = false;
        self.push_string(name);
        self.push(b":");
    }

    pub(crate) fn text(mut self, name: &str, value: &str) -> Self {
        self.push_name(name);
        self.push_string(value);
        self
    }

    pub(crate) fn text_if(self, name: &str, value: Option<&str>) -> Self {
        match value {
            Some(value) => self.text(name, value),
            None => self,
        }
    }

    pub(crate) fn texts<T: AsRef<str>>(mut self, name: &str, values: &[T]) -> Self {
        self.push_name(name);
        self.push(b"[");
        for (position, value) in values.iter().enumerate() {
            if position > 0 {
                self.push(b",");
            }
            self.push_string(value.as_ref());
        }
        self.push(b"]");
        self
    }

    pub(crate) fn number(mut self, name: &str, value: u64) -> Self {
        self.push_name(name);
        self.push(value.to_string().as_bytes());
        self
    }

    pub(crate) fn number_if(self, name: &str, value: Option<u64>) -> Self {
        match value {
            Some(value) => self.number(name, value),
            None => self,
        }
    }

    pub(crate) fn flag(mut self, name: &str, value: bool) -> Self {
        self.push_name(name);
        self.push(if value { &b"true"[..] } else { &b"false"[..] });
        self
    }

    /// Adds bytes as lowercase hex.
    pub(crate) fn hex(mut self, name: &str, bytes: &[u8]) -> Self {
        self.push_name(name);
        self.reserve(bytes.len() * 2 + 2);
        self.push(b"\"");
        for byte in bytes {
            self.push(&[
                HEX_DIGITS[usize::from(byte >> 4)],
                HEX_DIGITS[usize::from(byte & 0x0f)],
            ]);
        }
        self.push(b"\"");
        self
    }

    /// Adds bytes as lowercase hex when `bytes` holds some.
    pub(crate) fn hex_if(self, name: &str, bytes: Option<&[u8]>) -> Self {
        match bytes {
            Some(bytes) => self.hex(name, bytes),
            None => self,
        }
    }

    /// Adds bytes as base64 with padding.
    pub(crate) fn base64(self, name: &str, bytes: &[u8]) -> Self {
        let mut text = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
        STANDARD.encode_string(bytes, &mut text);
        self.text(name, &text)
    }

    /// Adds a public value, in the JSON form of its `Serialize`
    /// implementation.
    pub(crate) fn value(
        mut self,
        name: &str,
        value: &impl serde::Serialize,
    ) -> Result<Self, Failure> {
        let json = serde_json::to_vec(value)
            .map_err(|error| Failure::failed(format!("Cannot write the result: {error}")))?;
        self.push_name(name);
        self.push(&json);
        Ok(self)
    }

    pub(crate) fn record(mut self, name: &str, inner: Self) -> Self {
        self.push_name(name);
        self.push(&inner.close(b"}"));
        self
    }

    pub(crate) fn records(mut self, name: &str, items: Vec<Self>) -> Self {
        self.push_name(name);
        self.push(b"[");
        for (position, item) in items.into_iter().enumerate() {
            if position > 0 {
                self.push(b",");
            }
            self.push(&item.close(b"}"));
        }
        self.push(b"]");
        self
    }

    /// Ends the object with `suffix` and returns its bytes.
    fn close(mut self, suffix: &[u8]) -> Zeroizing<Vec<u8>> {
        self.push(suffix);
        self.buffer
    }

    /// Prints the record as one line on standard output.
    pub(crate) fn emit(self) -> Result<(), Failure> {
        let line = self.close(b"}\n");
        let mut output = std::io::stdout().lock();
        output.write_all(&line)?;
        output.flush()?;
        Ok(())
    }
}

/// Prints `{"error": message}` on standard output.
pub(crate) fn error(message: &str) {
    // The exit status still reports the failure when standard output is closed.
    let _ = Record::new().text("error", message).emit();
}
