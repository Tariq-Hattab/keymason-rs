// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::PathBuf;

use clap::ValueEnum;
use keymason::{Aead, CipherAction, CipherRequest, Output, ResourceLimits, SecretBytes};
use zeroize::Zeroizing;

use crate::cli::Global;
use crate::error::Failure;
use crate::output::Record;
use crate::{input, runtime};

#[derive(Clone, Copy, ValueEnum)]
enum Algorithm {
    /// AES-256 in Galois/Counter Mode (GCM) derives a key per message.
    #[value(name = "aes-256-gcm")]
    Aes256Gcm,
    /// ChaCha20-Poly1305 derives a key per message. Requires `--unrestricted`.
    #[value(name = "chacha20-poly1305")]
    ChaCha20Poly1305,
    /// AES-128 in Electronic Codebook (ECB) mode accepts only whole 16-byte
    /// blocks and requires `--allow-unauthenticated`.
    #[value(name = "aes-128-ecb")]
    Aes128Ecb,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes128Ecb => "aes-128-ecb",
        }
    }

    fn aead(self) -> Option<Aead> {
        match self {
            Self::Aes256Gcm => Some(Aead::Aes256Gcm),
            Self::ChaCha20Poly1305 => Some(Aead::ChaCha20Poly1305),
            Self::Aes128Ecb => None,
        }
    }
}

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct Mode {
    /// Encrypt the input and print the result as hex.
    #[arg(long)]
    encrypt: bool,
    /// Decrypt binary input. Decode the hex output of `--encrypt` first.
    #[arg(long)]
    decrypt: bool,
}

impl Mode {
    fn encrypts(&self) -> bool {
        self.encrypt && !self.decrypt
    }
}

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct KeySource {
    /// Read one line of hex from a file only your account can read.
    #[arg(long, value_name = "KEY_FILE")]
    key_file: Option<PathBuf>,
    /// Read the hex key from the first line of standard input.
    /// With `--input -`, put the message on the same stream after the newline.
    #[arg(long)]
    key_stdin: bool,
}

#[derive(clap::Args)]
pub(crate) struct Options {
    #[command(flatten)]
    mode: Mode,
    /// AES-256-GCM and ChaCha20-Poly1305 require a 32-byte key.
    /// AES-128-ECB requires 16 bytes.
    #[arg(long, value_enum, default_value_t = Algorithm::Aes256Gcm)]
    algorithm: Algorithm,
    /// Required only for `aes-128-ecb`, which cannot detect tampering.
    /// Other algorithms reject this flag.
    #[arg(long)]
    allow_unauthenticated: bool,
    #[command(flatten)]
    key: KeySource,
    /// Read from a file or use `-` for standard input.
    #[arg(short, long, value_name = "FILE")]
    input: String,
    /// Authenticate extra bytes supplied as hex. Decryption requires the
    /// same value. Unsupported with `aes-128-ecb`.
    #[arg(long, value_name = "HEX")]
    aad: Option<String>,
}

/// Allow room for the ID, nonce and tag when decrypting a full-size message.
fn overhead(algorithm: Algorithm, encrypts: bool) -> usize {
    if !encrypts && algorithm.aead().is_some() {
        Aead::DERIVATION_ID_BYTES + Aead::NONCE_BYTES + Aead::TAG_BYTES
    } else {
        0
    }
}

/// Enforce both limits even when the key and message share one stream.
fn split_input(
    combined: &[u8],
    key_limit: u64,
    data_limit: u64,
) -> Result<(&[u8], &[u8]), Failure> {
    let end = combined
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(combined.len(), |i| i + 1);
    let (line, data) = combined.split_at(end);
    if line.len() as u64 > key_limit || data.len() as u64 > data_limit {
        return Err(Failure::failed(
            "The key line or input exceeds its byte limit.",
        ));
    }
    Ok((line, data))
}

fn read(options: &Options) -> Result<(SecretBytes, Zeroizing<Vec<u8>>), Failure> {
    let extra = overhead(options.algorithm, options.mode.encrypts());
    if let Some(key_file) = &options.key.key_file {
        return Ok((
            input::read_key_file(key_file)?,
            input::read_with_overhead(&options.input, extra)?,
        ));
    }
    let key_limit = ResourceLimits::active().max_secret_input_bytes;
    let data_limit = if options.input == "-" {
        input::payload_limit(extra)
    } else {
        0
    };
    let combined = input::read_bounded(
        input::stdin()?,
        key_limit.saturating_add(data_limit),
        "standard input",
    )?;
    let (line, rest) = split_input(&combined, key_limit, data_limit)?;
    let key = input::key_from_hex(line)?;
    let data = if options.input == "-" {
        Zeroizing::new(rest.to_vec())
    } else {
        input::read_with_overhead(&options.input, extra)?
    };
    Ok((key, data))
}

/// Encrypts or decrypts the input and prints the result as hex.
///
/// # Errors
/// Fails on unreadable input, invalid parameters or a failed tag check.
pub(crate) fn run(options: &Options, global: &Global) -> Result<(), Failure> {
    let aead = options.algorithm.aead();
    if aead.is_some() == options.allow_unauthenticated {
        return Err(Failure::usage(
            "--allow-unauthenticated goes with aes-128-ecb, and only with it.",
        ));
    }
    if aead == Some(Aead::ChaCha20Poly1305) && !global.unrestricted {
        return Err(Failure::usage("chacha20-poly1305 needs --unrestricted."));
    }
    let aad = match &options.aad {
        Some(text) => input::decode_hex(text.as_bytes(), "--aad")?,
        None => Zeroizing::new(Vec::new()),
    };
    let (key, data) = read(options)?;
    let library = runtime::library(global)?;
    let key = key.expose();
    let encrypts = options.mode.encrypts();
    let record = Record::new()
        .text("mode", if encrypts { "encrypt" } else { "decrypt" })
        .text("algorithm", options.algorithm.name())
        .number("bytes", data.len() as u64);
    let record = match aead {
        Some(aead) if encrypts => {
            record.hex("output", &library.aead_seal(aead, &key, &aad, &data)?)
        }
        Some(aead) => record.hex(
            "output",
            &library.aead_open(aead, &key, &aad, &data)?.expose(),
        ),
        None => {
            if options.aad.is_some() {
                return Err(Failure::usage("aes-128-ecb protects no associated data."));
            }
            let request = CipherRequest {
                algorithm: "AES-128-ECB",
                action: if encrypts {
                    CipherAction::Encrypt
                } else {
                    CipherAction::Decrypt
                },
                key: Some(&key[..]),
                data: &data,
                padding: Some(false),
                allow_unauthenticated: true,
                ..CipherRequest::default()
            };
            let Output::Cipher { data: output, .. } = library.cipher(&request)? else {
                return Err(Failure::failed("The cipher returned no data."));
            };
            record.hex("output", &output.expose())
        }
    };
    let (nonce_bytes, tag_bytes) = match aead {
        Some(_) => (Aead::NONCE_BYTES, Aead::TAG_BYTES),
        None => (0, 0),
    };
    record
        .number("nonce_bytes", nonce_bytes as u64)
        .number("tag_bytes", tag_bytes as u64)
        .emit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_and_data_limits_apply_separately() {
        assert_eq!(
            split_input(b"00\r\nabc", 4, 3).unwrap(),
            (&b"00\r\n"[..], &b"abc"[..])
        );
        assert!(split_input(b"0000\n", 4, 3).is_err());
        assert!(split_input(b"0\nabcd", 4, 3).is_err());
        assert!(split_input(b"00\nx", 4, 0).is_err());
        assert_eq!(overhead(Algorithm::Aes128Ecb, false), 0);
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
            assert_eq!(overhead(algorithm, true), 0);
            assert_eq!(overhead(algorithm, false), 44);
        }
    }

    #[test]
    fn the_reader_accepts_exactly_one_envelope_above_the_payload_limit() {
        let algorithm = Algorithm::Aes256Gcm;
        let payload = input::payload_limit(overhead(algorithm, true));
        let framed = input::payload_limit(overhead(algorithm, false));
        let read = |size, limit| {
            use std::io::Read;
            input::read_bounded(std::io::repeat(42).take(size), limit, "input")
        };
        assert!(read(payload + 1, payload).is_err());
        assert!(read(framed + 1, framed).is_err());
        assert!(read(payload, payload).is_ok());
        assert!(read(framed, framed).is_ok());
        assert!(read(framed, payload).is_err());
    }

    #[test]
    fn the_largest_payload_round_trips() {
        let payload = input::payload_limit(0);
        let framed = input::payload_limit(overhead(Algorithm::Aes256Gcm, false));
        let message = vec![42; payload as usize];
        let library = keymason::Library::approved_only().unwrap();
        let key = [23; Aead::KEY_BYTES];
        let sealed = library
            .aead_seal(Aead::Aes256Gcm, &key, b"", &message)
            .unwrap();
        assert_eq!(sealed.len() as u64, framed);
        let bytes = input::read_bounded(&sealed[..], framed, "sealed input").unwrap();
        let opened = library
            .aead_open(Aead::Aes256Gcm, &key, b"", &bytes)
            .unwrap();
        assert_eq!(&*opened.expose(), &message[..]);
    }
}
