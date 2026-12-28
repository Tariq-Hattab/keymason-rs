// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::io::Read;
use std::path::PathBuf;

use keymason::{Digest, DigestAlgorithm, DigestRequest, Hmac, SecretBytes};
use zeroize::Zeroizing;

use crate::cli::Global;
use crate::error::Failure;
use crate::output::Record;
use crate::{input, runtime};

const FIPS_PROVIDER: &str = "openssl-fips-provider";

#[derive(clap::Args)]
pub(crate) struct Options {
    /// File to hash. Repeat for multiple files or use `-` to read from standard input.
    #[arg(short, long, value_name = "FILE")]
    input: Vec<String>,
    /// Decode one line of hex from standard input before hashing.
    #[arg(long, conflicts_with = "input")]
    hex_stdin: bool,
    /// Choose a hash such as `sha256`, `sha384`, `sha512` or `sha3-256`.
    #[arg(long, default_value = "sha256", value_name = "NAME")]
    algorithm: String,
    /// Fail if the result differs from this hex value.
    #[arg(long, value_name = "HEX")]
    expected: Option<String>,
    /// Compute a Hash-based Message Authentication Code (HMAC) using the hex
    /// key in a file only your account can read.
    #[arg(long, value_name = "KEY_FILE")]
    key_file: Option<PathBuf>,
}

/// These hashes can process files larger than the input buffer.
fn streaming(algorithm: &str) -> Option<DigestAlgorithm> {
    match algorithm {
        "sha256" | "sha-256" | "sha2-256" => Some(DigestAlgorithm::Sha256),
        "sha384" | "sha-384" | "sha2-384" => Some(DigestAlgorithm::Sha384),
        "sha512" | "sha-512" | "sha2-512" => Some(DigestAlgorithm::Sha512),
        _ => None,
    }
}

/// Stream the input so files can exceed the buffer size.
fn feed(
    reader: &mut dyn Read,
    mut update: impl FnMut(&[u8]) -> Result<(), keymason::Error>,
) -> Result<(), Failure> {
    let mut chunk = Zeroizing::new(vec![0u8; 64 * 1024]);
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(count) => update(&chunk[..count])?,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Failure::failed(format!("Cannot read the input: {error}"))),
        }
    }
}

/// Keep each input paired with its output label.
struct Source<'a> {
    reader: Box<dyn Read + 'a>,
    field: &'static str,
    name: &'a str,
}

struct Job<'a> {
    global: &'a Global,
    algorithm: String,
    key: Option<SecretBytes>,
    expected: Option<Zeroizing<Vec<u8>>>,
}

impl Job<'_> {
    fn mismatch() -> Failure {
        Failure::failed("The result does not match --expected.")
    }

    fn hmac(&self, key: &SecretBytes, source: &mut Source<'_>) -> Result<Record, Failure> {
        let algorithm = streaming(&self.algorithm).ok_or_else(|| {
            Failure::usage("--key-file computes an HMAC with sha256, sha384 or sha512.")
        })?;
        let mut hmac = Hmac::new(algorithm, &key.expose())?;
        feed(&mut *source.reader, |piece| hmac.update(piece))?;
        let record = Record::new()
            .text("algorithm", &self.algorithm)
            .text("format", "hex")
            .text("implementation", FIPS_PROVIDER);
        if let Some(expected) = &self.expected {
            if !hmac.verify(expected)? {
                return Err(Self::mismatch());
            }
            return Ok(record.hex("hmac", expected).flag("matches_expected", true));
        }
        Ok(record.hex("hmac", &hmac.finish()?))
    }

    fn digest(&self, source: &mut Source<'_>) -> Result<Record, Failure> {
        let mut record = Record::new().text("algorithm", &self.algorithm);
        let digest = if let Some(algorithm) = streaming(&self.algorithm) {
            let mut digest = Digest::new(algorithm)?;
            feed(&mut *source.reader, |piece| digest.update(piece))?;
            record = record.text("implementation", FIPS_PROVIDER);
            digest.finish()?
        } else {
            let library = runtime::library(self.global)?;
            let limit = keymason::ResourceLimits::active().max_input_bytes;
            let data = input::read_bounded(&mut *source.reader, limit, "the input")?;
            let digest = library.digest(&DigestRequest {
                algorithm: &self.algorithm,
                data: &data,
                output_bytes: None,
            })?;
            if library.is_approved_only() {
                record = record.text("implementation", FIPS_PROVIDER);
            }
            digest.expose().to_vec()
        };
        record = record.hex("digest", &digest);
        match &self.expected {
            Some(expected) if **expected == digest => Ok(record.flag("matches_expected", true)),
            Some(_) => Err(Self::mismatch()),
            None => Ok(record),
        }
    }

    fn run(&self, mut source: Source<'_>) -> Result<(), Failure> {
        let record = match &self.key {
            Some(key) => self.hmac(key, &mut source)?,
            None => self.digest(&mut source)?,
        };
        record.text(source.field, source.name).emit()
    }
}

/// Emit one digest record per input.
///
/// # Errors
/// Returns a failure when an input cannot be read, the algorithm is unknown,
/// or the result differs from `--expected`.
pub(crate) fn run(options: &Options, global: &Global) -> Result<(), Failure> {
    if options.input.len() + usize::from(options.hex_stdin) == 0 {
        return Err(Failure::usage("Give --input or --hex-stdin."));
    }
    if options.expected.is_some() && options.input.len() > 1 {
        return Err(Failure::usage("--expected checks one input."));
    }
    let job = Job {
        global,
        algorithm: options.algorithm.to_ascii_lowercase(),
        key: options
            .key_file
            .as_deref()
            .map(input::read_key_file)
            .transpose()?,
        expected: options
            .expected
            .as_deref()
            .map(|text| input::decode_hex(text.as_bytes(), "--expected"))
            .transpose()?,
    };
    if options.hex_stdin {
        let limit = keymason::ResourceLimits::active().max_input_bytes;
        let line = input::read_bounded(input::stdin()?, limit, "standard input")?;
        let bytes = input::decode_hex(input::trim_line_ending(&line), "Standard input")?;
        return job.run(Source {
            reader: Box::new(&bytes[..]),
            field: "source",
            name: "hex-stdin",
        });
    }
    for name in &options.input {
        job.run(Source {
            reader: input::open_input(name)?,
            field: "file",
            name: name.as_str(),
        })?;
    }
    Ok(())
}
