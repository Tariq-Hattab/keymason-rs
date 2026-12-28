// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use clap::ValueEnum;

use crate::error::Failure;
use crate::output::Record;

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Hex,
    Base64,
}

#[derive(clap::Args)]
pub(crate) struct Options {
    /// Generate 8 to 1024 bytes before encoding.
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u64).range(8..=1024))]
    bytes: u64,
    /// Encode the key as lowercase hex or padded base64.
    #[arg(long, value_enum, default_value_t = Format::Hex)]
    format: Format,
}

/// Prints a key from the FIPS provider's random generator.
///
/// # Errors
/// Returns a failure when the generator fails.
pub(crate) fn run(options: &Options) -> Result<(), Failure> {
    let count =
        usize::try_from(options.bytes).map_err(|_| Failure::usage("--bytes is too large."))?;
    let key = keymason::random_key(count)?;
    let key = key.expose();
    let record = match options.format {
        Format::Hex => Record::new().hex("key", &key).text("format", "hex"),
        Format::Base64 => Record::new().base64("key", &key).text("format", "base64"),
    };
    record.number("bytes", options.bytes).emit()
}
