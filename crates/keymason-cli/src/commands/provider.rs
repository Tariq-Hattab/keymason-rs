// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::cli::Global;
use crate::commands::request;
use crate::error::Failure;
use crate::output::Record;
use crate::{input, runtime};

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct Mode {
    /// List provider algorithms and show which ones Keymason supports.
    #[arg(long)]
    capabilities: bool,
    /// Runs the JSON request in `--input`.
    #[arg(long)]
    run: bool,
}

#[derive(clap::Args)]
pub(crate) struct Options {
    #[command(flatten)]
    mode: Mode,
    /// Read one JSON request from a file. Use `-` to read from standard input.
    #[arg(short, long, value_name = "REQUEST", conflicts_with = "capabilities")]
    input: Option<String>,
}

/// Lists the provider's algorithms, or runs one request.
///
/// # Errors
/// Returns a failure when the provider fails to load, or the request is not
/// valid or fails.
pub(crate) fn run(options: &Options, global: &Global) -> Result<(), Failure> {
    let library = runtime::library(global)?;
    if options.mode.capabilities && !options.mode.run {
        return Record::ok("provider-capabilities")
            .value("capabilities", &library.algorithms()?)?
            .emit();
    }
    let path = options
        .input
        .as_deref()
        .ok_or_else(|| Failure::usage("--run needs --input."))?;
    request::run(&library, &input::read_input(path)?)
}
