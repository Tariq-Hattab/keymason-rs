// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Standard output uses newline-delimited JSON with one record per line.
//! Commands that process multiple inputs write one record per input.
//! Prompts and logs go to standard error.
//!
//! Read keys and passphrases from files, standard input or a terminal prompt
//! to keep secrets out of the process arguments.
//!
//! Exit codes distinguish success (0), operation failure (1), invalid arguments
//! (2) and failure to initialize process protection, OpenSSL or FIPS (3).

mod cli;
mod commands;
mod error;
mod input;
mod output;
mod runtime;
mod secret;

fn main() -> std::process::ExitCode {
    cli::run()
}
