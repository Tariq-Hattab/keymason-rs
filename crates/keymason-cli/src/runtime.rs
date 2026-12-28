// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use keymason::{EntropySource, Library};
use tracing_subscriber::filter::LevelFilter;

use crate::cli::{Global, LogFormat, LogLevel};
use crate::error::Failure;

fn start_logging(global: &Global) -> Result<(), Failure> {
    let level = match global.log_level {
        LogLevel::Off => LevelFilter::OFF,
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    };
    let builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(level);
    let started = match global.log_format {
        LogFormat::Text => builder.try_init(),
        LogFormat::Json => builder.json().try_init(),
    };
    started.map_err(|error| Failure::startup(format!("Cannot start logging: {error}")))
}

/// Applies the global options, then restricts crash dumps of the process.
///
/// # Errors
/// Returns a usage failure for an unknown entropy source, and a startup
/// failure when the operating system rejects a restriction.
pub(crate) fn start(global: &Global) -> Result<(), Failure> {
    start_logging(global)?;
    if let Some(name) = &global.entropy_source {
        let source = name
            .parse::<EntropySource>()
            .map_err(|error| Failure::usage(error.to_string()))?;
        keymason::set_entropy_source(source)?;
    }
    if let Some(directory) = &global.cache_dir {
        let directory = (directory.as_os_str() != "auto").then(|| directory.clone());
        keymason::set_provider_cache_directory(directory)?;
    }
    keymason::harden_process().map_err(|error| Failure::startup(error.to_string()))?;
    Ok(())
}

/// The library the commands use: approved-only unless `--unrestricted` is set.
///
/// # Errors
/// Returns a startup failure when OpenSSL or the FIPS provider fails to load.
pub(crate) fn library(global: &Global) -> Result<Library, Failure> {
    let library = if global.unrestricted {
        Library::unrestricted()
    } else {
        Library::approved_only()
    };
    library.map_err(|error| Failure::startup(error.to_string()))
}
