// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::commands::{dgst, enc, info, key, keystore, pkey, provider, rand};
use crate::error::{Failure, USAGE};
use crate::{output, runtime};

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum LogLevel {
    Off,
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum LogFormat {
    Text,
    Json,
}

#[derive(Args)]
pub(crate) struct Global {
    /// Set the minimum log level on standard error. `off` still reports command failures.
    #[arg(long, global = true, value_enum, default_value_t = LogLevel::Warn)]
    pub(crate) log_level: LogLevel,
    /// Format logs as text or one JSON object per event. Command output stays JSON.
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    pub(crate) log_format: LogFormat,
    /// Extract the FIPS provider into a private directory. Use `auto` for the per-user cache.
    #[arg(long, global = true, value_name = "PATH|auto")]
    pub(crate) cache_dir: Option<PathBuf>,
    /// Seed random generators with `SEED-SRC` or `JITTER`.
    #[arg(long, global = true, value_name = "SOURCE")]
    pub(crate) entropy_source: Option<String>,
    /// Use OpenSSL's default provider for commands that support algorithms
    /// outside the FIPS provider.
    #[arg(long, global = true)]
    pub(crate) unrestricted: bool,
}

/// Encrypt files, sign messages and manage keys. Commands return JSON.
#[derive(Parser)]
#[command(name = "keymason", version, disable_help_subcommand = true)]
struct Cli {
    #[command(flatten)]
    global: Global,
    #[command(subcommand)]
    group: Group,
}

#[derive(Subcommand)]
enum Group {
    /// Hash, encrypt, sign and manage keystores.
    #[command(subcommand)]
    Crypto(Command),
}

#[derive(Subcommand)]
enum Command {
    /// Show the version, platform and enabled features.
    Version,
    /// Check the FIPS provider version and run cryptographic self-tests.
    Selftest,
    /// Hash files or compute a keyed hash with `--key-file`.
    Dgst(dgst::Options),
    /// Encrypt or decrypt a file or stream with a hex key.
    Enc(enc::Options),
    /// Generate a random key in hex or base64.
    Rand(rand::Options),
    /// Save an encrypted private key and its public key in a new directory.
    Genpkey(pkey::Generate),
    /// Sign a file or verify its signature.
    Pkeyutl(pkey::Utility),
    /// List available algorithms or run a JSON request.
    Provider(provider::Options),
    /// Create or recover a keystore, manage access and inspect its audit trail.
    Keystore(keystore::Options),
    /// Create, rotate or use a named key in a keystore.
    Key(key::Options),
    /// Check stored keys, token objects and the audit trail.
    Verify(keystore::Verify),
}

impl Command {
    fn run(&self, global: &Global) -> Result<(), Failure> {
        match self {
            Self::Version => info::version(),
            Self::Selftest => info::selftest(),
            Self::Dgst(options) => dgst::run(options, global),
            Self::Enc(options) => enc::run(options, global),
            Self::Rand(options) => rand::run(options),
            Self::Genpkey(options) => pkey::generate(options),
            Self::Pkeyutl(options) => pkey::run(options),
            Self::Provider(options) => provider::run(options, global),
            Self::Keystore(options) => keystore::run(options),
            Self::Key(options) => key::run(options),
            Self::Verify(options) => keystore::verify(options),
        }
    }
}

/// Keep help and version output readable while reporting parse errors as JSON.
fn parse_failure(error: &clap::Error) -> ExitCode {
    if error.use_stderr() {
        let text = error.render().to_string();
        let line = text.lines().next().unwrap_or_default();
        output::error(line.strip_prefix("error: ").unwrap_or(line));
        ExitCode::from(USAGE)
    } else {
        // Help is best effort: a closed standard output has no reader.
        let _ = error.print();
        ExitCode::SUCCESS
    }
}

pub(crate) fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return parse_failure(&error),
    };
    let Group::Crypto(command) = &cli.group;
    match runtime::start(&cli.global).and_then(|()| command.run(&cli.global)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            if let Some(message) = failure.message() {
                output::error(message);
            }
            ExitCode::from(failure.status())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_key_pair_paths_fail_before_reading_a_passphrase() {
        for public in [
            "key.pem",
            "elsewhere/key.pem",
            "pair/key.pem",
            "pair/KEY.PEM",
        ] {
            let cli = Cli::try_parse_from([
                "keymason",
                "crypto",
                "genpkey",
                "--private-key",
                "pair/key.pem",
                "--public-key",
                public,
                "--wrapping-key",
                "invalid",
            ])
            .unwrap();
            let Group::Crypto(Command::Genpkey(options)) = &cli.group else {
                panic!("expected genpkey");
            };
            let failure = pkey::generate(options).unwrap_err();
            assert_eq!(failure.status(), USAGE);
            assert!(failure.message().unwrap().contains("distinct paths"));
        }
    }

    fn destination(action: &[&str], kind: &str) -> Result<(), Failure> {
        let args = [
            "keymason",
            "crypto",
            "keystore",
            "--keystore",
            "source.kks",
            "--alias",
            "rescue",
            "--new-slot-kind",
            kind,
        ];
        let cli = Cli::try_parse_from(args.into_iter().chain(action.iter().copied())).unwrap();
        let Group::Crypto(Command::Keystore(options)) = &cli.group else {
            panic!("expected keystore");
        };
        keystore::check_destination(options)
    }

    #[test]
    fn recovery_only_destinations_fail_before_reading_any_credential() {
        for action in [
            &["--create"][..],
            &["--salvage", "--output", "destination.kks"],
        ] {
            let failure = destination(action, "recovery-key").unwrap_err();
            assert_eq!(failure.status(), USAGE);
            assert!(failure.message().unwrap().contains("--add-slot"));
            destination(action, "password").unwrap();
        }
        destination(&["--add-slot"], "recovery-key").unwrap();
        destination(&["--salvage"], "recovery-key").unwrap();
    }
}
