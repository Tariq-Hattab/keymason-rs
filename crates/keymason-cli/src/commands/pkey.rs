// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use clap::ValueEnum;
use keymason::{ResourceLimits, SigningKey, SigningKeyKind, VerifyingKey};

use crate::error::Failure;
use crate::output::Record;
use crate::{input, secret};

#[derive(Clone, Copy, ValueEnum)]
enum Algorithm {
    /// Both signatures must verify. This scheme combines the Module-Lattice-Based
    /// Digital Signature Algorithm (ML-DSA-65) with the Elliptic Curve
    /// Digital Signature Algorithm (ECDSA) over P-384.
    #[value(name = "mldsa65-ecdsa-p384-sha512")]
    MlDsa65P384,
    /// ECDSA P-384 with SHA-384.
    #[value(name = "ecdsa-p384-sha384")]
    P384,
}

impl Algorithm {
    fn kind(self) -> SigningKeyKind {
        match self {
            Self::MlDsa65P384 => SigningKeyKind::MlDsa65P384,
            Self::P384 => SigningKeyKind::P384,
        }
    }
}

fn algorithm_name(kind: SigningKeyKind) -> &'static str {
    match kind {
        SigningKeyKind::MlDsa65P384 => "mldsa65-ecdsa-p384-sha512",
        SigningKeyKind::P384 => "ecdsa-p384-sha384",
    }
}

#[derive(clap::Args)]
pub(crate) struct Generate {
    /// Write the encrypted private key here. Both output files must share a new directory.
    #[arg(long, value_name = "PATH")]
    private_key: PathBuf,
    /// Write the public key in the same new directory as --private-key.
    #[arg(long, value_name = "PATH")]
    public_key: PathBuf,
    /// Choose a composite signature or ECDSA alone.
    #[arg(long, value_enum, default_value_t = Algorithm::MlDsa65P384)]
    algorithm: Algorithm,
    /// Read the new passphrase from `file:PATH` or `stdin`. Omit this option
    /// to enter it twice at the prompt.
    #[arg(long, value_name = "SPEC")]
    wrapping_key: Option<String>,
}

/// Require a new directory so neither half of an existing key pair can be
/// overwritten.
///
/// # Errors
/// Returns a failure when a file exists, the passphrase breaks a rule, or a
/// file cannot be written.
pub(crate) fn generate(options: &Generate) -> Result<(), Failure> {
    let folder = options
        .private_key
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| Failure::usage("Give both files a new shared folder."))?;
    let distinct = matches!(
        (options.private_key.file_name(), options.public_key.file_name()),
        (Some(private), Some(public)) if !private.eq_ignore_ascii_case(public)
    );
    if Some(folder) != options.public_key.parent() || !distinct {
        return Err(Failure::usage(
            "Give two distinct paths in the same new folder.",
        ));
    }
    match std::fs::symlink_metadata(folder) {
        Ok(_) => {
            return Err(Failure::failed(format!(
                "Choose a new folder. {} already exists.",
                folder.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let passphrase = secret::passphrase(options.wrapping_key.as_deref(), "New passphrase", true)?;
    let kind = options.algorithm.kind();
    let private_pem = keymason::generate_signing_key(kind, &passphrase.expose())?;
    let signing = SigningKey::load(private_pem.as_bytes(), &passphrase.expose())?;
    let public_pem = signing.public_key_pem()?;
    let key_id = VerifyingKey::load(public_pem.as_bytes())?.key_id()?;
    keymason::create_private_file_pair(
        (&options.private_key, private_pem.as_bytes()),
        (&options.public_key, public_pem.as_bytes()),
    )?;
    Record::ok("genpkey")
        .text("keyId", &key_id)
        .text("algorithm", algorithm_name(kind))
        .text("private_key", &options.private_key.display().to_string())
        .text("public_key", &options.public_key.display().to_string())
        .emit()
}

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct Mode {
    /// Signs the input with `--private-key`.
    #[arg(long)]
    sign: bool,
    /// Checks `--signature` over the input with `--public-key`.
    #[arg(long)]
    verify: bool,
}

#[derive(clap::Args)]
pub(crate) struct Utility {
    #[command(flatten)]
    mode: Mode,
    /// Sign with the encrypted private key file from `genpkey`.
    #[arg(long, value_name = "PEM", conflicts_with = "verify")]
    private_key: Option<PathBuf>,
    /// Read the passphrase from `file:PATH` or `stdin`. Omit this option
    /// to enter it at the prompt.
    #[arg(long, value_name = "SPEC", conflicts_with = "verify")]
    wrapping_key: Option<String>,
    /// Verify with the public key file from `genpkey`.
    #[arg(long, value_name = "PEM", conflicts_with = "sign")]
    public_key: Option<String>,
    /// Verify this base64-encoded signature.
    #[arg(long, value_name = "BASE64", conflicts_with = "sign")]
    signature: Option<String>,
    /// Reject a public key whose ID differs from the one printed by `genpkey`.
    #[arg(long, value_name = "ID", conflicts_with = "sign")]
    expect_key_id: Option<String>,
    /// File to sign or verify. Use `-` to read from standard input.
    #[arg(short, long, value_name = "FILE")]
    input: String,
}

fn sign(options: &Utility) -> Result<(), Failure> {
    let path = options
        .private_key
        .as_deref()
        .ok_or_else(|| Failure::usage("--sign needs --private-key."))?;
    let limit = ResourceLimits::active().max_input_bytes;
    let pem = input::read_private(path, limit, "the private key")?;
    let message = input::read_input(&options.input)?;
    let passphrase = secret::passphrase(options.wrapping_key.as_deref(), "Passphrase", false)?;
    let key = SigningKey::load(&pem, &passphrase.expose())?;
    let signature = key.sign(&message)?;
    let key_id = VerifyingKey::load(key.public_key_pem()?.as_bytes())?.key_id()?;
    Record::ok("pkeyutl")
        .base64("signature", &signature)
        .text("keyId", &key_id)
        .text("algorithm", algorithm_name(key.kind()))
        .emit()
}

fn verify(options: &Utility) -> Result<(), Failure> {
    let (Some(path), Some(signature)) = (&options.public_key, &options.signature) else {
        return Err(Failure::usage(
            "--verify needs --public-key and --signature.",
        ));
    };
    let signature = STANDARD
        .decode(signature)
        .map_err(|_| Failure::usage("--signature is not base64."))?;
    let key = VerifyingKey::load(&input::read_input(path)?)?;
    let key_id = key.key_id()?;
    if options
        .expect_key_id
        .as_ref()
        .is_some_and(|expected| *expected != key_id)
    {
        return Err(Failure::failed(format!(
            "The public key has the ID {key_id}, not the expected one."
        )));
    }
    let valid = key.verify(&input::read_input(&options.input)?, &signature)?;
    Record::new()
        .text("status", if valid { "ok" } else { "error" })
        .text("operation", "pkeyutl")
        .flag("valid", valid)
        .text("keyId", &key_id)
        .text("algorithm", algorithm_name(key.kind()))
        .emit()?;
    if valid {
        Ok(())
    } else {
        Err(Failure::reported())
    }
}

/// Sign with the private key or verify with the public key.
///
/// # Errors
/// Returns a failure when a key or the input cannot be read, the passphrase
/// is wrong, or the signature is not valid.
pub(crate) fn run(options: &Utility) -> Result<(), Failure> {
    if options.mode.sign && !options.mode.verify {
        sign(options)
    } else {
        verify(options)
    }
}
