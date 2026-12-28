// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wraps data keys, computes message authentication codes (MACs) and signs
//! messages with cloud keys.
//!
//! Sign in with the provider's command-line interface (CLI) first.
//! Keymason supports Google Cloud Key Management Service (KMS), Amazon Web
//! Services (AWS) KMS and Azure Key Vault.
//!
//! # Key URIs
//!
//! A uniform resource identifier (URI) selects a key. These forms follow
//! the Secrets Operations (SOPS) editor and the Tink library.
//!
//! - `gcp-kms://projects/P/locations/L/keyRings/R/cryptoKeys/K`
//! - `aws-kms://arn:aws:kms:REGION:ACCOUNT:key/ID`
//! - `azure-kv://VAULT.vault.azure.net/keys/K[/VERSION]`
//!
//! Tests can select a local AWS KMS emulator with
//! `aws-kms-emulator://PORT/arn:...`. [`set_emulator_only`] switches the
//! whole process to emulator keys on `127.0.0.1`. Cloud keys and emulator
//! keys cannot be used in the same mode.
//!
//! # Running the CLI
//!
//! Keymason looks up `gcloud`, `aws` or `az` on `PATH`. Windows runs batch
//! launchers through `cmd.exe`. Keymason exchanges plaintext data keys with
//! the CLI through pipes and omits command output from errors.
//!
//! The deadline includes startup. Blocking system calls or child process
//! shutdown can delay the return. Keymason limits how much output it reads
//! and uses the FIPS provider of [`keymason`] for local cryptography.
//!
//! # The tool's environment
//!
//! Each command gets a separate working directory. The CLI can inherit
//! account credentials, profile and region settings, proxy settings,
//! locale, home and temporary directories. Protect the account's
//! configuration files. A CLI can run a sign-in helper specified there,
//! such as an AWS `credential_process`.
//!
//! Keymason filters `PATH` and sets these options in the child process.
//!
//! - For `gcloud`, enable certificate checks, disable HTTP and file logging
//!   and set Google's endpoints for Cloud KMS, credentials and tokens.
//! - For `aws`, ignore configured endpoint URLs.
//! - For `az`, disable file logging and select the vault from the URI.
//! - For `gcloud` and `aws`, use the bundled Mozilla root certificates.
//!
//! AWS command history can record a decrypted key. Before a live AWS
//! operation, Keymason checks `aws configure get cli_history` and rejects
//! the request if the command reports `enabled`.
//!
//! # Data in files
//!
//! The Google Cloud CLI reads messages from private files for RSA and
//! Elliptic Curve Digital Signature Algorithm (ECDSA) signing. Wrap
//! contexts can also pass through files. A crash or a failed cleanup can
//! leave the contents on disk. Use non-secret inputs for these fields.
//!
//! # Post-quantum signing on Google Cloud
//!
//! For the Module-Lattice-Based Digital Signature Algorithm (ML-DSA),
//! `gcloud` computes its own message representative. It cannot accept the
//! one Keymason computes with the signing context. Keymason therefore calls
//! the Cloud KMS HTTPS API directly for ML-DSA-65 signatures. The key must
//! use `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`.
//!
//! Keymason obtains a token from `gcloud auth print-access-token` and
//! connects to `cloudkms.googleapis.com` through [`keymason_tls`]. The
//! connection trusts only the Mozilla root program and ignores endpoint
//! and proxy settings. It requires direct access to Google.

mod cloudkms;
mod error;
mod key;
mod mac;
mod sign;
#[cfg(test)]
mod test_utils;
mod tool;
mod wrap;

pub use error::{Error, ErrorKind};
pub use key::set_emulator_only;
pub use mac::MacKey;
pub use sign::Signer;
pub use wrap::{MAX_WRAPPED_KEY_BYTES, NewKey, WrapContext, WrappingKey};
