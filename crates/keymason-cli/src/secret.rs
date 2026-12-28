// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The `--wrapping-key` option selects a file, standard input or a cloud key.
//! Keep secret values out of command arguments and omit the option value
//! from errors.

use std::io::IsTerminal;
use std::path::Path;

use keymason::{ResourceLimits, SecretString};
use zeroize::Zeroizing;

use crate::error::Failure;
use crate::input;

const CLOUD_SCHEMES: [&str; 4] = [
    "gcp-kms://",
    "aws-kms://",
    "azure-kv://",
    "aws-kms-emulator://",
];

pub(crate) fn is_cloud(spec: Option<&str>) -> bool {
    spec.is_some_and(|spec| CLOUD_SCHEMES.iter().any(|scheme| spec.starts_with(scheme)))
}

fn secret_text(raw: &[u8]) -> Result<SecretString, Failure> {
    let text = std::str::from_utf8(input::trim_line_ending(raw))
        .map_err(|_| Failure::failed("The passphrase is not valid UTF-8."))?;
    Ok(SecretString::new(text.to_owned())?)
}

fn prompt(label: &str, confirm: bool) -> Result<SecretString, Failure> {
    if !std::io::stdin().is_terminal() {
        return Err(Failure::usage(
            "No terminal to prompt at. Give the option file:PATH or stdin.",
        ));
    }
    let mut first = Zeroizing::new(rpassword::prompt_password(format!("{label}: "))?);
    if confirm {
        let second = Zeroizing::new(rpassword::prompt_password(format!("{label} again: "))?);
        if *first != *second {
            return Err(Failure::failed("The two entries differ."));
        }
    }
    Ok(SecretString::new(std::mem::take(&mut *first))?)
}

/// Reads a passphrase or a PIN from where `spec` names. Without `spec` it
/// prompts at the terminal with `label`, twice when `confirm` is set. Exactly
/// one line ending is removed from the end.
///
/// # Errors
/// Returns a usage failure for a `spec` of another form, and a failure when
/// the source cannot be read.
pub(crate) fn passphrase(
    spec: Option<&str>,
    label: &str,
    confirm: bool,
) -> Result<SecretString, Failure> {
    let limit = ResourceLimits::active().max_secret_input_bytes;
    match spec {
        None => prompt(label, confirm),
        Some("stdin") => secret_text(&input::read_bounded(
            input::stdin()?,
            limit,
            "the passphrase",
        )?),
        Some(spec) => match spec.strip_prefix("file:") {
            Some(path) => secret_text(&input::read_private(
                Path::new(path),
                limit,
                "the passphrase",
            )?),
            None if is_cloud(Some(spec)) => Err(Failure::usage(format!(
                "{label} needs file:PATH or stdin, not a cloud key URI."
            ))),
            None => Err(Failure::usage(format!(
                "{label} needs file:PATH or stdin. The value given is neither."
            ))),
        },
    }
}
