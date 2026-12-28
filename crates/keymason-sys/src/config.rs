// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Accept only the configuration that the pinned provider writes with
//! `fipsinstall -pedantic`.

use std::collections::BTreeMap;

use crate::Error;

/// Every check that `fipsinstall -pedantic` writes, each set to 1. The list
/// comes from `pedantic_opts` and `write_config_fips_section` in
/// `apps/fipsinstall.c` of OpenSSL 3.5.9.
pub(crate) const PEDANTIC_SETTINGS: [&str; 29] = [
    "conditional-errors",
    "security-checks",
    "hmac-key-check",
    "kmac-key-check",
    "tls1-prf-ems-check",
    "no-short-mac",
    "drbg-no-trunc-md",
    "signature-digest-check",
    "hkdf-digest-check",
    "tls13-kdf-digest-check",
    "tls1-prf-digest-check",
    "sshkdf-digest-check",
    "sskdf-digest-check",
    "x963kdf-digest-check",
    "dsa-sign-disabled",
    "tdes-encrypt-disabled",
    "rsa-pkcs15-pad-disabled",
    "rsa-pss-saltlen-check",
    "rsa-sign-x931-pad-disabled",
    "hkdf-key-check",
    "kbkdf-key-check",
    "tls13-kdf-key-check",
    "tls1-prf-key-check",
    "sshkdf-key-check",
    "sskdf-key-check",
    "x963kdf-key-check",
    "x942kdf-key-check",
    "pbkdf2-lower-bound-check",
    "ecdh-cofactor-check",
];

/// Validate `[fips_sect]` against the output of `fipsinstall -pedantic
/// -self_test_onload` for OpenSSL FIPS Provider 3.5.9.
///
/// The section must set `activate` and every pedantic check to 1, and
/// carry a colon-separated HMAC-SHA-256 `module-mac`. Any other setting is
/// an error. That includes `install-status` and `install-mac`, which
/// `-self_test_onload` leaves out.
///
/// # Errors
///
/// Report the first missing, duplicate or unknown setting, a disabled check or
/// a malformed `module-mac`.
///
/// # Examples
///
/// ```
/// assert!(keymason_sys::validate_fips_config("[fips_sect]\nactivate = 1\n").is_err());
/// ```
pub fn validate_fips_config(contents: &str) -> Result<(), Error> {
    let mut values = BTreeMap::new();
    // Accept only plain lines. OpenSSL also interprets escapes and comments.
    if contents.lines().any(|line| {
        !line
            .bytes()
            .all(|byte| matches!(byte, b' '..=b'~') && !matches!(byte, b'\\' | b'#'))
    }) {
        return Err(Error::new("Invalid FIPS configuration character."));
    }
    let mut section = false;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "[fips_sect]" {
            if section {
                return Err(Error::new("Duplicate FIPS section."));
            }
            section = true;
            continue;
        }
        if !section {
            return Err(Error::new("FIPS settings must be in [fips_sect]."));
        }
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| Error::new("Invalid fipsinstall configuration syntax."))?;
        let name = name.trim();
        let value = value.trim();
        if !matches!(name, "activate" | "install-version" | "module-mac")
            && !PEDANTIC_SETTINGS.contains(&name)
        {
            return Err(Error::new(format!(
                "Unsupported FIPS configuration setting '{name}'. Generate it with the \
                 fipsinstall -pedantic of OpenSSL FIPS Provider {} (CMVP #5586).",
                crate::OPENSSL_VERSION
            )));
        }
        if values.insert(name, value).is_some() {
            return Err(Error::new(format!("Duplicate FIPS setting '{name}'.")));
        }
    }
    for name in std::iter::once("activate").chain(PEDANTIC_SETTINGS) {
        if values.get(name) != Some(&"1") {
            return Err(Error::new(format!(
                "Required FIPS setting '{name}' must be 1."
            )));
        }
    }
    if values
        .get("install-version")
        .is_some_and(|value| *value != "1")
    {
        return Err(Error::new("Unsupported FIPS installation version."));
    }
    let mac = values
        .get("module-mac")
        .ok_or_else(|| Error::new("FIPS configuration is missing module-mac."))?;
    let octets: Vec<&str> = mac.split(':').collect();
    if octets.len() != 32
        || octets
            .iter()
            .any(|octet| octet.len() != 2 || !octet.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(Error::new(
            "FIPS module-mac must be the HMAC-SHA-256 emitted by fipsinstall.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_fips_config;
    use crate::test_utils::fips_config;

    #[test]
    fn accepts_pedantic_output() {
        validate_fips_config(&fips_config("install-version = 1\n")).unwrap();
    }

    #[test]
    fn rejects_ambiguous_lines() {
        let text = fips_config("install-version = 1\n");
        validate_fips_config(&text.replace('\n', "\r\n")).unwrap();
        for prefix in ["# comment\\\n", "# comment\n", "\0", "\u{a0}", "\r", "\t"] {
            assert!(validate_fips_config(&format!("{prefix}{text}")).is_err());
        }
    }

    #[test]
    fn rejects_install_status() {
        assert!(
            validate_fips_config(&fips_config(
                "install-status = INSTALL_SELF_TEST_KATS_RUN\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_a_disabled_check() {
        let text = fips_config("").replace("ecdh-cofactor-check = 1", "ecdh-cofactor-check = 0");
        assert!(validate_fips_config(&text).is_err());
    }
}
