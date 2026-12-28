// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The build and the runtime must accept the same provider configuration.
//! Both check the original `fipsinstall` output against the syntax produced
//! by the pinned OpenSSL version.

/// Provider source version referenced by the certificate below.
pub(crate) const EXPECTED_PROVIDER_VERSION: &str = "3.5.9";

/// The validation certificate of OpenSSL FIPS Provider 3.5.9.
pub(crate) const FIPS_CERTIFICATE: &str = "CMVP #5586";

/// Every check `fipsinstall -pedantic` writes, each set to 1. OpenSSL 3.5.9
/// `apps/fipsinstall.c`, `pedantic_opts` and `write_config_fips_section`.
const PEDANTIC_SETTINGS: [&str; 29] = [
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

pub(crate) fn validate_fips_config(contents: &str) -> Result<(), String> {
    let mut values = std::collections::BTreeMap::new();
    // Accept only plain lines. OpenSSL also interprets escapes and comments.
    if contents.lines().any(|line| {
        !line
            .bytes()
            .all(|byte| matches!(byte, b' '..=b'~') && !matches!(byte, b'\\' | b'#'))
    }) {
        return Err("Invalid FIPS configuration character.".into());
    }
    let mut section = false;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "[fips_sect]" {
            if section {
                return Err("Duplicate FIPS section.".into());
            }
            section = true;
            continue;
        }
        if !section {
            return Err("FIPS settings must be in [fips_sect].".into());
        }
        let (name, value) = line
            .split_once('=')
            .ok_or("Invalid fipsinstall configuration syntax.")?;
        let name = name.trim();
        let value = value.trim();
        if !matches!(name, "activate" | "install-version" | "module-mac")
            && !PEDANTIC_SETTINGS.contains(&name)
        {
            return Err(format!(
                "Unsupported FIPS configuration setting '{name}'. Generate it with the fipsinstall -pedantic of OpenSSL FIPS Provider {EXPECTED_PROVIDER_VERSION} ({FIPS_CERTIFICATE})."
            ));
        }
        if values.insert(name, value).is_some() {
            return Err(format!("Duplicate FIPS setting '{name}'."));
        }
    }
    for name in std::iter::once("activate").chain(PEDANTIC_SETTINGS) {
        if values.get(name) != Some(&"1") {
            return Err(format!("Required FIPS setting '{name}' must be 1."));
        }
    }
    if values
        .get("install-version")
        .is_some_and(|value| *value != "1")
    {
        return Err("Unsupported FIPS installation version.".into());
    }
    let mac = values
        .get("module-mac")
        .ok_or("FIPS configuration is missing module-mac.")?;
    let octets: Vec<_> = mac.split(':').collect();
    if octets.len() != 32
        || octets
            .iter()
            .any(|s| s.len() != 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("FIPS module-mac must be the HMAC-SHA-256 emitted by fipsinstall.".into());
    }
    Ok(())
}
