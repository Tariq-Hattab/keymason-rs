// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::error::Failure;
use crate::output::Record;

/// The slot kinds this build supports beside passwords and recovery keys.
fn features() -> Vec<&'static str> {
    let mut features = Vec::new();
    if cfg!(feature = "cloud") {
        features.push("cloud");
    }
    if cfg!(feature = "pkcs11") {
        features.push("pkcs11");
    }
    if cfg!(feature = "yubikey") {
        features.push("yubikey");
    }
    features
}

/// Prints the program's version, platform and features.
///
/// # Errors
/// Returns a failure when standard output cannot be written.
pub(crate) fn version() -> Result<(), Failure> {
    Record::ok("version")
        .text("name", "keymason")
        .text("version", env!("CARGO_PKG_VERSION"))
        .text("os", std::env::consts::OS)
        .text("arch", std::env::consts::ARCH)
        .texts("features", &features())
        .emit()
}

/// Report the provider version and module hash alongside the certificate
/// reference compiled into Keymason.
///
/// # Errors
/// Returns a startup failure that states the first check that fails.
pub(crate) fn selftest() -> Result<(), Failure> {
    let report = keymason::self_test().map_err(|error| Failure::startup(error.to_string()))?;
    eprintln!("Provider startup and cryptographic self-tests passed.");
    Record::ok("selftest")
        .text("fips", "passed")
        .text("entropy", keymason::entropy_source().name())
        .text("openssl_version", &report.openssl_version)
        .text("fips_provider_version", &report.fips_provider_version)
        .text("fips_certificate", report.fips_certificate)
        .text("fips_module_sha256", report.fips_module_sha256)
        .emit()
}
