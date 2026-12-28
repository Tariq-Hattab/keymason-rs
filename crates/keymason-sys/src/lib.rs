// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Builds and verifies OpenSSL 3.5.9, its FIPS provider and the SoftHSM2
//! Public-Key Cryptography Standards (PKCS) #11 module from pinned sources.
//!
//! Set [`SOURCE_DIR_VARIABLE`] to read local archives. Otherwise the build
//! downloads OpenSSL, Jitterentropy, SoftHSM2, the OpenSSL fuzz inputs and
//! the Wycheproof vectors into the output directory. It verifies each
//! source against the SHA-256 values in `openssl-sources.json`.
//!
//! The build applies the pinned patches and builds Jitterentropy. For the
//! FIPS provider's installation requirements, see [section 11][setup].
//! An unexpected skip or failed `TODO` in the upstream tests fails the
//! build. See `openssl-test-skips.json` for reviewed exceptions.
//! `fipsinstall -pedantic` writes `fipsmodule.cnf`.
//!
//! SoftHSM2 uses OpenSSL providers for cryptography. The patches also add
//! `C_SoftHSM2_RekeyToken` so rotating a master key can replace the token
//! key. The installation includes the Wycheproof vectors used by `keymason`.
//!
//! [setup]: https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf#page=90
//!
//! # Examples
//!
//! ```no_run
//! // In a build script:
//! let install = keymason_sys::Build::new().build()?;
//! install.print_cargo_metadata();
//! # Ok::<(), keymason_sys::Error>(())
//! ```

mod builder;
mod command;
mod config;
mod error;
mod files;
mod install;
mod jitter;
#[cfg(windows)]
mod msvc;
mod openssl;
mod patch;
mod platform;
mod protection;
mod softhsm2;
mod sources;
#[cfg(test)]
mod test_utils;
mod tools;
mod wycheproof;

pub use builder::{Build, OPENSSL_VERSION, SOURCE_DIR_VARIABLE};
pub use config::validate_fips_config;
pub use error::Error;
pub use install::{Install, verify_install};

/// Configure docs.rs to build documentation without OpenSSL or SoftHSM2 installed.
///
/// Returns `true` when the build script should stop. The library cannot
/// initialize in this mode. Cargo must rerun the script for ordinary builds.
///
/// # Panics
/// Panics if Cargo omits its output folder or the empty input cannot be written.
pub fn documentation_build(artifacts: &[&str]) -> bool {
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    println!("cargo:rustc-check-cfg=cfg(keymason_docs)");
    if std::env::var("DOCS_RS").as_deref() != Ok("1") {
        return false;
    }
    println!("cargo:rustc-cfg=keymason_docs");
    let path = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"))
        .join("documentation-only");
    std::fs::write(&path, []).expect("write empty documentation input");
    for name in artifacts {
        println!("cargo:rustc-env=EMBED_{name}_PATH={}", path.display());
        println!("cargo:rustc-env=EMBED_{name}_SHA256=unavailable");
    }
    true
}
