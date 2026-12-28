// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};

use crate::platform::{Host, Platform};
use crate::{Error, SOURCE_DIR_VARIABLE, openssl, platform, protection};

/// Verify the installation at `OPENSSL_DIR` before a build script reads,
/// embeds or links any of its files.
///
/// Verification requires all of the following.
///
/// - `root` and every folder above it are plain folders. None is a link or a
///   junction, and no other account can delete, rename or replace one.
/// - No other account can change any file or folder in the install.
/// - The build record lists the pinned sources, this platform and this
///   keymason-sys version.
/// - The build record has the build options of this keymason-sys code. These
///   include a hash of its source and the reviewed test list.
/// - Every installed file still has its recorded SHA-256.
/// - `fipsmodule.cnf` passes
///   [`validate_fips_config`](crate::validate_fips_config).
///
/// The installation and its build record are sufficient for verification. The
/// original toolchain is optional.
///
/// # Errors
///
/// Report the first failed check.
///
/// # Examples
///
/// ```no_run
/// // In a build script:
/// let root = std::env::var_os("OPENSSL_DIR").expect("OPENSSL_DIR is set");
/// let install = keymason_sys::verify_install(root)?;
/// let fips_module = std::fs::read(install.fips_module()).expect("verified file");
/// # Ok::<(), keymason_sys::Error>(())
/// ```
pub fn verify_install(root: impl AsRef<Path>) -> Result<Install, Error> {
    let platform = platform::detect()?;
    let root = protection::check_folder_chain(root.as_ref(), false)?;
    openssl::install::verify(&root, platform)?;
    Ok(Install::new(&root, platform, &[]))
}

/// Paths to the installed libraries, headers, FIPS module and configuration,
/// SoftHSM2 module and Wycheproof test vectors.
#[derive(Clone, Debug)]
pub struct Install {
    root: PathBuf,
    lib_dir: PathBuf,
    include_dir: PathBuf,
    fips_module: PathBuf,
    fips_config: PathBuf,
    openssl_config: PathBuf,
    softhsm2_module: PathBuf,
    wycheproof_vectors: PathBuf,
    target: String,
    libs: Vec<String>,
    windows: bool,
    left_out_path: Vec<String>,
}

impl Install {
    /// `left_out_path` records which `PATH` entries the build skipped.
    pub(crate) fn new(install: &Path, platform: Platform, left_out_path: &[String]) -> Self {
        Self {
            root: install.to_path_buf(),
            lib_dir: install.join("lib"),
            include_dir: install.join("include"),
            fips_module: install
                .join("lib/ossl-modules")
                .join(platform.host.fips_module()),
            fips_config: install.join("ssl/fipsmodule.cnf"),
            openssl_config: install.join("ssl/openssl.cnf"),
            softhsm2_module: install.join("lib").join(platform.host.softhsm2_module()),
            wycheproof_vectors: install.join(crate::wycheproof::VECTORS),
            target: platform.target.to_owned(),
            libs: platform.host.libs().map(str::to_owned).to_vec(),
            windows: platform.host == Host::Windows,
            left_out_path: left_out_path.to_vec(),
        }
    }

    /// Installation root to use as `OPENSSL_DIR`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Linker search directory for the static libraries.
    pub fn lib_dir(&self) -> &Path {
        &self.lib_dir
    }

    /// Include directory for OpenSSL and Jitterentropy headers.
    pub fn include_dir(&self) -> &Path {
        &self.include_dir
    }

    /// FIPS provider module (`fips.dll`, `fips.so` or `fips.dylib`).
    pub fn fips_module(&self) -> &Path {
        &self.fips_module
    }

    /// Provider configuration written by `fipsinstall -pedantic`.
    pub fn fips_config(&self) -> &Path {
        &self.fips_config
    }

    /// Application configuration (`openssl.cnf`) that includes
    /// `fipsmodule.cnf`.
    pub fn openssl_config(&self) -> &Path {
        &self.openssl_config
    }

    /// SoftHSM2 module for Public-Key Cryptography Standards (PKCS) #11
    /// (`softhsm2.dll`, `libsofthsm2.so` or `libsofthsm2.dylib`).
    pub fn softhsm2_module(&self) -> &Path {
        &self.softhsm2_module
    }

    /// `testvectors_v1` directory from the pinned Wycheproof commit.
    pub fn wycheproof_vectors(&self) -> &Path {
        &self.wycheproof_vectors
    }

    /// OpenSSL `Configure` target used for this build.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Static libraries in the order the linker requires.
    pub fn libs(&self) -> &[String] {
        &self.libs
    }

    /// Skipped `PATH` directories and the reason for each omission. Empty when
    /// [`verify_install`] reads an existing installation.
    pub fn left_out_path(&self) -> &[String] {
        &self.left_out_path
    }

    /// Prints the Cargo directives that link the static libraries and publish
    /// the install paths as build-script metadata.
    pub fn print_cargo_metadata(&self) {
        println!("cargo:rerun-if-env-changed={SOURCE_DIR_VARIABLE}");
        println!("cargo:rustc-link-search=native={}", self.lib_dir.display());
        for lib in &self.libs {
            println!("cargo:rustc-link-lib=static={lib}");
        }
        if self.windows {
            for lib in ["user32", "crypt32", "ws2_32", "advapi32"] {
                println!("cargo:rustc-link-lib=dylib={lib}");
            }
        }
        println!("cargo:root={}", self.root.display());
        println!("cargo:include={}", self.include_dir.display());
        println!("cargo:lib={}", self.lib_dir.display());
        println!("cargo:fips_module={}", self.fips_module.display());
        println!("cargo:fips_config={}", self.fips_config.display());
        println!("cargo:openssl_config={}", self.openssl_config.display());
        println!("cargo:softhsm2_module={}", self.softhsm2_module.display());
    }
}

#[cfg(test)]
mod tests {
    use crate::test_utils::{open_to_everyone, trusted_tempdir};

    #[test]
    fn verify_install_rejects_a_folder_without_a_build_record() {
        let root = trusted_tempdir();
        let error = super::verify_install(root.path()).unwrap_err().to_string();
        assert!(error.contains("build record"), "{error}");
    }

    #[test]
    fn verify_install_rejects_an_install_under_an_open_folder() {
        let parent = trusted_tempdir();
        let open = parent.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::create_dir(open.join("install")).unwrap();
        open_to_everyone(&open);
        let error = super::verify_install(open.join("install"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("may"), "{error}");
    }
}
