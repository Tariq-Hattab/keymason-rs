// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Verify that the pinned sources produce a usable FIPS installation with
//! the expected libraries, headers and provider configuration.
//! Set `KEYMASON_SOURCE_DIR` to build from local archives.

use std::path::Path;

#[test]
fn builds_the_fips_install() {
    let out_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fips-install");
    let install = keymason_sys::Build::new()
        .out_dir(&out_dir)
        .build()
        .unwrap_or_else(|error| panic!("The FIPS build failed: {error}"));

    // build() returns only after `fipsinstall -out` and `fipsinstall -verify`
    // both exited with success. Check what they left behind.
    assert!(
        install.fips_module().is_file(),
        "{}",
        install.fips_module().display()
    );
    let config = std::fs::read_to_string(install.fips_config()).unwrap();
    keymason_sys::validate_fips_config(&config).unwrap();
    assert!(
        !config.contains("install-status"),
        "-self_test_onload omits install-status"
    );
    let application = std::fs::read_to_string(install.openssl_config()).unwrap();
    assert!(application.contains(".include fipsmodule.cnf"));

    let header = std::fs::read_to_string(install.include_dir().join("openssl/opensslv.h")).unwrap();
    let expected = format!(
        "# define OPENSSL_FULL_VERSION_STR \"{}\"",
        keymason_sys::OPENSSL_VERSION
    );
    assert!(
        header.lines().any(|line| line.trim() == expected),
        "opensslv.h names another version"
    );
    assert!(install.include_dir().join("jitterentropy.h").is_file());
    for lib in install.libs() {
        let name = if cfg!(windows) {
            format!("{lib}.lib")
        } else {
            format!("lib{lib}.a")
        };
        assert!(install.lib_dir().join(&name).is_file(), "missing {name}");
    }
    assert!(install.root().join("openssl-build.json").is_file());
    let verified = keymason_sys::verify_install(install.root())
        .unwrap_or_else(|error| panic!("verify_install refused the new install: {error}"));
    assert_eq!(verified.fips_module(), install.fips_module());
    assert!(
        install.softhsm2_module().is_file(),
        "{}",
        install.softhsm2_module().display()
    );
    let vectors = install.wycheproof_vectors().join("aes_gcm_test.json");
    assert!(vectors.is_file(), "{}", vectors.display());
}
