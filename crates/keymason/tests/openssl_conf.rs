// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! OpenSSL ignores the configuration file that `OPENSSL_CONF` names, even when
//! another crate calls OpenSSL before keymason does.

use openssl::hash::{MessageDigest, hash};

/// Set in the child process that runs the check.
const CHILD: &str = "KEYMASON_OPENSSL_CONF_CHILD";

#[test]
fn openssl_ignores_openssl_conf() {
    if std::env::var_os(CHILD).is_some() {
        // The `openssl` crate initializes OpenSSL before its first object.
        openssl::bn::BigNum::new().unwrap();
        hash(MessageDigest::sha256(), b"keymason").unwrap_or_else(|error| {
            panic!("OpenSSL loaded the configuration named by OPENSSL_CONF: {error}")
        });
        return;
    }
    // If OpenSSL loaded this file, every hash would fail.
    let config = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/openssl_conf.cnf");
    assert!(config.is_file());
    // OpenSSL reads its configuration at startup. Use a child process that
    // inherits `OPENSSL_CONF`.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "openssl_ignores_openssl_conf"])
        .env(CHILD, "1")
        .env("OPENSSL_CONF", &config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
