// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Use the same Python environment as the keystore interoperability tests.

use std::process::Command;

#[test]
fn independent_reader() {
    let python = std::env::var_os("KEYMASON_TEST_PYTHON")
        .expect("Set KEYMASON_TEST_PYTHON to a Python 3 interpreter with cryptography installed.");
    let output = Command::new(python)
        .args(["-I", "-B", "-m", "unittest", "discover", "-s", "tools"])
        .output()
        .expect("Could not start the independent reader tests");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
