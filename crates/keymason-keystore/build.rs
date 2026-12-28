// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Embed SoftHSM2 from the same verified installation as the FIPS provider.
//! Hash the copy in `OUT_DIR` against the build record so `include_bytes!`
//! embeds the exact bytes we checked.

use std::path::Path;

use sha2::{Digest, Sha256};

fn main() {
    if keymason_sys::documentation_build(&["SOFTHSM2_MODULE"]) {
        return;
    }
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
    let install = std::env::var_os("OPENSSL_DIR")
        .expect("OPENSSL_DIR must name the keymason-sys install with the SoftHSM2 module.");
    let install = Path::new(&install);
    // Before any file is read: no other account may change the install, and
    // every file in it must match the build record.
    keymason_sys::verify_install(install)
        .unwrap_or_else(|error| panic!("OPENSSL_DIR is not a verified install: {error}"));
    let name = match std::env::var("CARGO_CFG_TARGET_OS")
        .expect("Cargo target OS")
        .as_str()
    {
        "windows" => "softhsm2.dll",
        "linux" => "libsofthsm2.so",
        "macos" => "libsofthsm2.dylib",
        other => panic!("SoftHSM2 is not built for {other}."),
    };
    let module = install.join("lib").join(name);
    let record = install.join("openssl-build.json");
    println!("cargo:rerun-if-changed={}", module.display());
    println!("cargo:rerun-if-changed={}", record.display());

    let out_dir = std::env::var_os("OUT_DIR").expect("Cargo OUT_DIR");
    let copy = Path::new(&out_dir).join(name);
    std::fs::copy(&module, &copy).unwrap_or_else(|error| {
        panic!(
            "Cannot copy the SoftHSM2 module {} from OPENSSL_DIR: {error}.",
            module.display()
        )
    });
    let bytes = std::fs::read(&copy)
        .unwrap_or_else(|error| panic!("Cannot read {}: {error}", copy.display()));
    let digest = format!("{:x}", Sha256::digest(&bytes));

    let text = std::fs::read_to_string(&record).unwrap_or_else(|error| {
        panic!(
            "Cannot read the build record {} in OPENSSL_DIR: {error}.",
            record.display()
        )
    });
    let fields: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("Invalid build record {}: {error}", record.display()));
    let recorded = fields
        .get("artifacts_sha256")
        .and_then(|hashes| hashes.get(format!("lib/{name}")))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| {
            panic!(
                "The build record {} holds no hash for lib/{name}.",
                record.display()
            )
        });
    assert!(
        digest == recorded,
        "The SoftHSM2 module {} has SHA-256 {digest}, but the build record {} names {recorded}.",
        module.display(),
        record.display()
    );

    println!(
        "cargo:rustc-env=EMBED_SOFTHSM2_MODULE_PATH={}",
        copy.display()
    );
    println!("cargo:rustc-env=EMBED_SOFTHSM2_MODULE_SHA256={digest}");
}
