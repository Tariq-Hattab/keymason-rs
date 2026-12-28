// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hash the inputs to `keymason-sys` so a change invalidates the cached installation.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const INPUTS: [&str; 5] = [
    "src",
    "packaging",
    "third_party",
    "openssl-sources.json",
    "openssl-test-skips.json",
];

fn files_under(path: &Path, found: &mut Vec<PathBuf>) {
    let metadata = std::fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("Cannot read {}: {error}", path.display()));
    if metadata.is_dir() {
        let entries = std::fs::read_dir(path)
            .unwrap_or_else(|error| panic!("Cannot list {}: {error}", path.display()));
        for entry in entries {
            let entry =
                entry.unwrap_or_else(|error| panic!("Cannot list {}: {error}", path.display()));
            files_under(&entry.path(), found);
        }
    } else if metadata.is_file() {
        found.push(path.to_path_buf());
    } else {
        panic!(
            "Only regular files and folders are accepted: {}",
            path.display()
        );
    }
}

fn main() {
    let root = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"),
    );
    let mut files = Vec::new();
    for input in INPUTS {
        println!("cargo:rerun-if-changed={input}");
        files_under(&root.join(input), &mut files);
    }
    let mut named: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|path| {
            let relative = path
                .strip_prefix(&root)
                .expect("every input is under the crate")
                .to_string_lossy()
                .replace('\\', "/");
            (relative, path)
        })
        .collect();
    named.sort();
    // The installed builder must work after Cargo evicts its source tree.
    // Use the same inventory as the fingerprint and embed the exact bytes.
    let mut patches = String::from("&[\n");
    // Each name and content is preceded by its length, so no two file sets
    // give the same byte stream.
    let mut hasher = Sha256::new();
    for (relative, path) in named {
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("Cannot read {}: {error}", path.display()));
        if relative.starts_with("third_party/patches/") {
            use std::fmt::Write;
            let text = std::str::from_utf8(&bytes).expect("patch must be UTF-8");
            writeln!(patches, "({relative:?}, {text:?}),").expect("write patch source");
        }
        hasher.update((relative.len() as u64).to_le_bytes());
        hasher.update(relative.as_bytes());
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    patches.push(']');
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    std::fs::write(out.join("patches.rs"), patches).expect("write embedded patches");
    println!(
        "cargo:rustc-env=KEYMASON_SYS_INPUTS_SHA256={:x}",
        hasher.finalize()
    );
}
