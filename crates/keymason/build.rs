// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Checks the pinned OpenSSL install and embeds the FIPS provider files.

use std::fs;
use std::path::PathBuf;

#[path = "src/libcrypto_version.rs"]
mod libcrypto_version;
#[path = "src/provider/config.rs"]
mod provider_config;

fn main() {
    if keymason_sys::documentation_build(&["FIPS_MODULE", "FIPS_CNF", "OPENSSL_APP", "OPENSSL_CNF"])
    {
        println!("cargo:rustc-env=EMBED_CACHE_VERSION_HASH=unavailable");
        return;
    }
    let install = pinned_install();
    validate_libcrypto_headers(&install);
    validate_jitterentropy_link(&install);
    emit_embedded_fips_metadata(&install);
}

/// The `OPENSSL_DIR` install that supplies libcrypto, Jitterentropy and the
/// provider. Without this, openssl-sys can link a host libcrypto of the same version.
fn pinned_install() -> PathBuf {
    let target = std::env::var("TARGET")
        .expect("Cargo target")
        .to_uppercase()
        .replace('-', "_");
    for name in ["DIR", "LIB_DIR", "INCLUDE_DIR", "STATIC", "LIBS"] {
        println!("cargo:rerun-if-env-changed=OPENSSL_{name}");
        println!("cargo:rerun-if-env-changed={target}_OPENSSL_{name}");
    }
    // `openssl-sys` reads a variable such as
    // `X86_64_PC_WINDOWS_MSVC_OPENSSL_DIR` before `OPENSSL_DIR`. If one were
    // set, it could link an OpenSSL other than the one checked below. So the
    // build stops.
    let prefix = format!("{target}_OPENSSL_");
    if let Some((name, _)) =
        std::env::vars_os().find(|(name, _)| name.to_string_lossy().starts_with(&prefix))
    {
        panic!(
            "{} is set; select OpenSSL only with OPENSSL_DIR.",
            name.to_string_lossy()
        );
    }
    let install = std::env::var_os("OPENSSL_DIR")
        .expect("OPENSSL_DIR must name the OpenSSL 3.5.9 install with the FIPS provider.");
    // Before any file is read: no other account may change the install, and
    // every file in it must match the build record.
    let verified = keymason_sys::verify_install(&install)
        .unwrap_or_else(|error| panic!("OPENSSL_DIR is not a verified install: {error}"));
    println!(
        "cargo:rerun-if-changed={}",
        verified.root().join("openssl-build.json").display()
    );
    // The Wycheproof test of this crate reads its vectors from the install.
    println!(
        "cargo:rustc-env=KEYMASON_WYCHEPROOF_VECTORS={}",
        verified.wycheproof_vectors().display()
    );
    assert_eq!(
        std::env::var("OPENSSL_STATIC").as_deref(),
        Ok("1"),
        "OPENSSL_STATIC=1 is required so libcrypto links from OPENSSL_DIR."
    );
    let canonical = |path: &std::path::Path| {
        fs::canonicalize(path)
            .unwrap_or_else(|error| panic!("Cannot resolve {}: {error}", path.display()))
    };
    let install = canonical(install.as_ref());
    let include = std::env::var_os("DEP_OPENSSL_INCLUDE")
        .expect("openssl-sys did not report the include directory it selected.");
    for (name, value, expected) in [
        ("openssl-sys", Some(include), "include"),
        (
            "OPENSSL_INCLUDE_DIR",
            std::env::var_os("OPENSSL_INCLUDE_DIR"),
            "include",
        ),
        (
            "OPENSSL_LIB_DIR",
            std::env::var_os("OPENSSL_LIB_DIR"),
            "lib",
        ),
    ] {
        if let Some(value) = value {
            assert_eq!(
                canonical(value.as_ref()),
                canonical(&install.join(expected)),
                "{name} selects a different OpenSSL {expected} directory than OPENSSL_DIR."
            );
        }
    }
    install
}

fn validate_jitterentropy_link(install: &std::path::Path) {
    let target = std::env::var("CARGO_CFG_TARGET_OS").expect("Cargo target OS");
    if !matches!(target.as_str(), "windows" | "linux" | "macos") {
        panic!("Unsupported Jitterentropy target {target}.");
    }
    // `openssl-sys` links every consumer to libcrypto.
    let libraries = if target == "windows" {
        "libssl:libcrypto:jitterentropy"
    } else {
        "ssl:crypto:jitterentropy"
    };
    assert_eq!(
        std::env::var("OPENSSL_LIBS").as_deref(),
        Ok(libraries),
        "OPENSSL_LIBS must be {libraries}."
    );
    let library_dir = install.join("lib");
    let archive = library_dir.join(if target == "windows" {
        "jitterentropy.lib"
    } else {
        "libjitterentropy.a"
    });
    assert!(
        archive.is_file(),
        "Missing pinned Jitterentropy static library {} in OPENSSL_DIR.",
        archive.display()
    );
    println!("cargo:rerun-if-changed={}", archive.display());
}

fn validate_libcrypto_headers(install: &std::path::Path) {
    let header = install.join("include/openssl/opensslv.h");
    let contents = fs::read_to_string(&header).unwrap_or_else(|error| {
        panic!(
            "Cannot verify the pinned libcrypto header {}: {error}.",
            header.display()
        )
    });
    println!("cargo:rerun-if-changed=src/libcrypto_version.rs");
    let expected = libcrypto_version::EXPECTED_LIBCRYPTO_VERSION;
    let actual = contents
        .lines()
        .find_map(|line| {
            let line = line.trim();
            line.strip_prefix("# define OPENSSL_FULL_VERSION_STR ")
                .and_then(|value| value.strip_prefix('"'))
                .and_then(|value| value.strip_suffix('"'))
        })
        .unwrap_or_else(|| {
            panic!(
                "Cannot identify OPENSSL_FULL_VERSION_STR in {}.",
                header.display()
            )
        });
    assert_eq!(
        actual, expected,
        "Cannot build with libcrypto {actual}; this source pins patched libcrypto {expected}."
    );
    println!("cargo:rerun-if-changed={}", header.display());
}

fn emit_embedded_fips_metadata(base: &std::path::Path) {
    use sha2::{Digest, Sha256};
    let target = std::env::var("CARGO_CFG_TARGET_OS").expect("Cargo target OS");
    let module = match target.as_str() {
        "windows" => "fips.dll",
        "macos" => "fips.dylib",
        "linux" => "fips.so",
        other => panic!(
            "Unsupported provider target {other}. Build and validate a supported platform first."
        ),
    };
    // Embedded files are read only from the verified OPENSSL_DIR install.
    // No setting can point elsewhere.
    let installed = |path: PathBuf| {
        fs::canonicalize(&path).unwrap_or_else(|e| {
            panic!(
                "Missing provider artifact {} in OPENSSL_DIR: {e}.",
                path.display()
            )
        })
    };
    let app = if target == "windows" {
        "openssl.exe"
    } else {
        "openssl"
    };
    let fips = installed(base.join("lib/ossl-modules").join(module));
    let fips_cnf = installed(base.join("ssl/fipsmodule.cnf"));
    let openssl_app = installed(base.join("bin").join(app));
    let app_cnf = installed(base.join("ssl/openssl.cnf"));
    let config = fs::read_to_string(&fips_cnf).expect("read fipsinstall configuration");
    provider_config::validate_fips_config(&config)
        .expect("unsafe or incompatible fipsinstall configuration");
    let mut version = Sha256::new();
    for (path_var, hash_var, path) in [
        ("EMBED_FIPS_MODULE_PATH", "EMBED_FIPS_MODULE_SHA256", fips),
        ("EMBED_FIPS_CNF_PATH", "EMBED_FIPS_CNF_SHA256", fips_cnf),
        (
            "EMBED_OPENSSL_APP_PATH",
            "EMBED_OPENSSL_APP_SHA256",
            openssl_app,
        ),
        (
            "EMBED_OPENSSL_CNF_PATH",
            "EMBED_OPENSSL_CNF_SHA256",
            app_cnf,
        ),
    ] {
        let bytes =
            fs::read(&path).unwrap_or_else(|e| panic!("Cannot read {}: {e}", path.display()));
        let digest = format!("{:x}", Sha256::digest(&bytes));
        version.update(digest.as_bytes());
        println!("cargo:rustc-env={path_var}={}", path.display());
        println!("cargo:rustc-env={hash_var}={digest}");
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!(
        "cargo:rustc-env=EMBED_CACHE_VERSION_HASH={:x}",
        version.finalize()
    );
    println!("cargo:rerun-if-changed=src/provider/config.rs");
}
