// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! SoftHSM2 links the same static OpenSSL as Keymason. The pinned patches
//! route cryptographic operations through the configured providers. We
//! disable engines so random number generation follows that choice too.
//!
//! `C_SoftHSM2_RekeyToken` replaces the token key and both PINs and
//! re-encrypts private values. The file store rejects links and checks
//! stored types and lengths before copying values. On Windows it resolves
//! UTF-8 paths through wide-character APIs and uses drive-relative handles
//! to reject reparse points.
//!
//! A typo in the upstream build disables memory locking. The patch enables
//! it on Unix up to the system limit. Values beyond that limit remain in
//! ordinary memory. Windows builds leave locking off because SoftHSM2's
//! Windows implementation does not compile.

use std::path::Path;
use std::process::Command;

use crate::Error;
use crate::command::run_logged;
use crate::files::{copy_notices, install_file};
use crate::openssl::Context;
use crate::platform::Host;

fn posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// CMake searches unchecked directories such as `/usr/local`, `/opt` and the
/// install prefix after `PATH`. Disable that search so only verified locations
/// supply tools, libraries and headers.
pub(crate) const CMAKE_FIND_ON_CHECKED_PATH: &str = "-DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF";

/// Configure SoftHSM2 against the OpenSSL installation at `install`. Pin
/// `make` to the checked executable so CMake cannot select another one.
pub(crate) fn cmake_options(host: Host, install: &Path, make: &Path) -> Result<Vec<String>, Error> {
    let lib = install.join("lib");
    let (crypto, extra): (Vec<String>, &[&str]) = match host {
        Host::Windows => (
            vec![
                posix(&lib.join("libcrypto.lib")),
                posix(&lib.join("jitterentropy.lib")),
            ],
            &["ws2_32", "crypt32", "advapi32", "user32"],
        ),
        Host::Linux | Host::Macos => (
            vec![
                posix(&lib.join("libcrypto.a")),
                posix(&lib.join("libjitterentropy.a")),
            ],
            &[],
        ),
    };
    let crypto_libraries = crypto
        .into_iter()
        .chain(extra.iter().map(|name| (*name).to_owned()))
        .collect::<Vec<_>>()
        .join(";");
    let ssl = match host {
        Host::Windows => lib.join("libssl.lib"),
        Host::Linux | Host::Macos => lib.join("libssl.a"),
    };
    let mut options = Vec::new();
    if host == Host::Windows {
        options.push("-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded".to_owned());
        options.push("-DDISABLE_NON_PAGED_MEMORY=ON".to_owned());
        // On Windows, FindOpenSSL retains only `libcrypto.lib`. Add its static
        // dependencies to every link command including CMake's own OpenSSL
        // probes.
        let libraries = std::iter::once(linker_library(&lib.join("jitterentropy.lib"))?)
            .chain(extra.iter().map(|name| format!("{name}.lib")))
            .collect::<Vec<_>>()
            .join(" ");
        options.push(format!("-DCMAKE_EXE_LINKER_FLAGS={libraries}"));
        options.push(format!("-DCMAKE_SHARED_LINKER_FLAGS={libraries}"));
    }
    options.push(format!("-DCMAKE_MAKE_PROGRAM={}", posix(make)));
    options.push(CMAKE_FIND_ON_CHECKED_PATH.to_owned());
    if host == Host::Linux {
        // Static libcrypto needs threads and the dynamic loader. CMake turns
        // a bare library name in `OPENSSL_CRYPTO_LIBRARY` into a path. So
        // they go on every link line as flags, CMake's own OpenSSL checks
        // included. The module keeps its own copy of OpenSSL out of its
        // exported symbols.
        let system = "-pthread -Wl,--push-state,--no-as-needed -ldl -Wl,--pop-state";
        options.push(format!("-DCMAKE_EXE_LINKER_FLAGS={system}"));
        options.push(format!(
            "-DCMAKE_SHARED_LINKER_FLAGS={system} -Wl,--exclude-libs,ALL"
        ));
    }
    options.extend(
        [
            "-DCMAKE_BUILD_TYPE=Release",
            "-DWITH_CRYPTO_BACKEND=openssl",
            "-DOPENSSL_USE_STATIC_LIBS=ON",
            "-DENABLE_ECC=ON",
            "-DENABLE_EDDSA=ON",
            "-DENABLE_MLDSA=ON",
            "-DENABLE_SLHDSA=ON",
            "-DENABLE_MLKEM=ON",
            "-DENABLE_GOST=OFF",
            "-DENABLE_P11_KIT=OFF",
            "-DENABLE_STATIC=OFF",
            "-DBUILD_TESTS=OFF",
            "-DWITH_MIGRATE=OFF",
            "-DWITH_OBJECTSTORE_BACKEND_DB=OFF",
            "-DCMAKE_CXX_FLAGS_INIT=-DWITHOUT_OPENSSL_ENGINES",
        ]
        .map(str::to_owned),
    );
    options.push(format!("-DOPENSSL_ROOT_DIR={}", posix(install)));
    options.push(format!(
        "-DOPENSSL_INCLUDE_DIR={}",
        posix(&install.join("include"))
    ));
    options.push(format!("-DOPENSSL_CRYPTO_LIBRARY={crypto_libraries}"));
    options.push(format!("-DOPENSSL_SSL_LIBRARY={}", posix(&ssl)));
    Ok(options)
}

/// Builds the module from the patched `tree` and installs it with its
/// notices.
pub(crate) fn build_softhsm2(cx: &Context, tree: &Path, version: &str) -> Result<(), Error> {
    let host = cx.platform.host;
    let cmake = cx
        .tools
        .get("cmake")
        .ok_or_else(|| Error::new("CMake is required for the SoftHSM2 build"))?;
    let object_dir = cx.build.join("softhsm2-build");
    let mut configure = Command::new(cmake);
    configure.arg("-S").arg(tree).arg("-B").arg(&object_dir);
    let mut make = cx.make.as_path();
    if host == Host::Windows {
        let generator = match cx.tools.get("jom") {
            Some(jom) if cx.jobs > 1 => {
                make = jom;
                "NMake Makefiles JOM"
            }
            _ => "NMake Makefiles",
        };
        configure.args(["-G", generator]);
    }
    configure.args(cmake_options(host, &cx.install, make)?);
    run_logged(
        configure,
        tree,
        &cx.env,
        &cx.logs.join("softhsm2-configure.log"),
    )?;
    let mut compile = Command::new(cmake);
    compile
        .arg("--build")
        .arg(&object_dir)
        .args(["--target", "softhsm2"]);
    if host != Host::Windows {
        compile.arg("--parallel").arg(cx.jobs.to_string());
    }
    run_logged(compile, tree, &cx.env, &cx.logs.join("softhsm2-build.log"))?;
    let module = object_dir.join("src/lib").join(host.softhsm2_module());
    if !module.is_file() {
        return Err(Error::new(format!(
            "The SoftHSM2 module is missing: {}",
            module.display()
        )));
    }
    install_file(
        &module,
        &cx.install.join("lib").join(host.softhsm2_module()),
    )?;
    copy_notices(tree, &cx.install, &format!("softhsm2-{version}"))
}

/// `path` as one argument on the Microsoft Visual C++ (MSVC) link line, in
/// double quotes. A path with a character that NMake, `cmd.exe` or a CMake
/// list would read as syntax is an error.
fn linker_library(path: &Path) -> Result<String, Error> {
    let text = posix(path);
    if let Some(character) = text
        .chars()
        .find(|character| character.is_control() || "\"$%#;^&|<>!`".contains(*character))
    {
        return Err(Error::new(format!(
            "The install path has the character {character:?}, which the SoftHSM2 link line cannot carry; build in another folder: {text}"
        )));
    }
    Ok(format!("\"{text}\""))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::linker_library;

    #[test]
    fn quotes_a_library_path_with_spaces() {
        let quoted =
            linker_library(Path::new("C:/Program Files/keymason/jitterentropy.lib")).unwrap();
        assert_eq!(quoted, "\"C:/Program Files/keymason/jitterentropy.lib\"");
        assert!(linker_library(Path::new("C:/build$(x)/jitterentropy.lib")).is_err());
    }

    /// CMake also looks for programs under its system prefixes, such as the
    /// install prefix, which are not on the build `PATH`.
    #[cfg(unix)]
    #[test]
    fn cmake_finds_programs_only_on_the_build_path() {
        use std::os::unix::fs::PermissionsExt;

        let mut env = crate::command::Environment::allowlisted().unwrap();
        if cfg!(target_os = "macos") {
            env.keep_safe_path().unwrap();
        }
        let cmake = env
            .find_tool("cmake")
            .expect("This test needs CMake on PATH");
        let make = env.find_tool("make").expect("This test needs make on PATH");
        let parent = crate::test_utils::trusted_tempdir();
        let project = parent.path().join("project");
        let prefix = parent.path().join("prefix");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir_all(prefix.join("bin")).unwrap();
        let probe = prefix.join("bin/keymason-probe");
        std::fs::write(&probe, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            project.join("CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.16)\n\
             project(probe NONE)\n\
             if(APPLE)\n\
               enable_language(C CXX)\n\
             endif()\n\
             find_program(KEYMASON_PROBE keymason-probe)\n\
             message(STATUS \"probe: ${KEYMASON_PROBE}\")\n",
        )
        .unwrap();
        let host = crate::platform::detect().unwrap().host;
        let mut configure = std::process::Command::new(cmake);
        configure
            .arg("-S")
            .arg(&project)
            .arg("-B")
            .arg(project.join("build"))
            .args(super::cmake_options(host, &prefix, &make).unwrap())
            .arg(format!("-DCMAKE_INSTALL_PREFIX={}", super::posix(&prefix)));
        env.apply(&mut configure);
        let output = configure.output().unwrap();
        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{printed}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            printed.contains("probe: KEYMASON_PROBE-NOTFOUND"),
            "{printed}"
        );
    }
}
