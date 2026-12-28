// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The static Jitterentropy library that `enable-fips-jitter` links.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Error;
use crate::command::run_logged;
use crate::files::{copy_notices, create_parent, files_under, install_file};
use crate::openssl::Context;
use crate::platform::Host;

/// Restrict CMake's search for NMake to the verified build `PATH`.
const WINDOWS_CMAKE_OPTIONS: [&str; 7] = [
    "-G",
    "NMake Makefiles",
    "-DINTERNAL_TIMER=OFF",
    "-DBUILD_SHARED_LIBS=OFF",
    "-DCMAKE_BUILD_TYPE=Release",
    "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded",
    crate::softhsm2::CMAKE_FIND_ON_CHECKED_PATH,
];

fn unix_make_arguments(host: Host) -> [String; 2] {
    let mut flags = vec![
        "-O0",
        "-std=c11",
        "-fwrapv",
        "-fvisibility=hidden",
        "-fPIC",
        "-fstack-protector-strong",
        "-Wcast-align",
        "-Wmissing-field-initializers",
        "-Wshadow",
        "-Wswitch-enum",
        "-Wextra",
        "-Wall",
        "-pedantic",
        "-Wconversion",
        "-I.",
        "-Isrc",
    ];
    if host == Host::Linux {
        flags.splice(3..3, ["--param", "ssp-buffer-size=4"]);
    }
    [
        "jitterentropy-static".to_owned(),
        format!("CFLAGS={}", flags.join(" ")),
    ]
}

pub(crate) fn build_options(host: Host) -> Vec<String> {
    if host == Host::Windows {
        WINDOWS_CMAKE_OPTIONS.map(str::to_owned).to_vec()
    } else {
        unix_make_arguments(host).to_vec()
    }
}

/// Installs the static library, headers and notices. Returns the directory
/// OpenSSL needs for `--with-jitter-lib`.
pub(crate) fn build_jitterentropy(
    cx: &Context,
    tree: &Path,
    version: &str,
) -> Result<PathBuf, Error> {
    let (library, library_dir) = if cx.platform.host == Host::Windows {
        let cmake = cx
            .tools
            .get("cmake")
            .ok_or_else(|| Error::new("CMake is required for the Windows Jitterentropy build"))?;
        let object_dir = cx.build.join("jitterentropy-build");
        let mut configure = Command::new(cmake);
        configure
            .arg("-S")
            .arg(tree)
            .arg("-B")
            .arg(&object_dir)
            .args(WINDOWS_CMAKE_OPTIONS);
        run_logged(
            configure,
            tree,
            &cx.env,
            &cx.logs.join("jitterentropy-configure.log"),
        )?;
        let mut compile = Command::new(cmake);
        compile
            .arg("--build")
            .arg(&object_dir)
            .args(["--target", "jitterentropy"]);
        run_logged(
            compile,
            tree,
            &cx.env,
            &cx.logs.join("jitterentropy-build.log"),
        )?;
        (object_dir.join("jitterentropy.lib"), object_dir)
    } else {
        let mut compile = Command::new(&cx.make);
        compile
            .arg(format!("-j{}", cx.jobs))
            .args(unix_make_arguments(cx.platform.host));
        run_logged(
            compile,
            tree,
            &cx.env,
            &cx.logs.join("jitterentropy-build.log"),
        )?;
        (tree.join("libjitterentropy.a"), tree.to_path_buf())
    };
    if !library.is_file() {
        return Err(Error::new(format!(
            "Jitterentropy static library is missing: {}",
            library.display()
        )));
    }
    let name = library
        .file_name()
        .ok_or_else(|| Error::new("The Jitterentropy library has no file name"))?;
    install_file(&library, &cx.install.join("lib").join(name))?;
    let include = cx.install.join("include");
    for header in ["jitterentropy.h", "jitterentropy-base-user.h"] {
        install_file(&tree.join(header), &include.join(header))?;
    }
    let arch = tree.join("arch");
    for header in files_under(&arch)? {
        if header.extension().is_some_and(|extension| extension == "h") {
            let relative = header
                .strip_prefix(&arch)
                .map_err(|_| Error::new(format!("{} is outside arch", header.display())))?;
            let destination = include.join("arch").join(relative);
            create_parent(&destination)?;
            install_file(&header, &destination)?;
        }
    }
    copy_notices(tree, &cx.install, &format!("jitterentropy-{version}"))?;
    Ok(library_dir)
}
