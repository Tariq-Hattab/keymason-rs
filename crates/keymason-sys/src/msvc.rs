// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Error;
use crate::command::Environment;
use crate::protection::{
    check_folder_chain, check_library_folder, check_program, safe_search_path, system_directory,
    windows_directory,
};
use crate::tools::{Tools, VersionOutput};

mod sdk;

/// Runs a short probe and returns its standard output as UTF-8 text.
fn capture(command: Command, env: &Environment) -> Result<String, Error> {
    let program = command.get_program().to_string_lossy().into_owned();
    String::from_utf8(capture_bytes(command, env)?)
        .map_err(|_| Error::new(format!("{program} printed text that is not UTF-8")))
}

/// Runs a short probe and returns its standard output. A failure reports
/// only standard error, because some probes print the whole environment.
fn capture_bytes(mut command: Command, env: &Environment) -> Result<Vec<u8>, Error> {
    env.apply(&mut command);
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|error| Error::io(format!("Cannot start {program}"), &error))?;
    if !output.status.success() {
        return Err(Error::new(format!(
            "{program} failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

/// Reject characters with special meaning to the shell or path lists.
fn unsafe_for_cmd(text: &str) -> bool {
    text.chars().any(char::is_control)
        || text.contains(['%', '"', '^', ';', '!', '&', '|', '<', '>'])
}

/// The Microsoft Visual C++ environment for `target`. NMake uses
/// System32's `cmd.exe`.
///
/// Only checked `vswhere` and `cmd.exe` run during discovery. A developer
/// shell can search newly added folders before returning its environment.
/// Construct the search paths directly so no setup script ever runs.
pub(crate) fn environment(
    target: &str,
    base: &Environment,
    tools: &mut Tools,
) -> Result<Environment, Error> {
    let mut base = base.clone();
    let processor = tools.add(
        "cmd",
        &system_directory()?.join("cmd.exe"),
        &["/d", "/c", "ver"],
        VersionOutput::Stdout,
        &base,
    )?;
    let processor = processor
        .to_str()
        .filter(|text| !unsafe_for_cmd(text))
        .ok_or_else(|| Error::new("Unsupported System32 path"))?
        .to_owned();
    base.set("COMSPEC", processor.as_str());
    let program_files = base
        .get("ProgramFiles(x86)")
        .unwrap_or("C:/Program Files (x86)");
    let vswhere = tools.add(
        "vswhere",
        &Path::new(program_files).join("Microsoft Visual Studio/Installer/vswhere.exe"),
        &["-help"],
        VersionOutput::Stdout,
        &base,
    )?;
    let mut probe = Command::new(vswhere);
    // OpenSSL's own Windows installer builds the validated provider with
    // Visual Studio 2022.
    probe.args([
        "-latest",
        "-utf8",
        "-version",
        "[17.0,18.0)",
        "-products",
        "*",
        "-requires",
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
        "-property",
        "installationPath",
    ]);
    let found = capture(probe, &base)?.trim().to_owned();
    if found.is_empty() {
        return Err(Error::new(
            "Visual Studio 2022 C++ build tools were not found",
        ));
    }
    compiler_environment(&base, Path::new(&found), &sdk::root()?, target)
}

fn installation_root(path: &Path) -> Result<PathBuf, Error> {
    if !path.is_absolute()
        || path.to_str().is_none_or(unsafe_for_cmd)
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(Error::new(format!(
            "Unsupported development tool path: {}",
            path.display()
        )));
    }
    check_folder_chain(path, false)
}

/// Check every directory we add and its contents, including DLLs, compiler
/// helpers, headers and libraries. A missing directory stops the build so
/// a different tool on the base PATH cannot take its place.
fn checked_folder(path: &Path) -> Result<PathBuf, Error> {
    let path = check_folder_chain(path, false)?;
    check_library_folder(&path)?;
    Ok(path)
}

fn compiler_environment(
    base: &Environment,
    installation: &Path,
    kit: &Path,
    target: &str,
) -> Result<Environment, Error> {
    // Cross builds are rejected by platform selection.
    let arch = match target {
        "VC-WIN64A" => "x64",
        "VC-WIN64-ARM" => "arm64",
        other => return Err(Error::new(format!("Unsupported Windows target: {other}"))),
    };
    let vc = installation_root(installation)?.join("VC");
    let kit = installation_root(kit)?;
    let default = check_program(&vc.join("Auxiliary/Build/Microsoft.VCToolsVersion.default.txt"))?;
    let text = std::fs::read_to_string(&default).map_err(|e| Error::io(default.display(), &e))?;
    let version = text.trim();
    sdk::version::<3>(version).ok_or_else(|| Error::new("Invalid MSVC toolset version"))?;
    let tools = vc.join("Tools/MSVC").join(version);
    let sdk = sdk::latest(&kit, arch)?;
    let headers = kit.join("Include").join(&sdk);
    let libs = kit.join("Lib").join(&sdk);
    let compiler = checked_folder(&tools.join("bin").join(format!("Host{arch}")).join(arch))?;
    let utilities = checked_folder(&kit.join("bin").join(&sdk).join(arch))?;
    for (folder, programs) in [
        (
            &compiler,
            &["cl.exe", "link.exe", "lib.exe", "nmake.exe"][..],
        ),
        (&utilities, sdk::PROGRAMS),
    ] {
        for program in programs {
            let path = folder.join(program);
            if !path.is_file() {
                return Err(Error::new(format!(
                    "Missing development tool: {}",
                    path.display()
                )));
            }
            check_program(&path)?;
        }
    }
    let mut env = base.clone();
    // Keep Microsoft's tools first. Skip alternate Unix toolchains only
    // on the inherited path, never on our own newly selected tools.
    env.set("PATH", msvc_only_path(base.get("PATH").unwrap_or_default()));
    env.prepend_path("PATH", &utilities)?;
    env.prepend_path("PATH", &compiler)?;
    let (safe, left_out) = safe_search_path(env.get("PATH").unwrap_or_default())?;
    if !left_out.is_empty() {
        return Err(Error::new(format!(
            "Unsafe MSVC search path: {}",
            left_out.join(", ")
        )));
    }
    env.set("PATH", safe);
    for folder in [
        headers.join("winrt"),
        headers.join("um"),
        headers.join("shared"),
        headers.join("ucrt"),
        tools.join("include"),
    ] {
        env.prepend_path("INCLUDE", &checked_folder(&folder)?)?;
    }
    for folder in [
        libs.join("um").join(arch),
        libs.join("ucrt").join(arch),
        tools.join("lib").join(arch),
    ] {
        env.prepend_path("LIB", &checked_folder(&folder)?)?;
    }
    for tool in ["nm", "ar"] {
        if let Some(intruder) = env.find_tool(tool) {
            return Err(Error::new(format!(
                "GNU {tool} on the MSVC build PATH: {}",
                intruder.display()
            )));
        }
    }
    Ok(env)
}

/// `path` without the Unix tool folders of MinGW, Minimal System (MSYS),
/// Cygwin, Git, Strawberry Perl and binutils.
fn msvc_only_path(path: &str) -> String {
    const MARKERS: [&str; 8] = [
        "/mingw",
        "/msys",
        "/cygwin",
        "/git/usr/",
        "/git/bin",
        "/strawberry/c/bin",
        "/perl/current/c/bin",
        "/usr/bin/binutils",
    ];
    path.split(';')
        .filter(|entry| !entry.is_empty())
        .filter(|entry| {
            let lowered = entry.replace('\\', "/").to_lowercase();
            !MARKERS.iter().any(|marker| lowered.contains(marker))
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Fails when System32, the Windows folder or its `System` folder holds an
/// OpenSSL 3 library.
///
/// Windows searches those folders before `PATH`. `fipsinstall` and the
/// provider tests run the provider tree's `openssl.exe` and test programs.
/// Those programs would then load the system's library and skip the tree's
/// own.
pub(crate) fn reject_system_openssl() -> Result<(), Error> {
    let windows = windows_directory()?;
    let folders = [system_directory()?, windows.join("System"), windows];
    match system_openssl(&folders) {
        Some(library) => Err(Error::new(format!(
            "{} would load before the provider tree's own OpenSSL library; \
             build on a host without it",
            library.display()
        ))),
        None => Ok(()),
    }
}

/// The first OpenSSL 3 library in `folders`. It matches the names of
/// OpenSSL's Windows libraries, `libcrypto-3*.dll` and `libssl-3*.dll`.
fn system_openssl(folders: &[PathBuf]) -> Option<PathBuf> {
    folders
        .iter()
        .filter_map(|folder| std::fs::read_dir(folder).ok())
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            (name.starts_with("libcrypto-3") || name.starts_with("libssl-3"))
                && name.ends_with(".dll")
        })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::{capture, compiler_environment, installation_root, sdk, system_openssl};
    use crate::command::Environment;
    use crate::protection::system_directory;
    use crate::test_utils::{open_to_everyone, trusted_tempdir};

    // The tests check the compiler and Windows software development kit
    // layouts without running any of the programs.
    fn layout(root: &Path, arch: &str) {
        let vc = root.join("VC");
        let build = vc.join("Auxiliary/Build");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(
            build.join("Microsoft.VCToolsVersion.default.txt"),
            "14.44.35207\r\n",
        )
        .unwrap();
        let tools = vc.join("Tools/MSVC/14.44.35207");
        let bin = tools.join("bin").join(format!("Host{arch}")).join(arch);
        for folder in [tools.join("include"), tools.join("lib").join(arch)] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::create_dir_all(&bin).unwrap();
        for program in ["cl.exe", "link.exe", "lib.exe", "nmake.exe"] {
            std::fs::write(bin.join(program), []).unwrap();
        }
        sdk_layout(root, arch, "10.0.26100.0", None);
    }

    fn sdk_layout(root: &Path, arch: &str, version: &str, missing: Option<&str>) {
        let sdk = root.join("bin").join(version).join(arch);
        let headers = root.join("Include").join(version);
        let libs = root.join("Lib").join(version);
        for folder in ["shared", "winrt"] {
            if missing != Some(folder) {
                std::fs::create_dir_all(headers.join(folder)).unwrap();
            }
        }
        for path in [
            sdk.join("rc.exe"),
            sdk.join("mt.exe"),
            sdk.join("midl.exe"),
            headers.join("um/Windows.h"),
            headers.join("ucrt/stdio.h"),
            libs.join("um").join(arch).join("kernel32.lib"),
            libs.join("ucrt").join(arch).join("ucrt.lib"),
        ] {
            if missing.is_some() && path.file_name().unwrap().to_str() == missing {
                continue;
            }
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, []).unwrap();
        }
    }

    #[test]
    fn selects_the_newest_complete_sdk() {
        for missing in ["shared", "winrt", "rc.exe", "mt.exe", "midl.exe"] {
            let parent = trusted_tempdir();
            let root = parent.path();
            sdk_layout(root, "x64", "10.0.26100.0", None);
            sdk_layout(root, "x64", "10.0.27000.0", Some(missing));
            assert_eq!(
                sdk::latest(root, "x64").unwrap(),
                "10.0.26100.0",
                "{missing}"
            );
            sdk_layout(root, "x64", "10.0.28000.0", None);
            assert_eq!(sdk::latest(root, "x64").unwrap(), "10.0.28000.0");
        }
    }

    fn processor() -> String {
        system_directory()
            .unwrap()
            .join("cmd.exe")
            .to_str()
            .unwrap()
            .to_owned()
    }

    fn base() -> Environment {
        let mut base = Environment::allowlisted().unwrap();
        base.set("PATH", system_directory().unwrap().to_str().unwrap());
        base
    }

    #[test]
    fn rejects_ambiguous_paths_and_version_files() {
        for path in ["VS", r"C:\VS^1", r"C:\VS;C:\extra", r"C:\VS\..\Toolset"] {
            assert!(
                installation_root(Path::new(path))
                    .unwrap_err()
                    .to_string()
                    .contains("Unsupported")
            );
        }
        for version in ["14.01.2", "14..2", "14.1", "14.1.2.3", r"14.1.2\..\wrong"] {
            assert!(sdk::version::<3>(version).is_none());
        }
    }

    #[test]
    fn set_up_steps_start_in_system32_and_never_search_their_folder() {
        let env = Environment::allowlisted().unwrap();
        let mut folder = Command::new(processor());
        folder.args(["/d", "/c", "cd"]);
        let folder = capture(folder, &env).unwrap();
        let system = system_directory().unwrap().display().to_string();
        assert_eq!(folder.trim().to_lowercase(), system.to_lowercase());
        let mut search = Command::new(processor());
        search.args(["/d", "/c", "set", "NoDefaultCurrentDirectoryInExePath"]);
        let search = capture(search, &env).unwrap();
        assert_eq!(
            search.trim().to_lowercase(),
            "nodefaultcurrentdirectoryinexepath=1"
        );
    }

    #[test]
    fn no_setup_script_runs_or_supplies_a_search_path() {
        for (arch, target) in [("x64", "VC-WIN64A"), ("arm64", "VC-WIN64-ARM")] {
            let parent = trusted_tempdir();
            let root = parent.path();
            layout(root, arch);
            let script = root.join("VC/Auxiliary/Build/vcvarsall.bat");
            std::fs::write(
                &script,
                "@echo off\r\nset \"PATH=C:\\extra;%PATH%\"\r\nexit /b 79\r\n",
            )
            .unwrap();
            let mut base = base();
            base.set("TMP", "C:\\Temp\\K\u{e9}ymason \u{4e2d}");
            let env = compiler_environment(&base, root, root, target).unwrap();
            assert_eq!(env.get("TMP"), base.get("TMP"));
            let paths: Vec<_> = std::env::split_paths(env.get("PATH").unwrap()).collect();
            assert_eq!(
                paths,
                [
                    root.join(format!("VC/Tools/MSVC/14.44.35207/bin/Host{arch}/{arch}")),
                    root.join("bin/10.0.26100.0").join(arch),
                    system_directory().unwrap(),
                ]
            );
            for variable in ["INCLUDE", "LIB"] {
                assert!(
                    std::env::split_paths(env.get(variable).unwrap()).all(|p| p.starts_with(root))
                );
            }
        }
    }

    #[test]
    fn rejects_writable_tool_header_library_and_selector_inputs() {
        for input in [
            "VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt",
            "VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/cl.exe",
            "bin/10.0.26100.0/x64",
            "Include/10.0.26100.0/ucrt/stdio.h",
            "Lib/10.0.26100.0/um/x64/kernel32.lib",
        ] {
            let parent = trusted_tempdir();
            let root = parent.path();
            layout(root, "x64");
            open_to_everyone(&root.join(input));
            let error = compiler_environment(&base(), root, root, "VC-WIN64A").unwrap_err();
            assert!(error.to_string().contains("may"), "{input}: {error}");
        }
    }

    #[test]
    fn finds_an_openssl_library_in_a_searched_folder() {
        let empty = crate::test_utils::test_directory();
        let folder = crate::test_utils::test_directory();
        std::fs::write(folder.path().join("other.dll"), b"x").unwrap();
        let folders = [empty.path().to_path_buf(), folder.path().to_path_buf()];
        assert_eq!(system_openssl(&folders), None);
        let library = folder.path().join("LIBCRYPTO-3-x64.dll");
        std::fs::write(&library, b"x").unwrap();
        assert_eq!(system_openssl(&folders), Some(library));
    }
}
