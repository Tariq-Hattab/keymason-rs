// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use super::component::{TestReport, configure_arguments};
use super::{Component, Context};
use crate::command::run_logged;
use crate::files::{
    copy_notices, directories_named, files_under, install_file, install_tree, sha256_file,
    sha256_hex, write_new,
};
use crate::platform::{Host, Platform};
use crate::protection::{check_tree, create_private_directory};
use crate::sources::{MANIFEST, Manifest};
use crate::tools::Tools;
use crate::{Error, validate_fips_config};

const RECORD: &str = "openssl-build.json";

/// The SHA-256 of this crate's `src`, `packaging` and `third_party` folders,
/// `openssl-sources.json` and `openssl-test-skips.json`, which the build
/// script computes.
const INPUTS_SHA256: &str = env!("KEYMASON_SYS_INPUTS_SHA256");

/// The application configuration installed as `ssl/openssl.cnf`.
const OPENSSL_CNF: &[u8] = include_bytes!("../../packaging/openssl/openssl.cnf");

/// The `fipsinstall` options before `-module`.
const FIPSINSTALL_OPTIONS: [&str; 3] = ["fipsinstall", "-pedantic", "-self_test_onload"];

/// Every setting that decides what the build makes. Placeholders stand for
/// the folders and the make program, so the result doesn't depend on where
/// the build ran.
///
/// Job counts and the choice between NMake and jom only schedule the same
/// commands, so they are left out. The programs that ran are recorded
/// separately, under `tools`, because a build script that only links the
/// install doesn't need them.
fn build_options(platform: Platform) -> Result<Value, Error> {
    let jitter = (
        Path::new("{jitterentropy-headers}"),
        Path::new("{jitterentropy-library}"),
    );
    Ok(json!({
        "libcrypto_configure": configure_arguments(Component::Libcrypto, platform, jitter),
        "provider_configure": configure_arguments(Component::Provider, platform, jitter),
        "jitterentropy": crate::jitter::build_options(platform.host),
        "softhsm2_cmake": crate::softhsm2::cmake_options(
            platform.host,
            Path::new("{install}"),
            Path::new("{make}"),
        )?,
        "fipsinstall": FIPSINSTALL_OPTIONS,
        "keymason_sys_inputs_sha256": INPUTS_SHA256,
    }))
}

/// The SHA-256 of [`build_options`] as compact JSON.
fn build_options_sha256(options: &Value) -> Result<String, Error> {
    let text = serde_json::to_string(options).map_err(|error| Error::new(error.to_string()))?;
    Ok(sha256_hex(text.as_bytes()))
}

/// Installs the Windows static headers, libraries and CMake files by hand,
/// because `install_sw` would also install the shared runtime.
fn install_windows_static_sdk(tree: &Path, install: &Path) -> Result<(), Error> {
    let mut files: Vec<(PathBuf, PathBuf)> = Vec::new();
    for header in files_under(&tree.join("include/openssl"))? {
        let name = header
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if header.parent() == Some(&tree.join("include/openssl"))
            && name.ends_with(".h")
            && !name.contains("__DECC_")
        {
            files.push((header.clone(), install.join("include/openssl").join(name)));
        }
    }
    for name in ["libcrypto.lib", "libssl.lib"] {
        files.push((tree.join(name), install.join("lib").join(name)));
    }
    for name in ["OpenSSLConfig.cmake", "OpenSSLConfigVersion.cmake"] {
        files.push((
            tree.join("exporters").join(name),
            install.join("lib/cmake/OpenSSL").join(name),
        ));
    }
    if !tree.join("include/openssl/opensslv.h").is_file() {
        return Err(Error::new("The completed Windows static SDK is missing"));
    }
    for (source, destination) in files {
        install_file(&source, &destination)?;
    }
    Ok(())
}

pub(super) fn install_component(
    cx: &Context,
    kind: Component,
    tree: &Path,
    version: &str,
) -> Result<(), Error> {
    let host = cx.platform.host;
    let targets: &[&str] = match (kind, host) {
        (Component::Libcrypto, Host::Windows) => {
            install_windows_static_sdk(tree, &cx.install)?;
            &["install_runtime", "install_modules", "install_engines"]
        }
        (Component::Libcrypto, _) => &["install_sw"],
        (Component::Provider, _) => &["install_fips"],
    };
    let stage = tree.join("keymason-install-stage");
    if stage.exists() {
        return Err(Error::new(format!(
            "Install staging folder already exists: {}",
            stage.display()
        )));
    }
    let mut command = Command::new(&cx.make);
    command.args(targets).arg(format!(
        "DESTDIR={}",
        stage.to_string_lossy().replace('\\', "/")
    ));
    run_logged(
        command,
        tree,
        &cx.env,
        &cx.logs.join(format!("{}-install.log", kind.name())),
    )?;
    if let Component::Provider = kind {
        // The provider installs to OpenSSL's default folders, which vary by
        // host. Only its module folder joins the install.
        let modules = directories_named(&stage, "ossl-modules")?;
        let [module] = modules.as_slice() else {
            return Err(Error::new(format!(
                "Expected one provider module folder in {}, found {modules:?}",
                stage.display()
            )));
        };
        install_tree(module, &cx.install.join("lib/ossl-modules"))?;
    } else {
        let prefix = host.fixed_prefix();
        let relative = prefix
            .split_once(':')
            .map_or(prefix, |(_, rest)| rest)
            .trim_start_matches('/');
        install_tree(&stage.join(relative), &cx.install)?;
    }
    copy_notices(
        tree,
        &cx.install,
        &format!("openssl-{}-{version}", kind.name()),
    )
}

// Section 11.1 of the provider's Security Policy calls for `openssl version -v`.
// The executable can load a different libcrypto at runtime.
fn verify_version(output: &str) -> Result<(), Error> {
    let versions = output
        .trim_end()
        .strip_suffix(')')
        .and_then(|line| line.split_once(" (Library: "));
    if let Some((program, library)) = versions
        && program == library
        && program.starts_with(&format!("OpenSSL {} ", crate::OPENSSL_VERSION))
    {
        return Ok(());
    }
    Err(Error::new(format!(
        "Expected OpenSSL {} for both the executable and libcrypto, got {output:?}",
        crate::OPENSSL_VERSION
    )))
}

/// Writes `ssl/openssl.cnf`, runs `fipsinstall -pedantic`, checks the
/// result and verifies it with `fipsinstall -verify`.
pub(super) fn finalize(cx: &Context, provider_tree: &Path) -> Result<(), Error> {
    let host = cx.platform.host;
    let ssl = cx.install.join("ssl");
    std::fs::create_dir_all(&ssl).map_err(|error| Error::io(ssl.display(), &error))?;
    let app_config = ssl.join("openssl.cnf");
    std::fs::write(&app_config, OPENSSL_CNF)
        .map_err(|error| Error::io(app_config.display(), &error))?;
    let module = cx.install.join("lib/ossl-modules").join(host.fips_module());
    let config = ssl.join("fipsmodule.cnf");
    let startup = cx.build.join("fipsinstall");
    create_private_directory(&startup)?;
    let neutral = startup.join("fipsinstall-startup.cnf");
    write_new(
        &neutral,
        b"config_diagnostics = 1\nopenssl_conf = init\n[init]\nproviders = providers\n\
          [providers]\ndefault = default_sect\n[default_sect]\nactivate = 1\n",
    )?;
    let mut env = cx.env.clone();
    env.set("OPENSSL_CONF", neutral.to_string_lossy());
    env.set(
        "OPENSSL_MODULES",
        cx.install.join("lib/ossl-modules").to_string_lossy(),
    );
    // The provider tree's `openssl` program loads the shared libcrypto beside it.
    env.prepend_path(host.library_path_variable(), provider_tree)?;
    let executable = provider_tree.join("apps").join(host.executable("openssl"));
    let mut version = Command::new(&executable);
    version.args(["version", "-v"]);
    let log = cx.logs.join("openssl-version.log");
    run_logged(version, &cx.build, &env, &log)?;
    let output = std::fs::read_to_string(&log).map_err(|error| Error::io(log.display(), &error))?;
    verify_version(&output)?;
    let fipsinstall = |extra: &[&Path], log: &str| -> Result<(), Error> {
        let mut command = Command::new(&executable);
        command
            .args(FIPSINSTALL_OPTIONS)
            .arg("-module")
            .arg(&module);
        command.args(extra);
        run_logged(command, &cx.build, &env, &cx.logs.join(log))
    };
    fipsinstall(&[Path::new("-out"), &config], "fipsinstall.log")?;
    let text =
        std::fs::read_to_string(&config).map_err(|error| Error::io(config.display(), &error))?;
    validate_fips_config(&text)?;
    fipsinstall(
        &[Path::new("-verify"), Path::new("-in"), &config],
        "fipsinstall-verify.log",
    )
}

/// Writes the build record into the locked install. The hashes are read
/// after the lock, so no other account can change a file once it is hashed.
pub(super) fn write_record(
    cx: &Context,
    manifest: &Manifest,
    tests: [&TestReport; 2],
) -> Result<(), Error> {
    let host = cx.platform.host;
    let options = build_options(cx.platform)?;
    let [libcrypto, provider] = tests;
    let record = json!({
        "sources": manifest_value()?,
        "keymason_sys_version": env!("CARGO_PKG_VERSION"),
        "host": host.name(),
        "target": cx.platform.target,
        "jobs": cx.jobs,
        "build_options_sha256": build_options_sha256(&options)?,
        "build_options": options,
        "tools": cx.tools,
        "tests": {"libcrypto": libcrypto, "provider": provider},
        "build_root": cx.build.to_string_lossy().replace('\\', "/"),
        "install_prefix": host.fixed_prefix(),
        "entropy": expected_entropy(manifest, host),
        "artifacts_sha256": artifact_hashes(&cx.install)?,
    });
    let text = serde_json::to_string_pretty(&record)
        .map_err(|error| Error::new(error.to_string()))?
        + "\n";
    create_record(&cx.install.join(RECORD), text.as_bytes())
}

/// Creates the record readable by everyone and writable only by its owner.
fn create_record(path: &Path, text: &[u8]) -> Result<(), Error> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
    let mut file = options
        .open(path)
        .map_err(|error| Error::io(path.display(), &error))?;
    std::io::Write::write_all(&mut file, text).map_err(|error| Error::io(path.display(), &error))
}

fn manifest_value() -> Result<Value, Error> {
    serde_json::from_str(MANIFEST)
        .map_err(|error| Error::new(format!("Invalid openssl-sources.json: {error}")))
}

/// The SHA-256 of every installed file except the record, by relative path.
fn artifact_hashes(install: &Path) -> Result<BTreeMap<String, String>, Error> {
    let mut hashes = BTreeMap::new();
    for path in files_under(install)? {
        let relative = path
            .strip_prefix(install)
            .map_err(|_| Error::new("Install file outside the install"))?;
        let relative = relative.to_string_lossy().replace('\\', "/");
        if relative != RECORD {
            hashes.insert(relative, sha256_file(&path)?);
        }
    }
    Ok(hashes)
}

/// The Jitterentropy provenance the record states for `host`.
fn expected_entropy(manifest: &Manifest, host: Host) -> Value {
    let jitter = &manifest.jitterentropy;
    let patches: Vec<Value> = [
        ("libcrypto", &manifest.libcrypto.patches),
        ("jitterentropy", &jitter.patches),
    ]
    .into_iter()
    .flat_map(|(component, patches)| {
        patches.iter().filter(move |patch| patch.applies_to(host)).map(move |patch| {
                json!({"component": component, "path": patch.path, "sha256": patch.sha256})
            })
    })
    .collect();
    json!({
        "source": {
            "name": "jitterentropy",
            "version": jitter.version,
            "commit": jitter.commit,
            "tree_sha256": jitter.tree_sha256,
        },
        "build": {"internal_timer": false, "linkage": "static"},
        "openssl_core": {"fips_jitter": true, "explicit_seed_failure": "fail_closed"},
        "patches": patches,
    })
}

/// Accepts an existing install only when all of these hold:
///
/// - No other account can change it.
/// - Its record lists the pinned inputs, this platform, this keymason-sys
///   version and these build options.
/// - Every file still has its recorded hash.
///
/// The caller checks the folders above it.
pub(crate) fn verify(install: &Path, platform: Platform) -> Result<Value, Error> {
    let mismatch = |what: &str| {
        Error::new(format!(
            "The install {} differs from {what}; rebuild it in a new folder",
            install.display()
        ))
    };
    // This check comes first. Once no other account can write, the hashes
    // can't change.
    check_tree(install).map_err(|error| {
        Error::new(format!(
            "The install {} is not locked against other accounts ({error}); \
             rebuild it in a new folder",
            install.display()
        ))
    })?;
    let path = install.join(RECORD);
    let text = std::fs::read_to_string(&path).map_err(|_| mismatch("its build record"))?;
    let record: Value = serde_json::from_str(&text).map_err(|_| mismatch("its build record"))?;
    let same = |key: &str, value: &str| record.get(key).and_then(Value::as_str) == Some(value);
    if record.get("sources") != Some(&manifest_value()?)
        || !same("host", platform.host.name())
        || !same("target", platform.target)
    {
        return Err(mismatch("the pinned inputs or this platform"));
    }
    if !same("keymason_sys_version", env!("CARGO_PKG_VERSION"))
        || !same(
            "build_options_sha256",
            &build_options_sha256(&build_options(platform)?)?,
        )
    {
        return Err(mismatch("this keymason-sys code and its build options"));
    }
    let hashes = serde_json::to_value(artifact_hashes(install)?)
        .map_err(|error| Error::new(error.to_string()))?;
    if record.get("artifacts_sha256") != Some(&hashes) {
        return Err(mismatch("the file hashes in its build record"));
    }
    let config = install.join("ssl/fipsmodule.cnf");
    let config =
        std::fs::read_to_string(&config).map_err(|error| Error::io(config.display(), &error))?;
    validate_fips_config(&config)?;
    Ok(record)
}

/// Accepts an existing install for reuse when [`verify`] accepts it and the
/// same programs built it. Compare paths, hashes and any recorded versions.
pub(super) fn reuse(install: &Path, platform: Platform, tools: &Tools) -> Result<(), Error> {
    let record = verify(install, platform)?;
    let tools = serde_json::to_value(tools).map_err(|error| Error::new(error.to_string()))?;
    if record.get("tools") != Some(&tools) {
        return Err(Error::new(format!(
            "The install {} was built with other programs than this build found; \
             rebuild it in a new folder",
            install.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use serde_json::json;

    use super::{
        RECORD, artifact_hashes, build_options, build_options_sha256, create_record,
        manifest_value, reuse, verify,
    };
    use crate::command::Environment;
    use crate::openssl::Context;
    use crate::platform;
    use crate::protection::{check_tree, create_private_directory, protect};
    use crate::test_utils::{fips_config, open_to_everyone};
    use crate::tools::{Tools, VersionOutput};

    #[test]
    fn check_the_executable_and_loaded_libcrypto_before_fipsinstall() {
        let pinned = format!("OpenSSL {} 29 Sep 2026", crate::OPENSSL_VERSION);
        let other = "OpenSSL 3.5.90 29 Sep 2026";
        let check = |program: &str, library: &str| {
            super::verify_version(&format!("{program} (Library: {library})\r\n"))
        };
        check(&pinned, &pinned).unwrap();
        assert!(check(&pinned, other).is_err());
        assert!(check(other, &pinned).is_err());
        assert!(check(other, other).is_err());
        assert!(super::verify_version(&pinned).is_err());
    }

    fn context(parent: &Path) -> Context {
        let build = parent.join("build");
        Context {
            platform: platform::detect().unwrap(),
            perl: PathBuf::new(),
            make: PathBuf::new(),
            tools: Tools::default(),
            env: Environment::allowlisted().unwrap(),
            jobs: 1,
            logs: build.join("logs"),
            build,
            install: parent.join("install"),
        }
    }

    /// An install with the module files that `protect` lists, more files,
    /// and a record that matches them.
    fn fake_install(cx: &Context, options_sha256: &str, protected: bool) {
        create_private_directory(&cx.install).unwrap();
        let host = cx.platform.host;
        for (file, text) in [
            (
                format!("lib/{}", host.softhsm2_module()),
                String::from("module"),
            ),
            (
                format!("lib/ossl-modules/{}", host.fips_module()),
                String::from("provider"),
            ),
            ("ssl/fipsmodule.cnf".to_owned(), fips_config("")),
            ("ssl/openssl.cnf".to_owned(), String::from("config")),
            (
                format!("bin/{}", host.executable("openssl")),
                String::from("program"),
            ),
            ("lib/libcrypto.lib".to_owned(), String::from("library")),
        ] {
            let path = cx.install.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
        }
        std::fs::create_dir_all(&cx.logs).unwrap();
        if protected {
            protect(&cx.install, &cx.env).unwrap();
        } else {
            open_to_everyone(&cx.install);
        }
        let record = json!({
            "sources": manifest_value().unwrap(),
            "host": host.name(),
            "target": cx.platform.target,
            "keymason_sys_version": env!("CARGO_PKG_VERSION"),
            "build_options_sha256": options_sha256,
            "tools": cx.tools,
            "artifacts_sha256": artifact_hashes(&cx.install).unwrap(),
        });
        create_record(&cx.install.join(RECORD), record.to_string().as_bytes()).unwrap();
    }

    fn options_sha256(cx: &Context) -> String {
        build_options_sha256(&build_options(cx.platform).unwrap()).unwrap()
    }

    #[test]
    fn reuse_accepts_a_locked_matching_install() {
        let parent = crate::test_utils::test_directory();
        let cx = context(parent.path());
        fake_install(&cx, &options_sha256(&cx), true);
        reuse(&cx.install, cx.platform, &cx.tools).unwrap();
    }

    #[test]
    fn reuse_rejects_an_unlocked_install() {
        let parent = crate::test_utils::test_directory();
        let cx = context(parent.path());
        fake_install(&cx, &options_sha256(&cx), false);
        let error = reuse(&cx.install, cx.platform, &cx.tools)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not locked"), "{error}");
    }

    #[test]
    fn reuse_rejects_other_build_options() {
        let parent = crate::test_utils::test_directory();
        let cx = context(parent.path());
        fake_install(&cx, &"0".repeat(64), true);
        let error = reuse(&cx.install, cx.platform, &cx.tools)
            .unwrap_err()
            .to_string();
        assert!(error.contains("build options"), "{error}");
    }

    #[test]
    fn reuse_rejects_an_install_other_programs_built() {
        let parent = crate::test_utils::test_directory();
        let mut cx = context(parent.path());
        fake_install(&cx, &options_sha256(&cx), true);
        verify(&cx.install, cx.platform).unwrap();
        #[cfg(windows)]
        let (shell, arguments) = (
            crate::protection::system_directory()
                .unwrap()
                .join("cmd.exe"),
            ["/d", "/c", "ver"],
        );
        #[cfg(unix)]
        let (shell, arguments) = (PathBuf::from("/bin/sh"), ["-c", "echo 1"]);
        cx.tools
            .add("shell", &shell, &arguments, VersionOutput::Stdout, &cx.env)
            .unwrap();
        let error = reuse(&cx.install, cx.platform, &cx.tools)
            .unwrap_err()
            .to_string();
        assert!(error.contains("other programs"), "{error}");
    }

    #[test]
    fn verify_rejects_a_changed_file() {
        let parent = crate::test_utils::test_directory();
        let cx = context(parent.path());
        fake_install(&cx, &options_sha256(&cx), true);
        let config = cx.install.join("ssl/openssl.cnf");
        crate::test_utils::open_to_everyone(&config);
        std::fs::write(&config, b"changed").unwrap();
        protect(&cx.install, &cx.env).unwrap();
        let error = verify(&cx.install, cx.platform).unwrap_err().to_string();
        assert!(error.contains("file hashes"), "{error}");
    }

    #[test]
    fn protect_locks_every_installed_file_and_folder() {
        let parent = crate::test_utils::test_directory();
        let cx = context(parent.path());
        fake_install(&cx, &"0".repeat(64), false);
        protect(&cx.install, &cx.env).unwrap();
        check_tree(&cx.install).unwrap();
    }
}
