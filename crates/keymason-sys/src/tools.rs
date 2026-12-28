// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Check permissions before running a tool. Record its path, SHA-256 and
//! version when available.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::Error;
use crate::command::Environment;
use crate::files::sha256_file;
use crate::protection::check_program;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Tool {
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    sha256: String,
    #[serde(skip)]
    resolved: PathBuf,
}

/// Where a program prints its version, and how it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VersionOutput {
    /// The first non-empty line of standard output, where most programs
    /// print their version.
    Stdout,
    /// Read the version from the banner on standard error. Both `cl.exe`
    /// and `nmake.exe` print the same usage text on standard output across
    /// versions.
    ///
    /// Installations in other languages translate the banner but not the
    /// number. The probe requests English with `VSLANG=1033`, as the `cc`
    /// crate does.
    MicrosoftBanner,
}

/// Every checked program, by the name that the build uses for it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(crate) struct Tools(BTreeMap<String, Tool>);

impl Tools {
    /// Later steps must run the same executable that supplied the recorded
    /// version. Resolve it with [`check_program`] and return the verified
    /// path.
    pub(crate) fn add(
        &mut self,
        name: &str,
        path: &Path,
        version_arguments: &[&str],
        output: VersionOutput,
        env: &Environment,
    ) -> Result<PathBuf, Error> {
        let resolved = check_program(path)
            .map_err(|error| Error::new(format!("The build will not run {name}: {error}")))?;
        let mut probe = Command::new(&resolved);
        probe.args(version_arguments);
        self.record(name, resolved, Some(version(probe, output, env)?))
    }

    fn record(
        &mut self,
        name: &str,
        resolved: PathBuf,
        version: Option<String>,
    ) -> Result<PathBuf, Error> {
        let tool = Tool {
            path: resolved.to_string_lossy().replace('\\', "/"),
            version,
            sha256: sha256_file(&resolved)?,
            resolved: resolved.clone(),
        };
        self.0.insert(name.to_owned(), tool);
        Ok(resolved)
    }

    /// Finds `name` on the build `PATH` and adds it with [`Tools::add`].
    pub(crate) fn add_from_path(
        &mut self,
        name: &str,
        version_arguments: &[&str],
        output: VersionOutput,
        env: &Environment,
    ) -> Result<PathBuf, Error> {
        let path = Self::required(name, env)?;
        self.add(name, &path, version_arguments, output, env)
    }

    // Apple's `ar -V` prints the `ranlib` command. It has no version option.
    pub(crate) fn add_apple_ar(&mut self, env: &Environment) -> Result<(), Error> {
        let path = Self::required("ar", env)?;
        self.record("ar", check_program(&path)?, None)?;
        Ok(())
    }

    fn required(name: &str, env: &Environment) -> Result<PathBuf, Error> {
        env.find_tool(name).ok_or_else(|| {
            Error::new(format!(
                "Required {name} is not on the build PATH{}",
                env.left_out_note()
            ))
        })
    }

    /// The file the checked program `name` resolved to, if it was added.
    pub(crate) fn get(&self, name: &str) -> Option<&Path> {
        self.0.get(name).map(|tool| tool.resolved.as_path())
    }
}

/// Maximum characters retained per version line.
const VERSION_LENGTH: usize = 200;

const PROBE_TIME: Duration = Duration::from_secs(60);

/// Byte limit per output stream during a version probe.
const PROBE_BYTES: u64 = 64 * 1024;

/// Read the version from the selected stream only. A warning on the other
/// stream could contain an unrelated version number.
fn version(command: Command, output: VersionOutput, env: &Environment) -> Result<String, Error> {
    version_within(command, output, env, PROBE_TIME)
}

/// [`version`], failing when the probe runs longer than `limit`. Only the
/// first [`PROBE_BYTES`] of each stream are kept.
fn version_within(
    mut command: Command,
    output: VersionOutput,
    env: &Environment,
    limit: Duration,
) -> Result<String, Error> {
    env.apply(&mut command);
    if output == VersionOutput::MicrosoftBanner {
        command.env("VSLANG", "1033");
    }
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| Error::io(format!("Cannot start {program}"), &error))?;
    let stdout = read_limited(child.stdout.take());
    let stderr = read_limited(child.stderr.take());
    let failed = |error: std::io::Error| Error::io(format!("Cannot run {program}"), &error);
    let deadline = Instant::now() + limit;
    while child.try_wait().map_err(failed)?.is_none() {
        if Instant::now() >= deadline {
            child.kill().map_err(failed)?;
            child.wait().map_err(failed)?;
            return Err(Error::new(format!(
                "{program} did not finish its version probe within {} seconds",
                limit.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let collect = |reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>| {
        reader
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            .map_err(failed)
    };
    let (stderr, stdout) = (collect(stderr)?, collect(stdout)?);
    let printed = match output {
        VersionOutput::Stdout => stdout,
        VersionOutput::MicrosoftBanner => stderr,
    };
    let text = String::from_utf8_lossy(&printed);
    let version = match output {
        VersionOutput::Stdout => text
            .lines()
            .map(|line| {
                let printable: String = line.chars().filter(|c| !c.is_control()).collect();
                printable
                    .trim()
                    .chars()
                    .take(VERSION_LENGTH)
                    .collect::<String>()
            })
            .find(|line| !line.is_empty()),
        VersionOutput::MicrosoftBanner => version_number(&text),
    };
    version.ok_or_else(|| Error::new(format!("{program} printed no version")))
}

/// Accept exactly one dotted version such as `19.44.35228`. Return `None`
/// if the banner contains no version or more than one candidate.
fn version_number(text: &str) -> Option<String> {
    let mut numbers = text
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .map(|word| word.trim_end_matches('.'))
        .filter(|word| word.contains('.') && word.split('.').all(|part| !part.is_empty()));
    let number = numbers.next()?;
    (numbers.next().is_none() && number.len() <= VERSION_LENGTH).then(|| number.to_owned())
}

/// A full pipe would stall the probe. Keep draining it on a separate thread
/// after collecting the first [`PROBE_BYTES`].
fn read_limited(
    pipe: Option<impl Read + Send + 'static>,
) -> std::thread::JoinHandle<std::io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            pipe.by_ref().take(PROBE_BYTES).read_to_end(&mut bytes)?;
            std::io::copy(&mut pipe, &mut std::io::sink())?;
        }
        Ok(bytes)
    })
}

#[cfg(test)]
mod tests {
    use super::{Tools, VersionOutput};
    use crate::command::Environment;

    #[test]
    fn a_missing_tool_names_the_folders_left_out_of_the_path() {
        let parent = crate::test_utils::trusted_tempdir();
        let safe = parent.path().join("safe");
        let open = parent.path().join("open");
        std::fs::create_dir(&safe).unwrap();
        std::fs::create_dir(&open).unwrap();
        crate::test_utils::open_to_everyone(&open);
        let absent = |env: &Environment| {
            Tools::default()
                .add_from_path("keymason-absent-tool", &[], VersionOutput::Stdout, env)
                .unwrap_err()
                .to_string()
        };
        let mut env = Environment::allowlisted().unwrap();
        env.set("PATH", safe.to_string_lossy());
        env.keep_safe_path().unwrap();
        assert_eq!(
            absent(&env),
            "Required keymason-absent-tool is not on the build PATH"
        );
        env.prepend_path("PATH", &open).unwrap();
        env.keep_safe_path().unwrap();
        assert_eq!(env.get("PATH"), Some(&*safe.to_string_lossy()));
        let error = absent(&env);
        let open = format!("\"{}\"", open.display());
        // The same lines reach the caller of a build that succeeds.
        let [line] = env.left_out() else {
            panic!("{:?}", env.left_out());
        };
        assert!(line.starts_with(&open), "{line}");
        assert!(
            error.contains("does not look for programs") && error.contains(&open),
            "{error}"
        );
    }

    #[test]
    fn apple_ar_is_checked_and_hashed_without_a_version_probe() {
        let dir = crate::test_utils::trusted_tempdir();
        let path = dir
            .path()
            .join(format!("ar{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&path, b"#!/bin/sh\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut env = Environment::allowlisted().unwrap();
        env.set("PATH", dir.path().to_string_lossy());
        env.keep_safe_path().unwrap();
        let mut tools = Tools::default();
        tools.add_apple_ar(&env).unwrap();
        let record = serde_json::to_value(&tools).unwrap();
        assert!(record["ar"].get("version").is_none());
        assert_eq!(
            record["ar"]["sha256"],
            crate::files::sha256_file(&path).unwrap()
        );
        assert_eq!(tools.get("ar"), Some(path.as_path()));
        crate::test_utils::open_to_everyone(&path);
        assert!(Tools::default().add_apple_ar(&env).is_err());
    }

    #[test]
    fn records_a_checked_tool_by_hash_and_version() {
        let env = Environment::allowlisted().unwrap();
        let mut tools = Tools::default();
        #[cfg(windows)]
        let (program, arguments) = (
            crate::protection::system_directory()
                .unwrap()
                .join("cmd.exe"),
            ["/d", "/c", "ver"],
        );
        #[cfg(unix)]
        let (program, arguments) = (std::path::PathBuf::from("/bin/sh"), ["-c", "echo 1.0"]);
        let resolved = tools
            .add("shell", &program, &arguments, VersionOutput::Stdout, &env)
            .unwrap();
        let tool = &tools.0["shell"];
        assert_eq!(tool.sha256, crate::files::sha256_file(&resolved).unwrap());
        assert!(!tool.version.as_ref().unwrap().is_empty());
        assert_eq!(tools.get("shell"), Some(resolved.as_path()));
    }

    #[cfg(unix)]
    #[test]
    fn records_a_short_printable_version() {
        let env = Environment::allowlisted().unwrap();
        let mut tools = Tools::default();
        // An escape sequence, a NUL and a line of 100000 characters.
        let print = r"printf 'v1\033[31m\000%0100000d\n' 0";
        tools
            .add(
                "shell",
                std::path::Path::new("/bin/sh"),
                &["-c", print],
                VersionOutput::Stdout,
                &env,
            )
            .unwrap();
        let version = tools.0["shell"].version.as_ref().unwrap();
        assert!(version.starts_with("v1[31m0"), "{version:?}");
        assert!(!version.chars().any(char::is_control), "{version:?}");
        assert!(
            version.chars().count() <= 200,
            "{} characters",
            version.len()
        );
    }

    #[cfg(unix)]
    #[test]
    fn records_the_version_from_the_stream_that_holds_it() {
        let env = Environment::allowlisted().unwrap();
        let mut tools = Tools::default();
        let shell = std::path::Path::new("/bin/sh");
        // A warning on standard error, as Perl prints one for a locale it
        // does not know, and the version on standard output.
        let warning = "echo 'perl: warning: Setting locale failed.' >&2; echo 'v5.38.2'";
        tools
            .add("perl", shell, &["-c", warning], VersionOutput::Stdout, &env)
            .unwrap();
        assert_eq!(tools.0["perl"].version.as_deref(), Some("v5.38.2"));
        // A usage line on standard output and the banner on standard error,
        // as cl.exe prints them, in English and in French. The script prints
        // the banner only when the probe requests English.
        let usage = "echo 'usage: cl [ option... ] filename...'";
        for banner in [
            "Microsoft (R) C/C++ Optimizing Compiler Version 19.44.35228 for x64",
            "Compilateur d'optimisation Microsoft (R) C/C++ version 19.44.35228 pour x64",
        ] {
            let script = format!("{usage}; [ \"$VSLANG\" = 1033 ] && echo \"{banner}\" >&2");
            tools
                .add(
                    "cl",
                    shell,
                    &["-c", &script],
                    VersionOutput::MicrosoftBanner,
                    &env,
                )
                .unwrap();
            assert_eq!(
                tools.0["cl"].version.as_deref(),
                Some("19.44.35228"),
                "{banner}"
            );
        }
        assert_eq!(
            super::version_number("Version 14.44.35228.0\nCopyright (C)."),
            Some("14.44.35228.0".into())
        );
        for banner in [
            "Version 19",
            "Version 19.44 and 20.1",
            "Version 1..2",
            "warning",
        ] {
            assert_eq!(super::version_number(banner), None, "{banner}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn stops_a_version_probe_that_does_not_finish() {
        let env = Environment::allowlisted().unwrap();
        let mut probe = std::process::Command::new("/bin/sh");
        probe.args(["-c", "exec sleep 30"]);
        let started = std::time::Instant::now();
        let error = super::version_within(
            probe,
            VersionOutput::Stdout,
            &env,
            std::time::Duration::from_secs(1),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("did not finish"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }
}
