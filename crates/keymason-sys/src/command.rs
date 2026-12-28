// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use crate::Error;
use crate::protection::safe_search_path;

/// Inherited compiler flags can change the build without appearing in its
/// record. Set compiler paths explicitly and exclude overrides such as
/// `CL`, `MAKEFLAGS` and the Netwide Assembler (NASM) variable `NASMENV`.
const WINDOWS_ALLOWED: [&str; 24] = [
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "ALLUSERSPROFILE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_ARCHITEW6432",
    "PROCESSOR_IDENTIFIER",
    "NUMBER_OF_PROCESSORS",
    "OS",
];

/// Exclude overrides such as `CC`, `LD_PRELOAD` and `MAKEFLAGS` so the
/// recorded build settings determine which tools and flags run.
const UNIX_ALLOWED: [&str; 3] = ["PATH", "HOME", "TMPDIR"];

/// Recover the original `PATH` before selecting tools. Visual Studio's
/// developer prompt prepends its own tool directories.
const VS_PREINIT_PATH: &str = "__VSCMD_PREINIT_PATH";

#[derive(Clone, Debug)]
pub(crate) struct Environment {
    vars: BTreeMap<String, String>,
    /// One diagnostic per directory removed from `PATH`.
    left_out: Vec<String>,
    /// Start in System32 until the caller selects a trusted working directory.
    #[cfg(windows)]
    working_folder: PathBuf,
}

/// Windows treats variable names as case-insensitive.
fn normalize(name: &str) -> String {
    if cfg!(windows) {
        name.to_uppercase()
    } else {
        name.to_owned()
    }
}

impl Environment {
    /// Returns the allowed part of this process's environment.
    ///
    /// Reject control characters in values. On Windows set
    /// `NoDefaultCurrentDirectoryInExePath` to keep `cmd.exe` from searching
    /// the working directory.
    pub(crate) fn allowlisted() -> Result<Self, Error> {
        Self::from_vars(std::env::vars_os())
    }

    fn from_vars(
        vars_os: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    ) -> Result<Self, Error> {
        let allowed: &[&str] = if cfg!(windows) {
            &WINDOWS_ALLOWED
        } else {
            &UNIX_ALLOWED
        };
        let mut vars = BTreeMap::new();
        let mut preinit_path = None;
        for (name, value) in vars_os {
            let key = normalize(&name.to_string_lossy());
            let preinit = cfg!(windows) && key == VS_PREINIT_PATH;
            if !(preinit || allowed.contains(&key.as_str())) {
                continue;
            }
            let Some(value) = value.to_str() else {
                return Err(Error::new(format!(
                    "Environment variable {key} is not Unicode"
                )));
            };
            if value.chars().any(char::is_control) {
                return Err(Error::new(format!(
                    "Environment variable {key} holds a control character"
                )));
            }
            if !preinit {
                vars.insert(key, value.to_owned());
            } else if !value.is_empty() {
                preinit_path = Some(value.to_owned());
            }
        }
        if let Some(path) = preinit_path {
            vars.insert("PATH".to_owned(), path);
        }
        if cfg!(windows) {
            vars.insert(
                normalize("NoDefaultCurrentDirectoryInExePath"),
                "1".to_owned(),
            );
        }
        Ok(Self {
            vars,
            left_out: Vec::new(),
            #[cfg(windows)]
            working_folder: crate::protection::system_directory()?,
        })
    }

    /// Record each directory excluded from `PATH` by [`safe_search_path`] in
    /// [`Environment::left_out`].
    pub(crate) fn keep_safe_path(&mut self) -> Result<(), Error> {
        let Some(path) = self.get("PATH") else {
            return Ok(());
        };
        let (safe, left_out) = safe_search_path(path)?;
        self.set("PATH", safe);
        for line in left_out {
            if !self.left_out.contains(&line) {
                self.left_out.push(line);
            }
        }
        Ok(())
    }

    /// Reasons for excluding directories from `PATH`.
    pub(crate) fn left_out(&self) -> &[String] {
        &self.left_out
    }

    /// Include excluded directories in errors so a missing tool can be
    /// distinguished from one found only in an unsafe directory.
    pub(crate) fn left_out_note(&self) -> String {
        if self.left_out.is_empty() {
            return String::new();
        }
        format!(
            "\nThe build does not look for programs in these PATH folders, for the reason given with each:\n  {}",
            self.left_out.join("\n  ")
        )
    }

    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.vars.get(&normalize(name)).map(String::as_str)
    }

    pub(crate) fn set(&mut self, name: &str, value: impl Into<String>) {
        self.vars.insert(normalize(name), value.into());
    }

    /// Use a private temporary directory because other accounts may have
    /// write access to the inherited one.
    pub(crate) fn set_temporary_folder(&mut self, folder: &Path) -> Result<(), Error> {
        let text = folder
            .to_str()
            .ok_or_else(|| Error::new(format!("{} is not Unicode", folder.display())))?;
        let names: &[&str] = if cfg!(windows) {
            &["TEMP", "TMP"]
        } else {
            &["TMPDIR"]
        };
        for name in names {
            self.set(name, text);
        }
        Ok(())
    }

    /// Prepends `entry` to the search-path variable `name`.
    pub(crate) fn prepend_path(&mut self, name: &str, entry: &Path) -> Result<(), Error> {
        let mut entries = vec![entry.to_path_buf()];
        if let Some(existing) = self.get(name) {
            entries.extend(std::env::split_paths(existing));
        }
        let joined = std::env::join_paths(entries)
            .map_err(|error| Error::new(format!("Cannot extend {name}: {error}")))?;
        let joined = joined
            .into_string()
            .map_err(|_| Error::new(format!("{name} is not Unicode")))?;
        self.set(name, joined);
        Ok(())
    }

    /// Finds `name` on this environment's `PATH`.
    pub(crate) fn find_tool(&self, name: &str) -> Option<PathBuf> {
        let path = self.get("PATH")?;
        let cwd = std::env::current_dir().ok()?;
        which::which_in(name, Some(path), cwd).ok()
    }

    /// Discard inherited variables before applying the build environment.
    ///
    /// Windows searches the working directory for missing libraries. Start
    /// probes in System32 until the working directory passes its checks.
    pub(crate) fn apply(&self, command: &mut Command) {
        command.env_clear().envs(&self.vars);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // `CREATE_NO_WINDOW`: no console window flashes up for each child.
            command
                .current_dir(&self.working_folder)
                .creation_flags(0x0800_0000);
        }
    }
}

/// The stderr log beside `log`: `x.log` becomes `x.stderr.log`.
fn stderr_log(log: &Path) -> PathBuf {
    log.with_extension("stderr.log")
}

/// Runs `command` in `cwd` with its output in `log` and returns its status.
pub(crate) fn spawn_logged(
    mut command: Command,
    cwd: &Path,
    env: &Environment,
    log: &Path,
) -> Result<ExitStatus, Error> {
    let output = File::create_new(log).map_err(|error| Error::io(log.display(), &error))?;
    let errors_path = stderr_log(log);
    let errors =
        File::create_new(&errors_path).map_err(|error| Error::io(errors_path.display(), &error))?;
    env.apply(&mut command);
    command
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(errors);
    command.status().map_err(|error| {
        Error::io(
            format!("Cannot start {}", command.get_program().to_string_lossy()),
            &error,
        )
    })
}

/// Runs `command` like [`spawn_logged`] and fails on a nonzero exit, with the
/// end of both logs in the error.
pub(crate) fn run_logged(
    command: Command,
    cwd: &Path,
    env: &Environment,
    log: &Path,
) -> Result<(), Error> {
    let program = command.get_program().to_string_lossy().into_owned();
    let status = spawn_logged(command, cwd, env, log)?;
    if status.success() {
        return Ok(());
    }
    let mut message = format!("{program} failed with {status}; see {}", log.display());
    for path in [log.to_path_buf(), stderr_log(log)] {
        if let Ok(text) = std::fs::read_to_string(&path) {
            let lines: Vec<&str> = text.lines().collect();
            let tail = &lines[lines.len().saturating_sub(40)..];
            if !tail.is_empty() {
                message.push_str(&format!(
                    "\n--- {} ---\n{}",
                    path.display(),
                    tail.join("\n")
                ));
            }
        }
    }
    // The step may have looked for a program by name.
    message.push_str(&env.left_out_note());
    Err(Error::new(message))
}

pub(crate) fn probe_succeeds(mut command: Command, env: &Environment) -> bool {
    env.apply(&mut command);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(test)]
mod tests {
    use super::Environment;

    #[test]
    fn keeps_only_allowed_variables() {
        let parent = [
            ("PATH", "/usr/bin"),
            ("MAKEFLAGS", "-j1 VAR=x"),
            ("GNUMAKEFLAGS", "x"),
            ("MFLAGS", "x"),
            ("CPPDEFINES", "X=1"),
            ("CPPINCLUDES", "x"),
            ("LD", "x"),
            ("MT", "x"),
            ("RCFLAGS", "x"),
            ("BUILDFILE", "x"),
            ("NASMENV", "-Dx"),
            ("CMAKE_C_COMPILER_LAUNCHER", "x"),
            ("CMAKE_GENERATOR", "x"),
            ("LD_PRELOAD", "x"),
            ("NO_FIPS", "1"),
            ("CC", "x"),
            ("PERL5OPT", "-Mx"),
            ("CARGO_MAKEFLAGS", "x"),
        ];
        let env = Environment::from_vars(
            parent
                .iter()
                .map(|(name, value)| ((*name).into(), (*value).into())),
        )
        .unwrap();
        assert_eq!(env.get("PATH"), Some("/usr/bin"));
        for (name, _) in &parent[1..] {
            assert_eq!(env.get(name), None, "{name} reached the build");
        }
    }

    #[test]
    fn rejects_a_value_with_a_control_character() {
        // A line break in `set` output could inject a second variable such as
        // `CL`.
        let error = Environment::from_vars([("PATH".into(), "/usr/bin\r\nCL=/FIx.h".into())])
            .unwrap_err()
            .to_string();
        assert!(error.contains("PATH"), "{error}");
    }

    #[test]
    fn children_keep_temporary_files_in_the_given_folder() {
        let mut env = Environment::from_vars([
            ("TMPDIR".into(), "/tmp".into()),
            ("TEMP".into(), "C:/Shared".into()),
            ("TMP".into(), "C:/Shared".into()),
        ])
        .unwrap();
        let folder = std::path::Path::new("/out/build/tmp");
        env.set_temporary_folder(folder).unwrap();
        let names: &[&str] = if cfg!(windows) {
            &["TEMP", "TMP"]
        } else {
            &["TMPDIR"]
        };
        for name in names {
            assert_eq!(env.get(name), Some("/out/build/tmp"), "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn starts_from_the_path_before_visual_studio() {
        let env = Environment::from_vars([
            ("Path".into(), "C:/VS/bin;C:/Tools".into()),
            ("__VSCMD_PREINIT_PATH".into(), "C:/Tools".into()),
            ("INCLUDE".into(), "C:/VS/include".into()),
        ])
        .unwrap();
        assert_eq!(env.get("PATH"), Some("C:/Tools"));
        assert_eq!(env.get("INCLUDE"), None);
        assert_eq!(env.get("__VSCMD_PREINIT_PATH"), None);
    }
}
