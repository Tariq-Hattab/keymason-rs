// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Error;
use crate::command::{Environment, probe_succeeds};
use crate::platform::{Host, Platform};
use crate::protection::{
    check_folder_chain, check_library_folder, check_program, check_search_folder,
};
use crate::tools::{Tools, VersionOutput};

/// Records the tools selected by the build and returns the make program.
/// Perl, `cmd.exe` and `vswhere` are handled separately.
///
/// Resolve tools on the same verified search path the makefiles use.
/// The provider's prescribed configuration does not allow overriding
/// `ar` or `ranlib`.
pub(super) fn find_tools(
    host: Host,
    env: &Environment,
    tools: &mut Tools,
) -> Result<PathBuf, Error> {
    let make = if host == Host::Windows {
        // NMake prints its banner on standard error, and its usage on standard
        // output.
        tools.add_from_path("nmake", &["/?"], VersionOutput::MicrosoftBanner, env)?
    } else {
        tools.add_from_path("make", &["--version"], VersionOutput::Stdout, env)?
    };
    tools.add_from_path("cmake", &["--version"], VersionOutput::Stdout, env)?;
    match host {
        Host::Windows => {
            if env.find_tool("nasm").is_none() {
                return Err(Error::new(format!(
                    "NASM is required; no automatic no-asm build substitution is made{}",
                    env.left_out_note()
                )));
            }
            tools.add_from_path("nasm", &["-v"], VersionOutput::Stdout, env)?;
            // cl prints its version banner on standard error when run
            // without arguments, and a usage line on standard output.
            tools.add_from_path("cl", &[], VersionOutput::MicrosoftBanner, env)?;
            if let Some(jom) = env.find_tool("jom") {
                tools.add("jom", &jom, &["/VERSION"], VersionOutput::Stdout, env)?;
            }
        }
        Host::Linux | Host::Macos => {
            // OpenSSL's Linux targets use `gcc`. Make's default and CMake's
            // first choices are `cc` and `c++`.
            let compilers: &[&str] = if host == Host::Linux {
                &["gcc", "cc", "c++"]
            } else {
                &["cc", "c++"]
            };
            let mut checked = std::collections::BTreeSet::new();
            for &compiler in compilers {
                let driver =
                    tools.add_from_path(compiler, &["--version"], VersionOutput::Stdout, env)?;
                let output = search_output(&driver, &["-print-search-dirs"], env)?;
                check_compiler_folders(&output, &mut checked)?;
                // Check helper paths before preprocessing. The GNU Compiler
                // Collection (GCC) can start `cc1` or `cc1plus` even when
                // standard input is empty.
                let includes = compiler_include_output(&driver, compiler, env)?;
                check_compiler_includes(&includes, &mut checked)?;
            }
            // GNU binutils takes `--version`. Apple's tools take `-V` only.
            let version: &[&str] = if host == Host::Linux {
                &["--version"]
            } else {
                &["-V"]
            };
            for archiver in ["ar", "ranlib"] {
                tools.add_from_path(archiver, version, VersionOutput::Stdout, env)?;
            }
        }
    }
    Ok(make)
}

fn include_probe(program: &Path, compiler: &str) -> Command {
    // The resolved driver can be the same for both names. Use the language
    // of the build step so we also see the C++ standard library headers.
    let language = if compiler == "c++" { "c++" } else { "c" };
    let mut command = Command::new(program);
    command.args(["-E", "-x", language, "-", "-v"]);
    command.stdin(Stdio::null());
    command
}

fn compiler_include_output(
    program: &Path,
    compiler: &str,
    env: &Environment,
) -> Result<String, Error> {
    let mut command = include_probe(program, compiler);
    env.apply(&mut command);
    let output = command
        .output()
        .map_err(|error| Error::io(program.display(), &error))?;
    if !output.status.success() {
        return Err(Error::new(format!(
            "Cannot read the include folders of {}",
            program.display()
        )));
    }
    String::from_utf8(output.stderr)
        .map_err(|_| Error::new("Invalid compiler include path encoding"))
}

fn search_output(program: &Path, args: &[&str], env: &Environment) -> Result<String, Error> {
    let mut command = Command::new(program);
    command.args(args);
    env.apply(&mut command);
    let output = command
        .output()
        .map_err(|error| Error::io(program.display(), &error))?;
    if !output.status.success() {
        return Err(Error::new(format!(
            "Cannot read the search folders of {}",
            program.display()
        )));
    }
    String::from_utf8(output.stdout).map_err(|_| Error::new("Invalid tool search path encoding"))
}

type CheckedFolders = std::collections::BTreeSet<(bool, PathBuf)>;

fn check_compiler_folder(
    path: &Path,
    recursive: bool,
    checked: &mut CheckedFolders,
) -> Result<(), Error> {
    // Two spellings of the same directory can pass through different
    // parents and links. Validate each chain before reusing its result.
    let key = (recursive, path.to_path_buf());
    if checked.contains(&key) || (!recursive && checked.contains(&(true, key.1.clone()))) {
        return Ok(());
    }
    let result = if recursive {
        check_library_folder(path)
    } else {
        check_search_folder(path).map(|_| ())
    };
    result.map_err(|error| Error::new(format!("Unsafe compiler search folder: {error}")))?;
    checked.insert(key);
    Ok(())
}

fn check_compiler_folders(output: &str, checked: &mut CheckedFolders) -> Result<(), Error> {
    let mut programs = false;
    let mut libraries = false;
    for line in output.lines() {
        let Some((kind, value)) = line.split_once(':') else {
            continue;
        };
        if !matches!(kind, "install" | "programs" | "libraries") {
            continue;
        }
        let value = value.trim().trim_start_matches('=');
        for path in std::env::split_paths(value) {
            if !path.is_absolute() {
                return Err(Error::new(
                    "Compiler helper search requires absolute folders",
                ));
            }
            check_compiler_folder(&path, kind == "install", checked)?;
            programs |= kind == "programs";
            libraries |= kind == "libraries";
        }
    }
    if !programs || !libraries {
        return Err(Error::new(
            "The compiler did not disclose its program and library search folders",
        ));
    }
    Ok(())
}

fn check_compiler_includes(output: &str, checked: &mut CheckedFolders) -> Result<(), Error> {
    let mut listing = false;
    let mut finished = false;
    let mut includes = 0_usize;
    for line in output.lines() {
        let line = line.trim();
        if line.ends_with("search starts here:") {
            listing = true;
            continue;
        }
        if listing && line == "End of search list." {
            finished = true;
            break;
        }
        if !listing || line.is_empty() {
            continue;
        }
        let value = line.strip_suffix(" (framework directory)").unwrap_or(line);
        let path = PathBuf::from(value);
        if !path.is_absolute() {
            return Err(Error::new(
                "Compiler include search requires absolute folders",
            ));
        }
        check_compiler_folder(&path, true, checked)?;
        includes += 1;
    }
    if !listing || !finished || includes == 0 {
        return Err(Error::new(
            "The compiler did not disclose its include search folders",
        ));
    }
    Ok(())
}

/// Check the built-in CMake modules before processing a project. The script
/// lives in this build's new private folder, alongside its other inputs.
pub(super) fn check_cmake(tools: &Tools, build: &Path, env: &Environment) -> Result<(), Error> {
    let program = tools
        .get("cmake")
        .ok_or_else(|| Error::new("Missing CMake"))?;
    let script = build.join("module-root.cmake");
    crate::files::write_new(&script, b"message(STATUS \"CMAKE_ROOT=${CMAKE_ROOT}\")\n")?;
    let path = script
        .to_str()
        .ok_or_else(|| Error::new("Invalid CMake script path"))?;
    let output = search_output(program, &["-P", path], env)?;
    check_module_root(&output)
}

fn check_module_root(output: &str) -> Result<(), Error> {
    let root = output
        .lines()
        .find_map(|line| line.strip_prefix("-- CMAKE_ROOT="))
        .ok_or_else(|| Error::new("CMake did not report its module root"))?;
    let root = Path::new(root);
    if !root.is_absolute() || !root.is_dir() {
        return Err(Error::new("CMake did not report its module root"));
    }
    check_library_folder(root)
        .map_err(|error| Error::new(format!("Unsafe CMake module root: {error}")))
}

/// Builds the Windows environment without running setup scripts. The build
/// uses checked folders for Visual Studio and the Windows software development kit.
#[cfg(windows)]
pub(super) fn build_environment(
    platform: Platform,
    tools: &mut Tools,
) -> Result<Environment, Error> {
    // Windows searches these folders before `PATH`. An OpenSSL dynamic-link
    // library (DLL) there would load into the provider tree's programs, and
    // the tree's own library would go unused.
    crate::msvc::reject_system_openssl()?;
    let mut base = Environment::allowlisted()?;
    base.keep_safe_path()?;
    check_home(&base)?;
    let mut env = crate::msvc::environment(platform.target, &base, tools)?;
    // Windows Perl can't read an inherited Unix-style `C.UTF-8` locale name.
    env.set("LANG", "C");
    env.set("LC_ALL", "C");
    Ok(env)
}

/// The environment every child process gets. Its `PATH` holds only folders
/// where no other account can add, replace or change a program.
#[cfg(not(windows))]
pub(super) fn build_environment(
    _platform: Platform,
    _tools: &mut Tools,
) -> Result<Environment, Error> {
    let mut env = Environment::allowlisted()?;
    env.keep_safe_path()?;
    check_home(&env)?;
    Ok(env)
}

/// Compilers, Perl and CMake read settings from the home directory. If it
/// exists, check that other accounts cannot change it.
fn check_home(env: &Environment) -> Result<(), Error> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    if let Some(home) = env.get(name)
        && std::fs::symlink_metadata(home).is_ok()
    {
        check_folder_chain(Path::new(home), false)
            .map_err(|error| Error::new(format!("The home folder {name} is unsafe: {error}")))?;
    }
    Ok(())
}

/// The Perl modules OpenSSL's `Configure` needs beyond a bare Perl.
pub(super) const PERL_MODULES: [&str; 2] = ["IPC::Cmd", "Locale::Maketext::Simple"];

/// Reject scripts because the interpreter in the shebang would run
/// without passing the build's file and directory checks.
#[cfg(unix)]
fn reject_perl_script(path: &Path) -> Result<(), Error> {
    use std::io::Read as _;

    let mut file = std::fs::File::open(path).map_err(|error| Error::io(path.display(), &error))?;
    let mut prefix = [0_u8; 2];
    let read = file
        .read(&mut prefix)
        .map_err(|error| Error::io(path.display(), &error))?;
    if read == prefix.len() && prefix == *b"#!" {
        return Err(Error::new(
            "Build::perl must name the checked Perl executable, not a shebang wrapper whose interpreter is unchecked",
        ));
    }
    Ok(())
}

/// Any user could create `C:/Strawberry`. Check the configured Perl
/// interpreter or the first one on `PATH` along with its `@INC` directories
/// before loading modules.
pub(super) fn complete_perl(
    explicit: Option<&Path>,
    env: &Environment,
    modules: &[&str],
) -> Result<PathBuf, Error> {
    let perl = match explicit {
        Some(path) if path.is_file() => path.to_path_buf(),
        Some(path) => {
            return Err(Error::new(format!(
                "Build::perl names no file: {}",
                path.display()
            )));
        }
        None => env.find_tool("perl").ok_or_else(|| {
            Error::new(format!(
                "No Perl is on the build PATH; put one with {} on PATH or supply Build::perl{}",
                modules.join(" and "),
                env.left_out_note()
            ))
        })?,
    };
    let perl = check_program(&perl)?;
    #[cfg(unix)]
    reject_perl_script(&perl)?;
    // These folders are checked before any module loads from them.
    for folder in include_folders(&perl, env)? {
        check_library_folder(&folder)
            .map_err(|error| Error::new(format!("A Perl module folder is unsafe: {error}")))?;
    }
    let missing = missing_modules(&perl, env, modules);
    if !missing.is_empty() {
        return Err(Error::new(format!(
            "The Perl at {} lacks the modules OpenSSL's Configure needs: {}. Install them or supply another Perl with Build::perl",
            perl.display(),
            missing.join(", ")
        )));
    }
    Ok(perl)
}

/// The modules in `modules` that `perl` cannot load.
fn missing_modules<'a>(perl: &Path, env: &Environment, modules: &[&'a str]) -> Vec<&'a str> {
    modules
        .iter()
        .copied()
        .filter(|module| {
            let mut probe = Command::new(perl);
            probe.arg(format!("-M{module}")).args(["-e", "1"]);
            !probe_succeeds(probe, env)
        })
        .collect()
}

/// The folders in the `@INC` of `perl`, where it loads modules from.
fn include_folders(perl: &Path, env: &Environment) -> Result<Vec<PathBuf>, Error> {
    let mut command = Command::new(perl);
    command.args(["-e", "print join(qq(\\n), @INC)"]);
    env.apply(&mut command);
    let output = command
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| Error::io(perl.display(), &error))?;
    if !output.status.success() {
        return Err(Error::new(format!(
            "{} cannot list its module folders",
            perl.display()
        )));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| Error::new("Perl's module folders are not UTF-8"))?;
    Ok(text
        .lines()
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::{check_home, complete_perl, missing_modules};
    use crate::command::Environment;

    #[test]
    fn cmake_modules_must_be_in_a_checked_folder() {
        let dir = crate::test_utils::trusted_tempdir();
        let root = dir.path().join("modules");
        std::fs::create_dir(&root).unwrap();
        let report = format!("-- CMAKE_ROOT={}\n", root.display());
        super::check_module_root(&report).unwrap();
        crate::test_utils::open_to_everyone(&root);
        assert!(super::check_module_root(&report).is_err());
        assert!(super::check_module_root("-- CMAKE_ROOT=relative").is_err());
    }

    #[test]
    fn compiler_probes_use_the_language_of_the_build_step() {
        let driver = std::path::Path::new("driver");
        for (name, language) in [("gcc", "c"), ("cc", "c"), ("c++", "c++")] {
            let probe = super::include_probe(driver, name);
            assert!(probe.get_args().eq(["-E", "-x", language, "-", "-v"]));
        }
    }

    #[test]
    fn compiler_search_refuses_a_writable_helper_in_a_protected_folder() {
        let dir = crate::test_utils::trusted_tempdir();
        let helper = dir.path().join("cc1.exe");
        std::fs::write(&helper, b"fixture").unwrap();
        let mut checked = super::CheckedFolders::new();
        super::check_compiler_folder(dir.path(), false, &mut checked).unwrap();
        crate::test_utils::open_to_everyone(&helper);
        let mut checked = super::CheckedFolders::new();
        for _ in 0..2 {
            let error = super::check_compiler_folder(dir.path(), false, &mut checked).unwrap_err();
            assert!(error.to_string().contains("cc1.exe"), "{error}");
        }
    }

    #[test]
    fn compiler_helpers_must_be_in_checked_folders() {
        let dir = crate::test_utils::trusted_tempdir();
        let bin = dir.path().join("helpers");
        std::fs::create_dir(&bin).unwrap();
        let report = format!(
            "programs: ={}\nlibraries: ={}",
            bin.display(),
            bin.display()
        );
        super::check_compiler_folders(&report, &mut std::collections::BTreeSet::new()).unwrap();
        let unrelated = bin.join("unrelated");
        std::fs::create_dir(&unrelated).unwrap();
        let unrelated_file = unrelated.join("not-a-direct-search-result");
        std::fs::write(&unrelated_file, b"x").unwrap();
        crate::test_utils::open_to_everyone(&unrelated_file);
        super::check_compiler_folders(&report, &mut std::collections::BTreeSet::new()).unwrap();
        crate::test_utils::open_to_everyone(&bin);
        assert!(
            super::check_compiler_folders(&report, &mut std::collections::BTreeSet::new()).is_err()
        );
        assert!(
            super::check_compiler_folders(
                "programs: =relative\nlibraries: =/lib",
                &mut std::collections::BTreeSet::new(),
            )
            .is_err()
        );
        assert!(
            super::check_compiler_folders(
                "libraries: =/lib",
                &mut std::collections::BTreeSet::new(),
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn compiler_search_folders_check_the_disclosed_link_chain() {
        let dir = crate::test_utils::trusted_tempdir();
        let target = dir.path().join("target");
        let open = dir.path().join("open");
        std::fs::create_dir(&target).unwrap();
        std::fs::create_dir(&open).unwrap();
        let link = open.join("search");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let report = format!(
            "programs: ={}\nlibraries: ={}",
            link.display(),
            link.display()
        );
        // A previous driver can have reported the safe spelling first.
        let mut checked = super::CheckedFolders::new();
        super::check_compiler_folder(&target, true, &mut checked).unwrap();
        assert!(super::check_compiler_folders(&report, &mut checked).is_err());
        assert!(super::check_compiler_folder(&link, true, &mut checked).is_err());
    }

    #[test]
    fn compiler_includes_must_be_in_checked_folders() {
        let dir = crate::test_utils::trusted_tempdir();
        let include = dir.path().join("include");
        std::fs::create_dir(&include).unwrap();
        let report = format!(
            "#include <...> search starts here:\n {}\nEnd of search list.",
            include.display()
        );
        super::check_compiler_includes(&report, &mut std::collections::BTreeSet::new()).unwrap();
        let nested = include.join("nested");
        std::fs::create_dir(&nested).unwrap();
        let header = nested.join("header.h");
        std::fs::write(&header, b"/* fixture */").unwrap();
        crate::test_utils::open_to_everyone(&header);
        assert!(
            super::check_compiler_includes(&report, &mut std::collections::BTreeSet::new())
                .is_err()
        );
        crate::test_utils::open_to_everyone(&include);
        assert!(
            super::check_compiler_includes(&report, &mut std::collections::BTreeSet::new())
                .is_err()
        );
        assert!(
            super::check_compiler_includes(
                "#include <...> search starts here:\n relative\nEnd of search list.",
                &mut std::collections::BTreeSet::new(),
            )
            .is_err()
        );
        assert!(
            super::check_compiler_includes(
                "#include <...> search starts here:\n /usr/include",
                &mut std::collections::BTreeSet::new(),
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_a_home_folder_others_can_change() {
        let parent = crate::test_utils::trusted_tempdir();
        let home = parent.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        let mut env = Environment::allowlisted().unwrap();
        env.set(name, home.to_string_lossy());
        check_home(&env).unwrap();
        crate::test_utils::open_to_everyone(&home);
        let error = check_home(&env).unwrap_err().to_string();
        assert!(error.contains(name) && error.contains("may"), "{error}");
        env.set(name, parent.path().join("absent").to_string_lossy());
        check_home(&env).unwrap();
    }

    #[test]
    fn finds_no_perl_off_the_path() {
        let empty = crate::test_utils::test_directory();
        let mut env = Environment::allowlisted().unwrap();
        env.set("PATH", empty.path().to_string_lossy());
        let error = complete_perl(None, &env, &["strict"]).unwrap_err();
        assert!(error.to_string().contains("PATH"), "{error}");
    }

    #[test]
    fn rejects_a_perl_other_accounts_can_change() {
        let env = Environment::allowlisted().unwrap();
        let perl = env
            .find_tool("perl")
            .expect("This test needs a Perl on PATH");
        let folder = crate::test_utils::test_directory();
        let copy = folder.path().join(perl.file_name().unwrap());
        std::fs::copy(&perl, &copy).unwrap();
        // Keep the enclosing directory protected, so this test reaches the
        // program check even on hosts that reject writable parents.
        crate::test_utils::open_to_everyone(&copy);
        let error = complete_perl(Some(&copy), &env, &["strict"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("may change it"), "{error}");
    }

    #[test]
    #[cfg(unix)]
    fn rejects_a_perl_shebang_before_its_unchecked_interpreter_runs() {
        use std::os::unix::fs::PermissionsExt as _;

        let env = Environment::allowlisted().unwrap();
        let folder = crate::test_utils::trusted_tempdir();
        let wrapper = folder.path().join("perl-wrapper");
        std::fs::write(&wrapper, b"#!/another/account/perl\n").unwrap();
        let mut permissions = std::fs::metadata(&wrapper).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&wrapper, permissions).unwrap();
        let error = complete_perl(Some(&wrapper), &env, &["strict"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("shebang"), "{error}");
    }

    #[test]
    fn names_the_missing_perl_modules() {
        let env = Environment::allowlisted().unwrap();
        let perl = env
            .find_tool("perl")
            .expect("This test needs a Perl on PATH");
        let missing = missing_modules(&perl, &env, &["strict", "Keymason::Absent::Module"]);
        assert_eq!(missing, ["Keymason::Absent::Module"]);
    }
}
