// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};

use super::Context;
use super::tap::{Entry, check_recipe, observed};
use crate::Error;
use crate::command::{run_logged, spawn_logged};
use crate::files::{sha256_file, write_new};
use crate::platform::{Host, Platform};
use crate::protection::create_private_directory;
use crate::sources::{
    GithubSource, Inputs, OpensslSource, apply_declared_patches, extract_openssl, extract_tree,
};

/// Keep the FIPS provider build separate. Its Security Policy prescribes
/// the build command and requires an unpatched source tree. Apply patches
/// only to the copy used for the static libcrypto and libssl libraries.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Component {
    Libcrypto,
    Provider,
}

impl Component {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Libcrypto => "libcrypto",
            Self::Provider => "provider",
        }
    }
}

/// `path` with forward slashes, as `Configure` expects on every host.
fn posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// The `Configure` arguments for `kind`, with the Jitterentropy header and
/// library folders `jitter`.
pub(super) fn configure_arguments(
    kind: Component,
    platform: Platform,
    jitter: (&Path, &Path),
) -> Vec<String> {
    if let Component::Provider = kind {
        // The FIPS provider's Security Policy (certificate #5586, section
        // 11.1) gives this exact command. The National Institute of Standards
        // and Technology (NIST) allows a rebuild only by that command.
        return vec!["enable-fips".to_owned()];
    }
    let prefix = platform.host.fixed_prefix();
    let (jitter_tree, jitter_lib) = jitter;
    let mut arguments = vec![
        platform.target.to_owned(),
        "no-shared".to_owned(),
        // The HTML and man pages take longer to generate than the library
        // takes to compile, and nothing installs them. The pinned release's
        // Configure lists `docs`.
        "no-docs".to_owned(),
        format!("--prefix={prefix}"),
        format!("--openssldir={prefix}/ssl"),
        "--libdir=lib".to_owned(),
        // Without this, OpenSSL loads a configuration file on its first use,
        // from `OPENSSL_CONF` or the install prefix, in whichever crate calls
        // it first. keymason loads its configuration itself.
        "no-autoload-config".to_owned(),
        // Source file names in error records would embed build paths.
        "no-filenames".to_owned(),
        // Nothing here uses QUIC, and its blocking test fails on Windows runners.
        "no-quic".to_owned(),
        "enable-fips-jitter".to_owned(),
        format!("--with-jitter-include={}", posix(jitter_tree)),
        format!("--with-jitter-lib={}", posix(jitter_lib)),
    ];
    if platform.host == Host::Windows {
        // Configure rejects bare flags beside `LDLIBS=`, and `CFLAGS=`
        // replaces its defaults, so this lists the defaults. /O2 is the
        // release optimization.
        arguments.push("CFLAGS=/W3 /wd4090 /nologo /O2 /std:clatest /Z7".to_owned());
        arguments.push(format!(
            "LDLIBS={}",
            posix(&jitter_lib.join("jitterentropy.lib"))
        ));
    }
    arguments
}

/// The provider's Security Policy specifies plain `make` or `nmake`.
/// Only the library build can run in parallel. On Windows that requires
/// jom because NMake compiles one file at a time.
fn compile_command(cx: &Context, kind: Component) -> Command {
    let mut command = match (kind, cx.platform.host) {
        (Component::Libcrypto, Host::Linux | Host::Macos) => Command::new(&cx.make),
        (Component::Libcrypto, Host::Windows) => match cx.tools.get("jom") {
            Some(jom) if cx.jobs > 1 => Command::new(jom),
            _ => return Command::new(&cx.make),
        },
        (Component::Provider, _) => return Command::new(&cx.make),
    };
    command.arg(format!("-j{}", cx.jobs));
    command
}

pub(super) fn build_component(
    cx: &Context,
    kind: Component,
    archive: &[u8],
    source: &OpensslSource,
    inputs: &Inputs,
    fuzz_inputs: &GithubSource,
    jitter: (&Path, &Path),
) -> Result<(PathBuf, TestReport), Error> {
    let folder = cx.build.join(kind.name());
    create_private_directory(&folder)?;
    let tree = extract_openssl(archive, &folder, &source.version)?;
    apply_declared_patches(&tree, &source.patches, inputs, cx.platform.host)?;
    let name = kind.name();
    let mut configure = Command::new(&cx.perl);
    configure
        .arg("Configure")
        .args(configure_arguments(kind, cx.platform, jitter));
    run_logged(
        configure,
        &tree,
        &cx.env,
        &cx.logs.join(format!("{name}-configure.log")),
    )?;
    run_logged(
        compile_command(cx, kind),
        &tree,
        &cx.env,
        &cx.logs.join(format!("{name}-build.log")),
    )?;
    add_fuzz_inputs(cx, &tree, fuzz_inputs, inputs)?;
    name_test_provider(&tree, cx.platform.host)?;
    let report = run_component_tests(cx, kind, &tree)?;
    Ok((tree, report))
}

/// OpenSSL's `prov_config_test` skips the path check unless it finds
/// `test/p_test.so`, even on systems with a different module extension.
fn name_test_provider(tree: &Path, host: Host) -> Result<(), Error> {
    let module = match host {
        Host::Linux => return Ok(()),
        Host::Windows => "p_test.dll",
        Host::Macos => "p_test.dylib",
    };
    let folder = tree.join("test");
    let copy = folder.join("p_test.so");
    std::fs::copy(folder.join(module), &copy)
        .map(drop)
        .map_err(|error| Error::io(copy.display(), &error))
}

/// The release archive leaves `fuzz/corpora` empty. Install the saved inputs
/// after compilation so the tests can replay them without changing the
/// libraries.
fn add_fuzz_inputs(
    cx: &Context,
    tree: &Path,
    fuzz_inputs: &GithubSource,
    inputs: &Inputs,
) -> Result<(), Error> {
    let fuzz = tree.join("fuzz");
    let unpacked = extract_tree(
        &inputs.fuzz_corpora,
        &fuzz,
        &fuzz_inputs.root,
        "OpenSSL fuzz corpora",
    )?;
    apply_declared_patches(&unpacked, &fuzz_inputs.patches, inputs, cx.platform.host)?;
    let folder = fuzz.join("corpora");
    std::fs::remove_dir(&folder).map_err(|error| Error::io(folder.display(), &error))?;
    std::fs::rename(&unpacked, &folder).map_err(|error| Error::io(folder.display(), &error))
}

/// Match the environment from `make test` and `test/run_tests.pl`. Set
/// `ECSTRESS` too or `99-test_ecstress.t` skips the elliptic curve stress
/// test.
fn recipe_environment(cx: &Context, tree: &Path) -> Result<crate::command::Environment, Error> {
    let lower = tree.join("makefile");
    let makefile = if lower.is_file() {
        lower
    } else {
        tree.join("Makefile")
    };
    let text = std::fs::read_to_string(&makefile)
        .map_err(|error| Error::io(makefile.display(), &error))?;
    let key = text
        .lines()
        .find_map(|line| line.strip_prefix("FIPSKEY="))
        .and_then(|value| value.split_whitespace().next())
        .ok_or_else(|| Error::new(format!("FIPSKEY is missing from {}", makefile.display())))?;
    let mut env = cx.env.clone();
    let path = |relative: &str| tree.join(relative).to_string_lossy().into_owned();
    env.set("SRCTOP", ".");
    env.set("BLDTOP", ".");
    env.set("PERL", cx.perl.to_string_lossy());
    env.set("FIPSKEY", key);
    env.set("OPENSSL_CONF", path("apps/openssl.cnf"));
    env.set("OPENSSL_CONF_INCLUDE", path("test"));
    env.set("OPENSSL_MODULES", path("providers"));
    env.set("OPENSSL_ENGINES", path("engines"));
    env.set("CTLOG_FILE", path("test/ct/log_list.cnf"));
    env.set("HARNESS_ACTIVE", "1");
    env.set("MALLOC_PERTURB_", "128");
    env.set("ECSTRESS", "1");
    Ok(env)
}

// OpenSSL 3.5.9 skips both comparisons on macOS without `_POSIX_C_SOURCE`.
// Force make to recompile localetest.c with Darwin extensions enabled.
fn macos_locale_command(make: &Path) -> Command {
    let mut command = Command::new(make);
    command.args([
        "-W",
        "test/localetest.c",
        "test/localetest",
        "CPPFLAGS=$(if $(filter test/localetest.c,$<),-D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE)",
    ]);
    command
}

fn rebuild_macos_locale_test(cx: &Context, kind: Component, tree: &Path) -> Result<(), Error> {
    let artifact = match kind {
        Component::Libcrypto => tree.join("libcrypto.a"),
        Component::Provider => tree.join("providers").join(cx.platform.host.fips_module()),
    };
    let before = sha256_file(&artifact)?;
    run_logged(
        macos_locale_command(&cx.make),
        tree,
        &cx.env,
        &cx.logs
            .join(format!("{}-localetest-build.log", kind.name())),
    )?;
    if sha256_file(&artifact)? != before {
        return Err(Error::new(format!(
            "Rebuilding localetest changed {}",
            artifact.display()
        )));
    }
    Ok(())
}

/// Run the OpenSSL test recipes. A recipe fails if any of these conditions hold.
///
/// - It exits with a nonzero status.
/// - Its output has no test plan line.
/// - A test at any level fails.
/// - Its skips and failed `TODO` tests differ from the reviewed list.
///
/// Record skips even when the run fails. Write `<component>-test-skips.json`
/// in the reviewed list's format for this target and component.
fn run_component_tests(cx: &Context, kind: Component, tree: &Path) -> Result<TestReport, Error> {
    let name = kind.name();
    let expected = expected_skips(cx.platform, kind)?;
    // No other recipe matches, so this builds the test programs and runs the
    // shared FIPS setup once. Recipes then skip make and that setup.
    let mut setup = Command::new(&cx.make);
    setup.args(["test", "TESTS=prep_fipsmodule_cnf"]);
    run_logged(
        setup,
        tree,
        &cx.env,
        &cx.logs.join(format!("{name}-test-setup.log")),
    )?;
    if cx.platform.host == Host::Macos {
        rebuild_macos_locale_test(cx, kind, tree)?;
    }
    let recipe_dir = tree.join("test/recipes");
    let mut recipes = Vec::new();
    for entry in
        std::fs::read_dir(&recipe_dir).map_err(|error| Error::io(recipe_dir.display(), &error))?
    {
        let file = entry
            .map_err(|error| Error::io(recipe_dir.display(), &error))?
            .file_name();
        let file = file.to_string_lossy().into_owned();
        if file.ends_with(".t") && !file.starts_with("00-prep_") {
            recipes.push(file);
        }
    }
    recipes.sort();
    if recipes.is_empty() {
        return Err(Error::new(format!(
            "No test recipes were found in {}",
            tree.display()
        )));
    }
    let recipe_logs = cx.logs.join(format!("{name}-tests"));
    create_private_directory(&recipe_logs)?;
    let env = recipe_environment(cx, tree)?;
    // A missing locale and a successful `localetest` can both produce an empty
    // plan because the checks run inside `setup_tests`. Use the verbose log
    // to confirm that both comparisons ran.
    let mut locale_env = env.clone();
    if cx.platform.host != Host::Windows {
        locale_env.set("HARNESS_VERBOSE", "1");
    }
    if cx.platform.host == Host::Linux
        && let Some(dir) = std::env::var_os("KEYMASON_TEST_LOCALE_DIR")
    {
        let dir = crate::protection::check_folder_chain(Path::new(&dir), false)?;
        let path = dir
            .to_str()
            .filter(|path| !path.contains(':'))
            .ok_or_else(|| Error::new("Expected one Unicode locale directory without ':'"))?;
        crate::protection::check_tree(&dir)?;
        locale_env.set("LOCPATH", path);
    }
    let library = tree.join("util/perl");
    let queue = Mutex::new(recipes.iter());
    let failed = Mutex::new(Vec::new());
    let errors = Mutex::new(Vec::new());
    let observed = Mutex::new(Vec::new());
    // Both OpenSSL trees test at the same time and share the processors.
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    std::thread::scope(|scope| {
        for _ in 0..(available.min(cx.jobs) / 2).max(1) {
            scope.spawn(|| {
                loop {
                    let next = queue.lock().unwrap_or_else(PoisonError::into_inner).next();
                    let Some(recipe) = next else { break };
                    let log = recipe_logs.join(format!("{recipe}.log"));
                    let mut command = Command::new(&cx.perl);
                    command
                        .arg("-w")
                        .arg("-I")
                        .arg(&library)
                        .arg(format!("test/recipes/{recipe}"));
                    let listed = expected.get(recipe.as_str()).map_or(&[][..], Vec::as_slice);
                    let recipe_env = if recipe == "02-test_localetest.t" {
                        &locale_env
                    } else {
                        &env
                    };
                    let outcome = match spawn_logged(command, tree, recipe_env, &log) {
                        Ok(status) if status.success() => {
                            recipe_result(recipe, &log, listed, cx.platform.host)
                        }
                        Ok(status) => Err(format!("exited with {status}")),
                        Err(error) => {
                            errors
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .push(error);
                            continue;
                        }
                    };
                    let (skips, verdict) =
                        outcome.unwrap_or_else(|reason| (Vec::new(), Err(reason)));
                    observed
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend(skips);
                    if let Err(reason) = verdict {
                        failed
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(format!("{recipe}: {reason}"));
                    }
                }
            });
        }
    });
    if let Some(error) = errors
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
        .into_iter()
        .next()
    {
        return Err(error);
    }
    let mut observed = observed
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    prepare_skip_report(&mut observed, cx.platform, kind);
    let skips_file = cx.logs.join(format!("{name}-test-skips.json"));
    write_new(&skips_file, render(&observed)?.as_bytes())?;
    let mut failed = failed.into_inner().unwrap_or_else(PoisonError::into_inner);
    if !failed.is_empty() {
        failed.sort();
        return Err(Error::new(format!(
            "{name} test recipes failed; logs: {}\n{}",
            recipe_logs.display(),
            failed.join("\n")
        )));
    }
    Ok(TestReport {
        recipes: recipes.len(),
        skips: observed,
    })
}

fn prepare_skip_report(entries: &mut [Entry], platform: Platform, kind: Component) {
    for entry in entries.iter_mut() {
        entry.platforms = Some(vec![platform.host.name().to_owned()]);
        entry.target = Some(platform.target.to_owned());
        entry.builds = Some(vec![kind.name().to_owned()]);
    }
    entries.sort();
}

/// An unexpected skip can hide a missing prerequisite. Fail the recipe for any
/// skip outside the reviewed list.
///
/// The reviewed list accounts for skips caused by the following conditions.
///
/// - a feature this build turns off: `no-quic`, `no-shared` for libcrypto
///   and the dynamic engine that needs it, and `no-autoload-config`
/// - a feature that OpenSSL leaves off by default: TCP Fast Open,
///   `SSLKEYLOGFILE`, compression, the `RC5` cipher, SSLv3 and the external
///   test suites
/// - a check that depends on the FIPS provider version, or on which
///   algorithms are on
/// - a platform restriction such as Linux's `AF_ALG` interface or the
///   x86 instructions required by OpenSSL's `speed -mb` cipher
/// - a set of fuzz inputs that the release archive leaves out
/// - a test meant for continuous integration
/// - a test for another system
/// - a host setting: a Greek system locale, or the OpenSSL registry keys
///
/// Match the recipe, reason and exact skip count. Use `platforms`, `target`
/// and `builds` to restrict an exception to the builds that need it.
///
/// Use `within` to distinguish identical reasons in different subtests.
/// `expected_stderr` requires matching diagnostic lines.
const TEST_SKIPS: &str = include_str!("../../openssl-test-skips.json");

/// Record which recipes ran and which cases they skipped.
#[derive(Debug, serde::Serialize)]
pub(crate) struct TestReport {
    recipes: usize,
    skips: Vec<Entry>,
}

/// Writes `entries` one to a line, the layout of `openssl-test-skips.json`.
fn render(entries: &[Entry]) -> Result<String, Error> {
    let lines = entries
        .iter()
        .map(|entry| serde_json::to_string(entry).map(|line| format!("  {line}")))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| Error::new(error.to_string()))?;
    Ok(format!("[\n{}\n]\n", lines.join(",\n")))
}

fn applies(listed: Option<&[String]>, name: &str, known: &[&str]) -> Result<bool, String> {
    let Some(listed) = listed else {
        return Ok(true);
    };
    if listed.is_empty() || listed.iter().any(|item| !known.contains(&item.as_str())) {
        return Err(format!("expected some of {known:?}, found {listed:?}"));
    }
    Ok(listed.iter().any(|item| item == name))
}

fn expected_skips(
    platform: Platform,
    kind: Component,
) -> Result<BTreeMap<String, Vec<Entry>>, Error> {
    skips_for(TEST_SKIPS, platform, kind)
        .map_err(|error| Error::new(format!("Invalid openssl-test-skips.json: {error}")))
}

/// Group applicable entries by recipe. Require positive counts and known hosts
/// and builds. Duplicate entries for the same recipe, reason and location
/// would count a skip twice.
fn skips_for(
    text: &str,
    platform: Platform,
    kind: Component,
) -> Result<BTreeMap<String, Vec<Entry>>, String> {
    let entries: Vec<Entry> = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let hosts = [Host::Linux, Host::Windows, Host::Macos];
    let names = hosts.map(Host::name);
    let builds = [Component::Libcrypto, Component::Provider].map(Component::name);
    let mut recipes: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
    for entry in entries {
        let context = |error: String| format!("{} {:?}: {error}", entry.recipe, entry.reason);
        if entry.count == 0 {
            return Err(context("the count is 0".to_owned()));
        }
        let on_host =
            applies(entry.platforms.as_deref(), platform.host.name(), &names).map_err(context)?;
        let in_build = applies(entry.builds.as_deref(), kind.name(), &builds).map_err(context)?;
        if let Some(target) = &entry.target {
            if !hosts.iter().any(|&host| {
                [false, true]
                    .iter()
                    .any(|&arm| Platform::new(host, arm).target == target)
            }) {
                return Err(context(format!("unknown OpenSSL target {target}")));
            }
            if target != platform.target {
                continue;
            }
        }
        if !on_host || !in_build {
            continue;
        }
        let listed = recipes.entry(entry.recipe.clone()).or_default();
        if listed.iter().any(|other| other.key() == entry.key()) {
            return Err(context(format!(
                "listed twice for {} {}",
                platform.host.name(),
                kind.name()
            )));
        }
        listed.push(entry);
    }
    Ok(recipes)
}

/// A zero exit status can hide skipped tests. Compare the log and standard
/// error with the expected skips.
type RecipeOutcome = (Vec<Entry>, Result<(), String>);

fn recipe_result(
    recipe: &str,
    log: &Path,
    expected: &[Entry],
    host: Host,
) -> Result<RecipeOutcome, String> {
    let read = |path: &Path| {
        std::fs::read(path)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|error| format!("{}: {error}", path.display()))
    };
    let output = read(log)?;
    let errors = read(&log.with_extension("stderr.log"))?;
    Ok((
        observed(recipe, &output, expected),
        check_output(host, recipe, &output, &errors, expected),
    ))
}

fn check_output(
    host: Host,
    recipe: &str,
    output: &str,
    errors: &str,
    expected: &[Entry],
) -> Result<(), String> {
    check_recipe(output, errors, expected)?;
    if host != Host::Macos || recipe != "02-test_localetest.t" {
        return Ok(());
    }

    // OpenSSL reports a comparison only after `setlocale` succeeds. The test
    // checks OpenSSL's result regardless of how Darwin compares the strings.
    let mut comparisons = errors.lines().filter_map(|line| {
        line.trim_end()
            .split_once("# Case-insensitive comparison via strcasecmp in current locale ")
            .map(|(_, result)| result)
    });
    if comparisons.next() == Some("succeeded")
        && matches!(comparisons.next(), Some("succeeded" | "failed"))
        && comparisons.next().is_none()
    {
        Ok(())
    } else {
        Err("Expected localetest comparisons in C and tr_TR.UTF-8".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{Component, Entry, Host, Platform, TEST_SKIPS, check_recipe, render, skips_for};

    const LINUX: Platform = Platform::new(Host::Linux, false);
    const WINDOWS: Platform = Platform::new(Host::Windows, false);
    const APPLE_SILICON: Platform = Platform::new(Host::Macos, true);
    const INTEL_MAC: Platform = Platform::new(Host::Macos, false);

    #[test]
    fn macos_must_run_the_provider_path_test() {
        let tree = crate::test_utils::test_directory();
        let test = tree.path().join("test");
        std::fs::create_dir(&test).unwrap();
        assert!(super::name_test_provider(tree.path(), Host::Macos).is_err());
        std::fs::write(test.join("p_test.dylib"), b"provider").unwrap();
        super::name_test_provider(tree.path(), Host::Macos).unwrap();
        assert_eq!(std::fs::read(test.join("p_test.so")).unwrap(), b"provider");
        for component in [Component::Libcrypto, Component::Provider] {
            let expected = super::expected_skips(APPLE_SILICON, component).unwrap();
            assert!(!expected.contains_key("30-test_prov_config.t"));
        }
    }

    #[test]
    fn apple_silicon_requires_the_exact_multiblock_skips_in_each_context() {
        let cases = concat!(
            "    ok 66 - test_aes_cbc_hmac_sha_short_multiblock_aad # skipped\n",
            "    ok 67 - test_aes_cbc_hmac_sha_large_multiblock_aad # skipped\n",
        );
        for component in [Component::Libcrypto, Component::Provider] {
            let expected = super::expected_skips(APPLE_SILICON, component).unwrap();
            let evp = &expected["30-test_evp_extra.t"];
            let common = "    ok - shared case # skipped\n".repeat(103);
            let (last, config) = match component {
                Component::Libcrypto => (2, ""),
                Component::Provider => (
                    3,
                    "ok 2 - running evp_extra_test to test evp properties set in config\n",
                ),
            };
            let output = format!(
                "1..{last}\n{common}{cases}ok 1 - running evp_extra_test\n\
                 {config}{cases}ok {last} - running evp_extra_test with a non-default library context\n"
            );
            check_recipe(&output, "", evp).unwrap();
            let other = output.replacen("short_multiblock_aad", "other", 1);
            assert!(check_recipe(&other, "", evp).is_err());
            let intel = super::expected_skips(INTEL_MAC, component).unwrap();
            assert_eq!(intel["30-test_evp_extra.t"].len(), 1);
            assert_eq!(intel["30-test_evp_extra.t"][0].count, 103);
        }
    }

    #[test]
    fn macos_accepts_only_the_upstream_reasons_for_skipping_entire_recipes() {
        for component in [Component::Libcrypto, Component::Provider] {
            let expected = super::expected_skips(APPLE_SILICON, component).unwrap();
            for (recipe, reason) in [
                ("01-test_symbol_presence.t", "Test is disabled on MacOS"),
                ("30-test_afalg.t", "test_afalg not supported for this build"),
                (
                    "90-test_memleak.t",
                    "MacOS currently doesn't support leak sanitizer",
                ),
            ] {
                let listed = &expected[recipe];
                check_recipe(&format!("1..0 # skip {reason}\n"), "", listed).unwrap();
                assert!(check_recipe("1..0 # skip missing tool\n", "", listed).is_err());
                assert!(check_recipe("1..1\nnot ok 1\n", "", listed).is_err());
            }
        }
    }

    #[test]
    fn standalone_skip_reports_keep_the_observed_target_and_component() {
        let recipe = "20-test_speed.t";
        let expected = super::expected_skips(APPLE_SILICON, Component::Provider).unwrap();
        let output = "1..4\nok 1 # skip unexpected\nok 2\nok 3\n\
                      ok 4 # skip Multiblock is not supported by this OpenSSL build\n";
        let mut skips = super::observed(recipe, output, &expected[recipe]);
        super::prepare_skip_report(&mut skips, APPLE_SILICON, Component::Provider);
        let report = render(&skips).unwrap();
        let matching = skips_for(&report, APPLE_SILICON, Component::Provider).unwrap();
        assert_eq!(matching[recipe].len(), 2);
        check_recipe(output, "", &matching[recipe]).unwrap();
        assert!(
            skips_for(&report, INTEL_MAC, Component::Provider)
                .unwrap()
                .is_empty()
        );
        assert!(
            skips_for(&report, APPLE_SILICON, Component::Libcrypto)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_macos_speed_test_only_skips_multiblock_on_apple_silicon() {
        let mut results = ["ok"; 15];
        results[3] = "ok 4 # skip Multiblock is not supported by this OpenSSL build";
        results[14] = "ok 15 # skip Mlock option is not supported by this OpenSSL build";
        let speed = format!("1..15\n{}", results.join("\n"));
        for component in [Component::Libcrypto, Component::Provider] {
            let expected = super::expected_skips(APPLE_SILICON, component).unwrap();
            let intel = super::expected_skips(INTEL_MAC, component).unwrap();
            check_recipe(&speed, "", &expected["20-test_speed.t"]).unwrap();
            assert!(check_recipe(&speed, "", &intel["20-test_speed.t"]).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn macos_locale_flags_apply_only_to_the_test_source() {
        let tree = crate::test_utils::test_directory();
        let test = tree.path().join("test");
        std::fs::create_dir(&test).unwrap();
        std::fs::write(test.join("localetest.c"), b"").unwrap();
        std::fs::write(test.join("localetest.o"), b"").unwrap();
        let makefile = concat!(
            "BIN_CPPFLAGS = $(CPPFLAGS)\n",
            "test/localetest: test/localetest.o libcrypto.a\n",
            "\t@echo link $(BIN_CPPFLAGS)\n",
            "test/localetest.o: test/localetest.c\n",
            "\t@echo test $(BIN_CPPFLAGS)\n",
            "libcrypto.a: crypto/o_str.c\n",
            "\t@echo library $(CPPFLAGS)\n",
            "crypto/o_str.c:\n",
        );
        std::fs::write(tree.path().join("Makefile"), makefile).unwrap();
        let env = crate::command::Environment::allowlisted().unwrap();
        let mut command = super::macos_locale_command(&env.find_tool("make").unwrap());
        env.apply(&mut command);
        let output = command.current_dir(tree.path()).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "test -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE\nlibrary\nlink\n"
        );
    }

    #[test]
    fn both_locales_must_load_even_when_the_comparisons_agree_on_macos() {
        let output = "1..3\nok 1\n    1..0 # Skipped: ../../test/localetest\n\
                      ok 2 - running localetest\n    1..0 # Skipped: ../../test/localetest\n\
                      ok 3 - running localetest with Turkish locale\n";
        let note = "# Case-insensitive comparison via strcasecmp in current locale";
        let proof = format!("{note} succeeded\n{note} failed\n");
        let same = format!("{note} succeeded\n{note} succeeded\n");
        let missing = format!("{note} succeeded\n# Cannot set the locale necessary for test\n");
        let disabled =
            "    # SKIP:  @ test/localetest.c:131\n    # Locale support not available\n".repeat(2);
        let moved = output.replace("with Turkish locale", "again");
        let recipe = "02-test_localetest.t";
        for component in [Component::Libcrypto, Component::Provider] {
            for platform in [LINUX, APPLE_SILICON, INTEL_MAC] {
                let expected = super::expected_skips(platform, component).unwrap();
                let check = |output: &str, errors: &str| {
                    super::check_output(platform.host, recipe, output, errors, &expected[recipe])
                };
                check(output, &proof).unwrap();
                assert_eq!(check(output, &same).is_ok(), platform.host == Host::Macos);
                assert!(check(output, &missing).is_err());
                assert!(check(output, &disabled).is_err());
                assert!(check(output, &format!("{note} failed\n")).is_err());
                assert!(check(&moved, &proof).is_err());
            }
        }
    }

    #[test]
    fn the_reviewed_list_reads_in_the_layout_the_logs_use() {
        let entries: Vec<Entry> = serde_json::from_str(TEST_SKIPS).unwrap();
        assert_eq!(render(&entries).unwrap(), TEST_SKIPS);
        for kind in [Component::Libcrypto, Component::Provider] {
            for platform in [LINUX, WINDOWS, APPLE_SILICON, INTEL_MAC] {
                assert!(!skips_for(TEST_SKIPS, platform, kind).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn entries_apply_to_their_platforms_and_builds() {
        let text = r#"[{"recipe": "a", "reason": "all", "count": 1},
            {"recipe": "a", "reason": "windows", "count": 2, "platforms": ["windows"]},
            {"recipe": "b", "reason": "provider", "count": 3, "builds": ["provider"]},
            {"recipe": "b", "reason": "mac", "count": 4, "platforms": ["macos"]}]"#;
        let reasons = |host, kind| -> Vec<String> {
            skips_for(text, host, kind)
                .unwrap()
                .into_values()
                .flatten()
                .map(|entry| entry.reason)
                .collect()
        };
        assert_eq!(reasons(LINUX, Component::Libcrypto), ["all"]);
        assert_eq!(
            reasons(WINDOWS, Component::Provider),
            ["all", "windows", "provider"]
        );
        assert_eq!(
            reasons(APPLE_SILICON, Component::Provider),
            ["all", "provider", "mac"]
        );
        let windows = skips_for(text, WINDOWS, Component::Libcrypto).unwrap();
        let only_all = "ok 1 # skip all\n1..1\n";
        assert!(check_recipe(only_all, "", &windows["a"]).is_err());
        let linux = skips_for(text, LINUX, Component::Libcrypto).unwrap();
        check_recipe(only_all, "", &linux["a"]).unwrap();
    }

    #[test]
    fn a_malformed_list_is_rejected() {
        for text in [
            r#"[{"recipe": "a", "reason": "r", "count": 0}]"#,
            r#"[{"recipe": "a", "reason": "r", "count": 1, "platforms": ["linux", "bsd"]}]"#,
            r#"[{"recipe": "a", "reason": "r", "count": 1, "builds": []}]"#,
            r#"[{"recipe": "a", "reason": "r", "count": 1, "target": "unknown"}]"#,
            r#"[{"recipe": "a", "reason": "r", "count": 1, "tests": ["1"]}]"#,
            r#"[{"recipe": "a", "reason": "r", "count": 1},
                {"recipe": "a", "reason": "r", "count": 2, "platforms": ["linux"]}]"#,
        ] {
            assert!(
                skips_for(text, LINUX, Component::Libcrypto).is_err(),
                "{text}"
            );
        }
        let distinct = r#"[{"recipe": "a", "reason": "r", "count": 1},
            {"recipe": "a", "reason": "r", "count": 1, "within": ["1 - x"]},
            {"recipe": "a", "reason": "r", "count": 2, "platforms": ["windows"]}]"#;
        assert_eq!(
            skips_for(distinct, LINUX, Component::Libcrypto).unwrap()["a"].len(),
            2
        );
    }
}
