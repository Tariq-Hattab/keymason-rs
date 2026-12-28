// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};

use super::component::{self, Component};
use super::install;
use super::toolchain::{PERL_MODULES, build_environment, complete_perl, find_tools};
use crate::command::Environment;
use crate::jitter::build_jitterentropy;
use crate::platform::{self, Platform};
use crate::protection::{check_folder_chain, create_private_directory, protect};
use crate::softhsm2::build_softhsm2;
use crate::sources::{self, apply_declared_patches, extract_tree};
use crate::tools::{Tools, VersionOutput};
use crate::wycheproof::install_wycheproof;
use crate::{Error, Install};

pub(crate) struct Options<'a> {
    pub(crate) out_dir: &'a Path,
    pub(crate) jobs: usize,
    pub(crate) perl: Option<&'a Path>,
    pub(crate) source_dir: Option<&'a Path>,
}

pub(crate) struct Context {
    pub(crate) platform: Platform,
    pub(crate) perl: PathBuf,
    pub(crate) make: PathBuf,
    /// Every program the build runs by path, checked and recorded.
    pub(crate) tools: Tools,
    pub(crate) env: Environment,
    pub(crate) jobs: usize,
    pub(crate) build: PathBuf,
    pub(crate) install: PathBuf,
    pub(crate) logs: PathBuf,
}

pub(crate) fn build(options: &Options<'_>) -> Result<Install, Error> {
    let platform = platform::detect()?;
    let manifest = sources::Manifest::load()?;
    // Checked before anything is read or run from it: another account that
    // could rename a folder above it could swap the build mid-run.
    let out_dir = check_folder_chain(options.out_dir, true)?;
    let build = out_dir.join("build");
    let install = out_dir.join("install");
    let mut tools = Tools::default();
    let mut env = build_environment(platform, &mut tools)?;
    let perl = complete_perl(options.perl, &env, &PERL_MODULES)?;
    let perl = tools.add("perl", &perl, &["-v"], VersionOutput::Stdout, &env)?;
    let make = find_tools(platform.host, &env, &mut tools)?;
    if install.exists() {
        install::reuse(&install, platform, &tools)?;
        return Ok(Install::new(&install, platform, env.left_out()));
    }
    if build.exists() {
        return Err(Error::new(format!(
            "The build folder {} exists without a completed install; move it before building",
            build.display()
        )));
    }
    let inputs = sources::verify_inputs(&manifest, options.source_dir, &out_dir.join("download"))?;
    // Both stay private until `protect`, so no other account can change a
    // file between its check and its use, `fipsinstall` included.
    create_private_directory(&install)?;
    create_private_directory(&build)?;
    let logs = build.join("logs");
    create_private_directory(&logs)?;
    let temporary = build.join("tmp");
    create_private_directory(&temporary)?;
    env.set_temporary_folder(&temporary)?;
    super::toolchain::check_cmake(&tools, &build, &env)?;
    let cx = Context {
        platform,
        perl,
        make,
        tools,
        env,
        jobs: options.jobs,
        build,
        install,
        logs,
    };
    let jitter = &manifest.jitterentropy;
    let jitter_folder = cx.build.join("jitterentropy");
    create_private_directory(&jitter_folder)?;
    let jitter_tree = extract_tree(
        &inputs.jitterentropy,
        &jitter_folder,
        &jitter.root,
        "Jitterentropy",
    )?;
    apply_declared_patches(&jitter_tree, &jitter.patches, &inputs, platform.host)?;
    let jitter_lib = build_jitterentropy(&cx, &jitter_tree, &jitter.version)?;
    let jitter_dirs = (jitter_tree.as_path(), jitter_lib.as_path());
    // The two trees share nothing until they install into one folder.
    let (libcrypto, provider) = std::thread::scope(|scope| {
        let libcrypto = scope.spawn(|| {
            component::build_component(
                &cx,
                Component::Libcrypto,
                &inputs.libcrypto,
                &manifest.libcrypto,
                &inputs,
                &manifest.fuzz_corpora,
                jitter_dirs,
            )
        });
        let provider = scope.spawn(|| {
            component::build_component(
                &cx,
                Component::Provider,
                &inputs.provider,
                &manifest.provider,
                &inputs,
                &manifest.fuzz_corpora,
                jitter_dirs,
            )
        });
        let join = |handle: std::thread::ScopedJoinHandle<'_, Result<_, Error>>| {
            handle
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        };
        (join(libcrypto), join(provider))
    });
    let ((libcrypto, libcrypto_tests), (provider, provider_tests)) = match (libcrypto, provider) {
        (Err(left), Err(right)) => return Err(Error::new(format!("{left}\n{right}"))),
        (left, right) => (left?, right?),
    };
    install::install_component(
        &cx,
        Component::Libcrypto,
        &libcrypto,
        &manifest.libcrypto.version,
    )?;
    install::install_component(
        &cx,
        Component::Provider,
        &provider,
        &manifest.provider.version,
    )?;
    let softhsm2 = &manifest.softhsm2;
    let softhsm2_folder = cx.build.join("softhsm2");
    create_private_directory(&softhsm2_folder)?;
    let softhsm2_tree = extract_tree(
        &inputs.softhsm2,
        &softhsm2_folder,
        &softhsm2.root,
        "SoftHSM2",
    )?;
    apply_declared_patches(&softhsm2_tree, &softhsm2.patches, &inputs, platform.host)?;
    build_softhsm2(&cx, &softhsm2_tree, &softhsm2.version)?;
    install_wycheproof(&cx, &manifest.wycheproof, &inputs)?;
    install::finalize(&cx, &provider)?;
    // The record marks a finished install, so it comes only after the lock.
    protect(&cx.install, &cx.env)?;
    install::write_record(&cx, &manifest, [&libcrypto_tests, &provider_tests])?;
    Ok(Install::new(&cx.install, platform, cx.env.left_out()))
}
