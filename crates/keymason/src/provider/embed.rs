// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Check cached provider files against the sizes and SHA-256 hashes in
//! the executable before loading them. This assumes the executable itself
//! is intact. Each version has its own private cache directory.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::storage::location::{StorageKind, classify};
use fs2::FileExt;
use sha2::{Digest, Sha256};

use crate::storage::file_permissions as fileperm;
use crate::util::limits::ResourceLimits;

static CACHE_DIR_OVERRIDE: OnceLock<Option<PathBuf>> = OnceLock::new();

const EMBEDDED_FIPS_MODULE: &[u8] = include_bytes!(env!("EMBED_FIPS_MODULE_PATH"));
/// The `fipsinstall` output of the build machine. Each machine runs
/// `fipsinstall` itself, as the Security Policy requires, and its output must
/// match these bytes.
pub(crate) const EMBEDDED_FIPS_CNF: &[u8] = include_bytes!(env!("EMBED_FIPS_CNF_PATH"));
/// The `openssl` program that runs `fipsinstall` on this machine.
const EMBEDDED_OPENSSL_APP: &[u8] = include_bytes!(env!("EMBED_OPENSSL_APP_PATH"));
const EMBEDDED_OPENSSL_CNF: &[u8] = include_bytes!(env!("EMBED_OPENSSL_CNF_PATH"));
const CACHE_VERSION_HASH: &str = env!("EMBED_CACHE_VERSION_HASH");

#[cfg(target_os = "windows")]
const FIPS_MODULE_NAME: &str = "fips.dll";
#[cfg(target_os = "linux")]
const FIPS_MODULE_NAME: &str = "fips.so";
#[cfg(target_os = "macos")]
const FIPS_MODULE_NAME: &str = "fips.dylib";
#[cfg(target_os = "windows")]
const OPENSSL_APP_NAME: &str = "openssl.exe";
#[cfg(not(target_os = "windows"))]
const OPENSSL_APP_NAME: &str = "openssl";
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
compile_error!("Embedded provider artifacts are supported on Windows, Linux, and macOS.");

/// Selects the private local directory that holds the extracted FIPS provider.
///
/// Call before creating the first approved-only context. Passing `None`
/// selects the default per-user cache.
///
/// # Errors
///
/// Returns an error when the process already chose its cache directory.
pub fn set_provider_cache_directory(directory: Option<PathBuf>) -> Result<(), crate::Error> {
    if *CACHE_DIR_OVERRIDE.get_or_init(|| directory.clone()) == directory {
        Ok(())
    } else {
        Err("The provider cache directory cannot change after it is chosen.".into())
    }
}

/// Keep the checked provider open through loading. On Unix, directory
/// permissions also matter because an open file can still be renamed.
pub(crate) struct ProviderCache {
    pub(crate) version: PathBuf,
    pub(crate) module: fs::File,
}

pub(crate) fn ensure_cache_populated() -> Result<ProviderCache, crate::Error> {
    if cfg!(keymason_docs) {
        return Err("Documentation builds omit the OpenSSL installation.".into());
    }
    let root = match cache_root_selection()? {
        CacheRootSelection::Explicit(root) => {
            require_local_storage(&root, classify)?;
            accept_root(&root)?
        }
        CacheRootSelection::Automatic(roots) => {
            select_automatic_root(&roots, &local_temp_root()?, classify)?
        }
    };
    fileperm::set_private_boundary(&root)?;
    let version = root.join(CACHE_VERSION_HASH);
    let module = populate_version(&version)?;
    Ok(ProviderCache { version, module })
}

/// A private directory for file-only inputs to companion tools.
///
/// This follows the process's provider cache selection, including an
/// explicit override. Use [`crate::ScratchFile`] to hold each input
/// across a call. The cache is separate from the verified OpenSSL installation.
///
/// # Errors
/// Returns an error if the cache or the scratch directory cannot be
/// prepared or its permissions cannot be verified.
pub fn provider_scratch_directory() -> Result<PathBuf, crate::Error> {
    static DIRECTORY: OnceLock<PathBuf> = OnceLock::new();
    let directory = match DIRECTORY.get() {
        Some(path) => path,
        None => {
            let path = ensure_cache_populated()?.version.join(".scratch");
            DIRECTORY.get_or_init(|| path)
        }
    };
    fileperm::ensure_private_directory(directory)?;
    Ok(directory.clone())
}

/// Later permission checks stop at the cache root. Check its parents before
/// creating a private directory for this account.
fn accept_root(root: &Path) -> Result<PathBuf, crate::Error> {
    fileperm::ensure_own_private_directory(root)?;
    fileperm::check_folders_above(root)
}

/// The provider is loaded from the cache, which must be on local storage.
fn require_local_storage(
    root: &Path,
    kind: impl Fn(&Path) -> StorageKind,
) -> Result<(), crate::Error> {
    if kind(root) != StorageKind::Local {
        return Err(format!(
            "The provider cache must be on local storage, but {} is not a verified local folder. Choose a local folder with set_provider_cache_directory, or pass None.",
            root.display()
        ).into());
    }
    Ok(())
}

/// Skip network storage. If a standard location is remote, try a private
/// directory in local temporary storage as a last resort.
fn select_automatic_root(
    roots: &[PathBuf],
    temp: &Path,
    kind: impl Fn(&Path) -> StorageKind,
) -> Result<PathBuf, crate::Error> {
    let mut rejected = Vec::new();
    let mut skipped_network = false;
    for root in roots {
        if kind(root) == StorageKind::Network {
            skipped_network = true;
            rejected.push(format!("{}: on a network file system", root.display()));
            continue;
        }
        match require_local_storage(root, &kind).and_then(|()| accept_root(root)) {
            Ok(accepted) => return Ok(accepted),
            Err(error) => rejected.push(format!("{}: {error}", root.display())),
        }
    }
    if skipped_network {
        match require_local_storage(temp, &kind).and_then(|()| accept_root(temp)) {
            Ok(accepted) => return Ok(accepted),
            Err(error) => rejected.push(format!("{}: {error}", temp.display())),
        }
    }
    Err(format!(
        "Provider cache locations failed permission or storage checks: {}. Pass a private local directory to set_provider_cache_directory.",
        rejected.join("; ")
    ).into())
}

/// A folder for each account in the system temporary folder. Its name is the
/// user ID on Unix, and the account's security identifier (SID) on Windows.
fn local_temp_root() -> Result<PathBuf, crate::Error> {
    #[cfg(unix)]
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let account = unsafe { libc::geteuid() };
    #[cfg(windows)]
    let account = fileperm::current_user_sid()
        .map_err(|error| format!("Cannot read the SID of this account: {error}"))?;
    Ok(std::env::temp_dir().join(format!("keymason-{account}")))
}

/// Locks the cache folder `version` until the returned file closes.
fn lock_version(version: &Path, timeout: u64) -> Result<fs::File, crate::Error> {
    let lock_path = version.join(".cache.lock");
    let lock = fileperm::open_restricted_append(&lock_path)?;
    let started = Instant::now();
    loop {
        match lock.try_lock_exclusive() {
            Ok(()) => return Ok(lock),
            Err(error) if error.kind() == fs2::lock_contended_error().kind() => {
                if started.elapsed() >= Duration::from_secs(timeout) {
                    return Err(format!(
                        "Timed out waiting for the provider cache lock after {timeout} seconds."
                    )
                    .into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(format!("Cannot lock the provider cache: {error}").into()),
        }
    }
}

/// Install missing files only. Verify the size and hash even for existing
/// files and keep the verified handle open.
fn install_artifact(path: &Path, bytes: &[u8], hash: &str) -> Result<fs::File, crate::Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fileperm::install_new_file(path, bytes)?;
        }
        Err(error) => {
            return Err(format!(
                "Cannot inspect provider artifact {}: {error}",
                path.display()
            )
            .into());
        }
    }
    verify_artifact(path, bytes.len(), hash)
}

/// Keep the verified FIPS provider open after installing the cache for
/// `version`.
fn populate_version(version: &Path) -> Result<fs::File, crate::Error> {
    fileperm::ensure_private_directory(version)?;
    let timeout = ResourceLimits::active().helper_timeout_secs;
    let _lock = lock_version(version, timeout)?;
    for directory in [
        version.join("bin"),
        version.join("ssl"),
        version.join("lib"),
        version.join("lib/ossl-modules"),
    ] {
        fileperm::ensure_private_directory(&directory)?;
    }
    let [module, program, config] = artifacts(version);
    let module = install_artifact(&module.0, module.1, module.2)?;
    let program = install_artifact(&program.0, program.1, program.2)?;
    install_artifact(&config.0, config.1, config.2)?;
    // An interrupted installation can leave `openssl` without execute
    // permission. Restore it on the verified handle at every startup. The
    // other files only need read access.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        program
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Cannot mark the cached openssl program runnable: {e}"))?;
    }
    // `fipsinstall` runs the program and the provider while both are held.
    install_fips_config(version, timeout)?;
    drop(program);
    Ok(module)
}

/// Runs `fipsinstall` on this machine when the cache lacks `fipsmodule.cnf`,
/// as section 11.1 of the Security Policy requires. It checks that the output
/// matches the build machine's. Later starts check the file.
fn install_fips_config(version: &Path, timeout: u64) -> Result<(), crate::Error> {
    let path = version.join("ssl/fipsmodule.cnf");
    let hash = env!("EMBED_FIPS_CNF_SHA256");
    match fs::symlink_metadata(&path) {
        Ok(_) => return verify_artifact(&path, EMBEDDED_FIPS_CNF.len(), hash).map(drop),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("Cannot inspect {}: {error}", path.display()).into()),
    }
    let output = run_fipsinstall(version, timeout)?;
    if output != EMBEDDED_FIPS_CNF {
        return Err(format!(
            "fipsinstall on this machine wrote a configuration that differs from the build \
             machine's. Check the provider files in {}.",
            version.display()
        )
        .into());
    }
    fileperm::install_new_file(&path, &output)?;
    verify_artifact(&path, EMBEDDED_FIPS_CNF.len(), hash).map(drop)
}

/// Keeps the checked library, provider and configuration open.
///
/// Keep the guard while the library is loaded. On Windows its handles
/// prevent other processes from modifying or replacing the files.
#[must_use = "keep the guard alive while using the installed library"]
pub struct ProviderCompanion {
    path: PathBuf,
    _held: [fs::File; 3],
}

impl ProviderCompanion {
    /// The verified library path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Install a separate FIPS provider for a library that links its own copy
/// of OpenSSL.
///
/// One provider file can't serve two copies of OpenSSL in one process. The
/// files go in `<cache>/<name>/`: `lib/<file_name>`, `lib/ossl-modules/`
/// with the provider, and `ssl/fipsmodule.cnf`. The configuration is the one
/// `fipsinstall` wrote for the same provider bytes on this machine. Every
/// call checks each file against its embedded size and SHA-256.
///
/// Returns a [`ProviderCompanion`] guard. Dropping it releases the handles
/// without removing the cached files.
///
/// # Errors
///
/// - for a `name` or `file_name` that is not one plain file name, or that is
///   the name of a cache file
/// - when the cache can't be set up
/// - when a file can't be written
/// - when a file differs from its embedded bytes
pub fn install_provider_companion(
    name: &str,
    file_name: &str,
    library: &'static [u8],
    library_sha256: &str,
) -> Result<ProviderCompanion, crate::Error> {
    let cache = ensure_cache_populated()?;
    let (path, held) = install_companion(&cache.version, name, file_name, library, library_sha256)?;
    Ok(ProviderCompanion { path, _held: held })
}

fn check_companion_names(name: &str, file_name: &str) -> Result<(), crate::Error> {
    let plain = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && !part.ends_with('.')
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    if !plain(name)
        || !plain(file_name)
        || ["bin", "lib", "ssl"]
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
        || file_name.eq_ignore_ascii_case(FIPS_MODULE_NAME)
        || file_name.eq_ignore_ascii_case("ossl-modules")
    {
        return Err(format!(
            "The provider companion {name}/{file_name} must be two plain file names that name no cache file. Choose other names."
        )
        .into());
    }
    Ok(())
}

/// Keep all three verified files open for the lifetime of the installed
/// library.
fn install_companion(
    version: &Path,
    name: &str,
    file_name: &str,
    library: &[u8],
    library_sha256: &str,
) -> Result<(PathBuf, [fs::File; 3]), crate::Error> {
    check_companion_names(name, file_name)?;
    let _lock = lock_version(version, ResourceLimits::active().helper_timeout_secs)?;
    let folder = version.join(name);
    for directory in [
        folder.clone(),
        folder.join("lib"),
        folder.join("lib/ossl-modules"),
        folder.join("ssl"),
    ] {
        fileperm::ensure_private_directory(&directory)?;
    }
    let installed = folder.join("lib").join(file_name);
    let held = [
        install_artifact(&installed, library, library_sha256)?,
        install_artifact(
            &folder.join("lib/ossl-modules").join(FIPS_MODULE_NAME),
            EMBEDDED_FIPS_MODULE,
            env!("EMBED_FIPS_MODULE_SHA256"),
        )?,
        install_artifact(
            &folder.join("ssl/fipsmodule.cnf"),
            EMBEDDED_FIPS_CNF,
            env!("EMBED_FIPS_CNF_SHA256"),
        )?,
    ];
    Ok((installed, held))
}

/// Isolate `fipsinstall` from the machine's OpenSSL configuration.
const FIPSINSTALL_STARTUP_CONFIG: &str = "config_diagnostics = 1\nopenssl_conf = init\n\
    [init]\nproviders = providers\n[providers]\ndefault = default_sect\n\
    [default_sect]\nactivate = 1\n";

/// Use a checked, reusable startup configuration and pipes. No disposable
/// directory, log, or writable output pathname is handed to the child.
fn run_fipsinstall(version: &Path, timeout: u64) -> Result<Vec<u8>, crate::Error> {
    let startup = version.join("ssl/fipsinstall-startup.cnf");
    let bytes = FIPSINSTALL_STARTUP_CONFIG.as_bytes();
    let _startup = install_artifact(&startup, bytes, &hex::encode(Sha256::digest(bytes)))?;
    let mut command = std::process::Command::new(version.join("bin").join(OPENSSL_APP_NAME));
    clear_environment(&mut command);
    command
        .args(["fipsinstall", "-pedantic", "-self_test_onload", "-module"])
        .arg(version.join("lib/ossl-modules").join(FIPS_MODULE_NAME))
        .current_dir(version)
        .env("OPENSSL_CONF", &startup)
        .env("OPENSSL_MODULES", version.join("lib/ossl-modules"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("Cannot start fipsinstall: {e}"))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    // Drain both pipes while polling. Waiting for exit before reading can
    // deadlock when diagnostic output fills a pipe.
    std::thread::scope(|scope| {
        let output = scope.spawn(|| read_helper_output(stdout, EMBEDDED_FIPS_CNF.len() as u64));
        let diagnostic_limit = ResourceLimits::active().max_input_bytes;
        let diagnostics = scope.spawn(move || read_helper_output(stderr, diagnostic_limit));
        let status = wait_for_helper(&mut child, timeout)?;
        let collect = |result: std::thread::Result<std::io::Result<Vec<u8>>>| {
            result
                .map_err(|_| "fipsinstall reader panicked".to_owned())?
                .map_err(|e| format!("Cannot read fipsinstall output: {e}"))
        };
        let diagnostics = collect(diagnostics.join())?;
        if !status.success() {
            return Err(format!(
                "fipsinstall failed with {status}: {}",
                String::from_utf8_lossy(&diagnostics).trim()
            )
            .into());
        }
        Ok(collect(output.join())?)
    })
}

fn read_helper_output(reader: impl Read, limit: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "fipsinstall output exceeds its limit",
        ));
    }
    Ok(bytes)
}

fn wait_for_helper(
    child: &mut std::process::Child,
    timeout: u64,
) -> Result<std::process::ExitStatus, crate::Error> {
    let started = Instant::now();
    let failure = loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if started.elapsed() >= Duration::from_secs(timeout) => {
                break format!("fipsinstall did not finish within {timeout} seconds");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => break format!("Cannot wait for fipsinstall: {e}"),
        }
    };
    if let Err(error) = child.kill().and_then(|()| child.wait()) {
        return Err(format!("{failure} and could not be stopped: {error}").into());
    }
    Err(failure.into())
}

/// Clear inherited settings so the caller cannot redirect the loader or
/// OpenSSL. On Windows, retain the system variables that libraries need,
/// including `SystemRoot` for Winsock.
fn clear_environment(command: &mut std::process::Command) {
    command.env_clear();
    #[cfg(windows)]
    for name in ["SystemRoot", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

fn artifacts(version: &Path) -> [(PathBuf, &'static [u8], &'static str); 3] {
    [
        (
            version.join("lib/ossl-modules").join(FIPS_MODULE_NAME),
            EMBEDDED_FIPS_MODULE,
            env!("EMBED_FIPS_MODULE_SHA256"),
        ),
        (
            version.join("bin").join(OPENSSL_APP_NAME),
            EMBEDDED_OPENSSL_APP,
            env!("EMBED_OPENSSL_APP_SHA256"),
        ),
        (
            version.join("ssl/openssl.cnf"),
            EMBEDDED_OPENSSL_CNF,
            env!("EMBED_OPENSSL_CNF_SHA256"),
        ),
    ]
}

/// Checks size and SHA-256 against the embedded copy. Keep the returned
/// handle open until the loader has opened the verified file.
fn verify_artifact(
    path: &Path,
    expected_len: usize,
    expected_hash: &str,
) -> Result<fs::File, crate::Error> {
    let mut file = fileperm::open_immutable_file(path)?;
    if file
        .metadata()
        .map_err(|e| format!("Cannot inspect {}: {e}", path.display()))?
        .len()
        != expected_len as u64
    {
        return Err(format!(
            "Provider cache integrity failure at {}. Select a new private cache directory.",
            path.display()
        )
        .into());
    }
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut remaining = expected_len;
    while remaining > 0 {
        let count = file
            .read(&mut buffer[..remaining.min(64 * 1024)])
            .map_err(|e| format!("Cannot verify {}: {e}", path.display()))?;
        if count == 0 {
            return Err(format!("Provider artifact was truncated: {}", path.display()).into());
        }
        digest.update(&buffer[..count]);
        remaining -= count;
    }
    let mut extra = [0u8; 1];
    if file
        .read(&mut extra)
        .map_err(|e| format!("Cannot finish artifact verification: {e}"))?
        != 0
        || format!("{:x}", digest.finalize()) != expected_hash
    {
        return Err(format!(
            "Provider cache integrity failure at {}. Select a new private cache directory.",
            path.display()
        )
        .into());
    }
    Ok(file)
}

enum CacheRootSelection {
    Explicit(PathBuf),
    Automatic(Vec<PathBuf>),
}

fn cache_root_selection() -> Result<CacheRootSelection, crate::Error> {
    // The first initialization fixes the choice for the process.
    match CACHE_DIR_OVERRIDE.get_or_init(|| None).as_deref() {
        None => {
            let mut roots = Vec::new();
            if let Some(dirs) = directories::ProjectDirs::from("", "", "keymason") {
                roots.push(dirs.cache_dir().to_path_buf());
            }
            #[cfg(windows)]
            if let Some(dirs) = directories::BaseDirs::new() {
                let fallback = dirs.home_dir().join(".keymason").join("cache");
                if !roots.contains(&fallback) {
                    roots.push(fallback);
                }
            }
            if roots.is_empty() {
                Err("No per-user cache directory is available. Pass one to set_provider_cache_directory.".into())
            } else {
                Ok(CacheRootSelection::Automatic(roots))
            }
        }
        Some(value) if value.as_os_str().is_empty() => {
            Err("The provider cache path must not be empty.".into())
        }
        Some(value) => std::path::absolute(value)
            .map(CacheRootSelection::Explicit)
            .map_err(|e| format!("Invalid provider cache path: {e}").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_artifacts_are_verified_on_every_open() {
        let temp = fileperm::test_directory().expect("create test directory");
        let version = temp.path().join("cache");
        populate_version(&version).expect("extract embedded provider artifacts");
        populate_version(&version).expect("verify existing artifacts");
        assert!(
            !version.join("openssl").exists(),
            "no executable is extracted"
        );
        assert!(
            !version.join(".cache-ready").exists(),
            "no marker is trusted"
        );
        let provider = artifacts(&version)[0].0.clone();
        let mut bytes = fs::read(&provider).expect("read extracted provider");
        let index = bytes.len() - 1;
        bytes[index] ^= 1;
        fs::write(&provider, &bytes).expect("write tampered provider");
        fs::write(version.join(".cache-ready"), CACHE_VERSION_HASH).expect("forge old marker");
        assert!(
            populate_version(&version).is_err(),
            "tampering must fail despite the marker"
        );
        assert_eq!(
            fs::read(provider).expect("read rejected file"),
            bytes,
            "no silent replacement"
        );
    }

    #[test]
    fn a_companion_gets_its_own_checked_provider_copy() {
        let temp = fileperm::test_directory().expect("create test directory");
        let version = temp.path().join("cache");
        populate_version(&version).expect("extract embedded provider artifacts");
        let library: &[u8] = b"companion library";
        let hash = format!("{:x}", Sha256::digest(library));
        for (name, file_name) in [
            ("lib", "x.dll"),
            ("LiB", "x.dll"),
            ("SSL", "x.dll"),
            ("token.", "x.dll"),
            ("token", "OSSL-MODULES"),
            ("..", "x.dll"),
            ("a/b", "x.dll"),
            ("token", ""),
            ("token", FIPS_MODULE_NAME),
        ] {
            assert!(
                install_companion(&version, name, file_name, library, &hash).is_err(),
                "{name}/{file_name}"
            );
        }
        let (installed, held) = install_companion(&version, "token", "token.dll", library, &hash)
            .expect("install the companion");
        assert_eq!(installed, version.join("token/lib/token.dll"));
        let folder = version.join("token");
        assert_eq!(
            fs::read(folder.join("lib/ossl-modules").join(FIPS_MODULE_NAME)).expect("provider"),
            EMBEDDED_FIPS_MODULE
        );
        assert_eq!(
            fs::read(folder.join("ssl/fipsmodule.cnf")).expect("configuration"),
            EMBEDDED_FIPS_CNF
        );
        install_companion(&version, "token", "token.dll", library, &hash)
            .expect("verify the existing companion while it is held");
        #[cfg(windows)]
        assert!(
            fs::write(&installed, b"companion librarz").is_err(),
            "a held library can't change"
        );
        drop(held);
        fs::write(&installed, b"companion librarz").expect("tamper");
        assert!(
            install_companion(&version, "token", "token.dll", library, &hash).is_err(),
            "a changed library is rejected"
        );
    }

    /// The provider stays unchangeable from its hash check until the caller
    /// drops the handle.
    #[cfg(windows)]
    #[test]
    fn the_checked_provider_cannot_change_until_it_is_released() {
        let temp = fileperm::test_directory().expect("create test directory");
        let version = temp.path().join("cache");
        let held = populate_version(&version).expect("extract embedded provider artifacts");
        let provider = artifacts(&version)[0].0.clone();
        let writer = fs::OpenOptions::new().write(true).open(&provider);
        assert!(writer.is_err(), "a writer while held");
        let modules = version.join("lib/ossl-modules");
        assert!(fs::rename(&modules, version.join("lib/moved")).is_err());
        drop(held);
        drop(
            fs::OpenOptions::new()
                .write(true)
                .open(&provider)
                .expect("a writer once released"),
        );
    }

    #[test]
    fn an_explicit_cache_on_network_storage_is_rejected() {
        let temp = fileperm::test_directory().expect("private test directory");
        let root = temp.path().join("cache");
        let error = require_local_storage(&root, |_| StorageKind::Network).unwrap_err();
        assert!(
            error.message().contains("must be on local storage")
                && error.message().contains("cache"),
            "{error}"
        );
        require_local_storage(&root, |_| StorageKind::Local).unwrap();
        for kind in [StorageKind::CloudSync, StorageKind::Unknown] {
            assert!(require_local_storage(&root, |_| kind).is_err());
            let temp = root.join("untrusted");
            assert!(
                select_automatic_root(std::slice::from_ref(&root), &temp, |p| {
                    if p == root {
                        StorageKind::Network
                    } else {
                        kind
                    }
                })
                .is_err()
            );
            assert!(!temp.exists());
        }
    }

    #[test]
    fn automatic_selection_skips_network_roots_and_then_tries_local_temp() {
        let temp = fileperm::test_directory().expect("private test directory");
        let network = temp.path().join("network");
        let local = temp.path().join("local");
        let fallback = temp.path().join("temp");
        let network_only = |path: &Path| {
            if path == network {
                StorageKind::Network
            } else {
                StorageKind::Local
            }
        };
        let roots = [network.clone(), local.clone()];
        assert_eq!(
            select_automatic_root(&roots, &fallback, network_only).expect("local root"),
            local
        );
        assert!(
            !fallback.exists(),
            "temp is tried only after the standard roots"
        );
        assert_eq!(
            select_automatic_root(std::slice::from_ref(&network), &fallback, network_only)
                .expect("temp"),
            fallback
        );
        assert!(!network.exists(), "a network root is never created");

        // Other failures keep the existing error and skip the fallback.
        std::fs::write(temp.path().join("file"), b"not a directory").expect("blocking file");
        let unusable = temp.path().join("file").join("cache");
        let other_temp = temp.path().join("unused-temp");
        let error = select_automatic_root(&[unusable], &other_temp, |_| StorageKind::Local)
            .expect_err("unusable local root");
        assert!(!other_temp.exists(), "{error}");

        let error = select_automatic_root(std::slice::from_ref(&network), &other_temp, |_| {
            StorageKind::Network
        })
        .expect_err("no local storage");
        assert!(
            error.message().contains("on a network file system")
                && error.message().contains("must be on local storage"),
            "{error}"
        );
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn the_temp_fallback_is_on_local_storage() {
        assert_eq!(
            classify(&local_temp_root().expect("temp root")),
            StorageKind::Local
        );
    }

    #[test]
    fn fipsinstall_starts_without_the_callers_environment() {
        #[cfg(windows)]
        let mut command = {
            let system = std::env::var_os("SystemRoot").expect("SystemRoot");
            let mut command =
                std::process::Command::new(PathBuf::from(system).join("System32").join("cmd.exe"));
            command.args(["/d", "/c", "set"]);
            command
        };
        #[cfg(unix)]
        let mut command = std::process::Command::new("/usr/bin/env");
        clear_environment(&mut command);
        let output = command.output().expect("the listing runs");
        let listing = String::from_utf8_lossy(&output.stdout);
        let names: Vec<&str> = listing
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .collect();
        assert!(
            std::env::var_os("PATH").is_some(),
            "the test needs PATH set"
        );
        // Environment values may contain secrets. Report names only.
        assert!(
            !names.iter().any(|name| name.eq_ignore_ascii_case("PATH")),
            "{names:?}"
        );
        #[cfg(windows)]
        assert!(
            names
                .iter()
                .any(|name| name.eq_ignore_ascii_case("SystemRoot")),
            "{names:?}"
        );
    }

    #[test]
    fn the_temp_fallback_is_named_for_this_account() {
        #[cfg(windows)]
        let account = fileperm::current_user_sid().expect("account SID");
        #[cfg(unix)]
        let account = rustix::process::geteuid().as_raw();
        assert_eq!(
            local_temp_root().expect("temp root"),
            std::env::temp_dir().join(format!("keymason-{account}"))
        );
    }

    #[test]
    fn a_cache_root_under_a_folder_other_accounts_can_change_is_rejected() {
        let temp = fileperm::test_directory().expect("private test directory");
        accept_root(&temp.path().join("cache")).expect("private folders above the root");
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).expect("shared folder");
        fileperm::allow_other_accounts(&shared);
        let error = accept_root(&shared.join("cache")).expect_err("a changeable folder above");
        assert!(error.message().contains("shared"), "{error}");
        // An AppContainer grant, as AppData carries, gives other accounts nothing.
        #[cfg(windows)]
        {
            let packaged = temp.path().join("packaged");
            fs::create_dir(&packaged).expect("packaged folder");
            let granted = std::process::Command::new("icacls")
                .arg(&packaged)
                .args(["/grant", "*S-1-15-2-1:(OI)(CI)F"])
                .stdout(std::process::Stdio::null())
                .status()
                .expect("icacls runs");
            assert!(granted.success(), "icacls grants access");
            accept_root(&packaged.join("cache")).expect("an AppContainer grant above the root");
        }
    }

    #[test]
    fn helper_output_limit_includes_the_last_byte_and_rejects_trailing_data() {
        assert_eq!(read_helper_output(&b"abc"[..], 3).unwrap(), b"abc");
        assert_eq!(
            read_helper_output(&b"abcd"[..], 3).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn fipsinstall_rejects_an_untrusted_startup_file() {
        let dir = fileperm::test_directory().unwrap();
        let ssl = dir.path().join("ssl");
        fileperm::ensure_private_directory(&ssl).unwrap();
        let path = ssl.join("fipsinstall-startup.cnf");
        fileperm::install_new_file(&path, b"unexpected").unwrap();
        let error = run_fipsinstall(dir.path(), 1).unwrap_err();
        assert!(error.message().contains("integrity failure"), "{error}");
        assert_eq!(fs::read(path).unwrap(), b"unexpected");
    }

    #[test]
    fn generated_fips_config_is_preserved_and_requires_on_load_tests() {
        let original = std::str::from_utf8(EMBEDDED_FIPS_CNF).expect("decode embedded FIPS config");
        crate::provider::config::validate_fips_config(original).expect("approved startup settings");
        for addition in [
            "install-status = INSTALL_SELF_TEST_KATS_RUN",
            "security-checks = 0",
            ".include other.cnf",
            "# comment\\",
            "\0",
            "\u{a0}",
        ] {
            let altered = format!("{original}\n{addition}\n");
            assert!(crate::provider::config::validate_fips_config(&altered).is_err());
        }
    }
}
