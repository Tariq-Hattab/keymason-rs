// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Load the packaged provider with the original `fipsinstall` configuration.
//! Without `install-status`, OpenSSL runs the self-tests on every load.

use crate::storage::file_permissions as fileperm;
use crate::util::limits::read_bounded;
use foreign_types::ForeignTypeRef;
use openssl::lib_ctx::LibCtxRef;
use std::sync::{Mutex, OnceLock, PoisonError};

/// Resolves the packaged provider. Embedded extraction failure is fatal.
pub(crate) fn initialize_packaged_provider() -> Result<(), crate::Error> {
    if provider_is_initialized() {
        return Ok(());
    }
    static INITIALIZED: Mutex<bool> = Mutex::new(false);
    once_on_success(&INITIALIZED, || {
        crate::provider::embed::ensure_cache_populated()
            .and_then(init_openssl_fips)
            .map_err(|error| error.into_environment(crate::Requirement::FipsProvider))
    })
}

/// Serialize initialization so only one caller runs `step` at a time. A
/// failure leaves the next caller free to retry.
fn once_on_success(
    done: &Mutex<bool>,
    step: impl FnOnce() -> Result<(), crate::Error>,
) -> Result<(), crate::Error> {
    let mut done = done.lock().unwrap_or_else(PoisonError::into_inner);
    if !*done {
        step()?;
        *done = true;
    }
    Ok(())
}

const APPLICATION_CONFIG: &str = include_str!(env!("EMBED_OPENSSL_CNF_PATH"));
const PROVIDER_INCLUDE: &str = ".include fipsmodule.cnf";
const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0x80;
/// Fetches the seed source from the default provider. `-fips` lifts the
/// application's `fips=yes` default for this one fetch.
pub(crate) const ENTROPY_SOURCE_PROPERTIES: &str = "provider=default,-fips";

/// The seed source of every random generator in the process.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EntropySource {
    /// The operating system's random generator, through OpenSSL's `SEED-SRC`.
    #[default]
    SeedSrc,
    /// CPU timing jitter, through Jitterentropy and OpenSSL's `JITTER`.
    Jitter,
}

impl EntropySource {
    /// The OpenSSL seed source name: `SEED-SRC` or `JITTER`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SeedSrc => "SEED-SRC",
            Self::Jitter => "JITTER",
        }
    }

    fn openssl_name(self) -> &'static std::ffi::CStr {
        match self {
            Self::SeedSrc => c"SEED-SRC",
            Self::Jitter => c"JITTER",
        }
    }
}

impl std::str::FromStr for EntropySource {
    type Err = crate::Error;

    /// Parses a seed source name. Case is ignored.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        [Self::SeedSrc, Self::Jitter]
            .into_iter()
            .find(|source| source.name().eq_ignore_ascii_case(value.trim()))
            .ok_or_else(|| {
                format!("Unknown entropy source '{value}'. Use 'SEED-SRC' or 'JITTER'.").into()
            })
    }
}

static ENTROPY_SOURCE: OnceLock<EntropySource> = OnceLock::new();

/// Choose the process-wide seed source before creating any OpenSSL objects.
/// The default is `SEED-SRC`.
///
/// # Errors
///
/// Returns an error when the process already uses another seed source.
pub fn set_entropy_source(source: EntropySource) -> Result<(), crate::Error> {
    if *ENTROPY_SOURCE.get_or_init(|| source) == source {
        Ok(())
    } else {
        Err("The entropy source cannot change after random generators exist.".into())
    }
}

/// The default is `SEED-SRC` unless [`set_entropy_source`] overrides it.
#[must_use]
pub fn entropy_source() -> EntropySource {
    *ENTROPY_SOURCE.get_or_init(EntropySource::default)
}

/// Format limit for the installed provider configurations. Operator input
/// budgets do not apply to the tool's own files.
const MAX_PROVIDER_CONFIG_BYTES: u64 = 64 * 1024;

struct VerifiedProviderConfiguration {
    module_directory: String,
    configuration: String,
    /// Each approved-only context loads the provider by path. Keep the
    /// verified file open for the lifetime of the process.
    _module: std::fs::File,
}

static VERIFIED_PROVIDER_CONFIGURATION: OnceLock<VerifiedProviderConfiguration> = OnceLock::new();

pub(crate) fn initialize_crypto_runtime() -> Result<(), crate::Error> {
    if cfg!(keymason_docs) {
        return Err("Documentation builds omit the OpenSSL installation.".into());
    }
    let expected = crate::libcrypto_version::EXPECTED_LIBCRYPTO_VERSION;
    if !openssl::version::version().starts_with(&format!("OpenSSL {expected} ")) {
        return Err(format!(
            "Cryptographic operations require the pinned OpenSSL {expected} library."
        )
        .into());
    }

    // A caller's `OPENSSL_CONF` could load other providers or modules. Disable
    // automatic configuration before creating any OpenSSL objects.
    if unsafe { OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, std::ptr::null()) } != 1 {
        return Err(openssl_error("OpenSSL initialization"));
    }
    if entropy_source() == EntropySource::Jitter {
        crate::util::secret_memory::reserve_entropy_memory()?;
    }
    // The default context's seed source must also precede its first generator.
    static DEFAULT_CONTEXT: Mutex<bool> = Mutex::new(false);
    once_on_success(&DEFAULT_CONTEXT, || {
        configure_entropy_source(None)?;
        tracing::info!(
            name: "keymason.entropy_source_selected",
            target: module_path!(),
            {
                keymason.entropy_source.name = entropy_source().name(),
                keymason.entropy_source.properties = ENTROPY_SOURCE_PROPERTIES,
            },
            "Entropy source selected."
        );
        Ok(())
    })
}

pub(crate) fn provider_is_initialized() -> bool {
    VERIFIED_PROVIDER_CONFIGURATION.get().is_some()
}

unsafe extern "C" {
    fn RAND_set_seed_source_type(
        context: *mut openssl_sys::OSSL_LIB_CTX,
        seed: *const std::ffi::c_char,
        properties: *const std::ffi::c_char,
    ) -> std::ffi::c_int;
    fn NCONF_new_ex(
        context: *mut openssl_sys::OSSL_LIB_CTX,
        method: *mut openssl_sys::CONF_METHOD,
    ) -> *mut openssl_sys::CONF;
    fn OPENSSL_init_crypto(
        options: u64,
        settings: *const openssl_sys::OPENSSL_INIT_SETTINGS,
    ) -> std::os::raw::c_int;
    fn OPENSSL_load_builtin_modules();
    fn NCONF_load_bio(
        conf: *mut openssl_sys::CONF,
        bio: *mut openssl_sys::BIO,
        line: *mut std::os::raw::c_long,
    ) -> std::os::raw::c_int;
    fn CONF_modules_load(
        conf: *const openssl_sys::CONF,
        app_name: *const std::os::raw::c_char,
        flags: std::os::raw::c_ulong,
    ) -> std::os::raw::c_int;
}

/// Sets the context's seed source (`RAND_set_seed_source_type(3)`). OpenSSL
/// fails this call once the context's seed source exists. A named source
/// never falls back to another.
pub(crate) fn configure_entropy_source(context: Option<&LibCtxRef>) -> Result<(), crate::Error> {
    // <openssl/err.h> and <openssl/randerr.h>.
    const ERR_LIB_RAND: std::ffi::c_int = 36;
    const RAND_R_ALREADY_INSTANTIATED: std::ffi::c_int = 103;
    // SAFETY: the optional context is live and both strings are static.
    if unsafe {
        RAND_set_seed_source_type(
            context.map_or(std::ptr::null_mut(), ForeignTypeRef::as_ptr),
            entropy_source().openssl_name().as_ptr(),
            c"provider=default,-fips".as_ptr(),
        )
    } != 1
    {
        let errors = openssl::error::ErrorStack::get();
        // OpenSSL 3.5 rejects a change once the generator exists. Report that
        // cause directly.
        if errors.errors().iter().any(|error| {
            error.library_code() == ERR_LIB_RAND
                && error.reason_code() == RAND_R_ALREADY_INSTANTIATED
        }) {
            return Err(format!(
                "Another library already set up OpenSSL's random generator in this process, so the {} entropy source can't be selected. Initialize an approved Keymason library before other OpenSSL use.",
                entropy_source().name()
            )
            .into());
        }
        return Err(format!("Failed OpenSSL entropy source configuration: {errors}").into());
    }
    Ok(())
}

/// OpenSSL uses operating system entropy until it creates the primary
/// generator. Create it now so the FIPS provider gets entropy from the
/// configured seed source.
fn instantiate_entropy_source(context: Option<&LibCtxRef>) -> Result<(), crate::Error> {
    crate::primitives::random::instantiate_primary(context)
}

pub(crate) fn init_openssl_fips(cache: super::embed::ProviderCache) -> Result<(), crate::Error> {
    // Keep the file open after verification because OpenSSL reopens it by
    // path.
    let super::embed::ProviderCache {
        version: base,
        module,
    } = cache;
    let fips_config = read_bounded(
        fileperm::open_immutable_file(&base.join("ssl/fipsmodule.cnf"))?,
        MAX_PROVIDER_CONFIG_BYTES,
        "fipsinstall configuration",
    )?;
    // Embedded bytes avoid a cache-file change between verification and loading.
    if fips_config.as_slice() != crate::provider::embed::EMBEDDED_FIPS_CNF {
        return Err(format!(
            "Provider cache integrity failure at {}. Select a new private cache directory.",
            base.join("ssl/fipsmodule.cnf").display()
        )
        .into());
    }
    let fips_config =
        std::str::from_utf8(&fips_config).map_err(|_| "FIPS configuration is not UTF-8.")?;
    crate::provider::config::validate_fips_config(fips_config)?;
    let app_config = read_bounded(
        fileperm::open_immutable_file(&base.join("ssl/openssl.cnf"))?,
        MAX_PROVIDER_CONFIG_BYTES,
        "application OpenSSL configuration",
    )?;
    let app_config = std::str::from_utf8(&app_config)
        .map_err(|_| "Application OpenSSL configuration is not UTF-8.")?;
    if app_config.replace("\r\n", "\n") != APPLICATION_CONFIG.replace("\r\n", "\n") {
        return Err("Application OpenSSL configuration differs from the packaged policy.".into());
    }
    let combined = application_configuration(fips_config)?;
    // SAFETY: this is the first OpenSSL initialization in the process. The
    // OPENSSL_CONF file is switched off before any provider runs.
    initialize_crypto_runtime()?;
    // OpenSSL's Windows parser of shared-object paths rejects the verbatim
    // `\\?\` prefix of Rust's canonical paths. The `dunce` crate removes it
    // only when a plain drive-letter path points to the same file. The security
    // checks above still use checked handles.
    #[cfg(windows)]
    let modules = dunce::canonicalize(base.join("lib/ossl-modules"));
    #[cfg(not(windows))]
    let modules = std::fs::canonicalize(base.join("lib/ossl-modules"));
    let modules = modules.map_err(|e| format!("Cannot resolve provider directory: {e}"))?;
    let modules = modules.to_str().ok_or("Provider directory is not UTF-8.")?;
    #[cfg(windows)]
    if !modules.is_ascii() || modules.starts_with(r"\\?\") {
        return Err("The packaged OpenSSL Windows loader requires an ASCII path in ordinary drive-letter syntax. Select a compatible private directory with set_provider_cache_directory.".into());
    }
    openssl::provider::Provider::set_default_search_path(None, modules)
        .map_err(|e| format!("Cannot set provider search path: {e}"))?;
    load_configuration(None, &combined)?;
    crate::provider::health::require_fips()?;
    let reported_version = crate::provider::health::fips_provider_version()?;
    if reported_version != crate::provider::config::EXPECTED_PROVIDER_VERSION {
        return Err(format!(
            "Loaded FIPS provider reports version {reported_version}; this build requires version {} referenced by {}. No operation was started.",
            crate::provider::config::EXPECTED_PROVIDER_VERSION,
            crate::provider::config::FIPS_CERTIFICATE
        ).into());
    }
    instantiate_entropy_source(None)?;
    let verified = VerifiedProviderConfiguration {
        module_directory: modules.to_string(),
        configuration: combined,
        _module: module,
    };
    if let Some(previous) = VERIFIED_PROVIDER_CONFIGURATION.get() {
        if previous.module_directory != verified.module_directory
            || previous.configuration != verified.configuration
        {
            return Err(
                "Cannot replace the verified provider configuration during a process invocation."
                    .into(),
            );
        }
    } else {
        VERIFIED_PROVIDER_CONFIGURATION
            .set(verified)
            .map_err(|_| "Concurrent provider configuration initialization.".to_string())?;
    }
    Ok(())
}

/// Initialize the approved-only library context from the same verified
/// configuration.
pub(crate) fn initialize_library_context(context: &LibCtxRef) -> Result<(), crate::Error> {
    let verified = VERIFIED_PROVIDER_CONFIGURATION
        .get()
        .ok_or("The packaged provider has not been initialized and verified.")?;
    openssl::provider::Provider::set_default_search_path(Some(context), &verified.module_directory)
        .map_err(|error| format!("Cannot set the FIPS provider search path: {error}"))?;
    configure_entropy_source(Some(context))?;
    load_configuration(Some(context), &verified.configuration)?;
    instantiate_entropy_source(Some(context))
}

fn application_configuration(fips_config: &str) -> Result<String, crate::Error> {
    let mut includes = 0;
    let mut combined = String::new();
    for line in APPLICATION_CONFIG.lines() {
        if line.trim() == PROVIDER_INCLUDE {
            includes += 1;
        } else {
            if line.trim().starts_with(".include") {
                return Err(
                    "Unexpected include directive in packaged application configuration.".into(),
                );
            }
            combined.push_str(line);
            combined.push('\n');
        }
    }
    if includes != 1 {
        return Err("Packaged configuration must name its provider include exactly once.".into());
    }
    combined.push('\n');
    combined.push_str(fips_config);
    combined.push('\n');
    Ok(combined)
}

struct OpenSslConfiguration(*mut openssl_sys::CONF);
impl Drop for OpenSslConfiguration {
    fn drop(&mut self) {
        // SAFETY: holds one successfully allocated CONF.
        unsafe { openssl_sys::NCONF_free(self.0) };
    }
}
struct ConfigurationBio(*mut openssl_sys::BIO);
impl Drop for ConfigurationBio {
    fn drop(&mut self) {
        // SAFETY: holds one successfully allocated memory BIO.
        unsafe { openssl_sys::BIO_free_all(self.0) };
    }
}

fn load_configuration(context: Option<&LibCtxRef>, contents: &str) -> Result<(), crate::Error> {
    let length = std::os::raw::c_int::try_from(contents.len())
        .map_err(|_| "OpenSSL configuration exceeds its API length limit.")?;
    // SAFETY: OpenSSL must register provider/config modules before `CONF_modules_load`.
    unsafe { OPENSSL_load_builtin_modules() };
    // SAFETY: the optional context outlives CONF. NULL selects the default method.
    let config = unsafe {
        NCONF_new_ex(
            context.map_or(std::ptr::null_mut(), ForeignTypeRef::as_ptr),
            std::ptr::null_mut(),
        )
    };
    if config.is_null() {
        return Err(openssl_error("configuration allocation"));
    }
    let config = OpenSslConfiguration(config);
    // SAFETY: contents remains live and immutable until the BIO is freed.
    let bio = unsafe { openssl_sys::BIO_new_mem_buf(contents.as_ptr().cast(), length) };
    if bio.is_null() {
        return Err(openssl_error("configuration BIO allocation"));
    }
    let bio = ConfigurationBio(bio);
    let mut line = 0;
    // SAFETY: valid CONF and BIO held by guards, with a live error-line output pointer.
    if unsafe { NCONF_load_bio(config.0, bio.0, &mut line) } != 1 {
        return Err(openssl_error(&format!(
            "configuration parsing at line {line}"
        )));
    }
    // SAFETY: parsed CONF remains alive. NULL selects `openssl_conf`, and flags=0
    // does not ignore errors or load a fallback configuration.
    if unsafe { CONF_modules_load(config.0, std::ptr::null(), 0) } != 1 {
        return Err(openssl_error("provider configuration"));
    }
    Ok(())
}

fn openssl_error(operation: &str) -> crate::Error {
    format!(
        "Failed OpenSSL {operation}: {}",
        openssl::error::ErrorStack::get()
    )
    .into()
}

/// Initializes the packaged provider for tests and reports failures.
#[cfg(test)]
pub(crate) fn ensure_test_fips_initialized() {
    // Shares the library guard, so one thread loads the default context.
    if let Err(error) = initialize_packaged_provider() {
        panic!("FIPS provider initialization failed: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(keymason_docs)]
    #[test]
    fn documentation_builds_cannot_initialize_either_library() {
        assert!(crate::Library::approved_only().is_err());
        assert!(crate::Library::unrestricted().is_err());
        assert!(crate::provider::embed::ensure_cache_populated().is_err());
    }

    #[test]
    fn bundled_provider_initializes() {
        ensure_test_fips_initialized();
        crate::provider::health::require_fips().expect("initialized provider");
    }

    #[test]
    fn entropy_source_names_parse_and_unknown_names_are_rejected() {
        assert_eq!(EntropySource::default(), EntropySource::SeedSrc);
        for (value, expected) in [
            ("SEED-SRC", EntropySource::SeedSrc),
            ("seed-src", EntropySource::SeedSrc),
            ("JITTER", EntropySource::Jitter),
            ("jitter", EntropySource::Jitter),
        ] {
            assert_eq!(value.parse::<EntropySource>(), Ok(expected), "{value}");
        }
        for value in ["", "OS", "SEED_SRC", "jitterentropy", "RDRAND"] {
            let error = value.parse::<EntropySource>().unwrap_err();
            assert!(
                error.message().contains("Unknown entropy source"),
                "{value}: {error}"
            );
        }
    }

    #[test]
    fn a_failed_setup_step_runs_again_and_a_finished_one_does_not() {
        let done = Mutex::new(false);
        let mut runs = 0;
        let error = once_on_success(&done, || {
            runs += 1;
            Err("a passing failure".into())
        });
        assert!(error.is_err());
        for _ in 0..2 {
            once_on_success(&done, || {
                runs += 1;
                Ok(())
            })
            .expect("the step runs again and then stops");
        }
        assert_eq!(runs, 2);
    }

    #[test]
    fn a_seed_source_named_after_the_generator_exists_names_the_cause() {
        ensure_test_fips_initialized();
        let error = configure_entropy_source(None).expect_err("the seed source exists");
        assert!(
            error.message().contains("already set up"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn packaged_configuration_leaves_the_seed_source_to_the_caller() {
        assert!(
            !APPLICATION_CONFIG
                .lines()
                .any(|line| line.trim_start().starts_with("seed")),
            "the packaged configuration must not name a seed source"
        );
    }

    #[test]
    fn application_assembly_preserves_the_generated_provider_configuration() {
        let generated = include_str!(env!("EMBED_FIPS_CNF_PATH"));
        let combined = application_configuration(generated).expect("assemble");
        assert!(combined.ends_with(&format!("{generated}\n")));
        assert!(
            !combined
                .lines()
                .any(|line| line.trim().starts_with(".include"))
        );
    }
}
