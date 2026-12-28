// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::PathBuf;

use crate::{Error, Install, openssl};

/// Set this variable to the directory of pinned source archives for offline
/// builds.
///
/// Supply `openssl-3.5.9.tar.gz` and one `<commit>.tar.gz` archive each for
/// Jitterentropy, SoftHSM2, OpenSSL fuzz inputs and Wycheproof. The build
/// downloads these archives when the variable is unset. Both paths verify
/// the OpenSSL archive hash and the source tree hash of each GitHub archive.
pub const SOURCE_DIR_VARIABLE: &str = "KEYMASON_SOURCE_DIR";

/// OpenSSL version used for both libcrypto and the FIPS provider.
pub const OPENSSL_VERSION: &str = "3.5.9";

/// Settings for one build of the pinned OpenSSL install.
#[derive(Clone, Debug, Default)]
pub struct Build {
    out_dir: Option<PathBuf>,
    jobs: Option<usize>,
    perl: Option<PathBuf>,
}

impl Build {
    /// Creates a build that writes to the `OUT_DIR` Cargo gives build scripts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the directory that receives the `build` and `install` folders.
    pub fn out_dir(&mut self, path: impl Into<PathBuf>) -> &mut Self {
        self.out_dir = Some(path.into());
        self
    }

    /// Sets the number of parallel compiler jobs for libcrypto. Each OpenSSL
    /// tree uses up to half this many test workers, with a minimum of one.
    /// The default is Cargo's `NUM_JOBS`, or the available processors outside
    /// Cargo. On Windows, parallel compiling needs jom, a parallel replacement
    /// for nmake, on the build `PATH`. Without it, libcrypto compiles one file
    /// at a time.
    pub fn jobs(&mut self, jobs: usize) -> &mut Self {
        self.jobs = Some(jobs);
        self
    }

    /// Sets the Perl interpreter. The default is the first Perl on the build
    /// `PATH`. Either must have the `IPC::Cmd` and `Locale::Maketext::Simple`
    /// modules.
    pub fn perl(&mut self, path: impl Into<PathBuf>) -> &mut Self {
        self.perl = Some(path.into());
        self
    }

    /// Builds, tests and installs OpenSSL and the FIPS provider, then builds
    /// and installs SoftHSM2.
    ///
    /// # Folders
    ///
    /// Replacing a parent directory could redirect later build steps to
    /// different files. The build rejects links and Windows junctions in
    /// the output path. Other accounts must not be able to rename, remove
    /// or replace any directory in it. The build creates missing directories.
    ///
    /// Each folder must belong to a system account or to this account. On
    /// Windows the system accounts are `SYSTEM`, `Administrators` and
    /// `TrustedInstaller`. Elsewhere the system account is root.
    ///
    /// On Windows, changing the attributes of an empty directory can turn it
    /// into a junction and redirect build output. Keep other accounts from
    /// writing to the output directory itself.
    ///
    /// A remote server or mount owner can misrepresent file permissions. Keep
    /// the output, tools and home directory (`HOME` or Windows `USERPROFILE`)
    /// on local disks mounted by this account or a system account. Protect the
    /// home directory from other writers.
    ///
    /// Windows and Linux reject network shares. Linux also rejects Filesystem
    /// in Userspace (FUSE) mounts unless this account or root owns them. On
    /// macOS the build cannot detect either kind of mount.
    ///
    /// To avoid mixing files from different builds, use a new output
    /// directory after a failed build. A completed installation can be
    /// reused if [verification](crate::verify_install) succeeds and the
    /// build tools match their entries in `openssl-build.json`.
    ///
    /// # Programs
    ///
    /// The build checks each directly selected program before running it
    /// and records its path and SHA-256 hash. It also records the version
    /// when available.
    ///
    /// On macOS, `tools.ar` omits `version` because Apple's `ar` has no
    /// version option. Use `path` and `sha256` to identify `ar`.
    ///
    /// The build also checks Perl's module folders, the helper folders
    /// reported by Unix compilers and the CMake module root.
    ///
    /// To prevent another account from substituting a helper such as `ar`,
    /// the build removes unsafe directories from `PATH`. CMake searches
    /// only the remaining directories. The build stops if none remain.
    ///
    /// See [`Install::left_out_path`] for excluded directories. Failed steps
    /// and missing program errors also list them.
    ///
    /// On Windows, the build reads the default compiler version for Visual
    /// Studio 2022. It selects the latest complete Windows software
    /// development kit for the target.
    /// It checks their tool, header and library folders before adding them
    /// to the build environment. It never runs developer shell scripts.
    ///
    /// Child processes get only the environment variables they need, so
    /// settings such as `MAKEFLAGS` or `CL` never reach the build. They keep
    /// their temporary files in the private folder `build/tmp`.
    ///
    /// # Errors
    ///
    /// Returns an error in these cases:
    ///
    /// - An input does not match its pinned SHA-256.
    /// - A folder or program fails the check against other accounts.
    /// - A required tool or Perl module is missing.
    /// - A build or test step fails, or a test result differs from the
    ///   reviewed list.
    /// - `fipsinstall` writes a configuration that fails
    ///   [`validate_fips_config`](crate::validate_fips_config).
    /// - The install can't be locked.
    pub fn build(&self) -> Result<Install, Error> {
        let out_dir = match &self.out_dir {
            Some(path) => path.clone(),
            None => std::env::var_os("OUT_DIR")
                .map(PathBuf::from)
                .ok_or_else(|| Error::new("OUT_DIR is not set; call Build::out_dir"))?,
        };
        let jobs = match self.jobs {
            Some(jobs) => jobs,
            None => default_jobs()?,
        };
        if jobs == 0 {
            return Err(Error::new("The job count must be positive"));
        }
        let source_dir = std::env::var_os(SOURCE_DIR_VARIABLE).map(PathBuf::from);
        openssl::build(&openssl::Options {
            out_dir: &out_dir,
            jobs,
            perl: self.perl.as_deref(),
            source_dir: source_dir.as_deref(),
        })
    }
}

fn default_jobs() -> Result<usize, Error> {
    if let Ok(value) = std::env::var("NUM_JOBS") {
        return value
            .parse()
            .map_err(|_| Error::new(format!("NUM_JOBS is not a number: {value}")));
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .map_err(|error| Error::io("Cannot count the available processors", &error))
}
