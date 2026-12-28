// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::Error;

/// A supported build host. Cross builds are not supported, so the host is
/// also the target. The manifest spells it as [`Host::name`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Host {
    Windows,
    Linux,
    Macos,
}

impl Host {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Macos => "macos",
        }
    }

    pub(crate) fn fips_module(self) -> &'static str {
        match self {
            Self::Windows => "fips.dll",
            Self::Linux => "fips.so",
            Self::Macos => "fips.dylib",
        }
    }

    /// The file name of the SoftHSM2 module, which implements Public-Key
    /// Cryptography Standards (PKCS) #11.
    pub(crate) fn softhsm2_module(self) -> &'static str {
        match self {
            Self::Windows => "softhsm2.dll",
            Self::Linux => "libsofthsm2.so",
            Self::Macos => "libsofthsm2.dylib",
        }
    }

    /// The variable that lists the folders where the dynamic loader looks
    /// for shared libraries.
    pub(crate) fn library_path_variable(self) -> &'static str {
        match self {
            Self::Windows => "PATH",
            Self::Linux => "LD_LIBRARY_PATH",
            Self::Macos => "DYLD_LIBRARY_PATH",
        }
    }

    /// The install prefix that OpenSSL compiles in. It never depends on where
    /// a build ran or which account ran it. `make` installs into a staging
    /// `DESTDIR`, so the build writes nothing under the prefix itself.
    pub(crate) fn fixed_prefix(self) -> &'static str {
        match self {
            // OpenSSL's own default folder. Only administrators can write
            // under Program Files.
            Self::Windows => "C:/Program Files/keymason-openssl",
            Self::Linux | Self::Macos => "/opt/keymason-openssl",
        }
    }

    pub(crate) fn executable(self, name: &str) -> String {
        match self {
            Self::Windows => format!("{name}.exe"),
            Self::Linux | Self::Macos => name.to_owned(),
        }
    }

    /// The static libraries to link, in link order.
    pub(crate) fn libs(self) -> [&'static str; 3] {
        match self {
            Self::Windows => ["libssl", "libcrypto", "jitterentropy"],
            Self::Linux | Self::Macos => ["ssl", "crypto", "jitterentropy"],
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Platform {
    pub(crate) host: Host,
    /// The OpenSSL `Configure` target.
    pub(crate) target: &'static str,
}

/// Identifies the host this library was compiled for. A build-script
/// dependency is compiled for the host, so `TARGET` must equal `HOST`.
pub(crate) fn detect() -> Result<Platform, Error> {
    if let (Ok(target), Ok(host)) = (std::env::var("TARGET"), std::env::var("HOST"))
        && target != host
    {
        return Err(Error::new(format!(
            "Cross builds are not supported: TARGET {target} differs from HOST {host}"
        )));
    }
    let host = if cfg!(all(windows, target_env = "msvc")) {
        Host::Windows
    } else if cfg!(target_os = "linux") {
        Host::Linux
    } else if cfg!(target_os = "macos") {
        Host::Macos
    } else {
        return Err(Error::new(
            "Supported build hosts: Windows with MSVC, Linux, macOS",
        ));
    };
    let arm = cfg!(target_arch = "aarch64");
    if !arm && !cfg!(target_arch = "x86_64") {
        return Err(Error::new("Supported architectures: x86-64 and AArch64"));
    }
    Ok(Platform::new(host, arm))
}

impl Platform {
    pub(crate) const fn new(host: Host, arm: bool) -> Self {
        let target = match (host, arm) {
            (Host::Windows, false) => "VC-WIN64A",
            (Host::Windows, true) => "VC-WIN64-ARM",
            (Host::Linux, false) => "linux-x86_64",
            (Host::Linux, true) => "linux-aarch64",
            (Host::Macos, false) => "darwin64-x86_64-cc",
            (Host::Macos, true) => "darwin64-arm64-cc",
        };
        Self { host, target }
    }
}
