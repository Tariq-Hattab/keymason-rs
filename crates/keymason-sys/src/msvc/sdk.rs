// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Locate the Windows software development kit (SDK) on this machine
//! without running developer shell scripts.

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
};

use crate::Error;
use crate::protection::check_folder_chain;

pub(super) const PROGRAMS: &[&str] = &["rc.exe", "mt.exe", "midl.exe"];

pub(super) fn root() -> Result<PathBuf, Error> {
    let key = windows_sys::w!(r"SOFTWARE\Microsoft\Windows Kits\Installed Roots");
    for view in [RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY] {
        // Windows paths contain at most 32768 UTF-16 units including the terminator.
        let mut buf = vec![0_u16; 32768];
        let mut bytes = (buf.len() * 2) as u32;
        // SAFETY: a predefined hive, terminated names and a writable buffer
        // with its size in bytes. RegGetValueW terminates successful reads.
        match unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key,
                windows_sys::w!("KitsRoot10"),
                RRF_RT_REG_SZ | view,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut bytes,
            )
        } {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => continue,
            ERROR_SUCCESS => {
                let units = &buf[..bytes as usize / 2];
                let text = units
                    .strip_suffix(&[0])
                    .filter(|s| !s.contains(&0))
                    .ok_or_else(|| Error::new("Malformed Windows SDK registry value"))?;
                return String::from_utf16(text)
                    .map(PathBuf::from)
                    .map_err(|_| Error::new("Invalid Windows SDK registry path"));
            }
            code => {
                return Err(Error::io(
                    "Cannot read the Windows SDK location",
                    &std::io::Error::from_raw_os_error(code as i32),
                ));
            }
        }
    }
    Err(Error::new("No Windows 10 or 11 SDK is registered"))
}

/// Match the numeric directory names used by the Windows SDK and
/// Microsoft Visual C++.
/// A version must be one unambiguous component, including when read from a file.
pub(super) fn version<const N: usize>(text: &str) -> Option<[u32; N]> {
    let mut parts = text.split('.');
    let mut numbers = [0; N];
    for number in &mut numbers {
        let part = parts.next()?;
        *number = part.parse().ok()?;
        if number.to_string() != part {
            return None;
        }
    }
    parts.next().is_none().then_some(numbers)
}

/// Find the latest complete SDK for `arch`. Visual Studio can
/// leave headers from an older or partially uninstalled SDK behind.
pub(super) fn latest(root: &Path, arch: &str) -> Result<String, Error> {
    let includes = check_folder_chain(&root.join("Include"), false)?;
    let mut latest = None;
    for entry in std::fs::read_dir(&includes).map_err(|e| Error::io(includes.display(), &e))? {
        let entry = entry.map_err(|e| Error::io(includes.display(), &e))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some(number) = version::<4>(&name) else {
            continue;
        };
        let bin = root.join("bin").join(&name).join(arch);
        if number[0] == 10
            && entry.path().join("shared").is_dir()
            && entry.path().join("winrt").is_dir()
            && entry.path().join("um/Windows.h").is_file()
            && entry.path().join("ucrt/stdio.h").is_file()
            && root
                .join("Lib")
                .join(&name)
                .join("um")
                .join(arch)
                .join("kernel32.lib")
                .is_file()
            && root
                .join("Lib")
                .join(&name)
                .join("ucrt")
                .join(arch)
                .join("ucrt.lib")
                .is_file()
            && PROGRAMS.iter().all(|program| bin.join(program).is_file())
            && latest.as_ref().is_none_or(|(v, _)| number > *v)
        {
            latest = Some((number, name));
        }
    }
    latest.map(|(_, name)| name).ok_or_else(|| {
        Error::new(format!(
            "No complete Windows SDK for {arch} in {}",
            root.display()
        ))
    })
}
