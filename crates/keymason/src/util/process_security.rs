// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::sync::OnceLock;

/// The crash-dump restrictions in force for this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumpProtectionStatus {
    /// The operating system: `linux`, `macos` or `windows`.
    pub platform: &'static str,
    /// The core-dump size limit is zero.
    pub core_dump_limit_zero: bool,
    /// Linux marks the process as not dumpable.
    pub process_dumpable_disabled: bool,
    /// Windows Error Reporting collects no heap memory.
    pub wer_heap_collection_disabled: bool,
    /// Ways a privileged user or the system can still capture process memory.
    pub limitation: &'static str,
}

static STATUS: OnceLock<Result<DumpProtectionStatus, crate::Error>> = OnceLock::new();

/// Apply crash dump restrictions once per process. Later calls return the
/// original result.
///
/// # Errors
///
/// Return an error if the operating system rejects the restriction or cannot
/// confirm it.
pub fn harden_process() -> Result<DumpProtectionStatus, crate::Error> {
    status()
}

fn status() -> Result<DumpProtectionStatus, crate::Error> {
    STATUS.get_or_init(harden).clone()
}

#[cfg(target_os = "linux")]
fn harden() -> Result<DumpProtectionStatus, crate::Error> {
    disable_core_files()?;
    // SAFETY: PR_SET_DUMPABLE changes only the calling process attribute.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(format!(
            "Cannot disable Linux process dumping: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    // SAFETY: PR_GET_DUMPABLE reads only the calling process attribute.
    let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    if dumpable != 0 {
        return Err(format!(
            "Linux did not confirm process dump protection (PR_GET_DUMPABLE returned {dumpable})."
        )
        .into());
    }
    Ok(DumpProtectionStatus {
        platform: "linux",
        core_dump_limit_zero: true,
        process_dumpable_disabled: true,
        wer_heap_collection_disabled: false,
        limitation: "Privileged debuggers, the kernel, hypervisors, swap, and hibernation remain outside this process control.",
    })
}

#[cfg(target_os = "macos")]
fn harden() -> Result<DumpProtectionStatus, crate::Error> {
    disable_core_files()?;
    Ok(DumpProtectionStatus {
        platform: "macos",
        core_dump_limit_zero: true,
        process_dumpable_disabled: false,
        wer_heap_collection_disabled: false,
        limitation: "Privileged debuggers, the kernel, hypervisors, swap, and hibernation remain outside this process control.",
    })
}

#[cfg(unix)]
fn disable_core_files() -> Result<(), crate::Error> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the pointer refers to a live `rlimit` and affects only this process.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(format!(
            "Cannot set the process core-dump limit to zero: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    let mut applied = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: the pointer refers to writable `rlimit` storage and queries only
    // the calling process.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut applied) } != 0 {
        return Err(format!(
            "Cannot verify the process core-dump limit: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    if applied.rlim_cur != 0 || applied.rlim_max != 0 {
        return Err("The operating system did not retain a zero core-dump limit.".into());
    }
    Ok(())
}

#[cfg(windows)]
fn harden() -> Result<DumpProtectionStatus, crate::Error> {
    use windows_sys::Win32::System::ErrorReporting::{
        WER_FAULT_REPORTING_FLAG_NOHEAP, WerGetFlags, WerSetFlags,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: WerSetFlags applies the documented flag to the current process.
    let result = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
    if result < 0 {
        return Err(format!(
            "Cannot disable Windows Error Reporting heap collection (HRESULT 0x{:08x}).",
            result as u32
        )
        .into());
    }
    let mut flags = 0;
    // SAFETY: GetCurrentProcess returns the documented current-process pseudo
    // handle. WerGetFlags writes one flag value to live stack storage.
    let result = unsafe { WerGetFlags(GetCurrentProcess(), &mut flags) };
    if result < 0 {
        return Err(format!(
            "Cannot verify Windows Error Reporting flags (HRESULT 0x{:08x}).",
            result as u32
        )
        .into());
    }
    if flags & WER_FAULT_REPORTING_FLAG_NOHEAP == 0 {
        return Err("Windows Error Reporting did not retain the no-heap flag.".into());
    }
    Ok(DumpProtectionStatus {
        platform: "windows",
        core_dump_limit_zero: false,
        process_dumpable_disabled: false,
        wer_heap_collection_disabled: true,
        limitation: "Windows permits sufficiently privileged external dumpers; administrators, the kernel, hypervisors, page files, and hibernation remain outside this process control.",
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
compile_error!("Crash-dump hardening is required on every supported platform.");
