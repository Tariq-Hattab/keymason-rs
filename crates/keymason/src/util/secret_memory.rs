// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keys and passwords share a private region to conserve locked memory.
//! Bulk data uses separate unlocked pages. Keymason wipes both buffers
//! on drop. Callers and other libraries manage their own copies.
//!
//! On Linux the kernel cannot access `memfd_secret` pages through its own
//! address map. System calls cannot use these buffers directly. A child
//! process does not inherit them across `fork` and must not use its
//! parent's secrets before `exec`.
//!
//! On Windows, key storage requires hibernation to be disabled.
//! `CryptProtectMemory` protects keys and passwords between operations.

use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

static LOCK_SECRET_MEMORY: AtomicBool = AtomicBool::new(true);
/// False lets Linux fall back to locked memory when `memfd_secret` is unavailable.
#[cfg(target_os = "linux")]
static REQUIRE_MEMFD_SECRET: AtomicBool = AtomicBool::new(true);

/// Controls whether the system can move memory holding new keys and
/// passwords to swap. The default (`true`) locks those pages in memory.
///
/// This process-wide setting affects Windows and macOS. Linux always
/// locks the pages used for keys and passwords.
///
/// # Examples
///
/// ```
/// keymason::set_secret_memory_locking(true);
/// ```
pub fn set_secret_memory_locking(enabled: bool) {
    LOCK_SECRET_MEMORY.store(enabled, Ordering::SeqCst);
}

/// Sets whether creating a key or password on Linux fails when `memfd_secret`
/// memory is unavailable.
///
/// This process-wide setting applies to new keys and passwords. The default is
/// `true`.
///
/// Setting `false` allows ordinary locked memory if `memfd_secret` is
/// unavailable. Keymason logs a warning once when it uses that fallback.
///
/// Switching back to `true` cannot convert an existing shared region. If the
/// region uses ordinary locked memory, creating new keys and passwords there
/// fails.
#[cfg(target_os = "linux")]
pub fn set_memfd_secret_required(required: bool) {
    REQUIRE_MEMFD_SECRET.store(required, Ordering::SeqCst);
}

/// Linux requires locked pages even when the caller permits a fallback from
/// `memfd_secret`. The locking switch applies only on Windows and macOS.
fn enabled() -> bool {
    cfg!(target_os = "linux") || LOCK_SECRET_MEMORY.load(Ordering::SeqCst)
}

/// True where keys and passwords stay scrambled between uses.
const SCRAMBLE_SECRETS: bool = cfg!(windows);

/// Copies a key or password into secret memory under the locking setting.
fn secret_allocation(source: &[u8]) -> Result<SecretAllocation, crate::Error> {
    check_hibernation()?;
    SecretAllocation::new(source, enabled(), SCRAMBLE_SECRETS)
}

/// Hibernation can write locked pages to `hiberfil.sys`. Check once per
/// process and block secret allocation if hibernation is enabled.
#[cfg(windows)]
fn check_hibernation() -> Result<(), crate::Error> {
    static DECISION: std::sync::OnceLock<Result<(), crate::Error>> = std::sync::OnceLock::new();
    DECISION
        .get_or_init(|| hibernation_file_present().and_then(reject_hibernation))
        .clone()
}

/// On Linux, `memfd_secret` memory blocks hibernation while it exists. macOS
/// has no hibernation check.
#[cfg(not(windows))]
fn check_hibernation() -> Result<(), crate::Error> {
    Ok(())
}

#[cfg(windows)]
fn hibernation_file_present() -> Result<bool, crate::Error> {
    use windows_sys::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};
    // SAFETY: the structure holds only integers, so all-zero bytes are a valid value.
    let mut capabilities: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
    // SAFETY: the out-parameter is a live structure of the documented type.
    if unsafe { GetPwrCapabilities(&mut capabilities) } == 0 {
        return Err(format!(
            "Cannot read whether hibernation is enabled: {}.",
            std::io::Error::last_os_error()
        )
        .into());
    }
    Ok(capabilities.HiberFilePresent != 0)
}

#[cfg(any(windows, test))]
fn reject_hibernation(hibernation_file_present: bool) -> Result<(), crate::Error> {
    if hibernation_file_present {
        return Err(crate::Error::environment(
            crate::Requirement::HibernationOff,
            "Hibernation is enabled. Hibernation writes keys from locked memory to \
                    hiberfil.sys, so this program does not hold keys. Run \
                    `powercfg /hibernate off` in an administrator prompt, then try \
                    again.",
        ));
    }
    Ok(())
}

/// Locked bytes one entropy collection can hold: Jitterentropy's 256 KiB
/// buffer, doubled after a failed health test.
const ENTROPY_COLLECTION_BYTES: usize = 512 * 1024;

/// Claims working-set room for one entropy collection per processor. On
/// Windows, Jitterentropy locks its buffer in the minimum working set but
/// raises that minimum once, by 2 MiB, so concurrent collections fail.
pub(crate) fn reserve_entropy_memory() -> Result<(), crate::Error> {
    static RESERVED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    if *RESERVED.get_or_init(|| arena::reserve_working_set(processors * ENTROPY_COLLECTION_BYTES)) {
        Ok(())
    } else {
        Err("Cannot reserve locked memory for the entropy source.".into())
    }
}

struct SecretAllocation {
    address: NonNull<u8>,
    bytes: usize,
    /// Length of the allocation: the secret rounded up to whole scrambling blocks.
    capacity: usize,
    locked: bool,
    /// True when the bytes come from the shared locked arena.
    arena: bool,
    /// True when the bytes are scrambled while no view is open.
    scrambled: bool,
    /// Number of open views. The bytes are plain while it is above zero.
    views: Mutex<usize>,
}

impl SecretAllocation {
    fn empty() -> Self {
        Self {
            address: NonNull::dangling(),
            bytes: 0,
            capacity: 0,
            locked: false,
            arena: false,
            scrambled: false,
            views: Mutex::new(0),
        }
    }

    fn new(source: &[u8], lock_enabled: bool, scramble: bool) -> Result<Self, crate::Error> {
        if source.is_empty() {
            return Ok(Self::empty());
        }
        let capacity = if scramble {
            source.len().next_multiple_of(SCRAMBLE_BLOCK_BYTES)
        } else {
            source.len()
        };
        let (address, locked, arena) = match lock_enabled.then(|| arena::allocate(capacity)) {
            Some(Some(address)) => (address, true, true),
            Some(None) => (allocate_locked(capacity)?, true, false),
            None => (allocate(capacity)?, false, false),
        };
        // SAFETY: the allocation is a distinct writable region of at least
        // source.len() bytes, and the source cannot overlap that new region.
        unsafe { std::ptr::copy_nonoverlapping(source.as_ptr(), address.as_ptr(), source.len()) };
        let mut allocation = Self {
            address,
            bytes: source.len(),
            capacity,
            locked,
            arena,
            scrambled: false,
            views: Mutex::new(0),
        };
        if scramble {
            // On failure, Drop wipes and releases the plain bytes.
            scramble_in_place(address, capacity, Scramble::Protect)?;
            allocation.scrambled = true;
        }
        Ok(allocation)
    }

    /// Unscrambles the bytes for the first open view.
    fn open(&self) {
        if !self.scrambled {
            return;
        }
        let mut views = self
            .views
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *views == 0 {
            restore_scrambling(self.address, self.capacity, Scramble::Unprotect);
        }
        *views += 1;
    }

    /// Scrambles the bytes again when the last view closes.
    fn close(&self) {
        if !self.scrambled {
            return;
        }
        let mut views = self
            .views
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *views -= 1;
        if *views == 0 {
            restore_scrambling(self.address, self.capacity, Scramble::Protect);
        }
    }

    /// The bytes as they are, scrambled or not. Callers hold an open view.
    fn plain_slice(&self) -> &[u8] {
        // SAFETY: the mapping stays live for the returned borrow, and the open
        // view keeps the bytes from changing under it.
        unsafe { std::slice::from_raw_parts(self.address.as_ptr(), self.bytes) }
    }

    /// The bytes as they are, for writing. Callers hold an open view.
    fn plain_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: &mut self guarantees unique access to the live mapping.
        unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.bytes) }
    }
}

/// `CryptProtectMemory` works on whole blocks of this many bytes. A secret
/// arena slot holds a whole number of blocks.
const SCRAMBLE_BLOCK_BYTES: usize = 16;
const _: () =
    assert!(crate::util::limits::SECRET_ARENA_SLOT_BYTES.is_multiple_of(SCRAMBLE_BLOCK_BYTES));

#[derive(Clone, Copy)]
enum Scramble {
    Protect,
    Unprotect,
}

/// The protection key is valid only in this process and until the next reboot.
#[cfg(windows)]
fn scramble_in_place(
    address: NonNull<u8>,
    capacity: usize,
    direction: Scramble,
) -> Result<(), crate::Error> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
        CryptUnprotectMemory,
    };
    const _: () = assert!(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize == SCRAMBLE_BLOCK_BYTES);
    let length = u32::try_from(capacity)
        .map_err(|_| "A secret this large cannot be scrambled in memory.".to_string())?;
    // SAFETY: the region is a live writable allocation of `capacity` bytes, a
    // whole number of blocks, that the caller has unique access to.
    let succeeded = unsafe {
        match direction {
            Scramble::Protect => CryptProtectMemory(
                address.as_ptr().cast(),
                length,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            ),
            Scramble::Unprotect => CryptUnprotectMemory(
                address.as_ptr().cast(),
                length,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            ),
        }
    };
    if succeeded == 0 {
        return Err(format!(
            "Cannot scramble a secret in memory: {}.",
            std::io::Error::last_os_error()
        )
        .into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn scramble_in_place(
    _address: NonNull<u8>,
    _capacity: usize,
    _direction: Scramble,
) -> Result<(), crate::Error> {
    Err("Scrambling secrets in memory is available only on Windows.".into())
}

/// Initial protection already validated this region, length and flag. A
/// subsequent failure with the same arguments indicates a system error.
fn restore_scrambling(address: NonNull<u8>, capacity: usize, direction: Scramble) {
    if let Err(error) = scramble_in_place(address, capacity, direction) {
        panic!("{error}");
    }
}

/// Read-only view of secret bytes borrowed for one operation.
pub struct Exposed<'a>(&'a SecretAllocation);

impl Deref for Exposed<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.plain_slice()
    }
}

impl Drop for Exposed<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Writable view of secret bytes borrowed for one operation.
pub struct ExposedMut<'a>(&'a mut SecretAllocation);

impl Deref for ExposedMut<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.plain_slice()
    }
}

impl DerefMut for ExposedMut<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.plain_mut_slice()
    }
}

impl Drop for ExposedMut<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Read-only view of a secret string borrowed for one operation.
pub struct ExposedStr<'a>(Exposed<'a>);

impl Deref for ExposedStr<'_> {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        // SAFETY: construction copied a valid String, and no mutable byte
        // access is exposed for SecretString.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

// SAFETY: the mapping belongs to this value alone: a forked child gets no
// `memfd_secret` mapping, and other memory is private to each process. Moving
// it does not relocate the allocation, and shared access never mutates it.
unsafe impl Send for SecretAllocation {}
// SAFETY: wiping and release require unique access during Drop, once no shared
// reference can exist.
unsafe impl Sync for SecretAllocation {}

impl Drop for SecretAllocation {
    fn drop(&mut self) {
        if self.capacity == 0 {
            return;
        }
        wipe_allocation(self.address.as_ptr(), self.capacity);
        if self.arena {
            arena::release(self.address, self.capacity);
            return;
        }
        if self.locked {
            release_locked(self.address, self.capacity);
        } else {
            deallocate(self.address, self.capacity);
        }
    }
}

/// One locked region for every key and password in the process.
mod arena {
    use crate::util::limits::{SECRET_ARENA_SLOT_BYTES as SLOT, SECURE_ARENA_BYTES};
    use std::ptr::NonNull;
    use std::sync::{Mutex, OnceLock};

    struct Region {
        base: NonNull<u8>,
        /// Whether the region is `memfd_secret` memory, or locked memory that
        /// [`super::set_memfd_secret_required`] allowed.
        #[cfg(target_os = "linux")]
        memfd_secret: bool,
        /// One flag per slot: true while the slot is part of a live allocation.
        used: Mutex<Vec<bool>>,
    }

    // SAFETY: the region belongs to this process-wide value. Every access to
    // the slot map is behind the mutex, and slot ranges never overlap.
    unsafe impl Send for Region {}
    unsafe impl Sync for Region {}

    fn region_or_reason() -> &'static Result<Region, crate::Error> {
        static REGION: OnceLock<Result<Region, crate::Error>> = OnceLock::new();
        REGION.get_or_init(|| {
            let bytes = SECURE_ARENA_BYTES;
            // Windows charges locked pages to the process's minimum working
            // set. Claim room for the region first, or it would spend the
            // budget the entropy source needs for its own locked buffer.
            if !reserve_working_set(bytes) {
                return Err(format!(
                    "Cannot reserve the working set: {}.",
                    std::io::Error::last_os_error()
                )
                .into());
            }
            #[cfg(target_os = "linux")]
            let (base, memfd_secret) = super::allocate_secret(bytes)?;
            #[cfg(not(target_os = "linux"))]
            let base = super::allocate_locked(bytes)?;
            Ok(Region {
                base,
                #[cfg(target_os = "linux")]
                memfd_secret,
                used: Mutex::new(vec![false; bytes / SLOT]),
            })
        })
    }

    fn region() -> Option<&'static Region> {
        region_or_reason().as_ref().ok()
    }

    /// Why the process has no region, or `None` when it has one.
    #[cfg(test)]
    pub(super) fn missing_region_reason() -> Option<&'static str> {
        region_or_reason().as_ref().err().map(crate::Error::message)
    }

    /// Raises the process's minimum and maximum working set by `bytes`, so locking
    /// the region does not consume the allowance other locked buffers need. Unix
    /// charges `RLIMIT_MEMLOCK` instead, which this process cannot raise.
    #[cfg(windows)]
    pub(super) fn reserve_working_set(bytes: usize) -> bool {
        use windows_sys::Win32::System::Memory::{
            GetProcessWorkingSetSizeEx, SetProcessWorkingSetSizeEx,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let (mut minimum, mut maximum, mut flags) = (0usize, 0usize, 0u32);
        // SAFETY: all three out-parameters are live for the call.
        if unsafe {
            GetProcessWorkingSetSizeEx(GetCurrentProcess(), &mut minimum, &mut maximum, &mut flags)
        } == 0
        {
            return false;
        }
        let Some((minimum, maximum)) = expanded_working_set(minimum, maximum, bytes) else {
            return false;
        };
        // SAFETY: the sizes are this process's own quota, and the flags are the
        // ones it already had.
        unsafe { SetProcessWorkingSetSizeEx(GetCurrentProcess(), minimum, maximum, flags) != 0 }
    }

    #[cfg(not(windows))]
    pub(super) fn reserve_working_set(_bytes: usize) -> bool {
        true
    }

    #[cfg(any(windows, test))]
    fn expanded_working_set(
        minimum: usize,
        maximum: usize,
        bytes: usize,
    ) -> Option<(usize, usize)> {
        Some((minimum.checked_add(bytes)?, maximum.checked_add(bytes)?))
    }

    /// If the shared region cannot satisfy this request, the caller must lock
    /// a separate allocation.
    pub(super) fn allocate(bytes: usize) -> Option<NonNull<u8>> {
        let region = region()?;
        // The caller's own allocation then applies a requirement set after
        // the region was made from locked memory.
        #[cfg(target_os = "linux")]
        if !region.memfd_secret
            && super::REQUIRE_MEMFD_SECRET.load(std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        let needed = bytes.div_ceil(SLOT);
        let mut used = region
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut run = 0;
        for index in 0..used.len() {
            run = if used[index] { 0 } else { run + 1 };
            if run == needed {
                let start = index + 1 - needed;
                used[start..=index].fill(true);
                // SAFETY: the slots are inside the region and now reserved for
                // this allocation alone.
                return Some(unsafe {
                    NonNull::new_unchecked(region.base.as_ptr().add(start * SLOT))
                });
            }
        }
        None
    }

    pub(super) fn release(address: NonNull<u8>, bytes: usize) {
        let Some(region) = region() else { return };
        // SAFETY: the pointer came from `allocate`, so it lies in the region.
        let offset = unsafe { address.as_ptr().offset_from(region.base.as_ptr()) } as usize;
        let start = offset / SLOT;
        let mut used = region
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        used[start..start + bytes.div_ceil(SLOT)].fill(false);
    }

    /// True when the address lies inside the locked region.
    #[cfg(test)]
    pub(super) fn holds(address: *const u8) -> bool {
        region().is_some_and(|region| {
            let base = region.base.as_ptr() as usize;
            let bytes = region
                .used
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len()
                * SLOT;
            (base..base + bytes).contains(&(address as usize))
        })
    }

    #[cfg(test)]
    mod tests {
        use super::expanded_working_set;

        #[test]
        fn working_set_growth_rejects_overflow() {
            assert_eq!(expanded_working_set(64, 256, 64), Some((128, 320)));
            assert_eq!(expanded_working_set(usize::MAX, usize::MAX, 1), None);
            assert_eq!(expanded_working_set(64, usize::MAX, 1), None);
        }

        /// Jitterentropy leaves a hard minimum in place, and Windows then
        /// rejects a minimum equal to the maximum.
        #[cfg(windows)]
        #[test]
        fn reservation_past_the_maximum_succeeds_under_a_hard_minimum() {
            use windows_sys::Win32::System::Memory::{
                GetProcessWorkingSetSizeEx, QUOTA_LIMITS_HARDWS_MIN_ENABLE,
                SetProcessWorkingSetSizeEx,
            };
            use windows_sys::Win32::System::Threading::GetCurrentProcess;
            const ROOM: usize = 2 * 1024 * 1024;
            let (mut minimum, mut maximum, mut flags) = (0usize, 0usize, 0u32);
            // SAFETY: all three out-parameters are live for the call.
            let read = unsafe {
                GetProcessWorkingSetSizeEx(
                    GetCurrentProcess(),
                    &mut minimum,
                    &mut maximum,
                    &mut flags,
                )
            };
            assert_ne!(read, 0, "{}", std::io::Error::last_os_error());
            let maximum = maximum + ROOM;
            // SAFETY: the sizes are this process's own quota.
            let hardened = unsafe {
                SetProcessWorkingSetSizeEx(
                    GetCurrentProcess(),
                    minimum,
                    maximum,
                    QUOTA_LIMITS_HARDWS_MIN_ENABLE,
                )
            };
            assert_ne!(hardened, 0, "{}", std::io::Error::last_os_error());
            assert!(
                super::reserve_working_set(maximum - minimum + ROOM),
                "{}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Failure injection for tests of callers of secret memory.
#[cfg(test)]
pub(crate) mod test_hooks {
    thread_local! {
        /// Makes [`super::SecretBytes::staging_zeroed`] fail on this thread
        /// as when the locked-memory limit is reached.
        pub(crate) static FAIL_STAGING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
}

/// A buffer that Keymason wipes on drop.
///
/// [`SecretBytes::new`] and [`SecretBytes::from_slice`] use locked pages
/// by default. See [`set_secret_memory_locking`]. On Windows, these
/// constructors also protect the bytes between views. Bulk results such
/// as decrypted messages can use unlocked pages.
pub struct SecretBytes(SecretAllocation);

impl SecretBytes {
    /// Moves `value` into secret memory and wipes the vector's allocation.
    ///
    /// # Errors
    ///
    /// Returns an error when secret memory cannot be allocated or locked, or
    /// when Windows has hibernation enabled.
    pub fn new(mut value: Vec<u8>) -> Result<Self, crate::Error> {
        let result = secret_allocation(&value).map(Self);
        wipe_allocation(value.as_mut_ptr(), value.capacity());
        result
    }

    /// Copies `value` into secret memory. The caller wipes its own copy.
    ///
    /// # Errors
    ///
    /// Returns an error when secret memory cannot be allocated or locked, or
    /// when Windows has hibernation enabled.
    pub fn from_slice(value: &[u8]) -> Result<Self, crate::Error> {
        secret_allocation(value).map(Self)
    }

    pub(crate) fn empty() -> Self {
        Self(SecretAllocation::empty())
    }

    /// Allocates a page-isolated, unlocked bulk buffer, wiped on release and
    /// never scrambled.
    pub(crate) fn bulk_zeroed(bytes: usize) -> Result<Self, crate::Error> {
        Self::new_with_locking(&vec![0; bytes], false)
    }

    fn new_with_locking(value: &[u8], lock_enabled: bool) -> Result<Self, crate::Error> {
        SecretAllocation::new(value, lock_enabled, false).map(Self)
    }

    /// Stage a secret under the same locking policy as a key. Staging buffers
    /// stay unscrambled so [`Self::unscrambled`] can read them directly.
    pub(crate) fn staging_zeroed(bytes: usize) -> Result<Self, crate::Error> {
        check_hibernation()?;
        #[cfg(test)]
        if test_hooks::FAIL_STAGING.with(std::cell::Cell::get) {
            return Err(crate::Error::environment(
                crate::Requirement::LockedMemory,
                "The test rejected locked staging memory.",
            ));
        }
        Self::new_with_locking(&vec![0; bytes], enabled())
    }

    /// The bytes of a buffer that is never scrambled, or `None` for a
    /// scrambled one.
    pub(crate) fn unscrambled(&self) -> Option<&[u8]> {
        (!self.0.scrambled).then(|| self.0.plain_slice())
    }

    /// Allocates `bytes` zero bytes of secret memory, to write a secret into.
    ///
    /// # Errors
    ///
    /// Returns an error when secret memory cannot be allocated or locked, or
    /// when Windows has hibernation enabled.
    pub fn zeroed(bytes: usize) -> Result<Self, crate::Error> {
        secret_allocation(&vec![0; bytes]).map(Self)
    }

    /// Opens a view of the plain bytes. Where secrets are scrambled, they
    /// are scrambled again when the last view closes.
    ///
    /// # Panics
    ///
    /// Panics when Windows fails to unscramble memory it scrambled before.
    #[must_use]
    pub fn expose(&self) -> Exposed<'_> {
        self.0.open();
        Exposed(&self.0)
    }

    /// Opens a view of the plain bytes for writing.
    ///
    /// # Panics
    ///
    /// Panics when Windows fails to unscramble memory it scrambled before.
    pub fn expose_mut(&mut self) -> ExposedMut<'_> {
        self.0.open();
        ExposedMut(&mut self.0)
    }

    /// Length in bytes before exposing the secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.bytes
    }

    /// True when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.bytes == 0
    }

    #[cfg(test)]
    pub(crate) fn is_locked(&self) -> bool {
        self.0.locked
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretBytes")
            .field("bytes", &self.0.bytes)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// A password or other secret text with the memory handling of [`SecretBytes`].
pub struct SecretString(SecretAllocation);

impl SecretString {
    /// Moves `value` into secret memory and wipes the string's allocation.
    ///
    /// # Errors
    ///
    /// Returns an error when secret memory cannot be allocated or locked, or
    /// when Windows has hibernation enabled.
    pub fn new(mut value: String) -> Result<Self, crate::Error> {
        let result = secret_allocation(value.as_bytes()).map(Self);
        wipe_allocation(value.as_mut_ptr(), value.capacity());
        result
    }

    /// Opens a view of the plain text, closed the same way as [`SecretBytes::expose`].
    ///
    /// # Panics
    ///
    /// Panics when Windows fails to unscramble memory it scrambled before.
    #[must_use]
    pub fn expose(&self) -> ExposedStr<'_> {
        self.0.open();
        ExposedStr(Exposed(&self.0))
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted>")
    }
}

fn wipe_allocation(address: *mut u8, bytes: usize) {
    // SAFETY: callers pass a live writable allocation of at least `bytes`.
    for offset in 0..bytes {
        unsafe { address.add(offset).write_volatile(0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[cfg(windows)]
fn allocate(bytes: usize) -> Result<NonNull<u8>, crate::Error> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };

    // SAFETY: a null address requests a new, page-isolated mapping.
    let address = unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            bytes,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    NonNull::new(address.cast()).ok_or_else(|| {
        format!(
            "Secret-memory allocation failed: {}.",
            std::io::Error::last_os_error()
        )
        .into()
    })
}

#[cfg(windows)]
fn deallocate(address: NonNull<u8>, _bytes: usize) {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
    // SAFETY: the pointer was returned by VirtualAlloc and this value releases
    // it exactly once after unlocking.
    let _ = unsafe { VirtualFree(address.as_ptr().cast(), 0, MEM_RELEASE) };
}

#[cfg(windows)]
fn lock(address: *mut u8, bytes: usize) -> Result<(), crate::Error> {
    // SAFETY: the caller supplies a live mapping until the matching unlock.
    if unsafe { windows_sys::Win32::System::Memory::VirtualLock(address.cast(), bytes) } == 0 {
        return Err(crate::Error::environment(
            crate::Requirement::LockedMemory,
            format!(
                "Secret-memory locking failed: {}. Disable lock_secret_memory only after accepting pagefile exposure.",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn unlock(address: *mut u8, bytes: usize) {
    // SAFETY: this exactly matches a successful VirtualLock for the live mapping.
    let _ = unsafe { windows_sys::Win32::System::Memory::VirtualUnlock(address.cast(), bytes) };
}

#[cfg(unix)]
fn allocate(bytes: usize) -> Result<NonNull<u8>, crate::Error> {
    // SAFETY: a null address requests a new anonymous private mapping.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return Err(format!(
            "Secret-memory allocation failed: {}.",
            std::io::Error::last_os_error()
        )
        .into());
    }
    NonNull::new(address.cast()).ok_or_else(|| "Secret-memory allocation returned null.".into())
}

#[cfg(unix)]
fn deallocate(address: NonNull<u8>, bytes: usize) {
    // SAFETY: the pointer and length identify the live mapping returned by `mmap`.
    let _ = unsafe { libc::munmap(address.as_ptr().cast(), bytes) };
}

#[cfg(unix)]
fn lock(address: *mut u8, bytes: usize) -> Result<(), crate::Error> {
    // SAFETY: the caller supplies a live mapping until it unlocks or unmaps it.
    if unsafe { libc::mlock(address.cast(), bytes) } != 0 {
        return Err(crate::Error::environment(
            crate::Requirement::LockedMemory,
            format!(
                "Secret-memory locking failed: {}. Raise the locked-memory limit (ulimit -l). \
             On macOS, disable lock_secret_memory only after accepting swap exposure.",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn unlock(address: *mut u8, bytes: usize) {
    // SAFETY: this exactly matches a successful `mlock` for the live mapping.
    let _ = unsafe { libc::munlock(address.cast(), bytes) };
}

/// Maps `bytes` of new memory and locks it out of swap.
fn allocate_and_lock(bytes: usize) -> Result<NonNull<u8>, crate::Error> {
    let address = allocate(bytes)?;
    if let Err(error) = lock(address.as_ptr(), bytes) {
        deallocate(address, bytes);
        return Err(error);
    }
    Ok(address)
}

/// Maps `bytes` of new locked memory.
#[cfg(not(target_os = "linux"))]
fn allocate_locked(bytes: usize) -> Result<NonNull<u8>, crate::Error> {
    allocate_and_lock(bytes)
}

#[cfg(not(target_os = "linux"))]
fn release_locked(address: NonNull<u8>, bytes: usize) {
    unlock(address.as_ptr(), bytes);
    deallocate(address, bytes);
}

/// Keep locked `memfd_secret` pages out of hibernation and forked children. If
/// the caller allows fallback and the mapping fails, use ordinary locked
/// memory and log a warning.
#[cfg(target_os = "linux")]
fn allocate_locked(bytes: usize) -> Result<NonNull<u8>, crate::Error> {
    allocate_secret(bytes).map(|(address, _)| address)
}

/// [`allocate_locked`], and whether the memory is `memfd_secret` memory.
#[cfg(target_os = "linux")]
fn allocate_secret(bytes: usize) -> Result<(NonNull<u8>, bool), crate::Error> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: `memfd_secret` takes one flags word and returns a new descriptor or -1.
    let descriptor = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        accept_locked_memory(&error, REQUIRE_MEMFD_SECRET.load(Ordering::SeqCst))?;
        warn_locked_memory_fallback(&error)?;
        return allocate_and_lock(bytes).map(|address| (address, false));
    }
    let descriptor = libc::c_int::try_from(descriptor)
        .map_err(|_| "memfd_secret returned an invalid descriptor.".to_string())?;
    // SAFETY: the kernel returned a new descriptor that no other value holds.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(descriptor) });
    file.set_len(bytes as u64)
        .map_err(|error| format!("Cannot size the secret memory: {error}."))?;
    // SAFETY: a null address requests a new shared mapping of the sized file.
    // The mapping keeps the memory after the descriptor closes.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return Err(crate::Error::environment(
            crate::Requirement::LockedMemory,
            format!(
                "Cannot map the secret memory: {}. It counts against the locked-memory limit (ulimit -l).",
                std::io::Error::last_os_error()
            ),
        ));
    }
    // The mapping is shared, so a child forked without exec would hand out,
    // write and wipe the same slots as this process. The child gets none of
    // it instead.
    // SAFETY: the range is exactly the mapping made above.
    if unsafe { libc::madvise(address, bytes, libc::MADV_DONTFORK) } != 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: the mapping made above, which nothing else holds.
        unsafe { libc::munmap(address, bytes) };
        return Err(
            format!("Cannot keep the secret memory from forked processes: {error}.").into(),
        );
    }
    // Some kernels defer accounting until the first write. Fault in every
    // page through the kernel before a Rust write could raise a bus error.
    // SAFETY: this thread holds the fresh, writable mapping exclusively.
    if let Err(error) = unsafe { populate_secret(address, bytes) } {
        unsafe { libc::munmap(address, bytes) };
        return Err(error);
    }
    NonNull::new(address.cast())
        .map(|address| (address, true))
        .ok_or_else(|| "Secret-memory allocation returned null.".into())
}

/// The caller holds a fresh writable mapping with this address and length.
#[cfg(target_os = "linux")]
unsafe fn populate_secret(address: *mut libc::c_void, bytes: usize) -> Result<(), crate::Error> {
    use std::os::fd::AsRawFd;
    let failure = |error: std::io::Error| {
        crate::Error::environment(
            crate::Requirement::LockedMemory,
            format!(
                "Cannot populate secret memory: {error}. Check the locked-memory limit (ulimit -l)."
            ),
        )
    };
    let zero = std::fs::File::open("/dev/zero").map_err(failure)?;
    let mut offset = 0;
    while offset < bytes {
        // SAFETY: this is the remaining suffix of the exclusive mapping.
        let count = unsafe { libc::read(zero.as_raw_fd(), address.add(offset), bytes - offset) };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(failure(error));
        }
        if count == 0 {
            return Err(failure(std::io::ErrorKind::UnexpectedEof.into()));
        }
        offset += count as usize;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn release_locked(address: NonNull<u8>, bytes: usize) {
    deallocate(address, bytes);
}

#[cfg(target_os = "linux")]
fn memfd_secret_failure(error: &std::io::Error) -> crate::Error {
    match error.raw_os_error() {
        Some(libc::ENOSYS | libc::EPERM) => crate::Error::environment(
            crate::Requirement::MemfdSecret,
            format!(
                "The memfd_secret system call failed ({error}), so this program \
             does not hold keys. It needs Linux 5.14 or later. Before Linux 6.5, the kernel \
             must start with secretmem.enable=1. A container's seccomp profile must allow \
             memfd_secret. To accept locked memory instead, set \
             call set_memfd_secret_required(false)."
            ),
        ),
        _ => format!("Secret-memory allocation failed: {error}.").into(),
    }
}

/// Accepts locked memory only when the kernel lacks `memfd_secret` and the
/// process does not require it.
#[cfg(target_os = "linux")]
fn accept_locked_memory(error: &std::io::Error, required: bool) -> Result<(), crate::Error> {
    let unavailable = matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EPERM));
    if unavailable && !required {
        Ok(())
    } else {
        Err(memfd_secret_failure(error))
    }
}

/// Writes one warning for each process that holds keys in locked memory
/// without `memfd_secret`.
#[cfg(target_os = "linux")]
fn warn_locked_memory_fallback(error: &std::io::Error) -> Result<(), crate::Error> {
    static WARNED: std::sync::OnceLock<Result<(), crate::Error>> = std::sync::OnceLock::new();
    WARNED
        .get_or_init(|| {
            tracing::warn!(
                name: "keymason.memfd_secret_unavailable",
                target: module_path!(),
                {
                    exception.message = %error,
                },
                "memfd_secret is unavailable, so keys are held in locked memory, as the process allows."
            );
            Ok(())
        })
        .clone()
}

#[cfg(not(any(unix, windows)))]
fn allocate(_bytes: usize) -> Result<NonNull<u8>, crate::Error> {
    Err("Secret-memory allocation is unavailable on this platform.".into())
}

#[cfg(not(any(unix, windows)))]
fn deallocate(_address: NonNull<u8>, _bytes: usize) {}

#[cfg(not(any(unix, windows)))]
fn lock(_address: *mut u8, _bytes: usize) -> Result<(), crate::Error> {
    Err("Secret-memory locking is unavailable on this platform.".into())
}

#[cfg(not(any(unix, windows)))]
fn unlock(_address: *mut u8, _bytes: usize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_buffers_are_locked_and_disabled_buffers_are_not() {
        let locked = SecretBytes::new_with_locking(&[7; 32], true).expect("lock a small secret");
        assert!(locked.is_locked());
        assert_eq!(*locked.expose(), [7; 32]);
        drop(locked);

        let unlocked = SecretBytes::new_with_locking(&[7; 32], false).expect("disabled lock");
        assert!(!unlocked.is_locked());
        assert_eq!(*unlocked.expose(), [7; 32]);
    }

    #[test]
    fn keys_share_the_locked_arena_and_bulk_payloads_stay_out_of_it() {
        let key = SecretBytes::new_with_locking(&[9; 32], true).expect("lock a key");
        assert!(key.is_locked());
        assert!(
            arena::holds(key.expose().as_ptr()),
            "a key belongs in the shared locked arena; missing region reason: {:?}",
            arena::missing_region_reason()
        );
        let second = SecretBytes::new_with_locking(&[8; 32], true).expect("lock a second key");
        assert!(arena::holds(second.expose().as_ptr()));

        let bulk = SecretBytes::bulk_zeroed(64).expect("bulk buffer");
        assert!(!bulk.is_locked(), "payloads are wiped, not locked");
        assert!(!arena::holds(bulk.expose().as_ptr()));
    }

    /// Bulk payloads remain outside the locked secret arena.
    #[test]
    fn bulk_payload_size_does_not_consume_locked_memory() {
        set_secret_memory_locking(true);
        let payload = SecretBytes::bulk_zeroed(4 * 1024 * 1024).expect("4 MiB payload");
        assert_eq!(payload.expose().len(), 4 * 1024 * 1024);
        assert!(!payload.is_locked());
    }

    #[test]
    fn hibernation_rejects_secret_memory_and_names_the_command() {
        let rejection = reject_hibernation(true).expect_err("hibernation must reject secrets");
        assert!(
            rejection.message().contains("powercfg /hibernate off"),
            "{rejection}"
        );
        assert_eq!(
            rejection.kind(),
            crate::ErrorKind::Environment(crate::Requirement::HibernationOff)
        );
        assert_eq!(reject_hibernation(false), Ok(()));
    }

    /// The machine that runs the tests must report its hibernation state.
    #[cfg(windows)]
    #[test]
    fn hibernation_state_query_succeeds() {
        hibernation_file_present().unwrap_or_else(|error| panic!("{error}"));
    }

    /// The bytes a secret holds while no view is open.
    fn resting_bytes(allocation: &SecretAllocation) -> Vec<u8> {
        allocation.plain_slice().to_vec()
    }

    /// Every byte of a secret's scrambling blocks, padding included.
    #[cfg(windows)]
    fn resting_blocks(allocation: &SecretAllocation) -> Vec<u8> {
        let (address, capacity) = (allocation.address.as_ptr(), allocation.capacity);
        // SAFETY: the allocation holds `capacity` live bytes for this borrow.
        unsafe { std::slice::from_raw_parts(address, capacity) }.to_vec()
    }

    /// Lengths around the 16-byte block, so padding is exercised. Whole
    /// blocks are compared, as one scrambled byte matches by chance.
    #[cfg(windows)]
    #[test]
    fn windows_keys_stay_scrambled_between_views() {
        for length in [1, 15, 16, 17, 64, 65, 300] {
            let plain: Vec<u8> = (0..length).map(|index| (index % 251) as u8 + 1).collect();
            let key = SecretBytes::from_slice(&plain).unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(key.len(), length);
            let scrambled = resting_blocks(&key.0);
            let view = key.expose();
            assert_eq!(*view, plain[..], "length {length}");
            let unscrambled = resting_blocks(&key.0);
            drop(view);
            assert_ne!(scrambled, unscrambled, "length {length} rests plain");
            assert_ne!(
                resting_blocks(&key.0),
                unscrambled,
                "length {length} stays plain"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_secret_stays_plain_until_its_last_view_closes() {
        let key = SecretBytes::from_slice(&[0x5a; 32]).unwrap_or_else(|error| panic!("{error}"));
        let first = key.expose();
        let second = key.expose();
        drop(first);
        assert_eq!(*second, [0x5a; 32]);
        assert_eq!(resting_bytes(&key.0), [0x5a; 32]);
        drop(second);
        assert_ne!(resting_bytes(&key.0), [0x5a; 32]);
    }

    #[cfg(windows)]
    #[test]
    fn writes_through_a_view_are_scrambled_when_it_closes() {
        let mut key = SecretBytes::zeroed(32).unwrap_or_else(|error| panic!("{error}"));
        key.expose_mut().fill(0x3c);
        assert_ne!(resting_bytes(&key.0), [0x3c; 32]);
        assert_eq!(*key.expose(), [0x3c; 32]);
    }

    #[cfg(windows)]
    #[test]
    fn views_on_many_threads_share_one_secret() {
        let key = SecretBytes::from_slice(&[0x11; 48]).unwrap_or_else(|error| panic!("{error}"));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        assert_eq!(*key.expose(), [0x11; 48]);
                    }
                });
            }
        });
        assert_ne!(resting_bytes(&key.0), [0x11; 48]);
    }

    #[cfg(windows)]
    #[test]
    fn passwords_stay_scrambled_between_views() {
        let password =
            SecretString::new("correct horse".into()).unwrap_or_else(|error| panic!("{error}"));
        assert_ne!(resting_bytes(&password.0), b"correct horse");
        assert_eq!(&*password.expose(), "correct horse");
    }

    /// Payload buffers are written in place by streaming code and stay plain.
    #[test]
    fn bulk_buffers_are_never_scrambled() {
        let mut payload = SecretBytes::bulk_zeroed(32).expect("bulk buffer");
        payload.expose_mut().fill(0x77);
        assert_eq!(resting_bytes(&payload.0), [0x77; 32]);
    }

    /// The locking switch cannot move a key out of `memfd_secret` memory.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_keys_live_in_memfd_secret_memory_under_either_setting() {
        set_secret_memory_locking(false);
        let key = SecretBytes::from_slice(&[5; 32]);
        set_secret_memory_locking(true);
        let key = key.unwrap_or_else(|error| panic!("{error}"));
        assert!(key.is_locked());
        let address = key.expose().as_ptr() as usize;
        let maps = std::fs::read_to_string("/proc/self/maps").expect("read /proc/self/maps");
        let mapping = maps.lines().find(|line| {
            line.split_whitespace()
                .next()
                .and_then(|range| range.split_once('-'))
                .is_some_and(|(start, end)| {
                    usize::from_str_radix(start, 16).is_ok_and(|start| start <= address)
                        && usize::from_str_radix(end, 16).is_ok_and(|end| address < end)
                })
        });
        assert!(
            mapping.is_some_and(|line| line.contains("secretmem")),
            "the key's mapping is {mapping:?}, not memfd_secret memory"
        );
        // The mapping is shared, so a child forked without exec must not
        // get it: the kernel marks it "dc", do not copy on fork.
        let start = mapping
            .and_then(|line| line.split('-').next())
            .expect("the mapping's start");
        let smaps = std::fs::read_to_string("/proc/self/smaps").expect("read /proc/self/smaps");
        let flags = smaps
            .lines()
            .skip_while(|line| !line.starts_with(&format!("{start}-")))
            .find_map(|line| line.strip_prefix("VmFlags:"))
            .expect("the mapping's flags");
        assert!(
            flags.split_whitespace().any(|flag| flag == "dc"),
            "the key's mapping has the flags {flags}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn insufficient_locked_memory_is_an_error_in_a_child_process() {
        const CHILD: &str = "KEYMASON_TEST_LOCK_LIMIT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("insufficient_locked_memory_is_an_error_in_a_child_process")
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "{status}");
            return;
        }
        // A process with CAP_IPC_LOCK is exempt from the locked-memory limit.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let bits = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .unwrap();
        const CAP_IPC_LOCK: u64 = 1 << 14;
        if u64::from_str_radix(bits.trim(), 16).unwrap() & CAP_IPC_LOCK != 0 {
            return;
        }
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: only the isolated test process lowers its own limit.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
        let error = allocate_secret(1).unwrap_err();
        assert!(matches!(
            error.kind(),
            crate::ErrorKind::Environment(crate::Requirement::LockedMemory)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_pages_are_populated_before_the_first_copy() {
        let mut page = [1u8; 4096];
        // SAFETY: the whole array is exclusively writable.
        unsafe { populate_secret(page.as_mut_ptr().cast(), page.len()) }.unwrap();
        assert!(page.iter().all(|&byte| byte == 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_memfd_secret_names_the_kernel_requirement() {
        let error = memfd_secret_failure(&std::io::Error::from_raw_os_error(libc::ENOSYS));
        let message = error.message();
        assert!(message.contains("Linux 5.14"), "{message}");
        assert_eq!(
            error.kind(),
            crate::ErrorKind::Environment(crate::Requirement::MemfdSecret)
        );
        assert!(message.contains("secretmem.enable=1"), "{message}");
        assert!(
            message.contains("set_memfd_secret_required(false)"),
            "{message}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn locked_memory_replaces_memfd_secret_only_when_the_process_allows_it() {
        let missing = std::io::Error::from_raw_os_error(libc::ENOSYS);
        let refused = std::io::Error::from_raw_os_error(libc::EPERM);
        let other = std::io::Error::from_raw_os_error(libc::ENOMEM);
        assert!(accept_locked_memory(&missing, true).is_err());
        assert_eq!(accept_locked_memory(&missing, false), Ok(()));
        assert_eq!(accept_locked_memory(&refused, false), Ok(()));
        assert!(accept_locked_memory(&other, false).is_err());
    }
}
