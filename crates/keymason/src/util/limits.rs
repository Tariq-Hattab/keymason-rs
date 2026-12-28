// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Process-wide defaults apply until [`ResourceLimits::configure`] runs.

/// Maximum allowed length of a hex-encoded key string.
pub(crate) const MAX_KEY_HEX_CHARS: usize = 1024;

use std::io::Read;
use std::sync::{PoisonError, RwLock};
use zeroize::Zeroizing;

/// Allocation granularity for the shared secret-memory arena.
pub(crate) const SECRET_ARENA_SLOT_BYTES: usize = 64;
/// Size in bytes of the locked arena that holds small secrets.
///
/// A whole number of slots. The arena can exist before limits are configured,
/// so its size is fixed.
pub(crate) const SECURE_ARENA_BYTES: usize = 1024 * 1024;
const _: () =
    assert!(SECURE_ARENA_BYTES > 0 && SECURE_ARENA_BYTES.is_multiple_of(SECRET_ARENA_SLOT_BYTES));

/// Process-wide limits on input size and computational work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum input bytes per operation.
    pub max_input_bytes: u64,
    /// Maximum bytes per secret, including keys and passwords.
    pub max_secret_input_bytes: u64,
    /// Maximum passphrases per key.
    pub max_passphrases: usize,
    /// Timeout in seconds for a provider cache lock or helper process.
    pub helper_timeout_secs: u64,
    /// Iteration limit per call to Password-Based Key Derivation Function 2
    /// (PBKDF2) or a key-based key derivation function (KBKDF).
    pub max_kdf_iterations: u64,
    /// Total pseudo-random function (PRF) calls allowed across all output
    /// blocks of one PBKDF2 derivation.
    pub max_pbkdf2_prf_calls: u64,
}

static ACTIVE: RwLock<ResourceLimits> = RwLock::new(ResourceLimits::DEFAULT);

impl ResourceLimits {
    /// Defaults used until [`ResourceLimits::configure`] runs.
    pub const DEFAULT: Self = Self {
        max_input_bytes: 16 * 1024 * 1024,
        max_secret_input_bytes: 4096,
        max_passphrases: 16,
        helper_timeout_secs: 60,
        max_kdf_iterations: 600_000,
        // Allows one output block at 600,000 iterations.
        max_pbkdf2_prf_calls: 600_000,
    };

    /// Returns the configured limits or [`Self::DEFAULT`].
    #[must_use]
    pub fn active() -> Self {
        *ACTIVE.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts `limits` in force for the rest of the process.
    ///
    /// # Errors
    ///
    /// Reject zero limits and values outside the platform's address range.
    /// Keep the previous limits on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use keymason::ResourceLimits;
    ///
    /// ResourceLimits::configure(ResourceLimits {
    ///     helper_timeout_secs: 30,
    ///     ..ResourceLimits::DEFAULT
    /// })
    /// .unwrap();
    /// assert!(ResourceLimits::configure(ResourceLimits {
    ///     max_passphrases: 0,
    ///     ..ResourceLimits::DEFAULT
    /// })
    /// .is_err());
    /// ```
    pub fn configure(limits: Self) -> Result<(), crate::Error> {
        for (setting, value) in [
            ("max_input_bytes", limits.max_input_bytes),
            ("max_secret_input_bytes", limits.max_secret_input_bytes),
            ("max_passphrases", limits.max_passphrases as u64),
            ("helper_timeout_secs", limits.helper_timeout_secs),
            ("max_kdf_iterations", limits.max_kdf_iterations),
            ("max_pbkdf2_prf_calls", limits.max_pbkdf2_prf_calls),
        ] {
            if value == 0 || usize::try_from(value).is_err() {
                return Err(crate::Error::from(format!(
                    "Resource limit {setting} ({value}) must be a positive integer within the platform address range."
                )));
            }
        }
        *ACTIVE.write().unwrap_or_else(PoisonError::into_inner) = limits;
        Ok(())
    }
}

/// `read_to_end` can reallocate without wiping the old storage. Wipe the
/// previous buffer whenever the input grows.
pub(crate) fn read_bounded(
    mut reader: impl Read,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    let limit = usize::try_from(max_bytes).map_err(|_| "Input limit overflow.".to_string())?;
    let mut bytes = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let count = match reader.read(chunk.as_mut_slice()) {
            Ok(0) => return Ok(bytes),
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("Failed to read {label}: {error}").into()),
        };
        if count > limit - bytes.len() {
            return Err(format!("{label} exceeds its configured byte limit ({max_bytes}).").into());
        }
        if bytes.capacity() - bytes.len() < count {
            let capacity = (bytes.len() + count)
                .max(bytes.capacity().saturating_mul(2))
                .min(limit);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&bytes);
            bytes = grown;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns one interruption, then at most 1000 bytes per read.
    struct Interrupting<'a> {
        data: &'a [u8],
        interrupted: bool,
    }

    impl Read for Interrupting<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let count = self.data.len().min(buffer.len()).min(1000);
            buffer[..count].copy_from_slice(&self.data[..count]);
            self.data = &self.data[count..];
            Ok(count)
        }
    }

    #[test]
    fn bounded_reads_keep_every_byte_up_to_the_limit_and_reject_one_more() {
        fn reader(data: &[u8]) -> Interrupting<'_> {
            Interrupting {
                data,
                interrupted: false,
            }
        }
        let data: Vec<u8> = (0..20_000u32).map(|value| (value % 251) as u8).collect();
        let read = read_bounded(reader(&data), 20_000, "test input").unwrap();
        assert_eq!(read.as_slice(), data.as_slice());
        assert!(read.capacity() <= 20_000);
        let error = read_bounded(reader(&data), 19_999, "test input").unwrap_err();
        assert!(
            error
                .message()
                .contains("exceeds its configured byte limit"),
            "{error}"
        );
        assert!(
            read_bounded(std::io::empty(), 1, "test input")
                .unwrap()
                .is_empty()
        );
    }

    /// The test tries only values that are rejected, so the limits of
    /// parallel tests stay.
    #[test]
    fn configured_limits_stay_positive() {
        for (setting, limits) in [
            (
                "max_input_bytes",
                ResourceLimits {
                    max_input_bytes: 0,
                    ..ResourceLimits::DEFAULT
                },
            ),
            (
                "max_passphrases",
                ResourceLimits {
                    max_passphrases: 0,
                    ..ResourceLimits::DEFAULT
                },
            ),
        ] {
            let error = ResourceLimits::configure(limits).unwrap_err().to_string();
            assert!(
                error.contains(&format!("{setting} (0) must be a positive integer")),
                "{error}"
            );
        }
        assert_eq!(ResourceLimits::active(), ResourceLimits::DEFAULT);
    }
}
