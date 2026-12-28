// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

pub(crate) fn maximum_input() -> Result<usize, crate::Error> {
    usize::try_from(crate::util::limits::ResourceLimits::active().max_input_bytes)
        .map_err(|_| "Input limit cannot be represented on this platform.".into())
}

pub(crate) fn maximum_secret() -> Result<usize, crate::Error> {
    usize::try_from(crate::util::limits::ResourceLimits::active().max_secret_input_bytes)
        .map_err(|_| "Secret input limit cannot be represented on this platform.".into())
}

pub(crate) fn checked_output_size(size: usize) -> Result<(), crate::Error> {
    if size == 0 || size > maximum_input()? {
        return Err("Requested output size must be positive and within max_input_bytes.".into());
    }
    Ok(())
}
