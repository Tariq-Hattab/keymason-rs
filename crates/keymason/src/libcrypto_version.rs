// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The pinned libcrypto version. Shared by the build script and runtime startup.

/// Patched libcrypto/default-provider source used by every supported build.
pub(crate) const EXPECTED_LIBCRYPTO_VERSION: &str = "3.5.9";
