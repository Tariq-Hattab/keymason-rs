// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Check that SoftHSM2 reads the exact token directory Keymason wrote
//! even when the path contains settings delimiters or whitespace.

#![no_main]

use keymason_keystore::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::settings_path(data));
