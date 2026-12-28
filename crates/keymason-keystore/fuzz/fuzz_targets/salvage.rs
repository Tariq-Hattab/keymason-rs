// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Exercise recovery from damaged files with `Keystore::salvage`. Use the
//! same input formats as `open_file` so both targets can share seeds.

#![no_main]

use keymason_keystore::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::salvage(data));
