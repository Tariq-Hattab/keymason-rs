// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Exercise slot unlocking and body parsing even when the input would fail
//! the checksum. The first byte selects a complete file, a first line with
//! a recomputed checksum or a body sealed with the test master key.

#![no_main]

use keymason_keystore::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::open_file(data));
