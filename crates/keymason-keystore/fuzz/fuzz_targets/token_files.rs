// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Exercise both readers of a damaged token file. Format 1 passes the file
//! to SoftHSM2. Format 2 checks it against the keystore's file list first.
//!
//! Set `KEYMASON_FUZZ_SOFTHSM2_MODULE` to an AddressSanitizer build of
//! SoftHSM2 to catch memory errors in the module itself.

#![no_main]

use keymason_keystore::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::token_files(data));
