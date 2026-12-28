// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Check that fingerprints distinguish different attribute boundaries.
//! Verify the encoding of curve points and the lengths of both components
//! of a hybrid public key.

#![no_main]

use keymason_keystore::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::token_values(data));
