// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Check that decryption and tag verification reject changes to the
//! version, nonce, ciphertext or tag.

#![no_main]

use keymason_keystore::Keystore;
use keymason_keystore::fuzzing;
use libfuzzer_sys::fuzz_target;

thread_local! {
    /// The keystore stays open for the whole run.
    static STORE: Keystore<'static> = fuzzing::open_shared();
}

fuzz_target!(|data: &[u8]| STORE.with(|store| fuzzing::sealed_values(store, data)));
