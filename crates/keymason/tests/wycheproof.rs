// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Run the [Wycheproof vectors](https://github.com/C2SP/wycheproof) under
//! both library policies. The `decisions` table resolves cases marked
//! `acceptable` and records why the API cannot run some cases.
//!
//! Count policy rejections separately from passes. Check which rule caused
//! each rejection. Use `--nocapture` for counts by file and policy.

#[path = "wycheproof/decisions.rs"]
mod decisions;
#[path = "wycheproof/encoding.rs"]
mod encoding;
#[path = "wycheproof/harness.rs"]
mod harness;
#[path = "wycheproof/public_key.rs"]
mod public_key;
#[path = "wycheproof/symmetric.rs"]
mod symmetric;
#[path = "wycheproof/vectors.rs"]
mod vectors;

#[test]
fn every_wycheproof_case_gives_the_expected_result_in_both_modes() {
    harness::run();
}
