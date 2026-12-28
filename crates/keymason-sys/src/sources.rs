// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

mod extract;
mod inputs;
mod manifest;
mod tree;

pub(crate) use extract::extract_openssl;
pub(crate) use inputs::{Inputs, apply_declared_patches, verify_inputs};
pub(crate) use manifest::{GithubSource, MANIFEST, Manifest, OpensslSource};
pub(crate) use tree::extract_tree;
