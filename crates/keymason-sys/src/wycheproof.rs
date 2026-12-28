// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::Error;
use crate::files::{copy_notices, create_parent};
use crate::openssl::Context;
use crate::protection::create_private_directory;
use crate::sources::{GithubSource, Inputs, apply_declared_patches, extract_tree};

/// The folder of the vector files, below the install root.
pub(crate) const VECTORS: &str = "share/wycheproof/testvectors_v1";

/// Unpacks the Wycheproof archive that `source` pins, and moves its
/// `testvectors_v1` folder and its license into the install.
pub(crate) fn install_wycheproof(
    cx: &Context,
    source: &GithubSource,
    inputs: &Inputs,
) -> Result<(), Error> {
    let folder = cx.build.join("wycheproof");
    create_private_directory(&folder)?;
    let tree = extract_tree(&inputs.wycheproof, &folder, &source.root, "Wycheproof")?;
    apply_declared_patches(&tree, &source.patches, inputs, cx.platform.host)?;
    copy_notices(
        &tree,
        &cx.install,
        &format!("wycheproof-{}", source.version),
    )?;
    let vectors = cx.install.join(VECTORS);
    create_parent(&vectors)?;
    std::fs::rename(tree.join("testvectors_v1"), &vectors)
        .map_err(|error| Error::io(vectors.display(), &error))
}
