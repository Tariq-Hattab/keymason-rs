// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

use crate::Error;

/// Whether `path` is relative, has no `..`, and starts with `root`.
fn inside_root(path: &Path, root: &str) -> bool {
    let mut components = path.components();
    components.next() == Some(Component::Normal(root.as_ref()))
        && components.all(|component| matches!(component, Component::Normal(_)))
}

fn archive_error(label: &str) -> impl Fn(std::io::Error) -> Error + '_ {
    move |error| Error::io(format!("Cannot read the {label} archive"), &error)
}

/// Extracts the `.tar.gz` `bytes` named `label` into the new folder
/// `destination` and returns its `root` tree. Only regular files and folders
/// are accepted.
fn extract_tar_gz(
    bytes: &[u8],
    destination: &Path,
    root: &str,
    label: &str,
) -> Result<PathBuf, Error> {
    let mut archive = Archive::new(GzDecoder::new(bytes));
    let entries = archive.entries().map_err(archive_error(label))?;
    for entry in entries {
        let mut entry = entry.map_err(archive_error(label))?;
        let kind = entry.header().entry_type();
        if matches!(kind, EntryType::XGlobalHeader | EntryType::XHeader) {
            continue;
        }
        let path = entry.path().map_err(archive_error(label))?.into_owned();
        if !(kind.is_file() || kind.is_dir()) || !inside_root(&path, root) {
            return Err(Error::new(format!(
                "Unsupported {label} archive member: {}",
                path.display()
            )));
        }
        if !entry.unpack_in(destination).map_err(archive_error(label))? {
            return Err(Error::new(format!(
                "Unsafe {label} archive member: {}",
                path.display()
            )));
        }
    }
    let tree = destination.join(root);
    if !tree.is_dir() {
        return Err(Error::new(format!(
            "The pinned {label} archive layout differs"
        )));
    }
    Ok(tree)
}

/// Extracts the OpenSSL release tarball `bytes` into the new folder
/// `destination` and returns the `openssl-<version>` tree.
pub(crate) fn extract_openssl(
    bytes: &[u8],
    destination: &Path,
    version: &str,
) -> Result<PathBuf, Error> {
    extract_tar_gz(bytes, destination, &format!("openssl-{version}"), "OpenSSL")
}

#[cfg(test)]
mod tests {
    use super::inside_root;
    use std::path::Path;

    #[test]
    fn rejects_paths_outside_the_root() {
        assert!(inside_root(
            Path::new("openssl-3.5.9/crypto/x.c"),
            "openssl-3.5.9"
        ));
        assert!(!inside_root(
            Path::new("openssl-3.5.9/../x.c"),
            "openssl-3.5.9"
        ));
        assert!(!inside_root(Path::new("other/x.c"), "openssl-3.5.9"));
    }
}
