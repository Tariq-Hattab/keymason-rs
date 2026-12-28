// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::Error;

/// The lowercase hexadecimal SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// The lowercase hexadecimal SHA-256 of the file at `path`.
pub(crate) fn sha256_file(path: &Path) -> Result<String, Error> {
    let mut file = fs::File::open(path).map_err(|error| Error::io(path.display(), &error))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|error| Error::io(path.display(), &error))?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Writes `bytes` to the new file `path`, readable only by its owner. An
/// existing file or link at `path` is an error. It is never followed or
/// replaced.
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|error| Error::io(path.display(), &error))?;
    std::io::Write::write_all(&mut file, bytes).map_err(|error| Error::io(path.display(), &error))
}

/// Creates the parents of `path` inside a private tree.
pub(crate) fn create_parent(path: &Path) -> Result<(), Error> {
    match path.parent() {
        Some(parent) => {
            fs::create_dir_all(parent).map_err(|error| Error::io(parent.display(), &error))
        }
        None => Ok(()),
    }
}

/// Every regular file under `root`, sorted.
pub(crate) fn files_under(root: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries =
            fs::read_dir(&directory).map_err(|error| Error::io(directory.display(), &error))?;
        for entry in entries {
            let entry = entry.map_err(|error| Error::io(directory.display(), &error))?;
            let kind = entry
                .file_type()
                .map_err(|error| Error::io(entry.path().display(), &error))?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Every directory under `root` whose name is `name`.
pub(crate) fn directories_named(root: &Path, name: &str) -> Result<Vec<PathBuf>, Error> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries =
            fs::read_dir(&directory).map_err(|error| Error::io(directory.display(), &error))?;
        for entry in entries {
            let entry = entry.map_err(|error| Error::io(directory.display(), &error))?;
            let kind = entry
                .file_type()
                .map_err(|error| Error::io(entry.path().display(), &error))?;
            if kind.is_dir() {
                if entry.file_name() == name {
                    found.push(entry.path());
                }
                pending.push(entry.path());
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Copies `source` to `destination` and confirms the copy's SHA-256. An
/// existing destination must already hold the same bytes. It is never replaced.
pub(crate) fn install_file(source: &Path, destination: &Path) -> Result<(), Error> {
    let digest = sha256_file(source)?;
    if destination.exists() {
        if !destination.is_file() || sha256_file(destination)? != digest {
            return Err(Error::new(format!(
                "Existing install artifact differs; preserve and inspect it: {}",
                destination.display()
            )));
        }
        return Ok(());
    }
    create_parent(destination)?;
    fs::copy(source, destination).map_err(|error| Error::io(destination.display(), &error))?;
    if sha256_file(destination)? != digest {
        return Err(Error::new(format!(
            "Install copy verification failed: {}",
            destination.display()
        )));
    }
    Ok(())
}

/// Copies every file under `stage_root` into `install` with [`install_file`].
pub(crate) fn install_tree(stage_root: &Path, install: &Path) -> Result<(), Error> {
    for source in files_under(stage_root)? {
        let relative = source
            .strip_prefix(stage_root)
            .map_err(|_| Error::new(format!("{} is outside the stage", source.display())))?;
        install_file(&source, &install.join(relative))?;
    }
    Ok(())
}

/// Copies the license and notice files at the top of `tree` into the new
/// folder `install/licenses/<name>`.
pub(crate) fn copy_notices(tree: &Path, install: &Path, name: &str) -> Result<(), Error> {
    let destination = install.join("licenses").join(name);
    create_parent(&destination)?;
    fs::create_dir(&destination).map_err(|error| Error::io(destination.display(), &error))?;
    let mut copied = 0;
    let entries = fs::read_dir(tree).map_err(|error| Error::io(tree.display(), &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| Error::io(tree.display(), &error))?;
        let upper = entry.file_name().to_string_lossy().to_uppercase();
        let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
        if is_file
            && ["LICENSE", "LICENCE", "NOTICE", "COPYRIGHT"]
                .iter()
                .any(|prefix| upper.starts_with(prefix))
        {
            let target = destination.join(entry.file_name());
            fs::copy(entry.path(), &target).map_err(|error| Error::io(target.display(), &error))?;
            copied += 1;
        }
    }
    if copied == 0 {
        return Err(Error::new(format!(
            "Source notices are missing: {}",
            tree.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::write_new;

    #[test]
    fn write_new_never_replaces_or_follows_an_existing_entry() {
        let folder = crate::test_utils::test_directory();
        let target = folder.path().join("target");
        std::fs::write(&target, b"original").unwrap();
        assert!(write_new(&target, b"new").is_err());
        #[cfg(unix)]
        {
            let link = folder.path().join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(write_new(&link, b"new").is_err());
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        write_new(&folder.path().join("fresh"), b"new").unwrap();
    }
}
