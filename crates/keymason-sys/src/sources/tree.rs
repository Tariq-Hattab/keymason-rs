// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! GitHub can repack a commit without changing its files. Pin the hash of
//! the extracted tree so a change in compression leaves the hash intact.
//!
//! The archive is a `.tar.gz` file whose members all sit in one top folder.
//! Each member below that folder gives one line, ending in a line feed:
//!
//! - `dir <path>` for a folder,
//! - `file <hash> <path>` for a regular file with no execute permission,
//! - `exec <hash> <path>` for a regular file with any execute permission,
//! - `link <hash> <path>` for a symbolic link.
//!
//! `<path>` is relative to the top folder, with `/` between names and no `/`
//! at the end. `<hash>` is the SHA-256 of the file's content or of the link's
//! target text, as 64 lowercase hexadecimal digits. The tree hash is the
//! SHA-256 of all lines, sorted by the bytes of their paths.
//!
//! Anything else in the archive is an error. That covers:
//!
//! - other member types
//! - a path outside the top folder
//! - a name that is empty, `.` or `..`, or holds `\` or a control character
//! - a path listed twice
//! - a member listed before its folder
//! - a link whose target is absolute, leaves the tree or passes through
//!   another link
//!
//! The unpacked archive may hold at most [`MAX_TREE_BYTES`] bytes in
//! [`MAX_TREE_MEMBERS`] members.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tar::{Archive, Entry, EntryType};

use crate::Error;
use crate::files::sha256_hex;

/// The most bytes an archive may unpack to, its member headers included.
const MAX_TREE_BYTES: usize = 128 << 20;

const MAX_TREE_MEMBERS: usize = 20_000;

enum Kind {
    Folder,
    File { executable: bool },
    Link(String),
}

/// A reader that fails once more than [`MAX_TREE_BYTES`] bytes come out of
/// `inner`.
struct Bounded<R> {
    inner: R,
    left: usize,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.left = self.left.checked_sub(count).ok_or_else(|| {
            std::io::Error::other(format!("it unpacks to more than {MAX_TREE_BYTES} bytes"))
        })?;
        Ok(count)
    }
}

type TreeEntry<'a, 'b> = Entry<'a, Bounded<GzDecoder<&'b [u8]>>>;

fn read_error(label: &str) -> impl Fn(std::io::Error) -> Error + '_ {
    move |error| Error::io(format!("Cannot read the {label} archive"), &error)
}

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.chars().any(|c| c == '\\' || c.is_control())
}

/// Fails unless the link at `path` resolves inside the tree without passing
/// through another link. `members` holds every member by its path.
fn check_link(
    members: &BTreeMap<String, Kind>,
    path: &str,
    target: &str,
) -> Result<(), &'static str> {
    if target.is_empty()
        || target.starts_with('/')
        || target.chars().any(|c| c == '\\' || c.is_control())
    {
        return Err("the link target is empty or absolute, or holds `\\` or a control character");
    }
    let mut resolved: Vec<&str> = path.split('/').collect();
    resolved.pop();
    for name in target.split('/') {
        match name {
            "" | "." => {}
            ".." => {
                if resolved.pop().is_none() {
                    return Err("the link target leaves the tree");
                }
            }
            name => {
                resolved.push(name);
                if let Some(Kind::Link(_)) = members.get(&resolved.join("/")) {
                    return Err("the link target passes through another link");
                }
            }
        }
    }
    Ok(())
}

/// Check every archive entry before passing it to `visit`. Paths are relative
/// to the top-level directory `root`.
fn walk<'b>(
    bytes: &'b [u8],
    root: &str,
    label: &str,
    mut visit: impl FnMut(&str, &Kind, &mut TreeEntry<'_, 'b>) -> Result<(), Error>,
) -> Result<(), Error> {
    let refuse = |path: &str, why: &str| {
        Error::new(format!("Refused {label} archive member {path:?}: {why}"))
    };
    let mut archive = Archive::new(Bounded {
        inner: GzDecoder::new(bytes),
        left: MAX_TREE_BYTES,
    });
    let mut members: BTreeMap<String, Kind> = BTreeMap::new();
    let mut root_seen = false;
    let mut count = 0_usize;
    for entry in archive.entries().map_err(read_error(label))? {
        let mut entry = entry.map_err(read_error(label))?;
        count += 1;
        if count > MAX_TREE_MEMBERS {
            return Err(Error::new(format!(
                "The {label} archive holds more than {MAX_TREE_MEMBERS} members"
            )));
        }
        let entry_type = entry.header().entry_type();
        if matches!(entry_type, EntryType::XGlobalHeader | EntryType::XHeader) {
            continue;
        }
        let path = String::from_utf8(entry.path_bytes().into_owned())
            .map_err(|error| refuse(&String::from_utf8_lossy(error.as_bytes()), "not UTF-8"))?;
        let trimmed = match path.strip_suffix('/') {
            Some(folder) if entry_type.is_dir() => folder,
            _ => path.as_str(),
        };
        let relative = if trimmed == root {
            ""
        } else {
            trimmed
                .strip_prefix(root)
                .and_then(|rest| rest.strip_prefix('/'))
                .ok_or_else(|| refuse(&path, "outside the top folder"))?
        };
        if relative.is_empty() {
            if root_seen || !entry_type.is_dir() {
                return Err(refuse(
                    &path,
                    "the top folder must be listed once, as a folder",
                ));
            }
            root_seen = true;
            continue;
        }
        if !root_seen {
            return Err(refuse(&path, "listed before the top folder"));
        }
        if !relative.split('/').all(plain_name) {
            return Err(refuse(
                &path,
                "a name is empty, `.` or `..`, or holds `\\` or a control character",
            ));
        }
        let folders_listed = relative
            .match_indices('/')
            .all(|(end, _)| matches!(members.get(&relative[..end]), Some(Kind::Folder)));
        if !folders_listed {
            return Err(refuse(&path, "its folder is not listed before it"));
        }
        if members.contains_key(relative) {
            return Err(refuse(&path, "listed twice"));
        }
        let kind = if entry_type.is_dir() {
            Kind::Folder
        } else if entry_type.is_file() {
            let mode = entry.header().mode().map_err(read_error(label))?;
            Kind::File {
                executable: mode & 0o111 != 0,
            }
        } else if entry_type.is_symlink() {
            let target = entry
                .link_name_bytes()
                .map(|target| target.into_owned())
                .unwrap_or_default();
            Kind::Link(
                String::from_utf8(target)
                    .map_err(|_| refuse(&path, "the link target is not UTF-8"))?,
            )
        } else {
            return Err(refuse(
                &path,
                "not a regular file, a folder or a symbolic link",
            ));
        };
        visit(relative, &kind, &mut entry)?;
        members.insert(relative.to_owned(), kind);
    }
    if !root_seen {
        return Err(Error::new(format!(
            "The {label} archive has no top folder {root}"
        )));
    }
    for (path, kind) in &members {
        if let Kind::Link(target) = kind {
            check_link(&members, path, target).map_err(|why| refuse(path, why))?;
        }
    }
    Ok(())
}

/// Compute the tree hash relative to the archive's top-level directory `root`.
pub(crate) fn tree_sha256(bytes: &[u8], root: &str, label: &str) -> Result<String, Error> {
    let mut lines = BTreeMap::new();
    walk(bytes, root, label, |path, kind, entry| {
        let line = match kind {
            Kind::Folder => format!("dir {path}\n"),
            Kind::File { executable } => {
                let mut hasher = Sha256::new();
                std::io::copy(entry, &mut hasher).map_err(read_error(label))?;
                let kind = if *executable { "exec" } else { "file" };
                format!("{kind} {:x} {path}\n", hasher.finalize())
            }
            Kind::Link(target) => format!("link {} {path}\n", sha256_hex(target.as_bytes())),
        };
        lines.insert(path.to_owned(), line);
        Ok(())
    })?;
    let mut hasher = Sha256::new();
    for line in lines.values() {
        hasher.update(line.as_bytes());
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Repeat the checks from [`tree_sha256`] during extraction. The build needs
/// only directories and regular files, so skip links. Return the extracted
/// root inside the new destination.
pub(crate) fn extract_tree(
    bytes: &[u8],
    destination: &Path,
    root: &str,
    label: &str,
) -> Result<PathBuf, Error> {
    walk(bytes, root, label, |path, kind, entry| {
        if let Kind::Link(_) = kind {
            return Ok(());
        }
        if entry.unpack_in(destination).map_err(read_error(label))? {
            Ok(())
        } else {
            Err(Error::new(format!("Unsafe {label} archive member: {path}")))
        }
    })?;
    let tree = destination.join(root);
    if !tree.is_dir() {
        return Err(Error::new(format!(
            "The {label} archive unpacked no top folder {root}"
        )));
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tar::{EntryType, Header};

    use super::{MAX_TREE_BYTES, MAX_TREE_MEMBERS, extract_tree, tree_sha256};

    const ROOT: &str = "pkg-0123";

    enum Member<'a> {
        Folder,
        File(&'a [u8]),
        Executable(&'a [u8]),
        Link(&'a str),
        HardLink(&'a str),
        Fifo,
    }

    /// Preserve names and link targets verbatim so invalid paths reach the
    /// archive reader.
    fn archive(members: &[(&str, Member<'_>)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (path, member) in members {
            let (kind, mode, data, link): (EntryType, u32, &[u8], &str) = match member {
                Member::Folder => (EntryType::Directory, 0o775, b"", ""),
                Member::File(data) => (EntryType::Regular, 0o664, data, ""),
                Member::Executable(data) => (EntryType::Regular, 0o775, data, ""),
                Member::Link(target) => (EntryType::Symlink, 0o777, b"", target),
                Member::HardLink(target) => (EntryType::Link, 0o664, b"", target),
                Member::Fifo => (EntryType::Fifo, 0o664, b"", ""),
            };
            let mut header = Header::new_ustar();
            header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
            header.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
            header.set_entry_type(kind);
            header.set_mode(mode);
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder.append(&header, data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    type Tree = Vec<(&'static str, Member<'static>)>;

    /// A change to a test tree, after its name.
    type Change = (&'static str, fn(&mut Tree));

    fn base() -> Tree {
        vec![
            ("pkg-0123/", Member::Folder),
            ("pkg-0123/README", Member::File(b"hello\n")),
            ("pkg-0123/bin/", Member::Folder),
            ("pkg-0123/bin/run.sh", Member::Executable(b"#!/bin/sh\n")),
            ("pkg-0123/bin/top", Member::Link("../")),
            ("pkg-0123/empty/", Member::Folder),
        ]
    }

    fn hash(members: &[(&str, Member<'_>)]) -> Result<String, String> {
        tree_sha256(&archive(members), ROOT, "test").map_err(|error| error.to_string())
    }

    /// The value comes from a separate Python script that follows the
    /// definition in the module documentation.
    #[test]
    fn hashes_a_small_tree_to_its_known_value() {
        assert_eq!(
            hash(&base()).unwrap(),
            "53d20bed0f800285addc4254fee1e04813b0167bb5b890f6f35daa5217ee0e47"
        );
    }

    #[test]
    fn a_changed_or_added_member_changes_the_hash() {
        let pinned = hash(&base()).unwrap();
        let changes: [Change; 6] = [
            ("changed file", |tree| {
                tree[1].1 = Member::File(b"hello!\n");
            }),
            ("added file", |tree| {
                tree.push(("pkg-0123/empty/new.c", Member::File(b"")));
            }),
            ("added folder", |tree| {
                tree.push(("pkg-0123/bin/more/", Member::Folder));
            }),
            ("execute bit", |tree| {
                tree[1].1 = Member::Executable(b"hello\n");
            }),
            ("link target", |tree| {
                tree[4].1 = Member::Link("..");
            }),
            ("renamed file", |tree| {
                tree[1].0 = "pkg-0123/README.md";
            }),
        ];
        for (name, change) in changes {
            let mut tree = base();
            change(&mut tree);
            assert_ne!(hash(&tree).as_deref(), Ok(pinned.as_str()), "{name}");
        }
    }

    #[test]
    fn rejects_a_link_that_leaves_the_tree() {
        for (path, target) in [
            ("pkg-0123/bin/up", "../../x"),
            ("pkg-0123/up", ".."),
            ("pkg-0123/bin/abs", "/etc/passwd"),
            ("pkg-0123/bin/through", "top/../.."),
            ("pkg-0123/bin/to-link", "top"),
            ("pkg-0123/bin/back", "..\\.."),
            ("pkg-0123/bin/empty-target", ""),
        ] {
            let mut tree = base();
            tree.push((path, Member::Link(target)));
            let error = hash(&tree).unwrap_err();
            assert!(error.contains("link"), "{path} -> {target}: {error}");
        }
    }

    #[test]
    fn rejects_members_that_are_not_files_folders_or_links_inside_the_root() {
        let cases: [(&str, Member<'_>); 9] = [
            ("pkg-0123/hard", Member::HardLink("pkg-0123/README")),
            ("pkg-0123/pipe", Member::Fifo),
            ("pkg-0123/../x", Member::File(b"")),
            ("pkg-0123/./x", Member::File(b"")),
            ("other/x", Member::File(b"")),
            ("/pkg-0123/x", Member::File(b"")),
            ("pkg-0123/README", Member::File(b"again\n")),
            ("pkg-0123/README/x", Member::File(b"")),
            ("pkg-0123/missing/x", Member::File(b"")),
        ];
        for (path, member) in cases {
            let mut tree = base();
            tree.push((path, member));
            assert!(hash(&tree).is_err(), "{path}");
        }
        let mut tree = base();
        tree.remove(0);
        assert!(hash(&tree).is_err(), "no root folder");
        tree = base();
        tree.push(("pkg-0123/a\\b", Member::File(b"")));
        assert!(hash(&tree).is_err(), "backslash");
        tree = base();
        tree.push(("pkg-0123/a\nb", Member::File(b"")));
        assert!(hash(&tree).is_err(), "line feed");
    }

    #[test]
    fn rejects_an_archive_beyond_the_bounds() {
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        let mut folder = Header::new_ustar();
        folder.set_path("pkg-0123/").unwrap();
        folder.set_entry_type(EntryType::Directory);
        folder.set_mode(0o775);
        folder.set_size(0);
        folder.set_cksum();
        builder.append(&folder, &b""[..]).unwrap();
        let mut file = Header::new_ustar();
        file.set_path("pkg-0123/zeros").unwrap();
        file.set_mode(0o664);
        file.set_size(MAX_TREE_BYTES as u64 + 1);
        file.set_cksum();
        let zeros = std::io::repeat(0).take(MAX_TREE_BYTES as u64 + 1);
        builder.append(&file, zeros).unwrap();
        let large = builder.into_inner().unwrap().finish().unwrap();
        let error = tree_sha256(&large, ROOT, "test").unwrap_err().to_string();
        assert!(error.contains("bytes"), "{error}");

        let names: Vec<String> = std::iter::once("pkg-0123/".to_owned())
            .chain((0..MAX_TREE_MEMBERS).map(|i| format!("pkg-0123/{i}/")))
            .collect();
        let named: Vec<(&str, Member<'_>)> = names
            .iter()
            .map(|path| (path.as_str(), Member::Folder))
            .collect();
        let error = hash(&named).unwrap_err();
        assert!(error.contains("members"), "{error}");
    }

    #[test]
    fn extracts_files_and_folders_and_leaves_links_out() {
        let parent = crate::test_utils::test_directory();
        let destination = parent.path().join("tree");
        std::fs::create_dir(&destination).unwrap();
        let tree = extract_tree(&archive(&base()), &destination, ROOT, "test").unwrap();
        assert_eq!(tree, destination.join(ROOT));
        assert_eq!(std::fs::read(tree.join("README")).unwrap(), b"hello\n");
        assert_eq!(
            std::fs::read(tree.join("bin/run.sh")).unwrap(),
            b"#!/bin/sh\n"
        );
        assert!(tree.join("empty").is_dir());
        assert!(std::fs::symlink_metadata(tree.join("bin/top")).is_err());

        let mut escaping = base();
        escaping.push(("pkg-0123/bin/up", Member::Link("../../x")));
        let other = parent.path().join("other");
        std::fs::create_dir(&other).unwrap();
        assert!(extract_tree(&archive(&escaping), &other, ROOT, "test").is_err());
    }
}
