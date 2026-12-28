// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

#[derive(Clone, Copy)]
enum Opening {
    Read,
    Append,
    ReadWrite,
}

#[derive(Clone, Copy)]
enum Access {
    Secret,
    Immutable,
    /// Extend `Immutable` to cover removal of directory entries and
    /// permissions inherited by new entries. Existing handles may still allow
    /// writes.
    Unshared,
    Ancestor,
}

/// Ancestor checks stop here for paths inside the verified directory. See
/// [`set_private_boundary`].
static PRIVATE_BOUNDARY: OnceLock<PathBuf> = OnceLock::new();

/// Windows path limit in UTF-16 code units without the long-path prefix.
#[cfg(windows)]
const WINDOWS_PATH_UNITS: usize = 259;
/// Windows reserves space for a 12-character file name when creating a directory.
#[cfg(windows)]
const WINDOWS_FOLDER_UNITS: usize = WINDOWS_PATH_UNITS - 12;

/// Set the root of a verified private directory tree. Check its ancestors
/// first because subsequent checks inside the tree stop at this boundary.
pub fn set_private_boundary(path: &Path) -> Result<(), crate::Error> {
    let absolute = absolute_path(path)?;
    match PRIVATE_BOUNDARY.set(absolute.clone()) {
        Ok(()) => Ok(()),
        Err(_) if PRIVATE_BOUNDARY.get() == Some(&absolute) => Ok(()),
        Err(_) => Err("The private directory boundary is already set to another path.".into()),
    }
}

/// Stop at the private boundary for paths inside it. Otherwise check ancestors
/// up to the filesystem root.
fn inspected_ancestors(path: &Path) -> Vec<&Path> {
    let boundary = PRIVATE_BOUNDARY.get();
    let mut ancestors = Vec::new();
    for ancestor in path.ancestors() {
        ancestors.push(ancestor);
        if boundary.is_some_and(|boundary| ancestor == boundary) {
            break;
        }
    }
    ancestors
}

/// Creates a new regular file at `path` that only this account can read and
/// write, opened for reading and writing.
///
/// Enable `check_ancestors` to check every parent directory. Otherwise the
/// immediate parent must be a directory that is not a link, as for
/// [`replace_file`].
///
/// # Errors
/// - if the file exists
/// - if the path is a link, or refers to a device
/// - if the folder is a link
/// - on Windows, if the path resolves outside an ordinary local drive-letter
///   path, uses a device or verbatim prefix, or crosses any reparse point
/// - with `check_ancestors`, if another account can change a folder above it
pub fn create_restricted_file(path: &Path, check_ancestors: bool) -> Result<File, crate::Error> {
    let _parent = held_parent(path, check_ancestors)?;
    create_file(path, false).map_err(|e| file_error(path, e))
}

#[cfg(test)]
pub fn create_restricted(path: &Path) -> Result<(), crate::Error> {
    create_restricted_file(path, true).map(drop)
}

/// Opens the existing regular file at `path` for reading, after checking that
/// only this account can read or change it. `check_ancestors` works as for
/// [`create_restricted_file`].
///
/// # Errors
/// - if the file is missing, a link, hard-linked or not a regular file
/// - if another account can read or change it
/// - if the folder is a link
/// - with `check_ancestors`, if another account can change a folder above it
pub fn open_restricted_file(path: &Path, check_ancestors: bool) -> Result<File, crate::Error> {
    let _parent = held_parent(path, check_ancestors)?;
    Ok(open_checked(path, Opening::Read, false, Access::Secret).map_err(|e| describe(path, e))?)
}

/// Opens a single-link regular file for reading without following a final
/// link.
///
/// Use for inputs that may be public. The caller must check the parent
/// directory separately.
///
/// # Errors
/// Returns an I/O error for an invalid path, link, non-file or failed open.
pub fn open_regular_file(path: &Path) -> io::Result<File> {
    let path = absolute_path(path).map_err(|e| invalid(e.to_string()))?;
    let file = open_nofollow(&path, Opening::Read, false, false)?;
    reject_link(&file.metadata()?)?;
    check_regular_file(&file)?;
    Ok(file)
}

/// Open an existing regular file for reading and writing. Apply the checks
/// from [`open_restricted_file`] to the same handle.
///
/// The open never follows a final link. On Unix it uses `O_NOFOLLOW`. On
/// Windows it opens a reparse point as itself, and the checks then reject it.
///
/// # Errors
/// Returns an error in the cases that [`open_restricted_file`] lists.
pub fn open_restricted_read_write(
    path: &Path,
    check_ancestors: bool,
) -> Result<File, crate::Error> {
    let _parent = held_parent(path, check_ancestors)?;
    Ok(
        open_checked(path, Opening::ReadWrite, false, Access::Secret)
            .map_err(|e| describe(path, e))?,
    )
}

pub fn open_restricted_append(path: &Path) -> Result<File, crate::Error> {
    let _parent = checked_parent(path)?;
    match create_file(path, true) {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            open_checked(path, Opening::Append, false, Access::Secret)
                .map_err(|e| describe(path, e).into())
        }
        Err(error) => Err(describe(path, error).into()),
    }
}

/// Opens a regular file after [`check_immutable_file`] succeeds.
///
/// On Windows, keep the handle open until the loader opens the same path.
/// The handle blocks writes, renames and deletion during that interval.
///
/// # Errors
/// Returns an error in the cases that [`check_immutable_file`] lists.
pub fn open_immutable_file(path: &Path) -> Result<File, crate::Error> {
    let _parent = checked_parent(path)?;
    open_checked(path, Opening::Read, false, Access::Immutable)
        .map_err(|e| describe(path, e).into())
}

/// Checks every folder above `root`, by its resolved path, as OpenSSH
/// `StrictModes` does:
///
/// - On Unix, each belongs to root or this account, and only its owner can
///   write it. A sticky folder that root owns, like `/tmp`, also passes.
/// - On Windows, each belongs to a trusted account. No other account may
///   delete it, delete its children, or change its owner or permissions.
///
/// Returns the resolved path, so later paths under it contain only folders
/// and files.
///
/// # Errors
/// Returns an error if `root` can't be resolved or a folder above it fails
/// the check.
pub(crate) fn check_folders_above(root: &Path) -> Result<PathBuf, crate::Error> {
    // OpenSSL's Windows loader takes no \\?\ path, which canonicalize returns.
    #[cfg(windows)]
    let resolved = dunce::canonicalize(root);
    #[cfg(not(windows))]
    let resolved = std::fs::canonicalize(root);
    let resolved = resolved.map_err(|e| describe(root, e))?;
    for folder in resolved.ancestors().skip(1) {
        open_checked(folder, Opening::Read, true, Access::Ancestor)
            .map_err(|e| describe(folder, e))?;
    }
    Ok(resolved)
}

/// Check whether another account could rename or replace entries in this
/// directory. The same check applies to each ancestor of an installed library.
///
/// - On Unix, it belongs to root or this account, and only its owner can
///   write it. A sticky folder that root owns, like `/tmp`, also passes.
/// - On Windows, it belongs to a trusted account. No other account may
///   delete it, delete its children, or change its owner or permissions.
///
/// # Errors
/// Returns an error if `folder` is missing, a link or reparse point, or fails
/// the check.
pub fn check_folder(folder: &Path) -> Result<(), crate::Error> {
    let folder = absolute_path(folder)?;
    open_checked(&folder, Opening::Read, true, Access::Ancestor)
        .map(drop)
        .map_err(|e| describe(&folder, e).into())
}

/// Check a directory where a helper searches for programs by name, including
/// entries on `PATH`.
///
/// Another account could substitute a program by adding, deleting or renaming
/// entries. Apply the directory rules from [`check_unshared_tree`] and require
/// each ancestor to pass [`check_folder`]. Return the resolved directory path.
///
/// # Errors
/// Returns an error if `folder` can't be resolved or fails a check.
pub fn check_search_folder(folder: &Path) -> Result<PathBuf, crate::Error> {
    let resolved = check_folders_above(folder)?;
    open_checked(&resolved, Opening::Read, true, Access::Unshared)
        .map_err(|e| describe(&resolved, e))?;
    Ok(resolved)
}

/// Checks that only this account, administrators and the system can change
/// the regular file at `path`, or the folders above it. A helper program
/// that this process is about to start gets this check.
///
/// # Errors
/// - if the file is missing, a link or reparse point, or other than a
///   regular file
/// - if another account can change it or a folder above it
/// - on Windows, while another handle has the file open for writing
pub fn check_immutable_file(path: &Path) -> Result<(), crate::Error> {
    open_immutable_file(path).map(drop)
}

/// Create or verify a private directory. The caller must check its ancestors
/// separately.
pub fn ensure_own_private_directory(path: &Path) -> Result<(), crate::Error> {
    let absolute = absolute_path(path)?;
    if let Some(parent) = absolute.parent()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|error| describe(parent, error))?;
    }
    match create_directory(&absolute) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(describe(&absolute, error).into()),
    }
    open_checked(&absolute, Opening::Read, true, Access::Secret)
        .map(drop)
        .map_err(|e| describe(&absolute, e).into())
}

/// Creates the new folder `path` for this account only. On Unix it has mode
/// 0700. On Windows its access list holds only this account, and the entries
/// made in it inherit that list.
///
/// # Errors
/// Returns an I/O error when `path` exists or cannot be created. Windows
/// requires an ordinary local drive-letter path after making `path` absolute.
/// Device paths, verbatim paths, network drives and reparse points fail.
pub fn create_private_directory(path: &Path) -> io::Result<()> {
    create_directory(path)
}

/// Checks a folder tree that a helper library reads and writes by path, such
/// as a SoftHSM2 token folder, before the helper starts.
///
/// The tree must meet these rules:
///
/// - Neither `root` nor its subdirectories may be links.
/// - Every other entry must be a regular file with one link.
/// - Only this account, administrators and the system may change existing
///   or newly created entries. Check inherited Windows permissions and
///   Linux default permissions as well.
/// - A link, reparse point or special file is rejected wherever it points,
///   because the helper would follow it.
/// - A file with a second name, such as one that a hard-link backup made, is
///   rejected.
///
/// Other accounts may read the tree. The folders above `root` are outside
/// the check.
///
/// The check reads the permissions that the local system reports and
/// enforces. A network share whose server enforces other rules is beyond
/// it. Call [`crate::classify`] first to reject such a path, as
/// `keymason-keystore` does unless its caller allows network storage. On
/// macOS, a folder or file with any access control entry that allows access
/// is rejected, whatever it allows.
///
/// On Windows this is a point-in-time check. Changing an access list does
/// not revoke handles opened under its earlier contents. In particular, a
/// retained `FILE_WRITE_ATTRIBUTES` handle can turn an empty directory into
/// a reparse point after the check. A helper that later reopens names
/// needs a fresh private tree that no other account could already have
/// open. A helper can also open entries relative to verified directory
/// handles and reject reparse points at every step.
///
/// # Errors
/// Returns an error that identifies the first entry that fails.
pub fn check_unshared_tree(root: &Path) -> Result<(), crate::Error> {
    walk_unshared_tree(root, |_, _| Ok(()))
}

/// An entry of a tree that [`walk_unshared_tree`] checked.
pub enum UnsharedEntry<'a> {
    /// A folder. The walk visits its entries next.
    Folder,
    /// A regular file, open for reading through the handle the checks ran
    /// on.
    File(&'a File),
}

/// Checks the tree at `root` as [`check_unshared_tree`] does and hands each
/// entry to `visit` as soon as it passes, with its path relative to `root`.
///
/// Visit directories before their contents. Reopening a file by name could
/// select a replacement, so pass the verified handle to the visitor. Keep each
/// directory open during traversal to block renames and replacement on
/// Windows.
///
/// Both platforms list each folder through its handle and open each child
/// relative to that handle. On Windows the root must be on a local drive
/// and have no reparse points on the way from the drive root. Device paths,
/// network shares and verbatim prefixes (including `\\?\C:\`) are rejected. Only the
/// handle passed to `visit` identifies a checked file. The relative name
/// cannot authorize a subsequent open by path.
///
/// # Errors
/// Returns an error that identifies the first entry that fails, or the first
/// error of `visit`.
pub fn walk_unshared_tree<E: From<crate::Error>>(
    root: &Path,
    mut visit: impl FnMut(&Path, UnsharedEntry<'_>) -> Result<(), E>,
) -> Result<(), E> {
    let root = absolute_path(root)?;
    #[cfg(unix)]
    let held = open_checked(&root, Opening::Read, true, Access::Unshared)
        .map_err(|e| crate::Error::from(describe(&root, e)))?;
    #[cfg(windows)]
    let held = relative::open_tree(&root).map_err(|e| crate::Error::from(describe(&root, e)))?;
    // Keep ancestors open until their last child has been visited. A long
    // path must not consume a call frame for each component.
    let mut relative = PathBuf::new();
    let mut stack = vec![folder_frame(&root, held)?];
    while let Some((held, entries)) = stack.last_mut() {
        let Some(name) = entries.next() else {
            stack.pop();
            relative.pop();
            continue;
        };
        relative.push(&name);
        let path = root.join(&relative);
        let (entry, directory) = open_unshared_entry(&path, held, &name)
            .map_err(|e| crate::Error::from(describe(&path, e)))?;
        if directory {
            visit(&relative, UnsharedEntry::Folder)?;
            stack.push(folder_frame(&path, entry)?);
        } else {
            visit(&relative, UnsharedEntry::File(&entry))?;
            relative.pop();
        }
    }
    Ok(())
}

fn folder_frame(
    folder: &Path,
    held: File,
) -> Result<(File, std::vec::IntoIter<std::ffi::OsString>), crate::Error> {
    #[cfg(test)]
    tests::BEFORE_LISTING.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(folder);
        }
    });
    let names = folder_entries(folder, &held).map_err(|e| describe(folder, e))?;
    Ok((held, names.into_iter()))
}

/// Use the open directory handle to avoid a second lookup by path.
#[cfg(unix)]
fn folder_entries(_folder: &Path, held: &File) -> io::Result<Vec<std::ffi::OsString>> {
    use std::os::unix::ffi::OsStrExt;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(held)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(std::ffi::OsStr::from_bytes(name).to_os_string());
        }
    }
    Ok(names)
}

/// Read the directory through the handle that passed the access check.
#[cfg(windows)]
fn folder_entries(_folder: &Path, held: &File) -> io::Result<Vec<std::ffi::OsString>> {
    relative::entries(held)
}

/// Reject links and special files before opening them. On Unix, inspect and
/// open the child relative to `held` so renaming a parent cannot redirect the
/// lookup. Apply `Access::Unshared` and report whether the child is a
/// directory.
#[cfg(unix)]
fn open_unshared_entry(
    _path: &Path,
    held: &File,
    name: &std::ffi::OsStr,
) -> io::Result<(File, bool)> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
    let kind = FileType::from_raw_mode(statat(held, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode);
    let directory = match kind {
        FileType::Directory => true,
        FileType::RegularFile => false,
        FileType::Symlink => {
            return Err(invalid(
                "Symbolic links are not accepted for protected paths.",
            ));
        }
        _ => return Err(invalid("Expected a regular file or a directory.")),
    };
    let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    let file = File::from(openat(held, name, flags, Mode::empty())?);
    checked_handle(file, directory, Access::Unshared).map(|file| (file, directory))
}

/// Open just the named child of the held directory. Never resolve its
/// parent's path again, even to determine the child's type.
#[cfg(windows)]
fn open_unshared_entry(
    _path: &Path,
    held: &File,
    name: &std::ffi::OsStr,
) -> io::Result<(File, bool)> {
    let file = relative::child(held, name)?;
    let directory = file.metadata()?.is_dir();
    checked_handle(file, directory, Access::Unshared).map(|file| (file, directory))
}

/// Create a private directory or verify the existing permissions without
/// changing them.
///
/// # Errors
/// - if another account can change a folder above it
/// - if the folder that exists fails the check
/// - if the creation fails
pub fn ensure_private_directory(path: &Path) -> Result<(), crate::Error> {
    let absolute = absolute_path(path)?;
    if let Some(parent) = absolute.parent()
        && !parent.exists()
    {
        ensure_private_directory(parent)?;
    }
    let _parent = checked_parent(&absolute)?;
    match create_directory(&absolute) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(describe(&absolute, error).into()),
    }
    open_checked(&absolute, Opening::Read, true, Access::Secret)
        .map(drop)
        .map_err(|e| describe(&absolute, e).into())
}

/// Creates a new temporary file in `directory` that only this account can
/// read and write, named `.keymason-` and random characters.
///
/// Dropping the handle keeps the file, and the caller renames or removes it.
/// `check_ancestors` works as for [`create_restricted_file`].
///
/// # Errors
/// Returns an error if the file cannot be created, `directory` is a link, or,
/// with `check_ancestors`, another account can change `directory` or a folder
/// above it.
pub fn restricted_tempfile(
    directory: &Path,
    check_ancestors: bool,
) -> Result<tempfile::NamedTempFile, crate::Error> {
    let _parent = held_parent(&directory.join("temporary-file"), check_ancestors)?;
    Ok(tempfile::Builder::new()
        .prefix(".keymason-")
        .disable_cleanup(true)
        .make_in(directory, create_temporary_file)
        .map_err(|e| describe(directory, e))?)
}

/// One reusable file that only this account can read and write, for a helper
/// that takes a path.
///
/// Another process under this account can replace the path before the helper
/// opens it. Use only public data and keep the directory private.
///
/// All writes and truncations use the original handle. Closing it leaves the
/// file in place.
pub struct ScratchFile {
    file: tempfile::NamedTempFile,
}

impl ScratchFile {
    /// Creates an empty file in `directory`, which other accounts can't
    /// change.
    ///
    /// # Errors
    /// Returns an error if another account can change `directory` or a folder
    /// above it, or if the new file fails its checks.
    pub fn new(directory: &Path) -> Result<Self, crate::Error> {
        let directory = absolute_path(directory)?;
        let _parent = held_parent(&directory.join("scratch"), true)?;
        let file = tempfile::Builder::new()
            .prefix(".keymason-scratch-")
            .disable_cleanup(true)
            .make_in(&directory, |path| create_file(path, false))
            .map_err(|e| describe(&directory, e))?;
        Ok(Self { file })
    }

    /// Path the helper can use to read the temporary file.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// Checks the original file again, then writes `contents` to it. An
    /// unlinked, replaced or multiply linked scratch file can't be reused.
    ///
    /// # Errors
    /// Returns an error for a changed folder, permissions or file identity,
    /// or a failed write.
    pub fn write(&mut self, contents: &[u8]) -> Result<(), crate::Error> {
        use std::io::{Seek, Write};
        let path = self.file.path();
        let _parent = held_parent(path, true)?;
        let mut file = self.file.as_file();
        let checked = || -> io::Result<()> {
            check_regular_file(file)?;
            check_access(file, Access::Secret)?;
            // The helper will reopen by name. Compare the live entry with
            // the handle retained since exclusive creation.
            #[cfg(windows)]
            {
                let named = open_regular_file(path)?;
                if windows_identity(&named)? != windows_identity(file)? {
                    return Err(invalid("Scratch file was replaced."));
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let named = std::fs::symlink_metadata(path)?;
                let held = file.metadata()?;
                if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
                    return Err(invalid("Scratch file was replaced."));
                }
            }
            Ok(())
        };
        checked().map_err(|e| describe(path, e))?;
        file.rewind()
            .and_then(|()| file.set_len(0))
            .and_then(|()| file.write_all(contents))
            .and_then(|()| file.sync_all())
            .map_err(|e| describe(path, e).into())
    }
}

/// A private test folder. Dropping it keeps the folder and its files.
#[cfg(test)]
pub struct PrivateTempDir {
    path: PathBuf,
}

#[cfg(test)]
impl PrivateTempDir {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Creates a private folder in one step. On Windows it gets a discretionary
/// access control list (DACL) that grants only the security identifier (SID)
/// of this account. On Unix it gets mode 0700. A folder that exists keeps
/// its permissions.
#[cfg(test)]
pub fn restricted_tempdir(directory: &Path, prefix: &str) -> Result<PrivateTempDir, crate::Error> {
    ensure_private_directory(directory)?;
    let mut builder = tempfile::Builder::new();
    // `tempfile` picks the name. Nothing removes the folder.
    builder.prefix(prefix).disable_cleanup(true);
    let created = builder
        .make_in(directory, create_directory)
        .map_err(|e| describe(directory, e))?
        .into_temp_path();
    let path = created.to_path_buf();
    ensure_private_directory(&path)?;
    Ok(PrivateTempDir { path })
}

/// Keeps the checked parent open with the write sharing a rename needs.
#[cfg(windows)]
fn allow_publication(
    parent: &Path,
    ancestors: &mut [File],
    private: bool,
) -> Result<(), crate::Error> {
    // The folder opens again, with the write sharing that the rename
    // needs, before its first handle closes. Its checked access control
    // list (ACL) limits access. Processes of the same account still have
    // access.
    let parent_guard = windows_open_sharing(
        parent,
        windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ,
        windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
        true,
        std::ptr::null(),
        false,
        true,
    )
    .map_err(|e| describe(parent, e))?;
    if private {
        check_access(&parent_guard, Access::Secret).map_err(|e| describe(parent, e))?;
    }
    ancestors[0] = parent_guard;
    Ok(())
}

/// Publishes two private files together by renaming their new shared folder.
///
/// Both paths must have the same new parent. The folder above it must exist
/// and be protected from other accounts. The names must differ even when
/// compared without regard to ASCII case.
///
/// # Errors
/// Returns an error on a path conflict or a failed write, rename or flush.
/// A failed write or rename leaves the private staging folder at the path
/// in the error. A failed final flush leaves both files in place.
pub fn create_private_file_pair(
    first: (&Path, &[u8]),
    second: (&Path, &[u8]),
) -> Result<(), crate::Error> {
    use std::io::Write;
    let a = absolute_path(first.0)?;
    let b = absolute_path(second.0)?;
    let target = a.parent().ok_or("Missing pair folder.")?;
    let (parent, guards) = checked_parent(target)?;
    let left = a.file_name().ok_or("Missing first file name.")?;
    let right = b.file_name().ok_or("Missing second file name.")?;
    if b.parent() != Some(target) || left.eq_ignore_ascii_case(right) {
        return Err("Choose distinct names inside the same new folder.".into());
    }
    match std::fs::symlink_metadata(target) {
        Ok(_) => {
            return Err(
                format!("Choose a new folder. {} already exists.", target.display()).into(),
            );
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(file_error(target, e)),
    }
    let staging = tempfile::Builder::new()
        .prefix(".keymason-pair-")
        .disable_cleanup(true)
        .make_in(&parent, create_directory)
        .map_err(|e| file_error(target, e))?
        .into_temp_path();
    let stage: &Path = staging.as_ref();
    let publish = || -> Result<(), crate::Error> {
        #[cfg(unix)]
        let directory = open_checked(stage, Opening::Read, true, Access::Secret)
            .map_err(|e| file_error(stage, e))?;
        #[cfg(windows)]
        let directory = {
            use windows_sys::Win32::Storage::FileSystem::{
                DELETE, FILE_GENERIC_READ, OPEN_EXISTING,
            };
            windows_open(
                stage,
                FILE_GENERIC_READ | DELETE,
                OPEN_EXISTING,
                true,
                std::ptr::null(),
                false,
            )
            .and_then(|file| checked_handle(file, true, Access::Secret))
            .map_err(|e| file_error(stage, e))?
        };
        for (leaf, bytes) in [(left, first.1), (right, second.1)] {
            #[cfg(unix)]
            let created = create_file_at(&directory, Path::new(leaf), false);
            #[cfg(windows)]
            let created = create_file(&stage.join(leaf), false);
            let mut file = created.map_err(|e| file_error(&stage.join(leaf), e))?;
            #[cfg(test)]
            if leaf == right {
                tests::replace_hook::run().map_err(|e| file_error(target, e))?;
            }
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|e| file_error(target, e))?;
        }
        #[cfg(unix)]
        {
            use rustix::fs::{RenameFlags, renameat_with};
            directory.sync_all().map_err(|e| file_error(stage, e))?;
            let source = stage.file_name().ok_or("Missing staging name.")?;
            renameat_with(
                &guards[0],
                source,
                &guards[0],
                target.file_name().ok_or("Missing pair folder name.")?,
                RenameFlags::NOREPLACE,
            )
            .map_err(|e| file_error(target, e.into()))?;
        }
        #[cfg(windows)]
        {
            let mut guards = guards;
            allow_publication(&parent, &mut guards, false)?;
            retry_sharing_violation(|| rename_handle(&directory, target, false))
                .map_err(|e| file_error(target, e))?;
        }
        Ok(())
    };
    publish().map_err(|e| {
        format!(
            "{e} Check the retained private staging folder {}.",
            stage.display()
        )
    })?;
    #[cfg(unix)]
    guards[0].sync_all().map_err(|e| not_flushed(target, &e))?;
    Ok(())
}

/// Writes `contents` to a new private file at `path`, and flushes it to disk
/// before the rename. It fails when `path` exists.
pub fn install_new_file(path: &Path, contents: &[u8]) -> Result<(), crate::Error> {
    if install_file_if_absent(path, contents)? {
        Ok(())
    } else {
        Err(format!("Destination already exists: {}", path.display()).into())
    }
}

/// Writes what `reader` gives to a new private file at `path`. Returns false
/// only when another file is at `path`. A failed flush, and every other
/// failure, is an error, also after the rename.
pub fn install_file_if_absent(path: &Path, reader: impl io::Read) -> Result<bool, crate::Error> {
    publish_absent(path, reader, true)
}

/// Writes `bytes` to a new file at `path` in one atomic step. An entry that
/// exists at `path` stays.
///
/// Returns false if the name is taken. As with [`replace_file`], other
/// accounts must be unable to change the folder and the folders above it. A
/// failed rename can leave a private temporary file next to `path`.
///
/// # Errors
/// Returns an error if the creation, the write, the flush or the rename
/// fails.
pub fn create_new_file(path: &Path, bytes: &[u8]) -> Result<bool, crate::Error> {
    publish_absent(path, bytes, false)
}

fn publish_absent(
    path: &Path,
    mut reader: impl io::Read,
    private: bool,
) -> Result<bool, crate::Error> {
    let target = absolute_path(path)?;
    let parent = target.parent().ok_or("Missing destination folder.")?;
    let name = target.file_name().ok_or("Missing target name.")?;
    let ancestors = held_parent(&target, private)?;
    if private {
        check_access(&ancestors[0], Access::Secret).map_err(|e| describe(parent, e))?;
    }
    #[cfg(windows)]
    let _ancestors = {
        let mut held = ancestors;
        allow_publication(parent, &mut held, private)?;
        held
    };
    // A file at `target` ends the call before the copy. The rename still
    // fails if another writer creates the file after this check.
    match std::fs::symlink_metadata(&target) {
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(describe(path, e).into()),
    }
    let prefix = if private {
        ".keymason-".to_owned()
    } else {
        format!(".{}{REPLACE_TEMPORARY_MARKER}", name.to_string_lossy())
    };
    let mut temporary = tempfile::Builder::new()
        .prefix(&prefix)
        .disable_cleanup(true)
        .make_in(parent, create_replace_temporary)
        .map_err(|e| file_error(path, e))?;
    let write = io::copy(&mut reader, &mut temporary).and_then(|_| temporary.as_file().sync_all());
    if let Err(error) = write {
        report_unpublished(&temporary, &error);
        return Err(file_error(path, error));
    }
    #[cfg(windows)]
    let rename = retry_sharing_violation(|| rename_handle(temporary.as_file(), &target, false));
    #[cfg(unix)]
    let rename = {
        use rustix::fs::{RenameFlags, renameat_with};
        let source = temporary
            .path()
            .file_name()
            .ok_or("Missing staging name.")?;
        renameat_with(
            &ancestors[0],
            source,
            &ancestors[0],
            name,
            RenameFlags::NOREPLACE,
        )
        .map_err(io::Error::from)
    };
    if let Err(error) = rename {
        report_unpublished(&temporary, &error);
        if error.kind() == io::ErrorKind::AlreadyExists {
            return Ok(false);
        }
        return Err(file_error(path, error));
    }
    #[cfg(unix)]
    ancestors[0].sync_all().map_err(|e| not_flushed(path, &e))?;
    #[cfg(windows)]
    temporary
        .as_file()
        .sync_all()
        .map_err(|e| not_flushed(path, &e))?;

    Ok(true)
}

/// Identifies temporary files created by [`replace_file`]. A random suffix
/// follows `.<name>.keymason-tmp-`.
pub(crate) const REPLACE_TEMPORARY_MARKER: &str = ".keymason-tmp-";

/// Replace `path` without exposing a partial write to readers.
///
/// Write `contents` to a private file in the destination directory and
/// flush it before renaming it. The temporary filename combines
/// `.<name>.keymason-tmp-` with a random suffix. A crash before the
/// final flush can leave the rename uncommitted.
///
/// - On Unix, with `rename(2)` and a flush of the folder.
/// - On Windows, with a rename under Portable Operating System Interface
///   (POSIX) semantics and a write-through flush. So open readers that allow
///   deletion keep their old file. A sharing violation is retried for about
///   a second.
///
/// A failure before the rename can leave a temporary file containing
/// secret data. Check standard error for its location.
///
/// Another account could replace the destination between the ownership check
/// and the rename. Protect the directory and its ancestors. The destination
/// must be absent or a regular file with one link.
///
/// # Errors
/// - [`crate::ErrorKind::NotOwner`] when the file at `path` belongs to
///   another account. On Windows a file that belongs to the Administrators
///   group, as an administrator session records, is accepted.
/// - [`crate::ErrorKind::Io`] when a file operation fails, with
///   [`std::io::ErrorKind::StorageFull`] for a full disk.
///
/// `path` is unchanged after any error, except when the flush after the
/// rename fails. Then `path` holds the new contents, which may not survive a
/// power loss, and the message says so.
pub fn replace_file(path: &Path, contents: &[u8]) -> Result<(), crate::Error> {
    let io_error = |error| file_error(path, error);
    let absolute = absolute_path(path)?;
    let name = absolute
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{} has no UTF-8 file name.", path.display()))?;
    let folder = absolute
        .parent()
        .ok_or_else(|| format!("{} has no folder.", path.display()))?;
    let _held = open_checked_directory(folder).map_err(io_error)?;
    check_replace_owner(&absolute)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(&format!(".{name}{REPLACE_TEMPORARY_MARKER}"))
        .disable_cleanup(true)
        .make_in(folder, create_replace_temporary)
        .map_err(io_error)?;
    if let Err(error) = write_and_rename(&mut temporary, contents, &absolute) {
        report_unpublished(&temporary, &error);
        return Err(io_error(error));
    }

    // The rename is done, so a failed flush leaves the new contents in place.
    // Unix makes the rename durable by flushing the folder. Windows makes it
    // durable by flushing the renamed file.
    let flush_failed = |error: io::Error| not_flushed(path, &error);
    #[cfg(test)]
    tests::replace_hook::run_after_rename().map_err(flush_failed)?;
    #[cfg(unix)]
    {
        drop(temporary);
        _held.sync_all().map_err(flush_failed)
    }
    #[cfg(windows)]
    temporary.as_file().sync_all().map_err(flush_failed)
}

/// Distinguish a failed flush after publication from a failed replacement.
fn not_flushed(path: &Path, error: &io::Error) -> crate::Error {
    crate::Error::with_kind(
        crate::ErrorKind::Io(error.kind()),
        format!(
            "The new contents are in place at {}, but flushing them failed, so they may not survive a power loss: {error}",
            path.display()
        ),
    )
}

/// Opens `folder` as a directory, and fails for a link, for the rename and
/// its flush.
fn open_checked_directory(folder: &Path) -> io::Result<File> {
    reject_link(&std::fs::symlink_metadata(folder)?)?;
    #[cfg(windows)]
    let file = windows_open_sharing(
        folder,
        windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ,
        windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
        true,
        std::ptr::null(),
        true,
        true,
    )?;
    #[cfg(unix)]
    let file = open_nofollow(folder, Opening::Read, true, false)?;
    if !file.metadata()?.is_dir() {
        return Err(invalid("Expected a directory."));
    }
    Ok(file)
}

/// Fails for a file at `path` that belongs to another account.
fn check_replace_owner(path: &Path) -> Result<(), crate::Error> {
    let not_owner = || {
        crate::Error::with_kind(
            crate::ErrorKind::NotOwner,
            format!(
                "{} belongs to another account. Only its owner may replace it.",
                path.display()
            ),
        )
    };
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(crate::Error::with_kind(
                crate::ErrorKind::Io(error.kind()),
                describe(path, error),
            ));
        }
    };
    let io_error = |error| file_error(path, error);
    reject_link(&metadata).map_err(io_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io_error(invalid("Expected a single-link regular file.")));
        }
        if !owner_may_replace(metadata.uid(), rustix::process::geteuid().as_raw()) {
            return Err(not_owner());
        }
    }
    #[cfg(windows)]
    {
        let file = windows_open_sharing(
            path,
            windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ,
            windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
            false,
            std::ptr::null(),
            true,
            true,
        )
        .map_err(io_error)?;
        check_regular_file(&file).map_err(io_error)?;
        let owner = file_owner(&file).map_err(io_error)?;
        let user = current_user_sid().map_err(io_error)?;
        if !owner_may_replace(&owner, &user) {
            return Err(not_owner());
        }
    }
    Ok(())
}

/// Whether the account `user` may replace a file that belongs to `owner`.
#[cfg(unix)]
fn owner_may_replace(owner: u32, user: u32) -> bool {
    owner == user
}

/// Whether the account `user` may replace a file that belongs to `owner`. An
/// administrator session records Administrators as the owner of its files.
#[cfg(windows)]
fn owner_may_replace(owner: &str, user: &str) -> bool {
    owner == user || owner == "S-1-5-32-544"
}

/// The owner of an open Windows file, as a security identifier (SID) string.
#[cfg(windows)]
fn file_owner(file: &File) -> io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: a valid handle and live output pointers. The owner is part of
    // the descriptor.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = LocalDescriptor(descriptor);
    sid_to_string(owner)
}

/// Creates the temporary file of [`replace_file`], which only this account
/// can read and write.
#[cfg(unix)]
fn create_replace_temporary(path: &Path) -> io::Result<File> {
    create_file(path, false)
}

/// Creates the temporary file of [`replace_file`], which only this account
/// can read and write, with the delete access that its rename needs.
#[cfg(windows)]
fn create_replace_temporary(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    };
    let descriptor = owner_only_descriptor()?;
    let file = relative::create(
        path,
        &descriptor,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
        FILE_SHARE_READ,
        false,
    )?;
    check_regular_file(&file)?;
    check_access(&file, Access::Secret)?;
    Ok(file)
}

/// Writes `contents` to `temporary` and renames it over `target`. The first
/// handle of the temporary file stays open through the rename and the flush.
fn write_and_rename(
    temporary: &mut tempfile::NamedTempFile,
    contents: &[u8],
    target: &Path,
) -> io::Result<()> {
    use std::io::Write;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;
    #[cfg(test)]
    tests::replace_hook::run()?;
    #[cfg(unix)]
    std::fs::rename(temporary.path(), target)?;
    #[cfg(windows)]
    retry_sharing_violation(|| rename_handle(temporary.as_file(), target, true))?;
    Ok(())
}

/// Renames the open file over `target` with POSIX semantics, so handles that
/// allow deletion stay valid. A file system without POSIX semantics gets a
/// plain replacing rename.
#[cfg(windows)]
fn rename_handle(file: &File, target: &Path, replace: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_RENAME_INFO, FileRenameInfo, FileRenameInfoEx, SetFileInformationByHandle,
    };
    // FILE_RENAME_INFO flags (winbase.h).
    const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x1;
    const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x2;
    let mut name = to_wide(target)?;
    name.pop();
    let name_bytes = u32::try_from(name.len() * 2).map_err(|_| invalid("Path is too long."))?;
    let header = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = header + name.len() * 2 + 2;
    // A u64 buffer gives the structure its alignment.
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    let attempt = |class, flags: u32| -> io::Result<()> {
        // SAFETY: the buffer holds the header and the name, and is aligned for it.
        unsafe {
            (*info).Anonymous.Flags = flags;
            (*info).RootDirectory = std::ptr::null_mut();
            (*info).FileNameLength = name_bytes;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
                name.len(),
            );
        }
        let size = u32::try_from(size).map_err(|_| invalid("Path is too long."))?;
        // SAFETY: valid handle, and a buffer of `size` bytes in the class's layout.
        if unsafe { SetFileInformationByHandle(file.as_raw_handle(), class, info.cast(), size) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    if !replace {
        return attempt(FileRenameInfo, 0);
    }
    match attempt(
        FileRenameInfoEx,
        FILE_RENAME_FLAG_POSIX_SEMANTICS | FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
    ) {
        Err(error)
            if [
                ERROR_INVALID_PARAMETER,
                ERROR_NOT_SUPPORTED,
                ERROR_INVALID_FUNCTION,
            ]
            .iter()
            .any(|code| error.raw_os_error() == Some(*code as i32)) =>
        {
            // ReplaceIfExists is the first byte of the union.
            attempt(FileRenameInfo, 1)
        }
        result => result,
    }
}

/// Deleting by path could remove a replacement file. Leave the temporary file
/// in place and report its location.
fn report_unpublished(temporary: &tempfile::NamedTempFile, error: &io::Error) {
    eprintln!(
        "Warning: unpublished private file retained at {:?}: {error}",
        temporary.path()
    );
}

/// Another process can briefly block an open while holding or renaming a
/// directory. Retry Windows sharing violations for about one second.
#[cfg(windows)]
fn retry_sharing_violation<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..100 {
        match operation() {
            Err(error)
                if error.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => return result,
        }
    }
    operation()
}

/// Sets private permissions on a path of this account. Other code checks the
/// files that it loads with its own checks.
#[cfg(test)]
pub fn harden_existing(path: &Path) -> Result<(), crate::Error> {
    let _parent = checked_parent(path)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|e| describe(path, e))?;
    reject_link(&metadata).map_err(|e| describe(path, e))?;
    let file = open_for_hardening(path, metadata.is_dir()).map_err(|e| describe(path, e))?;
    if !metadata.is_dir() {
        check_regular_file(&file).map_err(|e| describe(path, e))?;
    }
    harden_handle(&file, metadata.is_dir()).map_err(|e| describe(path, e))?;
    check_access(&file, Access::Secret).map_err(|e| describe(path, e).into())
}

/// The checked private folder for test output, in the build's target folder
/// beside the test program. The system temporary folder and `AppData` grant
/// other accounts access, and a private access control list (ACL) on a
/// folder inside them can't undo that.
#[cfg(test)]
pub(crate) fn test_root_directory() -> Result<PathBuf, crate::Error> {
    let root = match std::env::var_os("KEYMASON_TEST_DIRECTORY") {
        Some(path) => PathBuf::from(path),
        None => std::env::current_exe()
            .map_err(|error| format!("Cannot locate the test program: {error}."))?
            .parent()
            .and_then(Path::parent)
            .ok_or("The test program has no target folder.")?
            .join("tmp")
            .join("unit-tests"),
    };
    ensure_private_directory(&root)?;
    Ok(root)
}

#[cfg(test)]
pub fn test_directory() -> Result<PrivateTempDir, crate::Error> {
    restricted_tempdir(&test_root_directory()?, "test-")
}

/// Make a local junction without symlink privileges. Only fixed names
/// enter the command, even if the test directory contains shell syntax.
#[cfg(all(test, windows))]
pub(crate) fn test_junction(parent: &Path) {
    let status = std::process::Command::new("cmd.exe")
        .current_dir(parent)
        .args(["/d", "/c", "mklink", "/J", "alias", "target"])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
}

/// Runs the system's `icacls` on `path` with `arguments`.
#[cfg(all(test, windows))]
pub(crate) fn icacls(path: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("icacls")
        .arg(path)
        .args(arguments)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("icacls runs");
    assert!(status.success(), "icacls {arguments:?}");
}

/// Grants every account write access to a test directory and its contents.
#[cfg(test)]
pub(crate) fn allow_other_accounts(path: &Path) {
    #[cfg(windows)]
    icacls(path, &["/grant", "*S-1-1-0:(OI)(CI)M"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777))
            .expect("relax the ancestor");
    }
}

fn file_error(path: &Path, error: io::Error) -> crate::Error {
    crate::Error::with_kind(crate::ErrorKind::Io(error.kind()), describe(path, error))
}

fn describe(path: &Path, error: impl std::fmt::Display) -> String {
    format!("Cannot securely access {}: {}", path.display(), error)
}
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}
#[cfg(windows)]
fn windows_component(name: &std::ffi::OsStr) -> Result<(), crate::Error> {
    let name = name
        .to_str()
        .ok_or("Protected Windows paths must be valid Unicode.")?;
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            // Windows also recognizes superscript 1, 2 and 3.
            matches!(suffix.as_bytes(), [b'1'..=b'9'])
                || matches!(suffix, "\u{b9}" | "\u{b2}" | "\u{b3}")
        })
    });
    if name.is_empty()
        || name.contains([':', '/', '\\', '"', '<', '>', '|', '*', '?'])
        || name.chars().any(|ch| ch <= '\u{1f}')
        || name.ends_with(['.', ' '])
        || reserved
    {
        return Err("Protected Windows paths cannot name devices, alternate streams, or ambiguous path components.".into());
    }
    Ok(())
}

fn absolute_path(path: &Path) -> Result<PathBuf, crate::Error> {
    if path.as_os_str().is_empty() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "Protected path must be nonempty and must not contain '..': {}",
            path.display()
        )
        .into());
    }
    #[cfg(windows)]
    for component in path.components() {
        if let Component::Normal(name) = component {
            windows_component(name)?;
        }
    }
    // A trailing separator or `.` can force the system to follow a final link.
    // Rebuild the path from its components first.
    let absolute: PathBuf = std::path::absolute(path)
        .map_err(|e| describe(path, e))?
        .components()
        .collect();
    #[cfg(windows)]
    if std::os::windows::ffi::OsStrExt::encode_wide(absolute.as_os_str()).count()
        > WINDOWS_PATH_UNITS
    {
        return Err(format!(
            "Protected Windows paths must be at most {WINDOWS_PATH_UNITS} characters, the most the Windows file functions open: {}",
            absolute.display()
        )
        .into());
    }
    Ok(absolute)
}
/// Keep the parent directory open. With `check_ancestors`, apply
/// [`checked_parent`] to the full path. Otherwise require only that the parent
/// is a directory and not a link.
fn held_parent(path: &Path, check_ancestors: bool) -> Result<Vec<File>, crate::Error> {
    if check_ancestors {
        return checked_parent(path).map(|(_, guards)| guards);
    }
    let absolute = absolute_path(path)?;
    let parent = absolute.parent().ok_or("Path has no parent directory.")?;
    Ok(vec![
        open_checked_directory(parent).map_err(|e| describe(parent, e))?,
    ])
}

fn checked_parent(path: &Path) -> Result<(PathBuf, Vec<File>), crate::Error> {
    let absolute = absolute_path(path)?;
    let parent = absolute.parent().ok_or("Path has no parent directory.")?;
    let guards = inspected_ancestors(parent)
        .into_iter()
        .map(|ancestor| {
            open_checked(ancestor, Opening::Read, true, Access::Ancestor)
                .map_err(|e| describe(ancestor, e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((parent.to_path_buf(), guards))
}
fn reject_link(metadata: &std::fs::Metadata) -> io::Result<()> {
    if metadata.file_type().is_symlink() {
        return Err(invalid(
            "Symbolic links are not accepted for protected paths.",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(invalid(
                "Reparse points are not accepted for protected paths.",
            ));
        }
    }
    Ok(())
}
fn open_checked(
    path: &Path,
    opening: Opening,
    directory: bool,
    access: Access,
) -> io::Result<File> {
    // Linux rejects a link under `O_NOFOLLOW` before returning a handle.
    // Inspect the link's own metadata first.
    reject_link(&std::fs::symlink_metadata(path)?)?;
    let file = open_nofollow(
        path,
        opening,
        directory,
        matches!(access, Access::Immutable),
    )?;
    checked_handle(file, directory, access)
}

/// Check permissions on the open handle. Accept only directories or
/// single-link regular files as requested. Reject symbolic links in both
/// cases.
fn checked_handle(file: File, directory: bool, access: Access) -> io::Result<File> {
    let metadata = file.metadata()?;
    reject_link(&metadata)?;
    if directory {
        if !metadata.is_dir() {
            return Err(invalid("Expected a directory."));
        }
    } else {
        check_regular_file(&file)?;
    }
    check_access(&file, access)?;
    Ok(file)
}

/// Unix has no share modes, so `_deny_writers` changes nothing here.
#[cfg(unix)]
fn open_nofollow(
    path: &Path,
    opening: Opening,
    directory: bool,
    _deny_writers: bool,
) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let mut flags = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    flags |= match opening {
        Opening::Read => OFlags::RDONLY,
        Opening::Append => OFlags::WRONLY | OFlags::APPEND,
        Opening::ReadWrite => OFlags::RDWR,
    };
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    open(path, flags, Mode::empty())
        .map(File::from)
        .map_err(Into::into)
}

#[cfg(unix)]
fn create_file(path: &Path, append: bool) -> io::Result<File> {
    create_file_at(rustix::fs::CWD, path, append)
}

#[cfg(unix)]
fn create_file_at(parent: impl std::os::fd::AsFd, path: &Path, append: bool) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    let mut flags =
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    if append {
        flags |= OFlags::APPEND;
    }
    let file = File::from(openat(parent, path, flags, Mode::RUSR | Mode::WUSR)?);
    check_regular_file(&file)?;
    check_access(&file, Access::Secret)?;
    Ok(file)
}
#[cfg(unix)]
fn create_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}
#[cfg(unix)]
fn create_temporary_file(path: &Path) -> io::Result<File> {
    create_file(path, false)
}
#[cfg(unix)]
fn check_regular_file(file: &File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(invalid(
            "Expected a regular file with exactly one filesystem link.",
        ));
    }
    Ok(())
}
#[cfg(unix)]
fn check_access(file: &File, access: Access) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    unix_mode_allows(
        access,
        metadata.uid(),
        rustix::process::geteuid().as_raw(),
        metadata.mode(),
        metadata.is_dir(),
    )
    .map_err(invalid)?;
    #[cfg(target_os = "macos")]
    reject_acl_grants(file)?;
    #[cfg(target_os = "linux")]
    if matches!(access, Access::Unshared | Access::Secret) && metadata.is_dir() {
        reject_default_acl_grants(file, matches!(access, Access::Secret))?;
    }
    Ok(())
}

/// A Linux directory's default access list overrides `umask` for new entries
/// and is invisible in the mode bits. Reject inherited permissions that let
/// accounts other than this one or root write new entries or read private
/// ones.
#[cfg(target_os = "linux")]
fn reject_default_acl_grants(folder: &File, private: bool) -> io::Result<()> {
    use rustix::io::Errno;
    // <linux/posix_acl_xattr.h>: a version, then a tag, permissions and an
    // id per entry, little-endian.
    const NAME: &str = "system.posix_acl_default";
    const VERSION: [u8; 4] = 2_u32.to_le_bytes();
    const USER: u16 = 0x02;
    const GROUP_OBJ: u16 = 0x04;
    const GROUP: u16 = 0x08;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    let forbidden = if private { 0o7 } else { 0o2 };
    let length = match rustix::fs::fgetxattr_query(folder, NAME) {
        Ok(length) => length,
        // No default list, or a file system without access lists.
        Err(Errno::NODATA | Errno::NOTSUP) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut value = vec![0; length];
    let length = rustix::fs::fgetxattr(folder, NAME, value.as_mut_slice())?;
    let parsed = value[..length]
        .split_first_chunk::<4>()
        .map(|(version, entries)| (version, entries.as_chunks::<8>()));
    let entries = match parsed {
        Some((version, (entries, []))) if *version == VERSION => entries,
        _ => return Err(invalid("Malformed default access list.")),
    };
    let entries: Vec<(u16, u16, u32)> = entries
        .iter()
        .map(|entry| {
            (
                u16::from_le_bytes([entry[0], entry[1]]),
                u16::from_le_bytes([entry[2], entry[3]]),
                u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
            )
        })
        .collect();
    // The mask limits every entry but the owner's and others'.
    let mask = entries
        .iter()
        .find(|(tag, ..)| *tag == MASK)
        .map_or(0o7, |(_, permissions, _)| *permissions);
    let user = rustix::process::geteuid().as_raw();
    let shared = entries.iter().any(|&(tag, permissions, id)| match tag {
        USER => id != user && id != 0 && permissions & mask & forbidden != 0,
        GROUP_OBJ | GROUP => permissions & mask & forbidden != 0,
        OTHER => permissions & forbidden != 0,
        _ => false,
    });
    if shared {
        return Err(invalid(
            "The default access list gives other accounts forbidden access to the entries made in this folder; remove it.",
        ));
    }
    Ok(())
}

/// Mode bits can hide additional permissions on macOS. Reject extended ACL
/// entries that grant access. Allow deny entries such as those on home
/// directories.
#[cfg(target_os = "macos")]
fn reject_acl_grants(file: &File) -> io::Result<()> {
    use std::ffi::{c_int, c_void};
    use std::os::fd::AsRawFd;
    // <sys/acl.h>
    const ACL_TYPE_EXTENDED: c_int = 0x100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ACL_EXTENDED_DENY: c_int = 2;
    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
        fn acl_valid(acl: *mut c_void) -> c_int;
        fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
        fn acl_free(object: *mut c_void) -> c_int;
    }
    struct Acl(*mut c_void);
    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: an ACL from `acl_get_fd_np`, freed once.
            unsafe { acl_free(self.0) };
        }
    }
    // SAFETY: the descriptor is open for the call.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        // The error `ENOENT` means that the file has no extended ACL.
        return match error.raw_os_error() {
            Some(libc::ENOENT) => Ok(()),
            _ => Err(error),
        };
    }
    let acl = Acl(acl);
    // macOS reports the end of the entries and an invalid ACL alike, as -1
    // with `EINVAL`. A valid ACL leaves `EINVAL` only for the end.
    // SAFETY: a live ACL.
    if unsafe { acl_valid(acl.0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut entry = std::ptr::null_mut();
    let mut position = ACL_FIRST_ENTRY;
    loop {
        // SAFETY: a live ACL and a live output pointer.
        if unsafe { acl_get_entry(acl.0, position, &mut entry) } != 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::EINVAL) => Ok(()),
                _ => Err(error),
            };
        }
        position = ACL_NEXT_ENTRY;
        let mut tag = 0;
        // SAFETY: an entry of the live ACL and a live output pointer.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 || tag != ACL_EXTENDED_DENY {
            return Err(invalid(
                "An access control list entry grants access; use a private directory.",
            ));
        }
    }
}

/// Whether a Unix path that belongs to `owner`, with `mode`, gives `access`
/// to the account `user`.
#[cfg(any(unix, test))]
fn unix_mode_allows(
    access: Access,
    owner: u32,
    user: u32,
    mode: u32,
    directory: bool,
) -> Result<(), &'static str> {
    if owner != user && (matches!(access, Access::Secret) || owner != 0) {
        return Err("Path belongs to another user.");
    }
    // In a root-owned sticky directory, other accounts can add names but
    // cannot replace our entries. The owner of a non-root directory could
    // still replace them.
    if matches!(access, Access::Ancestor) && directory && mode & 0o1000 != 0 && owner == 0 {
        return Ok(());
    }
    let forbidden = match access {
        Access::Secret => 0o077,
        _ => 0o022,
    };
    if mode & forbidden != 0 {
        return Err("Permissions grant other users protected access; use a private directory.");
    }
    Ok(())
}
#[cfg(all(unix, test))]
fn open_for_hardening(path: &Path, directory: bool) -> io::Result<File> {
    open_nofollow(path, Opening::Read, directory, false)
}
#[cfg(all(unix, test))]
fn harden_handle(file: &File, directory: bool) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if file.metadata()?.uid() != rustix::process::geteuid().as_raw() {
        return Err(invalid("Only a path owned by this user can be restricted."));
    }
    file.set_permissions(std::fs::Permissions::from_mode(if directory {
        0o700
    } else {
        0o600
    }))
}

/// Resolve exactly one name at a time. A directory can become a junction
/// through a handle opened before its ACL changed. Keeping a handle open
/// does not make subsequent opens by absolute path safe.
#[cfg(windows)]
mod relative {
    use super::{
        Access, LocalDescriptor, absolute_path, checked_handle, invalid, reject_link,
        retry_sharing_violation, to_wide, windows_component, windows_open_sharing,
    };
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::mem::offset_of;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::{Component, Path, Prefix};
    use std::ptr;
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    };
    use windows_sys::Win32::Foundation::{
        ERROR_NO_MORE_FILES, RtlNtStatusToDosError, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::Kernel::{OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE};
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
    };

    struct Request<'a> {
        desired: u32,
        sharing: u32,
        kind: u32,
        create: Option<&'a LocalDescriptor>,
    }

    impl Request<'_> {
        fn open(&self, parent: &File, name: &OsStr) -> io::Result<File> {
            windows_component(name).map_err(|error| invalid(error.to_string()))?;
            let mut units: Vec<u16> = name.encode_wide().collect();
            let bytes = u16::try_from(units.len() * 2)
                .map_err(|_| invalid("A Windows file name is too long."))?;
            let name = UNICODE_STRING {
                Length: bytes,
                MaximumLength: bytes,
                Buffer: units.as_mut_ptr(),
            };
            let attributes = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: parent.as_raw_handle(),
                ObjectName: &name,
                Attributes: (OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE) as u32,
                SecurityDescriptor: self.create.map_or(ptr::null(), |descriptor| descriptor.0),
                SecurityQualityOfService: ptr::null(),
            };
            retry_sharing_violation(|| {
                let mut handle = ptr::null_mut();
                let mut status = std::mem::MaybeUninit::uninit();
                // SAFETY: The parent, security descriptor and counted UTF-16
                // string live through the synchronous call. Both outputs are
                // writable. FILE_CREATE is exclusive and never overwrites.
                let result = unsafe {
                    NtCreateFile(
                        &mut handle,
                        self.desired | SYNCHRONIZE,
                        &attributes,
                        status.as_mut_ptr(),
                        ptr::null(),
                        FILE_ATTRIBUTE_NORMAL,
                        self.sharing,
                        if self.create.is_some() {
                            FILE_CREATE
                        } else {
                            FILE_OPEN
                        },
                        self.kind | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
                        ptr::null(),
                        0,
                    )
                };
                if result < 0 {
                    // SAFETY: The conversion takes only the status value.
                    let code = unsafe { RtlNtStatusToDosError(result) };
                    return Err(io::Error::from_raw_os_error(code as i32));
                }
                // SAFETY: A successful synchronous open transfers one handle.
                let file = unsafe { File::from_raw_handle(handle) };
                reject_link(&file.metadata()?)?;
                Ok(file)
            })
        }

        fn rooted(self, path: &Path) -> io::Result<File> {
            let path = absolute_path(path).map_err(|error| invalid(error.to_string()))?;
            let mut parts = path.components();
            let Some(Component::Prefix(prefix)) = parts.next() else {
                return Err(invalid("Expected a Windows drive path."));
            };
            if !matches!(prefix.kind(), Prefix::Disk(_))
                || !matches!(parts.next(), Some(Component::RootDir))
            {
                return Err(invalid(
                    "Protected creation and tree access require a local drive-letter path without a device, UNC or verbatim prefix.",
                ));
            }
            let drive = path
                .ancestors()
                .last()
                .ok_or_else(|| invalid("Missing drive root."))?;
            let wide = to_wide(drive)?;
            // SAFETY: A terminated drive root lives for this call.
            if !matches!(
                unsafe { GetDriveTypeW(wide.as_ptr()) },
                DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK
            ) {
                return Err(invalid(
                    "Protected creation and tree access require a local drive.",
                ));
            }
            let traverse = Request {
                desired: FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                sharing: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                kind: FILE_DIRECTORY_FILE,
                create: None,
            };
            let mut held = windows_open_sharing(
                drive,
                traverse.desired,
                OPEN_EXISTING,
                true,
                ptr::null(),
                true,
                true,
            )?;
            let mut parts = parts.peekable();
            while let Some(Component::Normal(name)) = parts.next() {
                if parts.peek().is_none() {
                    return self.open(&held, name);
                }
                held = traverse.open(&held, name)?;
            }
            Err(invalid("Expected a file or directory below a drive root."))
        }
    }

    pub(super) fn open_tree(root: &Path) -> io::Result<File> {
        let file = Request {
            desired: FILE_GENERIC_READ,
            sharing: FILE_SHARE_READ,
            kind: FILE_DIRECTORY_FILE,
            create: None,
        }
        .rooted(root)?;
        checked_handle(file, true, Access::Unshared)
    }

    pub(super) fn child(parent: &File, name: &OsStr) -> io::Result<File> {
        Request {
            desired: FILE_GENERIC_READ,
            sharing: FILE_SHARE_READ,
            kind: 0,
            create: None,
        }
        .open(parent, name)
    }

    pub(super) fn create(
        path: &Path,
        descriptor: &LocalDescriptor,
        desired: u32,
        sharing: u32,
        directory: bool,
    ) -> io::Result<File> {
        Request {
            desired,
            sharing,
            kind: if directory {
                FILE_DIRECTORY_FILE
            } else {
                FILE_NON_DIRECTORY_FILE
            },
            create: Some(descriptor),
        }
        .rooted(path)
    }

    pub(super) fn entries(held: &File) -> io::Result<Vec<OsString>> {
        let mut names = Vec::new();
        // FileIdBothDirectoryInfo returns a chain of 8-byte aligned records.
        let mut buffer = vec![0_u64; 8192];
        let mut class = FileIdBothDirectoryRestartInfo;
        loop {
            let bytes = std::mem::size_of_val(buffer.as_slice());
            // SAFETY: The held directory is open for listing, and the aligned
            // buffer is writable for exactly the byte count passed here.
            if unsafe {
                GetFileInformationByHandleEx(
                    held.as_raw_handle(),
                    class,
                    buffer.as_mut_ptr().cast(),
                    bytes as u32,
                )
            } == 0
            {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                    return Ok(names);
                }
                return Err(error);
            }
            // SAFETY: All bytes were initialized, and the slice is borrowed
            // only until the next directory query.
            let chunk = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), bytes) };
            parse_entries(chunk, &mut names)?;
            class = FileIdBothDirectoryInfo;
        }
    }

    fn parse_entries(mut chunk: &[u8], names: &mut Vec<OsString>) -> io::Result<()> {
        const NAME: usize = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        const LENGTH: usize = offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength);
        let malformed = || invalid("Invalid Windows directory entry.");
        loop {
            if chunk.len() < NAME {
                return Err(malformed());
            }
            let word = |at| u32::from_ne_bytes(chunk[at..at + 4].try_into().unwrap()) as usize;
            let next = word(0);
            let len = word(LENGTH);
            let end = if next == 0 { chunk.len() } else { next };
            if end > chunk.len()
                || end < NAME
                || len > end - NAME
                || len == 0
                || !len.is_multiple_of(2)
            {
                return Err(malformed());
            }
            let units: Vec<u16> = chunk[NAME..NAME + len]
                .chunks_exact(2)
                .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
                .collect();
            let name = OsString::from_wide(&units);
            if name != "." && name != ".." {
                windows_component(&name).map_err(|error| invalid(error.to_string()))?;
                names.push(name);
            }
            if next == 0 {
                return Ok(());
            }
            chunk = &chunk[next..];
        }
    }
}

/// With `deny_writers`, no other handle can write the file while this one is
/// open, and the open fails while another handle can.
#[cfg(windows)]
fn open_nofollow(
    path: &Path,
    opening: Opening,
    directory: bool,
    deny_writers: bool,
) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::*;
    let desired = match opening {
        Opening::Read => FILE_GENERIC_READ,
        // Append access alone can create a log but cannot lock an existing
        // guard file. `fs2` uses `LockFileEx`, which requires read or write
        // access to file data.
        Opening::Append => FILE_GENERIC_READ | FILE_APPEND_DATA,
        Opening::ReadWrite => FILE_GENERIC_READ | FILE_GENERIC_WRITE,
    };
    windows_open_sharing(
        path,
        desired,
        OPEN_EXISTING,
        directory,
        std::ptr::null(),
        false,
        !directory && !deny_writers,
    )
}

#[cfg(windows)]
fn create_file(path: &Path, append: bool) -> io::Result<File> {
    create_file_impl(path, append, false)
}
#[cfg(windows)]
fn create_temporary_file(path: &Path) -> io::Result<File> {
    create_file_impl(path, false, true)
}
#[cfg(windows)]
fn create_file_impl(path: &Path, append: bool, temporary: bool) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::*;
    let descriptor = owner_only_descriptor()?;
    let access = if append {
        FILE_GENERIC_READ | FILE_APPEND_DATA
    } else {
        FILE_GENERIC_READ | FILE_GENERIC_WRITE
    };
    let sharing =
        FILE_SHARE_READ | FILE_SHARE_WRITE | if temporary { FILE_SHARE_DELETE } else { 0 };
    let file = relative::create(path, &descriptor, access, sharing, false)?;
    check_regular_file(&file)?;
    check_access(&file, Access::Secret)?;
    Ok(file)
}
#[cfg(windows)]
fn windows_open(
    path: &Path,
    desired: u32,
    disposition: u32,
    directory: bool,
    security: *const windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
    allow_delete: bool,
) -> io::Result<File> {
    windows_open_sharing(
        path,
        desired,
        disposition,
        directory,
        security,
        allow_delete,
        !directory,
    )
}
#[cfg(windows)]
fn windows_open_sharing(
    path: &Path,
    desired: u32,
    disposition: u32,
    directory: bool,
    security: *const windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
    allow_delete: bool,
    allow_write: bool,
) -> io::Result<File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::*;
    let wide = to_wide(path)?;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
    // SAFETY: the path and optional security descriptor stay live for
    // this call. Sharing restrictions do not revoke retained handles.
    let sharing = FILE_SHARE_READ
        | if allow_write { FILE_SHARE_WRITE } else { 0 }
        | if allow_delete { FILE_SHARE_DELETE } else { 0 };
    let handle = retry_sharing_violation(|| {
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired,
                sharing,
                security,
                disposition,
                flags,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(handle)
        }
    })?;
    // SAFETY: a successful CreateFileW transfers one handle to File, which closes it.
    let file = unsafe { File::from_raw_handle(handle) };
    reject_link(&file.metadata()?)?;
    Ok(file)
}
#[cfg(windows)]
fn create_directory(path: &Path) -> io::Result<()> {
    let descriptor = owner_only_descriptor()?;
    create_directory_with_descriptor(path, &descriptor)
}
#[cfg(windows)]
fn create_directory_with_descriptor(path: &Path, descriptor: &LocalDescriptor) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_SHARE_READ};
    let absolute = absolute_path(path).map_err(|error| invalid(error.to_string()))?;
    let wide = to_wide(&absolute)?;
    if wide.len() - 1 > WINDOWS_FOLDER_UNITS {
        return Err(invalid(format!(
            "Protected Windows paths of new folders must be at most {WINDOWS_FOLDER_UNITS} characters: {}",
            path.display()
        )));
    }
    relative::create(
        &absolute,
        descriptor,
        FILE_GENERIC_READ,
        FILE_SHARE_READ,
        true,
    )
    .map(drop)
}
#[cfg(windows)]
fn check_regular_file(file: &File) -> io::Result<()> {
    windows_identity(file).map(drop)
}

#[cfg(windows)]
fn windows_identity(file: &File) -> io::Result<(u32, u32, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    if !file.metadata()?.is_file() {
        return Err(invalid("Expected a regular file."));
    }
    // SAFETY: every bit pattern of this integer-only output structure is valid.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid handle and correctly sized output structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.nNumberOfLinks != 1 {
        return Err(invalid("Hard-linked protected files are not accepted."));
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}
#[cfg(windows)]
fn check_access(file: &File, access: Access) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    let mut owner = std::ptr::null_mut();
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: valid handle and live output pointers. Returned pointers belong to descriptor.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = LocalDescriptor(descriptor);
    if dacl.is_null() {
        return Err(invalid("A null DACL grants unrestricted access."));
    }
    let user = current_user_sid()?;
    let owner = sid_to_string(owner)?;
    // The same trusted accounts for every class, as in Win32-OpenSSH. An
    // administrator token records the files it creates as belonging to
    // Administrators.
    if !trusted_sid(&owner, &user) {
        return Err(invalid("Path belongs to another principal."));
    }
    let forbidden = match access {
        Access::Secret => {
            FILE_READ_DATA
                | FILE_WRITE_ATTRIBUTES
                | FILE_WRITE_EA
                | FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_EXECUTE
                | DELETE
                | FILE_DELETE_CHILD
                | WRITE_DAC
                | WRITE_OWNER
                | GENERIC_ALL
                | GENERIC_READ
                | GENERIC_WRITE
                | GENERIC_EXECUTE
        }
        // Changing attributes alone can turn an empty directory into a
        // junction. Include that permission among the rights that allow
        // modification.
        Access::Immutable => {
            FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_WRITE_ATTRIBUTES
                | FILE_WRITE_EA
                | DELETE
                | WRITE_DAC
                | WRITE_OWNER
                | GENERIC_ALL
                | GENERIC_WRITE
        }
        Access::Unshared => {
            FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_WRITE_ATTRIBUTES
                | FILE_WRITE_EA
                | DELETE
                | FILE_DELETE_CHILD
                | WRITE_DAC
                | WRITE_OWNER
                | GENERIC_ALL
                | GENERIC_WRITE
        }
        // Another account may create other entries in a folder above. It must
        // be unable to replace this folder tree.
        Access::Ancestor => {
            DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE
        }
    };
    // SAFETY: GetSecurityInfo returned a valid ACL in the live descriptor.
    for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
        let mut raw = std::ptr::null_mut();
        // SAFETY: index is below the ACL count.
        if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every access control entry (ACE) begins with `ACE_HEADER`.
        // The bytes need not be aligned.
        let header = unsafe { std::ptr::read_unaligned(raw.cast::<ACE_HEADER>()) };
        // An inherit-only entry applies to the entries made in a folder
        // later. Both private folders and unshared trees must protect them.
        let inherit_only = header.AceFlags & INHERIT_ONLY_ACE as u8 != 0;
        if inherit_only && !matches!(access, Access::Unshared | Access::Secret) {
            continue;
        }
        match u32::from(header.AceType) {
            windows_sys::Win32::System::SystemServices::ACCESS_DENIED_ACE_TYPE => continue,
            windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE => {
                if usize::from(header.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
                    return Err(invalid("Malformed access-control entry."));
                }
                // SAFETY: variant and size checked. SID occupies the ACE tail.
                let ace = unsafe { std::ptr::read_unaligned(raw.cast::<ACCESS_ALLOWED_ACE>()) };
                let sid =
                    unsafe { std::ptr::addr_of!((*raw.cast::<ACCESS_ALLOWED_ACE>()).SidStart) }
                        .cast_mut()
                        .cast();
                let principal = sid_to_string(sid)?;
                // S-1-3-4 stands for the account that this object belongs to,
                // checked above. Python's private Windows `mkdir` uses it. So
                // the trusted SIDs stay the same. S-1-3-0, in an inherit-only
                // entry, stands for the account that makes the new entry. That
                // account needs a right that this check denies to others.
                if ace.Mask & forbidden != 0
                    && principal != "S-1-3-4"
                    && !(inherit_only && principal == "S-1-3-0")
                    && !trusted_sid(&principal, &user)
                    && !(matches!(access, Access::Ancestor) && app_container_sid(&principal))
                {
                    return Err(invalid(format!(
                        "Permissions grant protected access to {principal}; use a private directory."
                    )));
                }
            }
            _ => {
                return Err(invalid(
                    "Unsupported access-control entry; permission safety cannot be established.",
                ));
            }
        }
    }
    Ok(())
}
#[cfg(windows)]
fn trusted_sid(sid: &str, current: &str) -> bool {
    sid == current
        || matches!(
            sid,
            // SYSTEM, Administrators, NT SERVICE\TrustedInstaller.
            "S-1-5-18"
                | "S-1-5-32-544"
                | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        )
}
/// An AppContainer package or capability SID, which grants another account
/// nothing. Windows also checks an AppContainer token's own account, and no
/// other token holds these SIDs. Per-user folders such as `AppData` carry
/// them.
#[cfg(windows)]
fn app_container_sid(sid: &str) -> bool {
    sid.starts_with("S-1-15-2-") || sid.starts_with("S-1-15-3-")
}
#[cfg(all(windows, test))]
fn open_for_hardening(path: &Path, directory: bool) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::*;
    windows_open(
        path,
        FILE_GENERIC_READ | WRITE_DAC,
        OPEN_EXISTING,
        directory,
        std::ptr::null(),
        false,
    )
}
#[cfg(all(windows, test))]
fn harden_handle(file: &File, _directory: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::*;
    let mut owner = std::ptr::null_mut();
    let mut existing = std::ptr::null_mut();
    // SAFETY: valid handle and live output pointers.
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut existing,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let _existing = LocalDescriptor(existing);
    if sid_to_string(owner)? != current_user_sid()? {
        return Err(invalid("Cannot restrict another principal's path."));
    }
    let descriptor = owner_only_descriptor()?;
    let mut dacl = std::ptr::null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: descriptor is live and out-pointers are initialized.
    if unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) }
        == 0
        || present == 0
        || dacl.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the DACL stays inside the live descriptor.
    let result = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(())
}
#[cfg(windows)]
struct LocalDescriptor(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);
#[cfg(windows)]
impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        // SAFETY: descriptor was allocated by a successful Windows security API.
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0.cast()) };
    }
}
#[cfg(windows)]
fn owner_only_descriptor() -> io::Result<LocalDescriptor> {
    let sid = current_user_sid()?;
    descriptor_from_sddl(&format!("O:{sid}D:P(A;OICI;FA;;;{sid})"))
}
#[cfg(windows)]
fn descriptor_from_sddl(sddl: &str) -> io::Result<LocalDescriptor> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: a valid, NUL-terminated Security Descriptor Definition Language
    // (SDDL) string and a live output pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalDescriptor(descriptor))
}
/// The string SID of this process's account, such as `S-1-5-21-...`.
#[cfg(windows)]
pub(crate) fn current_user_sid() -> io::Result<String> {
    let buffer = token_user()?;
    // SAFETY: TOKEN_USER and its SID were populated in the live byte buffer.
    let user = unsafe {
        std::ptr::read_unaligned(
            buffer
                .as_ptr()
                .cast::<windows_sys::Win32::Security::TOKEN_USER>(),
        )
    };
    sid_to_string(user.User.Sid)
}
/// The `TOKEN_USER` record of this process's token, with the SID it points to.
#[cfg(windows)]
fn token_user() -> io::Result<Vec<u8>> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    // SAFETY: valid pseudo-handle and live output pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: takes the successful token handle and closes it on drop.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut needed = 0;
    // SAFETY: documented zero-length sizing call.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed < std::mem::size_of::<TOKEN_USER>() as u32 {
        return Err(invalid("Invalid token-user size."));
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: buffer length was obtained from the API.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}
#[cfg(windows)]
fn sid_to_string(sid: windows_sys::Win32::Security::PSID) -> io::Result<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    if sid.is_null() {
        return Err(invalid("Missing security identifier."));
    }
    let mut raw = std::ptr::null_mut();
    // SAFETY: the SID is part of a live descriptor or token from the system.
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut length = 0;
    // SAFETY: the call returns a NUL-terminated UTF-16 string.
    while unsafe { *raw.add(length) } != 0 {
        length += 1;
    }
    let result = String::from_utf16(unsafe { std::slice::from_raw_parts(raw, length) });
    // SAFETY: the call allocates this string with `LocalAlloc`.
    unsafe { LocalFree(raw.cast()) };
    result.map_err(|_| invalid("Invalid security identifier encoding."))
}
#[cfg(windows)]
fn to_wide(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(invalid("Path contains a NUL."));
    }
    wide.push(0);
    Ok(wide)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn restricted_handles_create_read_append_and_reject_overwrite() {
        let dir = test_directory().expect("create test directory");
        let path = dir.path().join("private.log");
        create_restricted_file(&path, true)
            .expect("create")
            .write_all(b"first\n")
            .expect("write");
        assert!(create_restricted_file(&path, true).is_err());
        open_restricted_append(&path)
            .expect("append")
            .write_all(b"second\n")
            .expect("write");
        let mut text = String::new();
        open_restricted_file(&path, true)
            .expect("read")
            .read_to_string(&mut text)
            .expect("contents");
        assert_eq!(text, "first\nsecond\n");
    }
    #[test]
    fn one_checked_read_write_handle_reads_and_rewrites_the_file() {
        use std::io::Seek;
        let dir = test_directory().expect("directory");
        let path = dir.path().join("holder.lock");
        create_restricted_file(&path, true)
            .expect("create")
            .write_all(b"old holder")
            .expect("write");
        let mut file = open_restricted_read_write(&path, true).expect("read-write");
        let mut text = String::new();
        file.read_to_string(&mut text).expect("read");
        assert_eq!(text, "old holder");
        file.set_len(0).expect("truncate");
        file.rewind().expect("rewind");
        file.write_all(b"new").expect("write");
        // A reader can open the file while the writer holds it.
        text.clear();
        open_restricted_file(&path, true)
            .expect("reader")
            .read_to_string(&mut text)
            .expect("read");
        assert_eq!(text, "new");
        drop(file);
        assert!(open_restricted_read_write(&dir.path().join("missing"), true).is_err());
        let alias = dir.path().join("alias");
        std::fs::hard_link(&path, &alias).expect("create hard link");
        assert!(open_restricted_read_write(&path, true).is_err());
        assert!(open_restricted_read_write(&alias, true).is_err());
        assert_eq!(std::fs::read(&path).expect("unchanged"), b"new");
    }
    #[test]
    fn a_folder_under_a_permissive_ancestor_is_rejected_only_when_ancestors_are_checked() {
        let root = test_directory().expect("directory");
        let open = root.path().join("open");
        std::fs::create_dir(&open).expect("open folder");
        allow_other_accounts(&open);
        let folder = open.join("private");
        ensure_own_private_directory(&folder).expect("private folder");
        let path = folder.join("file");
        assert!(create_restricted_file(&path, true).is_err());
        create_restricted_file(&path, false).expect("no ancestor walk");
        assert!(open_restricted_file(&path, true).is_err());
        open_restricted_file(&path, false).expect("no ancestor walk");
        assert!(restricted_tempfile(&folder, true).is_err());
        let staged = restricted_tempfile(&folder, false).expect("no ancestor walk");
        assert!(staged.path().is_file());
    }

    #[test]
    fn scratch_reuses_only_its_original_single_link_file() {
        let dir = test_directory().unwrap();
        let mut scratch = ScratchFile::new(dir.path()).unwrap();
        scratch.write(b"first payload").unwrap();
        scratch.write(b"next").unwrap();
        assert_eq!(std::fs::read(scratch.path()).unwrap(), b"next");
        let path = scratch.path().to_path_buf();
        let alias = dir.path().join("alias");
        match std::fs::hard_link(&path, &alias) {
            Ok(()) => {
                assert!(scratch.write(b"change").is_err());
                assert_eq!(std::fs::read(alias).unwrap(), b"next");
            }
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(32) => {}
            Err(e) => panic!("{e}"),
        }
        drop(scratch);
        assert_eq!(std::fs::read(path).unwrap(), b"next");
    }

    #[test]
    #[cfg(windows)]
    fn private_objects_reject_attribute_writers_and_inherited_grants() {
        let dir = test_directory().unwrap();
        for (i, rights) in ["(S,WA)", "(S,WEA)", "(OI)(CI)(IO)M"].iter().enumerate() {
            let folder = dir.path().join(format!("folder-{i}"));
            create_private_directory(&folder).unwrap();
            let grant = format!("*S-1-1-0:{rights}");
            icacls(&folder, &["/grant", &grant]);
            assert!(ensure_private_directory(&folder).is_err());
            if i < 2 {
                let file = dir.path().join(format!("file-{i}"));
                create_restricted_file(&file, true).unwrap();
                icacls(&file, &["/grant", &grant]);
                assert!(open_restricted_file(&file, true).is_err());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_folders_reject_default_read_grants() {
        let dir = test_directory().unwrap();
        set_default_acl(dir.path(), u32::MAX - 1, 0o4);
        assert!(ensure_private_directory(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn folder_checks_refuse_link_roots_with_trailing_separators() {
        let dir = test_directory().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        for suffix in ["", "/", "//", "/."] {
            let mut path = link.clone().into_os_string();
            path.push(suffix);
            assert!(check_folder(Path::new(&path)).is_err());
        }
        check_folder(dir.path()).unwrap();
    }

    #[test]
    fn a_deep_tree_needs_no_recursive_calls() {
        let dir = test_directory().unwrap();
        let mut path = dir.path().to_owned();
        // The recursive walk overflowed a 2 MiB stack at 1,000 levels on
        // Linux. Shorter path limits on other platforms can prevent setup.
        let depth = if cfg!(target_os = "linux") { 1_000 } else { 64 };
        for _ in 0..depth {
            path.push("d");
            create_private_directory(&path).unwrap();
        }
        let mut count = 0;
        walk_unshared_tree::<crate::Error>(dir.path(), |_, _| {
            count += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(count, depth);
    }

    #[test]
    fn a_failed_second_write_publishes_neither_file() {
        let dir = test_directory().unwrap();
        let pair = dir.path().join("new");
        replace_hook::fail(true);
        let result = create_private_file_pair(
            (&pair.join("private.pem"), b"private"),
            (&pair.join("public.pem"), b"public"),
        );
        replace_hook::fail(false);
        let message = result.unwrap_err().to_string();
        assert!(
            message.contains("the test hook failed the write"),
            "{message}"
        );
        assert!(message.contains(".keymason-pair-"), "{message}");
        assert!(!pair.exists());
    }

    #[test]
    fn a_file_pair_appears_together_and_never_replaces_a_folder() {
        let dir = test_directory().unwrap();
        let pair = dir.path().join("pair");
        let a = pair.join("private.pem");
        let b = pair.join("public.pem");
        for invalid in [
            a.clone(),
            pair.join("PRIVATE.PEM"),
            dir.path().join("other/public.pem"),
        ] {
            assert!(create_private_file_pair((&a, b"private"), (&invalid, b"public")).is_err());
            assert!(!pair.exists());
        }
        create_private_file_pair((&a, b"private"), (&b, b"public")).unwrap();
        assert!(create_private_file_pair((&a, b"new"), (&b, b"new")).is_err());
        assert_eq!(std::fs::read(a).unwrap(), b"private");
        assert_eq!(std::fs::read(b).unwrap(), b"public");
        let empty = dir.path().join("empty");
        create_private_directory(&empty).unwrap();
        assert!(
            create_private_file_pair((&empty.join("a"), b"a"), (&empty.join("b"), b"b")).is_err()
        );
        assert_eq!(std::fs::read_dir(empty).unwrap().count(), 0);
    }

    #[test]
    fn no_clobber_creation_keeps_the_existing_destination() {
        let dir = test_directory().unwrap();
        let path = dir.path().join("state");
        assert!(create_new_file(&path, b"first").unwrap());
        assert!(!create_new_file(&path, b"other").unwrap());
        assert_eq!(std::fs::read(path).unwrap(), b"first");
        assert!(leftovers(dir.path()).is_empty());
    }

    #[test]
    fn hardlinks_are_rejected() {
        let dir = test_directory().expect("directory");
        let original = dir.path().join("original");
        let alias = dir.path().join("alias");
        create_restricted(&original).expect("file");
        std::fs::hard_link(&original, &alias).expect("create hard link");
        assert!(open_restricted_file(&original, true).is_err());
        assert!(open_restricted_append(&alias).is_err());
        assert!(open_regular_file(&alias).is_err());
        assert!(replace_file(&alias, b"replacement").is_err());
        assert_eq!(std::fs::read(&alias).unwrap(), b"");
        assert_eq!(std::fs::read(&original).unwrap(), b"");
        assert!(leftovers(dir.path()).is_empty());
    }
    #[test]
    fn an_unshared_tree_holds_no_links_and_nothing_others_can_change() {
        let dir = test_directory().expect("directory");
        let tree = dir.path().join("tree");
        let inner = tree.join("inner");
        create_private_directory(&tree).expect("tree");
        create_private_directory(&inner).expect("inner");
        assert!(create_private_directory(&inner).is_err(), "not exclusive");
        create_restricted(&inner.join("object")).expect("file");
        check_unshared_tree(&tree).expect("a private tree");

        let alias = inner.join("alias");
        std::fs::hard_link(inner.join("object"), &alias).expect("hard link");
        let error = check_unshared_tree(&tree).expect_err("a second link");
        assert!(error.to_string().to_lowercase().contains("link"), "{error}");
        std::fs::remove_file(&alias).expect("remove the hard link");

        #[cfg(unix)]
        {
            let outside = dir.path().join("outside");
            create_restricted(&outside).expect("file");
            let link = inner.join("link");
            std::os::unix::fs::symlink(&outside, &link).expect("link");
            let error = check_unshared_tree(&tree).expect_err("a link to a file");
            assert!(error.to_string().contains("link"), "{error}");
            std::fs::remove_file(&link).expect("remove the link");

            // A trailing separator can cause the system to follow a link.
            // Reject a link at the root under either spelling.
            let root_link = dir.path().join("tree-link");
            std::os::unix::fs::symlink(&tree, &root_link).expect("root link");
            for suffix in ["", "/", "//", "/."] {
                let mut named = root_link.clone().into_os_string();
                named.push(suffix);
                let named = Path::new(&named);
                assert!(check_folder(named).is_err());
                let error = check_unshared_tree(named).expect_err("a link as the root");
                assert!(
                    error.to_string().contains("Symbolic links"),
                    "{suffix:?}: {error}"
                );
                let error = ensure_private_directory(named).expect_err("a link as the folder");
                assert!(
                    error.to_string().contains("Symbolic links"),
                    "{suffix:?}: {error}"
                );
            }
            std::fs::remove_file(&root_link).expect("remove the root link");

            // Special files, and files only group or others may write.
            let fifo = inner.join("fifo");
            let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).expect("name");
            // SAFETY: a NUL-terminated name that lives for the call.
            assert_eq!(
                unsafe { libc::mkfifo(name.as_ptr(), 0o600) },
                0,
                "named pipe"
            );
            let error = check_unshared_tree(&tree).expect_err("a named pipe");
            assert!(error.to_string().contains("fifo"), "{error}");
            std::fs::remove_file(&fifo).expect("remove the pipe");
            let socket = inner.join("socket");
            let listener = std::os::unix::net::UnixListener::bind(&socket).expect("socket");
            let error = check_unshared_tree(&tree).expect_err("a socket");
            assert!(error.to_string().contains("socket"), "{error}");
            drop(listener);
            std::fs::remove_file(&socket).expect("remove the socket");
            use std::os::unix::fs::PermissionsExt;
            let object = inner.join("object");
            for mode in [0o620, 0o602] {
                std::fs::set_permissions(&object, std::fs::Permissions::from_mode(mode))
                    .expect("loosen the file");
                let error = check_unshared_tree(&tree).expect_err("a file others can write");
                assert!(error.to_string().contains("object"), "{mode:o}: {error}");
            }
            std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
                .expect("restore the file");
        }

        // An access list entry that lets another account change a folder's
        // attributes, which is enough to turn an empty folder into a junction.
        // Also such an entry that only later entries inherit.
        #[cfg(windows)]
        {
            let empty = inner.join("empty");
            create_private_directory(&empty).expect("an empty folder");
            for rights in ["(S,WA)", "(S,WEA)", "(OI)(CI)(IO)M"] {
                check_unshared_tree(&tree).expect("private");
                icacls(&empty, &["/grant", &format!("*S-1-1-0:{rights}")]);
                assert!(ensure_private_directory(&empty).is_err());
                let error = check_unshared_tree(&tree).expect_err("another account's grant");
                assert!(error.to_string().contains("S-1-1-0"), "{rights}: {error}");
                icacls(&empty, &["/remove:g", "*S-1-1-0"]);
            }
        }

        // A default access list that lets another account write the entries
        // made later.
        #[cfg(target_os = "linux")]
        {
            check_unshared_tree(&tree).expect("private");
            set_default_acl(&inner, u32::MAX - 1, 0o7);
            let error = check_unshared_tree(&tree).expect_err("a default access list");
            assert!(error.to_string().contains("inner"), "{error}");
            // Read access for another account, as for the tree itself, passes.
            set_default_acl(&inner, u32::MAX - 1, 0o5);
            assert!(ensure_private_directory(&inner).is_err());
            check_unshared_tree(&tree).expect("a default access list that only reads");
            rustix::fs::removexattr(&inner, "system.posix_acl_default")
                .expect("remove the default access list");
        }

        check_unshared_tree(&tree).expect("private again");
        allow_other_accounts(&inner);
        let error = check_unshared_tree(&tree).expect_err("a folder others can change");
        assert!(error.to_string().contains("inner"), "{error}");
    }

    pub(super) type Hook = Box<dyn FnMut(&Path)>;

    thread_local! {
        /// Runs with each folder [`walk_unshared_tree`] holds, before it
        /// lists the folder, on the thread that runs the check.
        pub(super) static BEFORE_LISTING: std::cell::RefCell<Option<Hook>> =
            const { std::cell::RefCell::new(None) };
    }

    #[test]
    fn a_folder_renamed_during_the_walk_is_still_the_one_read() {
        let dir = test_directory().expect("directory");
        let tree = dir.path().join("tree");
        let inner = tree.join("inner");
        create_private_directory(&tree).expect("tree");
        create_private_directory(&inner).expect("inner");
        // The folder the walk holds has a file with a second name.
        create_restricted(&inner.join("object")).expect("file");
        std::fs::hard_link(inner.join("object"), inner.join("alias")).expect("hard link");
        let renamed = std::rc::Rc::new(std::cell::Cell::new(None));
        let (held, away, outcome) = (inner.clone(), dir.path().join("away"), renamed.clone());
        BEFORE_LISTING.set(Some(Box::new(move |folder| {
            if folder != held {
                return;
            }
            // Once held, a folder can still be renamed on Unix but not on
            // Windows. A folder that passes takes its name.
            let moved = std::fs::rename(&held, &away).is_ok();
            if moved {
                create_private_directory(&held).expect("replacement");
                create_restricted(&held.join("object")).expect("replacement file");
            }
            outcome.set(Some(moved));
        })));
        let result = check_unshared_tree(&tree);
        BEFORE_LISTING.set(None);
        assert_eq!(renamed.get(), Some(cfg!(unix)), "renamed while held");
        let error = result.expect_err("the second name in the folder the walk held");
        assert!(error.to_string().contains("link"), "{error}");

        // After a rename, the visitor must receive the file from the directory
        // it checked. A replacement at the original path must stay outside the
        // walk.
        let clean = dir.path().join("clean");
        let held = clean.join("inner");
        create_private_directory(&clean).expect("clean");
        create_private_directory(&held).expect("inner");
        create_restricted(&held.join("object")).expect("file");
        std::fs::write(held.join("object"), b"checked").expect("contents");
        let (swapped, moved) = (held.clone(), dir.path().join("moved"));
        BEFORE_LISTING.set(Some(Box::new(move |folder| {
            if folder == swapped && std::fs::rename(&swapped, &moved).is_ok() {
                create_private_directory(&swapped).expect("replacement");
                create_restricted(&swapped.join("object")).expect("replacement file");
                std::fs::write(swapped.join("object"), b"swapped").expect("contents");
            }
        })));
        let mut read = Vec::new();
        let walked = walk_unshared_tree(&clean, |relative, entry| {
            if let UnsharedEntry::File(mut file) = entry {
                let mut contents = Vec::new();
                file.read_to_end(&mut contents)
                    .map_err(|error| crate::Error::from(error.to_string()))?;
                read.push((relative.to_path_buf(), contents));
            }
            Ok::<(), crate::Error>(())
        });
        BEFORE_LISTING.set(None);
        walked.expect("a clean tree");
        assert_eq!(
            read,
            [(Path::new("inner").join("object"), b"checked".to_vec())]
        );
    }

    /// Gives the folder `path` a default access list: its owner may do
    /// everything, the account `user` gets `permissions`, and the mask
    /// allows them. Group and others get nothing.
    #[cfg(target_os = "linux")]
    fn set_default_acl(path: &Path, user: u32, permissions: u16) {
        // <linux/posix_acl_xattr.h>: a version, then tag, permissions and id.
        let mut value = 2_u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in [
            (0x01_u16, 0o7_u16, u32::MAX),
            (0x02, permissions, user),
            (0x04, 0, u32::MAX),
            (0x10, 0o7, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            value.extend(tag.to_le_bytes());
            value.extend(permissions.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        rustix::fs::setxattr(
            path,
            "system.posix_acl_default",
            &value,
            rustix::fs::XattrFlags::empty(),
        )
        .expect("set a default access list");
    }

    // A checked folder tree may set its own private boundary.
    #[test]
    fn a_declared_boundary_stops_the_ancestor_walk_without_weakening_other_paths() {
        const CHILD_DIRECTORY: &str = "KEYMASON_PRIVATE_BOUNDARY_TEST_DIRECTORY";
        let Some(directory) = std::env::var_os(CHILD_DIRECTORY) else {
            let directory = test_directory().expect("directory");
            let output = std::process::Command::new(
                std::env::current_exe().expect("test executable"),
            )
            .args([
                "--exact",
                "storage::file_permissions::tests::a_declared_boundary_stops_the_ancestor_walk_without_weakening_other_paths",
                "--nocapture",
            ])
            .env(CHILD_DIRECTORY, directory.path())
            .output()
            .expect("run the isolated test process");
            assert!(
                output.status.success(),
                "boundary checks pass in an isolated process: {}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        };
        assert!(PRIVATE_BOUNDARY.get().is_none());
        let shared = PathBuf::from(directory).join("shared");
        std::fs::create_dir(&shared).expect("create");
        allow_other_accounts(&shared);
        let cache = shared.join("cache");

        let rejected = ensure_private_directory(&cache).expect_err("the strict rule rejects it");
        assert!(
            rejected.message().contains("private directory"),
            "{rejected}"
        );

        ensure_own_private_directory(&cache).expect("create and check the cache root itself");
        set_private_boundary(&cache).expect("declare the boundary");
        set_private_boundary(&cache).expect("the same boundary can be checked again");
        assert!(set_private_boundary(&shared).is_err());
        ensure_private_directory(&cache.join("version/lib"))
            .expect("children are still checked, from the boundary down");
        assert!(
            ensure_private_directory(&shared.join("elsewhere")).is_err(),
            "a path outside the boundary keeps the full ancestor walk"
        );
    }

    /// Simulate a failure after the temporary file reaches disk.
    pub(super) mod replace_hook {
        use std::cell::Cell;

        thread_local! {
            static FAIL: Cell<bool> = const { Cell::new(false) };
            static FAIL_FLUSH: Cell<bool> = const { Cell::new(false) };
        }

        pub(in super::super) fn run() -> std::io::Result<()> {
            if FAIL.with(Cell::get) {
                return Err(std::io::Error::other("the test hook failed the write"));
            }
            Ok(())
        }

        /// Runs after the rename, and the flush is skipped.
        pub(in super::super) fn run_after_rename() -> std::io::Result<()> {
            if FAIL_FLUSH.with(Cell::get) {
                return Err(std::io::Error::other("the test hook failed the flush"));
            }
            Ok(())
        }

        pub(in super::super) fn fail(enabled: bool) {
            FAIL.with(|cell| cell.set(enabled));
        }

        pub(in super::super) fn fail_flush(enabled: bool) {
            FAIL_FLUSH.with(|cell| cell.set(enabled));
        }
    }

    fn leftovers(folder: &Path) -> Vec<String> {
        std::fs::read_dir(folder)
            .expect("list")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.contains(REPLACE_TEMPORARY_MARKER))
            .collect()
    }

    #[test]
    fn a_replaced_file_holds_the_new_contents_and_only_its_owner_reads_it() {
        let dir = test_directory().expect("directory");
        let path = dir.path().join("store.json");
        replace_file(&path, b"first").expect("create");
        assert_eq!(std::fs::read(&path).expect("read"), b"first");
        replace_file(&path, b"second").expect("replace");
        let mut text = String::new();
        open_restricted_file(&path, true)
            .expect("only this account can read it")
            .read_to_string(&mut text)
            .expect("contents");
        assert_eq!(text, "second");
        assert!(leftovers(dir.path()).is_empty());
    }

    #[test]
    fn a_failed_flush_after_the_rename_says_that_the_new_contents_are_in_place() {
        let dir = test_directory().expect("directory");
        let path = dir.path().join("store.json");
        replace_file(&path, b"old").expect("create");
        replace_hook::fail_flush(true);
        let error = replace_file(&path, b"new").expect_err("the hook fails the flush");
        replace_hook::fail_flush(false);
        assert!(
            error.message().contains("new contents are in place"),
            "{error}"
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        assert!(leftovers(dir.path()).is_empty());
    }

    #[test]
    fn a_failed_replace_keeps_the_old_file_and_private_staging_file() {
        let dir = test_directory().expect("directory");
        let path = dir.path().join("store.json");
        replace_file(&path, b"old").expect("create");
        replace_hook::fail(true);
        let error = replace_file(&path, b"new").expect_err("the hook fails the write");
        replace_hook::fail(false);
        assert!(error.message().contains("test hook"), "{error}");
        assert_eq!(std::fs::read(&path).expect("read"), b"old");
        let retained = leftovers(dir.path());
        assert_eq!(retained.len(), 1);
        let staged = dir.path().join(&retained[0]);
        open_restricted_file(&staged, true).expect("private staging file");
        assert_eq!(std::fs::read(&staged).unwrap(), b"new");

        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).expect("folder");
        let error = replace_file(&folder, b"new").expect_err("a folder is not replaced");
        assert!(matches!(error.kind(), crate::ErrorKind::Io(_)), "{error:?}");
        assert_eq!(leftovers(dir.path()), retained);
    }

    #[test]
    fn only_the_owner_or_administrators_may_replace_a_file() {
        #[cfg(unix)]
        {
            assert!(owner_may_replace(1000, 1000));
            assert!(!owner_may_replace(0, 1000));
            assert!(!owner_may_replace(1001, 1000));
        }
        #[cfg(windows)]
        {
            let user = current_user_sid().expect("user");
            assert!(owner_may_replace(&user, &user));
            assert!(owner_may_replace("S-1-5-32-544", &user));
            assert!(!owner_may_replace("S-1-5-18", &user));
            assert!(!owner_may_replace("S-1-5-21-1-2-3-1001", &user));
        }
        let dir = test_directory().expect("directory");
        let path = dir.path().join("store.json");
        replace_file(&path, b"mine").expect("create");
        check_replace_owner(&path).expect("this account owns it");
    }

    #[cfg(windows)]
    #[test]
    fn a_reader_that_allows_deletion_keeps_its_file_and_one_that_does_not_is_retried() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        let dir = test_directory().expect("directory");
        let path = dir.path().join("store.json");
        replace_file(&path, b"old").expect("create");
        let mut reader = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&path)
            .expect("reader");
        replace_file(&path, b"new").expect("replace under an open reader");
        let mut text = String::new();
        reader.read_to_string(&mut text).expect("old contents");
        assert_eq!(text, "old");
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        drop(reader);

        let blocking = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .expect("reader without delete sharing");
        let started = std::time::Instant::now();
        let error = replace_file(&path, b"newer").expect_err("the reader blocks the rename");
        assert!(started.elapsed() >= std::time::Duration::from_millis(500));
        assert!(
            error.message().contains("os error 32") || error.message().contains("os error 5"),
            "{error}"
        );
        drop(blocking);
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        let retained = leftovers(dir.path());
        assert_eq!(retained.len(), 1);
        assert_eq!(
            std::fs::read(dir.path().join(&retained[0])).unwrap(),
            b"newer"
        );
    }

    /// OpenSSH `StrictModes`: a folder above a private one belongs to root or
    /// this account, and only its owner can write it. A sticky folder that
    /// root owns, like `/tmp`, also passes.
    #[test]
    fn unix_folders_above_a_private_one_follow_openssh_strict_modes() {
        let user = 1000;
        for (owner, mode, allowed) in [
            (user, 0o40755, true),
            (0, 0o40755, true),
            (user, 0o40700, true),
            (user, 0o40775, false),
            (user, 0o40757, false),
            (0, 0o40777, false),
            (1001, 0o40755, false),
            (0, 0o41777, true),
            (user, 0o41777, false),
            (1001, 0o41777, false),
        ] {
            assert_eq!(
                unix_mode_allows(Access::Ancestor, owner, user, mode, true).is_ok(),
                allowed,
                "owner {owner}, mode {mode:o}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_held_immutable_file_rejects_writers_renames_and_deletes() {
        let dir = test_directory().expect("directory");
        let folder = dir.path().join("modules");
        ensure_private_directory(&folder).expect("folder");
        let path = folder.join("module.dll");
        install_new_file(&path, b"checked bytes").expect("install");
        let held = open_immutable_file(&path).expect("hold");
        let writer = std::fs::OpenOptions::new().write(true).open(&path);
        assert!(writer.is_err(), "a writer while held");
        assert!(std::fs::rename(&path, folder.join("moved")).is_err());
        use std::os::windows::fs::OpenOptionsExt;
        // Request delete access without deleting the file.
        assert!(
            std::fs::OpenOptions::new()
                .access_mode(windows_sys::Win32::Storage::FileSystem::DELETE)
                .open(&path)
                .is_err()
        );
        assert!(std::fs::rename(&folder, dir.path().join("moved")).is_err());
        drop(held);
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("a writer after"),
        );
        // Another account that may change the file's attributes.
        for rights in ["(WA)", "(WEA)"] {
            icacls(&path, &["/grant", &format!("*S-1-1-0:{rights}")]);
            let error = open_immutable_file(&path).expect_err("another account's grant");
            assert!(error.to_string().contains("S-1-1-0"), "{rights}: {error}");
            icacls(&path, &["/remove:g", "*S-1-1-0"]);
        }
        open_immutable_file(&path).expect("private again");
    }

    #[test]
    fn failed_publication_preserves_the_io_error_and_never_publishes() {
        struct BrokenInput;
        impl io::Read for BrokenInput {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::StorageFull.into())
            }
        }
        let dir = test_directory().unwrap();
        let path = dir.path().join("installed");
        let error = install_file_if_absent(&path, BrokenInput).unwrap_err();
        assert_eq!(
            error.kind(),
            crate::ErrorKind::Io(io::ErrorKind::StorageFull)
        );
        assert!(!path.try_exists().unwrap());
    }

    #[test]
    fn publication_loses_a_race_without_overwriting_the_winner() {
        struct CompetingWriter<'a>(&'a Path);
        impl io::Read for CompetingWriter<'_> {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                install_new_file(self.0, b"winner").expect("concurrent publication");
                Ok(0)
            }
        }
        let dir = test_directory().unwrap();
        let path = dir.path().join("installed");
        assert!(!install_file_if_absent(&path, CompetingWriter(&path)).unwrap());
        assert_eq!(std::fs::read(path).unwrap(), b"winner");
    }

    #[test]
    fn atomic_install_does_not_clobber() {
        let dir = test_directory().expect("directory");
        let path = dir.path().join("installed");
        install_new_file(&path, b"original").expect("install");
        assert!(install_new_file(&path, b"replacement").is_err());
        assert_eq!(std::fs::read(path).expect("read"), b"original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
    #[cfg(windows)]
    #[test]
    fn tree_listing_and_child_opens_use_the_held_folder() {
        let dir = test_directory().unwrap();
        let tree = dir.path().join("tree");
        let unrelated = dir.path().join("unrelated");
        create_private_directory(&tree).unwrap();
        create_private_directory(&unrelated).unwrap();
        let name = std::ffi::OsStr::new("object");
        create_restricted_file(&tree.join(name), true)
            .unwrap()
            .write_all(b"held")
            .unwrap();
        let held = relative::open_tree(&tree).unwrap();
        assert_eq!(folder_entries(&unrelated, &held).unwrap(), [name]);
        let (mut file, directory) =
            open_unshared_entry(&unrelated.join(name), &held, name).unwrap();
        assert!(!directory);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"held");
        for invalid in ["", ".", "..", "a/b", r"a\b", "x:stream", "x.", "x ", "NUL"] {
            assert!(
                relative::child(&held, invalid.as_ref()).is_err(),
                "{invalid}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_tree_and_private_creation_reject_junctions_and_verbatim_paths() {
        let dir = test_directory().unwrap();
        let target = dir.path().join("target");
        let nested = target.join("nested");
        create_private_directory(&target).unwrap();
        create_private_directory(&nested).unwrap();
        test_junction(dir.path());
        check_unshared_tree(&target).unwrap();
        assert!(check_unshared_tree(dir.path()).is_err());
        for path in [
            dir.path().join(r"alias\nested"),
            std::fs::canonicalize(&nested).unwrap(),
        ] {
            assert!(check_unshared_tree(&path).is_err(), "{}", path.display());
            assert!(create_private_directory(&path.join("child")).is_err());
            assert!(create_restricted_file(&path.join("object"), false).is_err());
        }
        assert!(std::fs::read_dir(&nested).unwrap().next().is_none());
        create_private_directory(&nested.join("child")).unwrap();
        create_restricted_file(&nested.join("object"), false).unwrap();
        check_unshared_tree(&target).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn alternate_streams_and_device_aliases_are_rejected_before_creation() {
        let dir = test_directory().expect("directory");
        for name in [
            "secret:stream",
            "secret.",
            "secret ",
            "NUL",
            "con.txt",
            "COM1",
            "com\u{b9}.txt",
            "lpt\u{b2}",
            "LPT\u{b3} .log",
        ] {
            assert!(absolute_path(&dir.path().join(name)).is_err(), "{name}");
            assert!(
                create_restricted_file(&dir.path().join(name), true).is_err(),
                "{name}"
            );
        }
        assert_eq!(std::fs::read_dir(dir.path()).expect("list").count(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn protected_parent_handles_prevent_concurrent_directory_write_opens() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, OPEN_EXISTING};
        let dir = test_directory().expect("private directory");
        let (_parent, guards) =
            checked_parent(&dir.path().join("new-secret")).expect("retain verified ancestry");
        assert!(
            windows_open(
                dir.path(),
                FILE_GENERIC_WRITE,
                OPEN_EXISTING,
                true,
                std::ptr::null(),
                false
            )
            .is_err()
        );
        drop(guards);
        assert!(
            windows_open(
                dir.path(),
                FILE_GENERIC_WRITE,
                OPEN_EXISTING,
                true,
                std::ptr::null(),
                false
            )
            .is_ok()
        );
    }
    #[cfg(windows)]
    #[test]
    fn owner_rights_permissions_require_a_trusted_owner_and_reject_other_readers() {
        let root = test_directory().expect("private directory");
        let owner = current_user_sid().unwrap();
        assert!(!trusted_sid("S-1-3-4", &owner));
        for (name, extra, permitted) in [
            ("private", "", true),
            ("readable", "(A;OICI;FR;;;WD)", false),
        ] {
            let descriptor = descriptor_from_sddl(&format!(
                "O:{owner}D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){extra}"
            ))
            .unwrap();
            let directory = root.path().join(name);
            create_directory_with_descriptor(&directory, &descriptor).unwrap();
            assert_eq!(ensure_private_directory(&directory).is_ok(), permitted);
            let file = directory.join("inherited.txt");
            std::fs::write(&file, b"actual inherited ACL").unwrap();
            assert_eq!(open_restricted_file(&file, true).is_ok(), permitted);
        }
    }
    #[cfg(unix)]
    #[test]
    fn symlinks_and_extra_permissions_fail_closed() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = test_directory().expect("directory");
        let path = dir.path().join("secret");
        create_restricted(&path).expect("file");
        let link = dir.path().join("link");
        symlink(&path, &link).expect("create symlink");
        assert!(open_restricted_file(&link, true).is_err());
        assert!(open_restricted_read_write(&link, true).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("permissions");
        assert!(open_restricted_file(&path, true).is_err());
        assert!(open_restricted_read_write(&path, true).is_err());
        harden_existing(&path).expect("explicit repair");
        assert!(open_restricted_file(&path, true).is_ok());
    }
    #[cfg(windows)]
    #[test]
    fn null_dacl_fails_closed_and_explicit_repair_works() {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        };
        let dir = test_directory().expect("directory");
        let path = dir.path().join("secret");
        create_restricted(&path).expect("file");
        let file = open_for_hardening(&path, false).expect("handle");
        // SAFETY: a valid handle. The null DACL tests the rejection of a file
        // open to every account.
        let result = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(result, 0);
        drop(file);
        assert!(open_restricted_file(&path, true).is_err());
        assert!(open_restricted_read_write(&path, true).is_err());
        harden_existing(&path).expect("explicit repair");
        assert!(open_restricted_file(&path, true).is_ok());
    }
}
