// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Prevent other accounts from replacing build inputs between steps.
//! Check the output folders and their ancestors, every executable and
//! each directory the build searches on `PATH`.
//!
//! The build and installation directories start private. On Windows only
//! the owner, `SYSTEM` and `Administrators` can open them. After the build,
//! [`protect`] grants read and execute access to the installation and
//! checks permissions on every file and directory.
//!
//! On Windows only the current account, `SYSTEM`, `Administrators` and
//! `TrustedInstaller` may modify the installation. On Unix only the current
//! account and root may modify it.
//! A shared parent such as a sticky `/tmp` may allow new entries. Other
//! accounts must still be unable to replace, rename or delete our entries
//! or change the parent's permissions.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::Error;
use crate::command::Environment;

/// Creates a directory accessible only to its owner, SYSTEM and Administrators.
/// The parent must already exist.
///
/// Fail if anyone creates the directory first or if it contains files
/// or grants wider access once locked.
pub(crate) fn create_private_directory(path: &Path) -> Result<(), Error> {
    platform::create_private(path).map_err(|error| Error::io(path.display(), &error))?;
    check_tree(path)?;
    let mut entries = fs::read_dir(path).map_err(|error| Error::io(path.display(), &error))?;
    if entries.next().is_some() {
        return Err(Error::new(format!(
            "Another account wrote into the new folder {}; build elsewhere",
            path.display()
        )));
    }
    Ok(())
}

/// Lets other accounts read and run every file and folder under `root`, but
/// never write to them. Then checks the result with [`check_tree`].
pub(crate) fn protect(root: &Path, env: &Environment) -> Result<(), Error> {
    platform::protect(root, env)?;
    check_tree(root)
}

/// Accept only regular files and directories owned and controlled by this
/// account, `SYSTEM` or `Administrators`. Apply the same checks to `root`.
pub(crate) fn check_tree(root: &Path) -> Result<(), Error> {
    let checker = platform::Checker::new()?;
    for path in entries(root)? {
        checker
            .check(&path)
            .map_err(|reason| rejection(&path, &reason))?;
    }
    Ok(())
}

fn rejection(path: &Path, reason: &str) -> Error {
    Error::new(format!("{}: {reason}", path.display()))
}

/// Returns `path` made absolute, after checking it and every folder above
/// it.
///
/// Each folder must be a plain folder, owned by a trusted account. None may
/// be a link or a junction, and no other account may delete, rename or
/// replace one.
///
/// No other account may write to `path` itself at all. That includes adding an
/// entry and changing its attributes. The folder may still be empty, and on
/// Windows, an account that can write an empty folder's attributes can make it
/// a junction.
///
/// With `create`, missing folders are made, readable by everyone.
pub(crate) fn check_folder_chain(path: &Path, create: bool) -> Result<PathBuf, Error> {
    let path = std::path::absolute(path).map_err(|error| Error::io(path.display(), &error))?;
    let checker = platform::Checker::new()?;
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) => {
                current.push(component);
                continue;
            }
            // Removing the last name is safe, because no folder on the way may
            // be a link.
            Component::ParentDir => {
                current.pop();
                continue;
            }
            Component::CurDir => continue,
            Component::RootDir => current.push(component),
            Component::Normal(_) => {
                current.push(component);
                if create {
                    match platform::create_shared(&current) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(Error::io(current.display(), &error)),
                    }
                }
            }
        }
        checker
            .check_folder(&current)
            .map_err(|reason| rejection(&current, &reason))?;
    }
    checker
        .check(&current)
        .map_err(|reason| rejection(&current, &reason))?;
    Ok(path)
}

/// Windows searches the program's directory first for libraries. A protected
/// executable alone cannot prevent substitution. Check the program, its
/// directory, every ancestor and every link along the path.
pub(crate) fn check_program(path: &Path) -> Result<PathBuf, Error> {
    let checker = platform::Checker::new()?;
    let program = resolve(&checker, path)?;
    check_program_file(&checker, &program)?;
    Ok(program)
}

fn check_program_file(checker: &platform::Checker, program: &Path) -> Result<(), Error> {
    checker
        .check(program)
        .map_err(|reason| rejection(program, &reason))?;
    let folder = program
        .parent()
        .ok_or_else(|| Error::new(format!("{} has no folder", program.display())))?;
    checker
        .check(folder)
        .map_err(|reason| rejection(folder, &reason))
}

/// A writable library directory can change which code runs. Check the full
/// tree and its ancestors. For a missing directory, check who can create it.
pub(crate) fn check_library_folder(path: &Path) -> Result<(), Error> {
    let checker = platform::Checker::new()?;
    let absolute = std::path::absolute(path).map_err(|error| Error::io(path.display(), &error))?;
    let existing = nearest_existing(&absolute)?;
    let resolved = resolve(&checker, existing)?;
    if existing != absolute {
        // Only the first missing component determines who can create the path.
        // Siblings cannot supply modules there.
        checker
            .check(&resolved)
            .map_err(|reason| rejection(&resolved, &reason))?;
        if !resolved.is_dir() {
            return Err(rejection(&resolved, "Expected a directory"));
        }
        return Ok(());
    }
    let mut visited = BTreeSet::new();
    check_library_tree(&checker, &resolved, &mut visited)
}

/// `path`, or the nearest folder above it that exists.
fn nearest_existing(path: &Path) -> Result<&Path, Error> {
    let mut existing = path;
    loop {
        match fs::symlink_metadata(existing) {
            Ok(_) => return Ok(existing),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                existing = existing.parent().ok_or_else(|| {
                    Error::new(format!("No folder above {} exists", path.display()))
                })?;
            }
            Err(error) => return Err(Error::io(existing.display(), &error)),
        }
    }
}

/// Returns the search path and a reason for each excluded directory.
///
/// Compilers and makefiles find helpers such as `ar` by name. Check every
/// search directory, including those without a direct build dependency.
/// Exclude a directory if another account can do any of the following.
///
/// - add, delete or replace a program in it
/// - change a folder above it
/// - modify a program or link target that [`check_program`] would reject
///
/// A missing folder stays only if no other account can create it.
///
/// Empty or relative entries can change meaning between build steps.
/// Exclude them along with paths that tools may interpret differently.
///
/// - Outside Windows, an entry with a `..` step. The system applies it after
///   following the link before it, but CMake removes it from the text.
/// - On Windows, an entry holding `;`. Only a reader that honors quotes
///   takes it as one folder.
///
/// Resolve links before saving a directory so a path like `/proc/self/cwd`
/// cannot change meaning between steps. Windows silently skips empty
/// entries. Fail if no directory remains.
pub(crate) fn safe_search_path(path: &str) -> Result<(String, Vec<String>), Error> {
    let checker = platform::Checker::new()?;
    let mut kept = Vec::new();
    let mut left_out = Vec::new();
    for entry in std::env::split_paths(path) {
        if cfg!(windows) && entry.as_os_str().is_empty() {
            continue;
        }
        match search_folder(&checker, &entry) {
            Ok(folder) => kept.push(folder),
            Err(fault) => left_out.push(format!("\"{}\": {fault}", entry.display())),
        }
    }
    if kept.is_empty() {
        return Err(Error::new(format!(
            "No PATH folder is left in which the build may look for programs:\n  {}",
            left_out.join("\n  ")
        )));
    }
    let joined = std::env::join_paths(kept)
        .map_err(|error| Error::new(format!("Cannot join PATH again: {error}")))?
        .into_string()
        .map_err(|_| Error::new("PATH is not Unicode"))?;
    Ok((joined, left_out))
}

/// Checks one folder used to resolve programs or libraries by name and
/// returns its resolved path. The folder and every direct file or link in it
/// must be protected. The search skips unrelated subdirectories.
pub(crate) fn check_search_folder(path: &Path) -> Result<PathBuf, Error> {
    if !path.is_absolute() {
        return Err(Error::new("A search folder must be absolute"));
    }
    let checker = platform::Checker::new()?;
    let existing = nearest_existing(path)?;
    let resolved = resolve(&checker, existing)?;
    checker
        .check(&resolved)
        .map_err(|reason| rejection(&resolved, &reason))?;
    if !resolved.is_dir() {
        return Err(rejection(&resolved, "Expected a directory"));
    }
    if existing == path {
        check_programs_in(&checker, &resolved)?;
    }
    Ok(resolved)
}

/// Return the directory the build may search or explain why the entry is
/// unsafe.
fn search_folder(checker: &platform::Checker, entry: &Path) -> Result<PathBuf, String> {
    if !entry.is_absolute() {
        return Err("it is empty or relative".to_owned());
    }
    if cfg!(not(windows)) && entry.components().any(|part| part == Component::ParentDir) {
        return Err("it has a `..` step, which the build's tools do not all read alike".to_owned());
    }
    if cfg!(windows) && entry.as_os_str().as_encoded_bytes().contains(&b';') {
        return Err(
            "it holds `;`, which a tool that ignores quotes reads as two folders".to_owned(),
        );
    }
    let existing = nearest_existing(entry).map_err(|error| error.to_string())?;
    let resolved = resolve(checker, existing).map_err(|error| error.to_string())?;
    checker
        .check(&resolved)
        .map_err(|reason| format!("{}: {reason}", resolved.display()))?;
    if !resolved.is_dir() {
        return Err(format!("{} is not a folder", resolved.display()));
    }
    if existing != entry {
        // Nothing is in it yet, and no other account can create it.
        return Ok(entry.to_path_buf());
    }
    check_programs_in(checker, &resolved).map_err(|error| error.to_string())?;
    Ok(resolved)
}

/// A search directory can supply programs through links. Check each executable
/// and its target. Reject broken links if another account could create the
/// target.
///
/// On Windows only the files that a step can run or load from `PATH` count.
/// Their names end in `.exe`, `.dll` or an extension of `PATHEXT`, which
/// every child inherits.
fn check_programs_in(checker: &platform::Checker, folder: &Path) -> Result<(), Error> {
    for entry in fs::read_dir(folder).map_err(|error| Error::io(folder.display(), &error))? {
        let path = entry
            .map_err(|error| Error::io(folder.display(), &error))?
            .path();
        if !platform::may_run(&path) {
            continue;
        }
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| Error::io(path.display(), &error))?;
        if platform::is_link(&metadata) {
            checker
                .check_link(&path)
                .map_err(|reason| rejection(&path, &reason))?;
            check_link_target(checker, folder, &path)
                .map_err(|error| Error::new(format!("{} leads to {error}", path.display())))?;
        } else if metadata.is_file() {
            checker
                .check(&path)
                .map_err(|reason| rejection(&path, &reason))?;
        }
    }
    Ok(())
}

/// Where the link `link` leads, in a form that [`resolve`] follows.
fn link_target(link: &Path) -> Result<PathBuf, Error> {
    let target = fs::read_link(link).map_err(|error| Error::io(link.display(), &error))?;
    platform::plain_target(target).map_err(|reason| rejection(link, &reason))
}

/// Apply [`check_program`] to the link target. If it is missing, check who can
/// create it.
fn check_link_target(checker: &platform::Checker, folder: &Path, link: &Path) -> Result<(), Error> {
    let target = link_target(link)?;
    // A relative target starts in the link's folder. An absolute one
    // replaces it.
    let target = folder.join(target);
    let existing = nearest_existing(&target)?;
    let resolved = resolve(checker, existing)?;
    if existing == target {
        return check_program_file(checker, &resolved);
    }
    checker
        .check(&resolved)
        .map_err(|reason| rejection(&resolved, &reason))
}

fn check_library_tree(
    checker: &platform::Checker,
    root: &Path,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), Error> {
    if !visited.insert(root.to_path_buf()) {
        return Ok(());
    }
    checker
        .check(root)
        .map_err(|reason| rejection(root, &reason))?;
    if !fs::symlink_metadata(root)
        .map_err(|error| Error::io(root.display(), &error))?
        .is_dir()
    {
        return Ok(());
    }
    // A tool can open a module by name even when it cannot list the directory.
    let entries = fs::read_dir(root).map_err(|error| Error::io(root.display(), &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| Error::io(root.display(), &error))?;
        let path = entry.path();
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| Error::io(path.display(), &error))?;
        if platform::is_link(&metadata) {
            let target = resolve(checker, &path)?;
            check_library_tree(checker, &target, visited)?;
        } else if metadata.is_dir() || metadata.is_file() {
            check_library_tree(checker, &path, visited)?;
        } else {
            return Err(Error::new(format!(
                "Only regular files, folders and links are accepted: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Resolving only the final path would miss replaceable intermediate links.
/// Check each directory and link along the way. On Windows, reject ambiguous
/// target syntax.
fn resolve(checker: &platform::Checker, path: &Path) -> Result<PathBuf, Error> {
    const MAX_LINKS: usize = 40;
    let path = std::path::absolute(path).map_err(|error| Error::io(path.display(), &error))?;
    let split = |path: &Path| -> Vec<PathBuf> {
        path.components()
            .rev()
            .map(|component| PathBuf::from(component.as_os_str()))
            .collect()
    };
    let mut pending = split(&path);
    let mut resolved = PathBuf::new();
    let mut links = 0;
    while let Some(part) = pending.pop() {
        let Some(component) = part.components().next() else {
            continue;
        };
        match component {
            Component::Prefix(_) => resolved.push(component),
            Component::RootDir => {
                resolved.push(component);
                checker
                    .check_folder(&resolved)
                    .map_err(|reason| rejection(&resolved, &reason))?;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                let next = resolved.join(name);
                let metadata = fs::symlink_metadata(&next)
                    .map_err(|error| Error::io(next.display(), &error))?;
                if !platform::is_link(&metadata) {
                    resolved = next;
                    if !pending.is_empty() {
                        checker
                            .check_folder(&resolved)
                            .map_err(|reason| rejection(&resolved, &reason))?;
                    }
                    continue;
                }
                links += 1;
                if links > MAX_LINKS {
                    return Err(Error::new(format!(
                        "{} leads through more than {MAX_LINKS} links",
                        path.display()
                    )));
                }
                checker
                    .check_link(&next)
                    .map_err(|reason| rejection(&next, &reason))?;
                let target = link_target(&next)?;
                if target.has_root() {
                    resolved = PathBuf::new();
                }
                pending.extend(split(&target));
            }
        }
    }
    Ok(resolved)
}

/// `root` and every entry under it, parents first. Links and other special
/// files are an error, because a check would follow them elsewhere.
pub(crate) fn entries(root: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| Error::io(path.display(), &error))?;
        if platform::is_link(&metadata) || !(metadata.is_dir() || metadata.is_file()) {
            return Err(Error::new(format!(
                "Only regular files and folders are accepted: {}",
                path.display()
            )));
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(&path).map_err(|error| Error::io(path.display(), &error))? {
                let entry = entry.map_err(|error| Error::io(path.display(), &error))?;
                pending.push(entry.path());
            }
        }
        found.push(path);
    }
    found.sort();
    Ok(found)
}

#[cfg(windows)]
pub(crate) use platform::{system_directory, windows_directory};

#[cfg(windows)]
mod platform {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::process::{Command, Stdio};

    use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
        GetTokenInformation, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, GetDriveTypeW,
        READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetSystemWindowsDirectoryW,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::Error;
    use crate::command::Environment;

    /// OWNER RIGHTS, SYSTEM and Administrators keep full control. OWNER
    /// RIGHTS stands for whichever account owns each entry. `P` blocks
    /// every inherited entry from the moment the folder exists.
    const PRIVATE_SDDL: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// The private list with read and run for Users, for the folders made
    /// above the output.
    const SHARED_SDDL: &str =
        "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

    /// The same list as [`PRIVATE_SDDL`], for `icacls`.
    const PRIVATE: [&str; 3] = [
        "*S-1-3-4:(OI)(CI)F",
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
    ];

    /// Users may read and run.
    const READERS: &str = "*S-1-5-32-545:(OI)(CI)RX";

    /// Every right that changes an entry, its access list or its children.
    const WRITE_RIGHTS: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | FILE_DELETE_CHILD
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE;

    /// Every right that deletes, renames or replaces a folder or one of its
    /// entries, or changes its access. Adding an entry and writing
    /// attributes are left out: neither touches an existing entry, and a
    /// folder that holds entries cannot become a junction. An empty folder
    /// can, which is why the build's output folder gets the full check.
    const REPLACE_RIGHTS: u32 =
        DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;

    /// SYSTEM, Administrators and `NT SERVICE\TrustedInstaller`.
    const TRUSTED: [&str; 3] = [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];

    pub(super) fn create_private(path: &Path) -> std::io::Result<()> {
        create_with_descriptor(path, PRIVATE_SDDL)
    }

    pub(super) fn create_shared(path: &Path) -> std::io::Result<()> {
        create_with_descriptor(path, SHARED_SDDL)
    }

    /// Creates the folder with its access list in one call, so it never
    /// carries the parent's inherited rights.
    fn create_with_descriptor(path: &Path, sddl: &str) -> std::io::Result<()> {
        let text: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string and a live output pointer.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _descriptor = LocalBuffer(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
                .map_err(std::io::Error::other)?,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: a NUL-terminated path and a descriptor that lives until
        // the call returns.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Replace inherited permissions throughout the tree with the final access
    /// list from `root`.
    pub(super) fn protect(root: &Path, env: &Environment) -> Result<(), Error> {
        let mut arguments = vec!["/inheritance:r", "/grant:r"];
        arguments.extend(PRIVATE);
        arguments.push(READERS);
        icacls(root, &arguments, env)?;
        icacls(&root.join("*"), &["/reset", "/T"], env)
    }

    fn icacls(path: &Path, arguments: &[&str], env: &Environment) -> Result<(), Error> {
        // A relative name would run whichever icacls.exe the PATH names first.
        let mut command = Command::new(system_directory()?.join("icacls.exe"));
        command.arg(path).args(arguments);
        env.apply(&mut command);
        let output = command
            .stdin(Stdio::null())
            .output()
            .map_err(|error| Error::io("Cannot start icacls", &error))?;
        if output.status.success() {
            return Ok(());
        }
        Err(Error::new(format!(
            "icacls failed with {} on {}: {} {}",
            output.status,
            path.display(),
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    /// Reads a folder path from a call that fills a UTF-16 buffer and
    /// returns its length, or the length it needs.
    fn folder_from(what: &str, call: impl Fn(*mut u16, u32) -> u32) -> Result<PathBuf, Error> {
        let mut buffer = vec![0u16; 260];
        loop {
            let capacity = u32::try_from(buffer.len())
                .map_err(|_| Error::new(format!("The {what} path is too long")))?;
            let length = call(buffer.as_mut_ptr(), capacity) as usize;
            if length == 0 {
                return Err(Error::io(
                    format!("Cannot find the {what} folder"),
                    &std::io::Error::last_os_error(),
                ));
            }
            if length < buffer.len() {
                buffer.truncate(length);
                return Ok(PathBuf::from(OsString::from_wide(&buffer)));
            }
            buffer.resize(length, 0);
        }
    }

    /// The System32 folder, as Windows reports it. The environment plays no
    /// part.
    pub(crate) fn system_directory() -> Result<PathBuf, Error> {
        // SAFETY: the buffer is writable for `capacity` UTF-16 units.
        folder_from("System32", |buffer, capacity| unsafe {
            GetSystemDirectoryW(buffer, capacity)
        })
    }

    /// The Windows folder, as Windows reports it. The environment plays no
    /// part.
    pub(crate) fn windows_directory() -> Result<PathBuf, Error> {
        // SAFETY: the buffer is writable for `capacity` UTF-16 units.
        folder_from("Windows", |buffer, capacity| unsafe {
            GetSystemWindowsDirectoryW(buffer, capacity)
        })
    }

    /// Windows' own `PATHEXT`, used when the variable is not set.
    const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";

    /// Whether a step could run or load `path` by its name from `PATH`:
    /// `CreateProcess` adds `.exe`, the loader looks for `.dll` files, and
    /// `cmd.exe` and the `which` crate try each extension of `PATHEXT`.
    pub(super) fn may_run(path: &Path) -> bool {
        let Some(extension) = path.extension() else {
            return false;
        };
        let extension = format!(".{}", extension.to_string_lossy());
        let listed = std::env::var("PATHEXT").unwrap_or_else(|_| DEFAULT_PATHEXT.to_owned());
        [".exe", ".dll"]
            .into_iter()
            .chain(listed.split(';'))
            .any(|known| known.eq_ignore_ascii_case(&extension))
    }

    /// Whether `metadata` is a link, a junction or another reparse point,
    /// which a path check would follow elsewhere.
    pub(super) fn is_link(metadata: &std::fs::Metadata) -> bool {
        metadata.file_type().is_symlink()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    /// The link target `target` as a relative path or a full path on a
    /// lettered drive, such as `C:\folder`. A junction refers to that folder
    /// by a device path, `\\?\C:\folder` or `\\?\Global\C:\folder`. Every
    /// other form fails.
    ///
    /// Windows can collapse `name` followed by `..` before following a link at
    /// `name`. Accept `..` only before the first named component so both
    /// lookups agree.
    pub(super) fn plain_target(target: PathBuf) -> Result<PathBuf, String> {
        let unresolved = || {
            format!(
                "it leads to {}, a form of path that this check does not resolve",
                target.display()
            )
        };
        let text = target.to_str().ok_or_else(unresolved)?;
        let (device, text) = match text.strip_prefix(r"\\?\") {
            Some(rest) => match rest.get(..7) {
                Some(head) if head.eq_ignore_ascii_case(r"Global\") => (true, &rest[7..]),
                _ => (true, rest),
            },
            None => (false, text),
        };
        // In a device path `/` is part of a name. In a plain path it
        // separates names.
        if device && text.contains('/') {
            return Err(unresolved());
        }
        let plain = Path::new(text);
        let mut components = plain.components();
        let full = match components.clone().next() {
            Some(Component::Prefix(prefix)) => {
                components.next();
                if !matches!(prefix.kind(), Prefix::Disk(_))
                    || components.next() != Some(Component::RootDir)
                {
                    return Err(unresolved());
                }
                true
            }
            Some(Component::RootDir) => return Err(unresolved()),
            _ => false,
        };
        if device && !full {
            return Err(unresolved());
        }
        let mut named = full;
        for component in components {
            match component {
                Component::Normal(_) => named = true,
                Component::ParentDir if named => return Err(unresolved()),
                _ => {}
            }
        }
        Ok(plain.to_path_buf())
    }

    /// The value that `GetDriveTypeW` returns for a network drive
    /// (`WinBase.h`).
    const DRIVE_REMOTE: u32 = 4;

    /// On network shares and mapped drives, `SYSTEM` and `Administrators`
    /// refer to accounts on the server. Reject these paths and device paths
    /// whose destination cannot be determined.
    fn local(path: &Path) -> Result<(), String> {
        let Some(Component::Prefix(prefix)) = path.components().next() else {
            return Ok(());
        };
        match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                let root: Vec<u16> = format!("{}:\\", char::from(letter))
                    .encode_utf16()
                    .chain(Some(0))
                    .collect();
                // SAFETY: a NUL-terminated path.
                if unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_REMOTE {
                    return Err(
                        "it is on a network drive, whose server decides who may change it"
                            .to_owned(),
                    );
                }
                Ok(())
            }
            Prefix::UNC(..) | Prefix::VerbatimUNC(..) => {
                Err("it is on a network share, whose server decides who may change it".to_owned())
            }
            Prefix::Verbatim(_) | Prefix::DeviceNS(_) => {
                Err("it is named by a device path, which this check does not place".to_owned())
            }
        }
    }

    /// Frees a buffer a Windows security call allocated.
    struct LocalBuffer(*mut core::ffi::c_void);

    impl Drop for LocalBuffer {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a successful call that allocates
            // with LocalAlloc, and nothing else frees it.
            unsafe { LocalFree(self.0) };
        }
    }

    pub(super) struct Checker {
        user: String,
    }

    impl Checker {
        pub(super) fn new() -> Result<Self, Error> {
            Ok(Self {
                user: current_user()
                    .map_err(|error| Error::io("Cannot read this process's account", &error))?,
            })
        }

        fn trusted(&self, sid: &str) -> bool {
            sid == self.user || TRUSTED.contains(&sid)
        }

        pub(super) fn check(&self, path: &Path) -> Result<(), String> {
            local(path)?;
            self.check_rights(path, WRITE_RIGHTS)
        }

        /// Fails unless `path` is a plain folder that only trusted accounts
        /// can delete, rename, replace or give new permissions. A link or a
        /// junction fails.
        pub(super) fn check_folder(&self, path: &Path) -> Result<(), String> {
            local(path)?;
            let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
            if is_link(&metadata) {
                return Err("it is a link or junction".to_owned());
            }
            if !metadata.is_dir() {
                return Err("it is not a folder".to_owned());
            }
            self.check_rights(path, REPLACE_RIGHTS)
        }

        /// Fails unless the symbolic link or junction `path` belongs to a
        /// trusted account and only trusted accounts can change it. Another
        /// kind of reparse point fails.
        ///
        /// A normal lookup reads the target's access list. Open the link
        /// itself to check who can redirect it.
        pub(super) fn check_link(&self, path: &Path) -> Result<(), String> {
            local(path)?;
            let link = std::fs::OpenOptions::new()
                .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .map_err(|error| format!("cannot open the link itself: {error}"))?;
            let metadata = link.metadata().map_err(|error| error.to_string())?;
            if !metadata.file_type().is_symlink() {
                return Err(
                    "it is a reparse point that is neither a symbolic link nor a junction"
                        .to_owned(),
                );
            }
            let mut owner: PSID = std::ptr::null_mut();
            let mut dacl = std::ptr::null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: an open handle and live output pointers. The owner and
            // list point into `descriptor`, freed after their use.
            let status = unsafe {
                GetSecurityInfo(
                    link.as_raw_handle(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    std::ptr::null_mut(),
                    &mut dacl,
                    std::ptr::null_mut(),
                    &mut descriptor,
                )
            };
            self.check_access_list(status, owner, dacl, descriptor, WRITE_RIGHTS)
        }

        /// Fails unless `path` belongs to a trusted account and its access
        /// list gives no other account any of `rights`.
        fn check_rights(&self, path: &Path, rights: u32) -> Result<(), String> {
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut owner: PSID = std::ptr::null_mut();
            let mut dacl = std::ptr::null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: a NUL-terminated path and live output pointers. The
            // owner and list point into `descriptor`, freed after their use.
            let status = unsafe {
                GetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    std::ptr::null_mut(),
                    &mut dacl,
                    std::ptr::null_mut(),
                    &mut descriptor,
                )
            };
            self.check_access_list(status, owner, dacl, descriptor, rights)
        }

        /// Require a trusted owner and reject grants of `rights` to other accounts.
        /// Free `descriptor` even if the access check fails.
        fn check_access_list(
            &self,
            status: u32,
            owner: PSID,
            dacl: *mut ACL,
            descriptor: PSECURITY_DESCRIPTOR,
            rights: u32,
        ) -> Result<(), String> {
            if status != 0 {
                return Err(format!(
                    "cannot read its access list: {}",
                    std::io::Error::from_raw_os_error(status as i32)
                ));
            }
            let _descriptor = LocalBuffer(descriptor);
            let owner = sid_string(owner).map_err(|error| error.to_string())?;
            if !self.trusted(&owner) {
                return Err(format!("it belongs to another account, {owner}"));
            }
            if dacl.is_null() {
                return Err("it has no access list, which lets everyone write it".to_owned());
            }
            // SAFETY: a non-null list from the live descriptor.
            let count = unsafe { (*dacl).AceCount };
            for index in 0..u32::from(count) {
                let mut raw = std::ptr::null_mut();
                // SAFETY: `index` is below the list's entry count.
                if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                // SAFETY: every entry starts with ACE_HEADER. The list's
                // bytes need not be aligned.
                let header = unsafe { std::ptr::read_unaligned(raw.cast::<ACE_HEADER>()) };
                if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                    continue;
                }
                match u32::from(header.AceType) {
                    ACCESS_DENIED_ACE_TYPE => {}
                    ACCESS_ALLOWED_ACE_TYPE => {
                        if usize::from(header.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
                            return Err("its access list is malformed".to_owned());
                        }
                        // SAFETY: the type and size were checked above.
                        let ace =
                            unsafe { std::ptr::read_unaligned(raw.cast::<ACCESS_ALLOWED_ACE>()) };
                        // SAFETY: the security identifier (SID) starts at
                        // `SidStart`, inside the entry.
                        let sid = unsafe {
                            std::ptr::addr_of!((*raw.cast::<ACCESS_ALLOWED_ACE>()).SidStart)
                        }
                        .cast_mut()
                        .cast();
                        let principal = sid_string(sid).map_err(|error| error.to_string())?;
                        // OWNER RIGHTS means the owner, checked above.
                        if ace.Mask & rights != 0
                            && principal != "S-1-3-4"
                            && !self.trusted(&principal)
                        {
                            return Err(format!("{principal} may change it"));
                        }
                    }
                    other => {
                        return Err(format!(
                            "its access list has an entry of type {other}, which this check does not read"
                        ));
                    }
                }
            }
            Ok(())
        }
    }

    fn current_user() -> std::io::Result<String> {
        let mut token = std::ptr::null_mut();
        // SAFETY: the pseudo-handle of this process and a live output pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the token handle is open and owned here. Dropping closes it.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut needed = 0;
        // SAFETY: the documented call that only reports the needed size.
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(std::io::Error::other("Invalid token user size"));
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: the buffer has the size that the first call reported.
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
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the call filled TOKEN_USER at the start of the buffer. Its
        // SID points into the same live buffer.
        let user = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<TOKEN_USER>()) };
        sid_string(user.User.Sid)
    }

    fn sid_string(sid: PSID) -> std::io::Result<String> {
        if sid.is_null() {
            return Err(std::io::Error::other("Missing security identifier"));
        }
        let mut raw = std::ptr::null_mut();
        // SAFETY: the SID belongs to a live descriptor or token buffer.
        if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 || raw.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let _text = LocalBuffer(raw.cast());
        let mut length = 0;
        // SAFETY: the call returns a NUL-terminated UTF-16 string.
        while unsafe { *raw.add(length) } != 0 {
            length += 1;
        }
        // SAFETY: `length` units before the NUL are readable.
        let units = unsafe { std::slice::from_raw_parts(raw, length) };
        String::from_utf16(units)
            .map_err(|_| std::io::Error::other("Invalid security identifier text"))
    }
}

#[cfg(unix)]
mod platform {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use crate::Error;
    use crate::command::Environment;

    pub(super) fn create_private(path: &Path) -> std::io::Result<()> {
        create(path, 0o700)
    }

    pub(super) fn create_shared(path: &Path) -> std::io::Result<()> {
        create(path, 0o755)
    }

    fn create(path: &Path, mode: u32) -> std::io::Result<()> {
        std::fs::DirBuilder::new().mode(mode).create(path)?;
        acl::clear(path)
    }

    /// Clears the group and other write bits everywhere, then opens the
    /// private root to reading. Children go first, so the tree stays closed
    /// until every entry is locked.
    pub(super) fn protect(root: &Path, _env: &Environment) -> Result<(), Error> {
        let mut paths = super::entries(root)?;
        paths.reverse();
        for path in paths {
            let mode = std::fs::symlink_metadata(&path)
                .map_err(|error| Error::io(path.display(), &error))?
                .permissions()
                .mode();
            let mode = if path == root { 0o755 } else { mode & 0o7755 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .map_err(|error| Error::io(path.display(), &error))?;
        }
        Ok(())
    }

    pub(super) fn is_link(metadata: &std::fs::Metadata) -> bool {
        metadata.file_type().is_symlink()
    }

    /// Every link target is resolved the way the system resolves it.
    pub(super) fn plain_target(target: PathBuf) -> Result<PathBuf, String> {
        Ok(target)
    }

    /// Any file found by name on `PATH` may be run. Its mode makes it a
    /// program, whatever its name.
    pub(super) fn may_run(_path: &Path) -> bool {
        true
    }

    pub(super) struct Checker {
        user: u32,
        /// The devices of the file systems whose owners and modes this
        /// machine does not enforce, each with the reason.
        untrusted: Vec<(u64, &'static str)>,
    }

    impl Checker {
        pub(super) fn new() -> Result<Self, Error> {
            let user = rustix::process::geteuid().as_raw();
            Ok(Self {
                user,
                untrusted: mounts::untrusted(user)?,
            })
        }

        fn owner(&self, metadata: &std::fs::Metadata) -> Result<(), String> {
            if let Some((_, reason)) = self
                .untrusted
                .iter()
                .find(|(device, _)| *device == metadata.dev())
            {
                return Err((*reason).to_owned());
            }
            if metadata.uid() != self.user && metadata.uid() != 0 {
                return Err(format!("it belongs to another account, {}", metadata.uid()));
            }
            Ok(())
        }

        pub(super) fn check(&self, path: &Path) -> Result<(), String> {
            let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
            self.owner(&metadata)?;
            if metadata.mode() & 0o022 != 0 {
                return Err("its group or other accounts may change it".to_owned());
            }
            acl::reject_permissions(path, acl::WRITE)
        }

        /// Reject links and directories writable by other accounts. A
        /// root-owned sticky directory such as `/tmp` is an exception because
        /// other users cannot replace our entries.
        pub(super) fn check_folder(&self, path: &Path) -> Result<(), String> {
            let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
            if metadata.file_type().is_symlink() {
                return Err("it is a link".to_owned());
            }
            if !metadata.is_dir() {
                return Err("it is not a folder".to_owned());
            }
            self.owner(&metadata)?;
            let sticky = metadata.mode() & 0o1000 != 0 && metadata.uid() == 0;
            if metadata.mode() & 0o022 != 0 && !sticky {
                return Err("its group or other accounts may rename what it holds".to_owned());
            }
            acl::reject_permissions(path, acl::REPLACE)
        }

        /// Write access to the parent determines who can replace a link. The
        /// parent has already passed that check.
        pub(super) fn check_link(&self, path: &Path) -> Result<(), String> {
            let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
            self.owner(&metadata)
        }
    }

    /// macOS access lists, which the mode bits do not show.
    #[cfg(target_os = "macos")]
    mod acl {
        use std::ffi::{CString, c_char, c_int, c_void};
        use std::os::unix::ffi::OsStrExt;
        use std::path::Path;

        type Acl = *mut c_void;
        type Entry = *mut c_void;
        type Permset = *mut c_void;

        // <sys/acl.h>
        const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
        const ACL_FIRST_ENTRY: c_int = 0;
        const ACL_NEXT_ENTRY: c_int = -1;
        const ACL_EXTENDED_ALLOW: c_int = 1;
        const ACL_WRITE_DATA: c_int = 1 << 2;
        const ACL_DELETE: c_int = 1 << 4;
        const ACL_APPEND_DATA: c_int = 1 << 5;
        const ACL_DELETE_CHILD: c_int = 1 << 6;
        const ACL_WRITE_ATTRIBUTES: c_int = 1 << 8;
        const ACL_WRITE_EXTATTRIBUTES: c_int = 1 << 10;
        const ACL_WRITE_SECURITY: c_int = 1 << 12;
        const ACL_CHANGE_OWNER: c_int = 1 << 13;
        /// The error code `ENOENT`: the entry has no access list.
        const NO_LIST: i32 = 2;
        /// The error code `EOPNOTSUPP`: the file system doesn't support access
        /// lists.
        const UNSUPPORTED: i32 = 45;

        /// Every permission that changes an entry, its access or its children.
        pub(super) const WRITE: &[c_int] = &[
            ACL_WRITE_DATA,
            ACL_DELETE,
            ACL_APPEND_DATA,
            ACL_DELETE_CHILD,
            ACL_WRITE_ATTRIBUTES,
            ACL_WRITE_EXTATTRIBUTES,
            ACL_WRITE_SECURITY,
            ACL_CHANGE_OWNER,
        ];

        /// Every permission that deletes, renames or replaces an entry, or
        /// changes access.
        pub(super) const REPLACE: &[c_int] = &[
            ACL_DELETE,
            ACL_DELETE_CHILD,
            ACL_WRITE_SECURITY,
            ACL_CHANGE_OWNER,
        ];

        unsafe extern "C" {
            fn acl_init(count: c_int) -> Acl;
            fn acl_free(object: *mut c_void) -> c_int;
            fn acl_get_link_np(path: *const c_char, kind: c_int) -> Acl;
            fn acl_set_link_np(path: *const c_char, kind: c_int, acl: Acl) -> c_int;
            fn acl_get_entry(acl: Acl, entry_id: c_int, entry: *mut Entry) -> c_int;
            fn acl_get_tag_type(entry: Entry, tag: *mut c_int) -> c_int;
            fn acl_get_permset(entry: Entry, permset: *mut Permset) -> c_int;
            fn acl_get_perm_np(permset: Permset, perm: c_int) -> c_int;
        }

        /// Frees an access list the system allocated.
        struct Owned(Acl);

        impl Drop for Owned {
            fn drop(&mut self) {
                // SAFETY: the list came from `acl_init` or `acl_get_link_np` and
                // nothing else frees it.
                unsafe { acl_free(self.0) };
            }
        }

        fn c_path(path: &Path) -> std::io::Result<CString> {
            CString::new(path.as_os_str().as_bytes()).map_err(std::io::Error::other)
        }

        /// Replaces the folder's inherited access list with an empty one.
        pub(super) fn clear(path: &Path) -> std::io::Result<()> {
            let text = c_path(path)?;
            // SAFETY: no arguments beyond the size hint.
            let empty = unsafe { acl_init(0) };
            if empty.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let empty = Owned(empty);
            // SAFETY: a NUL-terminated path and a live list.
            if unsafe { acl_set_link_np(text.as_ptr(), ACL_TYPE_EXTENDED, empty.0) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(UNSUPPORTED) {
                    return Err(error);
                }
            }
            Ok(())
        }

        /// Fails if any allow entry of the access list of `path` grants one
        /// of `permissions`, whichever account the entry is for.
        pub(super) fn reject_permissions(path: &Path, permissions: &[c_int]) -> Result<(), String> {
            let text = c_path(path).map_err(|error| error.to_string())?;
            // SAFETY: a NUL-terminated path.
            let list = unsafe { acl_get_link_np(text.as_ptr(), ACL_TYPE_EXTENDED) };
            if list.is_null() {
                let error = std::io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(NO_LIST | UNSUPPORTED) => Ok(()),
                    _ => Err(format!("cannot read its access list: {error}")),
                };
            }
            let list = Owned(list);
            let mut entry: Entry = std::ptr::null_mut();
            let mut which = ACL_FIRST_ENTRY;
            // SAFETY: a live list and a live output pointer.
            while unsafe { acl_get_entry(list.0, which, &raw mut entry) } == 0 {
                which = ACL_NEXT_ENTRY;
                let mut tag = 0;
                let mut permset: Permset = std::ptr::null_mut();
                // SAFETY: an entry of the live list and live output pointers.
                let read = unsafe {
                    acl_get_tag_type(entry, &raw mut tag) == 0
                        && acl_get_permset(entry, &raw mut permset) == 0
                };
                if !read {
                    return Err("its access list cannot be read".to_owned());
                }
                let granted = permissions.iter().any(|&permission| {
                    // SAFETY: a permission set of the live entry.
                    unsafe { acl_get_perm_np(permset, permission) == 1 }
                });
                if tag == ACL_EXTENDED_ALLOW && granted {
                    return Err("its access list lets an account change it".to_owned());
                }
            }
            Ok(())
        }
    }

    /// The mounts whose owners and modes this computer does not enforce:
    ///
    /// - a network file system, whose server decides who may change a file
    /// - a Filesystem in Userspace (FUSE) mount of another account. It
    ///   reports whatever owner and mode the program serving it chooses.
    #[cfg(target_os = "linux")]
    pub(super) mod mounts {
        use crate::Error;

        /// File system types whose files a server elsewhere controls.
        const NETWORK: [&str; 12] = [
            "nfs",
            "nfs4",
            "cifs",
            "smb3",
            "smbfs",
            "ncpfs",
            "9p",
            "afs",
            "ceph",
            "glusterfs",
            "lustre",
            "fuse.sshfs",
        ];

        const NETWORK_REASON: &str =
            "it is on a network file system, whose server decides who may change it";
        const FUSE_REASON: &str = "it is on a FUSE file system another account mounted, which \
                                   reports owners and modes as that account chooses";

        pub(super) fn untrusted(user: u32) -> Result<Vec<(u64, &'static str)>, Error> {
            let table = std::fs::read_to_string("/proc/self/mountinfo")
                .map_err(|error| Error::io("/proc/self/mountinfo", &error))?;
            untrusted_mounts(&table, user).map_err(Error::new)
        }

        /// Read `/proc/self/mountinfo` records and report why each mount is
        /// untrusted. Include all network filesystems and FUSE mounts with a
        /// missing `user_id` or an owner other than `user` or root.
        pub(in super::super) fn untrusted_mounts(
            table: &str,
            user: u32,
        ) -> Result<Vec<(u64, &'static str)>, String> {
            let mut devices = Vec::new();
            for line in table.lines() {
                let unreadable = || format!("Cannot read the mount table line {line:?}");
                let (mount, file_system) = line.split_once(" - ").ok_or_else(unreadable)?;
                let mut fields = file_system.split(' ');
                let kind = fields.next().ok_or_else(unreadable)?;
                let reason = if NETWORK.contains(&kind) {
                    NETWORK_REASON
                } else if kind == "fuse" || kind == "fuseblk" || kind.starts_with("fuse.") {
                    let options = fields.nth(1).ok_or_else(unreadable)?;
                    let owner = options
                        .split(',')
                        .find_map(|option| option.strip_prefix("user_id="))
                        .and_then(|owner| owner.parse::<u32>().ok());
                    if owner.is_some_and(|owner| owner == user || owner == 0) {
                        continue;
                    }
                    FUSE_REASON
                } else {
                    continue;
                };
                let number = mount.split(' ').nth(2).ok_or_else(unreadable)?;
                let (major, minor) = number.split_once(':').ok_or_else(unreadable)?;
                let major: u64 = major.parse().map_err(|_| unreadable())?;
                let minor: u64 = minor.parse().map_err(|_| unreadable())?;
                // The encoding of glibc's `makedev`, which `st_dev` holds.
                devices.push((
                    ((major & 0xffff_f000) << 32)
                        | ((major & 0xfff) << 8)
                        | ((minor & 0xffff_ff00) << 12)
                        | (minor & 0xff),
                    reason,
                ));
            }
            Ok(devices)
        }
    }

    /// Not checked on macOS: the build documents that its folders and
    /// tools must be on local disks that only trusted accounts mounted.
    #[cfg(not(target_os = "linux"))]
    mod mounts {
        use crate::Error;

        pub(super) fn untrusted(_user: u32) -> Result<Vec<(u64, &'static str)>, Error> {
            Ok(Vec::new())
        }
    }

    /// Linux access lists show in the group mode bits, which hold their
    /// mask, so the mode check covers them.
    #[cfg(not(target_os = "macos"))]
    mod acl {
        use std::ffi::c_int;
        use std::path::Path;

        pub(super) const WRITE: &[c_int] = &[];
        pub(super) const REPLACE: &[c_int] = &[];

        pub(super) fn clear(_path: &Path) -> std::io::Result<()> {
            Ok(())
        }

        pub(super) fn reject_permissions(
            _path: &Path,
            _permissions: &[c_int],
        ) -> Result<(), String> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        check_folder_chain, check_library_folder, check_program, check_tree,
        create_private_directory, protect, safe_search_path,
    };
    use crate::command::Environment;
    use crate::test_utils::{open_to_everyone, test_directory, trusted_tempdir};

    #[test]
    fn a_new_folder_is_private_under_an_open_parent() {
        let parent = test_directory();
        open_to_everyone(parent.path());
        let folder = parent.path().join("build");
        create_private_directory(&folder).unwrap();
        check_tree(&folder).unwrap();
    }

    #[test]
    fn an_existing_folder_is_rejected() {
        let parent = test_directory();
        let folder = parent.path().join("build");
        std::fs::create_dir(&folder).unwrap();
        assert!(create_private_directory(&folder).is_err());
    }

    #[test]
    fn a_writable_file_fails_the_check() {
        let parent = test_directory();
        let env = Environment::allowlisted().unwrap();
        let install = parent.path().join("install");
        create_private_directory(&install).unwrap();
        std::fs::write(install.join("file"), b"x").unwrap();
        protect(&install, &env).unwrap();
        open_to_everyone(&install.join("file"));
        let error = check_tree(&install).unwrap_err().to_string();
        assert!(error.contains("file"), "{error}");
    }

    #[test]
    fn a_folder_others_can_rename_in_breaks_the_chain() {
        let parent = trusted_tempdir();
        check_folder_chain(&parent.path().join("made/out"), true).unwrap();
        assert!(parent.path().join("made/out").is_dir());
        let open = parent.path().join("open");
        std::fs::create_dir(&open).unwrap();
        open_to_everyone(&open);
        let error = check_folder_chain(&open.join("out/install"), true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("open") && error.contains("may"), "{error}");
        assert!(
            !open.join("out").exists(),
            "a folder below the refused one was made"
        );
    }

    #[test]
    fn a_program_in_an_open_folder_is_rejected() {
        let parent = trusted_tempdir();
        let program = parent.path().join("tool.exe");
        std::fs::write(&program, b"x").unwrap();
        assert_eq!(check_program(&program).unwrap(), program);
        open_to_everyone(parent.path());
        let error = check_program(&program).unwrap_err().to_string();
        assert!(error.contains("may"), "{error}");
    }

    #[test]
    fn a_library_file_others_can_change_is_rejected() {
        let parent = trusted_tempdir();
        let library = parent.path().join("lib");
        std::fs::create_dir_all(library.join("IPC")).unwrap();
        std::fs::write(library.join("IPC/Cmd.pm"), b"1;").unwrap();
        check_library_folder(&library).unwrap();
        check_library_folder(&library.join("missing")).unwrap();
        open_to_everyone(&library.join("IPC/Cmd.pm"));
        // The unsafe sibling is outside this absent search root.
        check_library_folder(&library.join("missing/subfolder")).unwrap();
        let error = check_library_folder(&library).unwrap_err().to_string();
        assert!(error.contains("Cmd.pm"), "{error}");
        open_to_everyone(&library);
        assert!(check_library_folder(&library.join("missing/subfolder")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_an_unlistable_library_subtree_with_a_writable_module() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = trusted_tempdir();
        let library = parent.path().join("lib");
        let private = library.join("private");
        std::fs::create_dir_all(&private).unwrap();
        let module = private.join("Module.pm");
        std::fs::write(&module, b"1;").unwrap();
        std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o666)).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o100)).unwrap();
        let readable = std::fs::read(&module);
        let result = check_library_folder(&library);
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(readable.unwrap(), b"1;");
        assert!(result.is_err());
    }

    fn joined(folders: &[&Path]) -> String {
        std::env::join_paths(folders)
            .unwrap()
            .into_string()
            .unwrap()
    }

    #[test]
    fn a_search_path_folder_others_can_change_is_left_out() {
        let parent = trusted_tempdir();
        let safe = parent.path().join("safe");
        let open = parent.path().join("open");
        std::fs::create_dir(&safe).unwrap();
        std::fs::create_dir(&open).unwrap();
        let whole = joined(&[&safe, &safe.join("missing")]);
        assert_eq!(safe_search_path(&whole).unwrap(), (whole, Vec::new()));
        open_to_everyone(&open);
        // Another account could create the missing folder and fill it.
        let missing = open.join("missing");
        let (kept, left_out) =
            safe_search_path(&joined(&[&open, &safe, Path::new("tools"), &missing])).unwrap();
        assert_eq!(kept, joined(&[&safe]));
        let [first, second, third] = left_out.as_slice() else {
            panic!("{left_out:?}");
        };
        assert!(first.contains("open") && first.contains("may"), "{first}");
        assert!(
            second.contains("tools") && second.contains("relative"),
            "{second}"
        );
        assert!(
            third.contains("missing") && third.contains("may"),
            "{third}"
        );
    }

    #[test]
    fn a_search_path_folder_holding_a_program_others_can_change_is_left_out() {
        let parent = trusted_tempdir();
        let tools = parent.path().join("tools");
        let clean = parent.path().join("clean");
        std::fs::create_dir(&tools).unwrap();
        std::fs::create_dir(&clean).unwrap();
        let program = tools.join(if cfg!(windows) { "ar.exe" } else { "ar" });
        std::fs::write(&program, b"x").unwrap();
        if cfg!(windows) {
            // No step runs or loads a file by this name from PATH.
            let notes = tools.join("notes.txt");
            std::fs::write(&notes, b"x").unwrap();
            open_to_everyone(&notes);
        }
        let whole = joined(&[&tools, &clean]);
        assert_eq!(
            safe_search_path(&whole).unwrap(),
            (whole.clone(), Vec::new())
        );
        open_to_everyone(&program);
        let (kept, left_out) = safe_search_path(&whole).unwrap();
        assert_eq!(kept, joined(&[&clean]));
        let [line] = left_out.as_slice() else {
            panic!("{left_out:?}");
        };
        let program = program.display().to_string();
        assert!(line.contains(&program) && line.contains("may"), "{line}");
    }

    #[cfg(unix)]
    #[test]
    fn a_search_path_folder_holding_a_link_to_a_program_others_can_change_is_left_out() {
        let parent = trusted_tempdir();
        let tools = parent.path().join("tools");
        let clean = parent.path().join("clean");
        let open = parent.path().join("open");
        for folder in [&tools, &clean, &open] {
            std::fs::create_dir(folder).unwrap();
        }
        std::fs::write(open.join("ar"), b"x").unwrap();
        std::os::unix::fs::symlink(open.join("ar"), tools.join("ar")).unwrap();
        // A link to a missing file that no other account can create.
        std::os::unix::fs::symlink(parent.path().join("gone/ranlib"), tools.join("ranlib"))
            .unwrap();
        let whole = joined(&[&tools, &clean]);
        assert_eq!(
            safe_search_path(&whole).unwrap(),
            (whole.clone(), Vec::new())
        );
        open_to_everyone(&open);
        let (kept, left_out) = safe_search_path(&whole).unwrap();
        assert_eq!(kept, joined(&[&clean]));
        let [line] = left_out.as_slice() else {
            panic!("{left_out:?}");
        };
        let link = format!("{} leads to {}", tools.join("ar").display(), open.display());
        assert!(line.contains(&link) && line.contains("may"), "{line}");
    }

    #[cfg(unix)]
    #[test]
    fn a_search_path_entry_with_a_parent_step_is_left_out() {
        let parent = trusted_tempdir();
        let safe = parent.path().join("safe");
        let open = parent.path().join("open");
        std::fs::create_dir(&safe).unwrap();
        std::fs::create_dir(&open).unwrap();
        open_to_everyone(&open);
        // The system reaches `safe` for this entry. CMake drops `absent/..`
        // and `safe/..` from the text and searches `open`.
        let entry = safe.join("absent/../../open");
        let (kept, left_out) = safe_search_path(&joined(&[&entry, &safe])).unwrap();
        assert_eq!(kept, joined(&[&safe]));
        let [line] = left_out.as_slice() else {
            panic!("{left_out:?}");
        };
        assert!(line.contains("`..`"), "{line}");
    }

    #[cfg(unix)]
    #[test]
    fn a_search_path_entry_is_kept_as_the_folder_that_was_checked() {
        let parent = trusted_tempdir();
        let real = parent.path().join("real");
        let link = parent.path().join("link");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            safe_search_path(&joined(&[&link])).unwrap(),
            (joined(&[&real]), Vec::new())
        );
    }

    #[test]
    fn a_search_path_without_a_safe_folder_is_rejected() {
        let parent = trusted_tempdir();
        let open = parent.path().join("open");
        std::fs::create_dir(&open).unwrap();
        open_to_everyone(&open);
        let error = safe_search_path(&joined(&[&open])).unwrap_err().to_string();
        assert!(error.contains("open") && error.contains("may"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn finds_network_mounts_and_the_fuse_mounts_of_other_accounts() {
        let table = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
63 22 0:49 / /opt/tools rw,nosuid,nodev,relatime shared:43 - fuse /home/other/real rw,user_id=1000,group_id=1000,allow_other
64 22 0:50 / /run/user/1000/doc rw,nosuid,nodev,relatime shared:44 - fuse.portal portal rw,user_id=1000,group_id=1000
65 22 0:51 / /mnt/mine rw shared:45 - fuse.sshfs me@host: rw,user_id=63347,group_id=63347
66 22 0:52 / /mnt/root rw shared:46 - fuseblk /dev/sdb1 rw,user_id=0,group_id=0,allow_other
67 22 300:4096 / /mnt/no\\040owner rw shared:47 - fuseblk /dev/sdc1 rw,allow_other
68 22 0:53 / /home rw shared:48 - nfs4 server:/home rw,vers=4.2
69 22 0:54 / /mnt/share rw shared:49 - cifs //server/share rw,uid=63347
";
        let found: Vec<u64> = super::platform::mounts::untrusted_mounts(table, 63347)
            .unwrap()
            .into_iter()
            .map(|(device, _)| device)
            .collect();
        // An sshfs mount is a network file system, whoever mounted it.
        assert_eq!(found, [49, 50, 51, (300 << 8) | (4096 << 12), 53, 54]);
        assert!(super::platform::mounts::untrusted_mounts("22 1 8:2 / / rw", 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_quoted_search_path_entry_holding_a_separator_is_left_out() {
        let parent = trusted_tempdir();
        let safe = parent.path().join("safe");
        std::fs::create_dir(&safe).unwrap();
        // One entry for a reader that honors the quotes, three for one
        // that splits at every `;`.
        let quoted = format!("\"{0}\\a;{0}\\b;{0}\\c\"", safe.display());
        let (kept, left_out) = safe_search_path(&format!("{quoted};{}", safe.display())).unwrap();
        assert_eq!(kept, safe.display().to_string());
        let [line] = left_out.as_slice() else {
            panic!("{left_out:?}");
        };
        assert!(line.contains("`;`"), "{line}");
    }

    #[cfg(windows)]
    #[test]
    fn an_output_folder_others_may_write_to_is_rejected() {
        let parent = trusted_tempdir();
        // A folder above the output may let others add entries: it holds
        // the next folder of the chain, so it cannot become a junction.
        let above = parent.path().join("above");
        std::fs::create_dir(&above).unwrap();
        grant(&above, "*S-1-5-32-545:(AD,WD)");
        check_folder_chain(&above.join("out"), true).unwrap();
        // The empty output folder itself could: write-attributes alone is
        // enough to make it a junction.
        for (name, rights) in [
            ("attributes", "*S-1-5-32-545:(S,WA)"),
            ("write", "*S-1-5-32-545:(W)"),
            ("add", "*S-1-5-32-545:(AD)"),
        ] {
            let out = parent.path().join(name);
            std::fs::create_dir(&out).unwrap();
            grant(&out, rights);
            let error = check_folder_chain(&out, false).unwrap_err().to_string();
            assert!(error.contains(name) && error.contains("may"), "{error}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_on_a_network_share_is_rejected() {
        // The path alone fails the check. The check never contacts the
        // server.
        let error = check_folder_chain(Path::new(r"\\keymason.invalid\share\out"), false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("network share"), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn a_link_in_a_library_folder_is_followed_and_checked() {
        let parent = trusted_tempdir();
        let library = parent.path().join("lib");
        let elsewhere = parent.path().join("elsewhere");
        for folder in [&library, &elsewhere] {
            std::fs::create_dir(folder).unwrap();
        }
        std::fs::write(elsewhere.join("Cmd.pm"), b"1;").unwrap();
        junction(&library.join("IPC"), &elsewhere);
        check_library_folder(&library).unwrap();
        open_to_everyone(&elsewhere.join("Cmd.pm"));
        let error = check_library_folder(&library).unwrap_err().to_string();
        assert!(error.contains("Cmd.pm") && error.contains("may"), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn a_link_others_can_change_is_rejected() {
        let parent = trusted_tempdir();
        let library = parent.path().join("lib");
        let elsewhere = parent.path().join("elsewhere");
        for folder in [&library, &elsewhere] {
            std::fs::create_dir(folder).unwrap();
        }
        let link = library.join("IPC");
        junction(&link, &elsewhere);
        check_library_folder(&library).unwrap();
        // Write-attributes is enough to make the link lead elsewhere. /L
        // changes the access list of the link itself.
        icacls(&link, &["/grant", "*S-1-5-32-545:(S,WA)", "/L"]);
        check_library_folder(&elsewhere).unwrap();
        let error = check_library_folder(&library).unwrap_err().to_string();
        let named = format!("{}: ", link.display());
        assert!(error.contains(&named) && error.contains("may"), "{error}");
    }

    /// Makes `link` a junction that leads to the folder `target`. A
    /// junction needs no privilege, as a symbolic link does.
    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new(
            super::platform::system_directory().unwrap().join("cmd.exe"),
        )
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
        assert!(status.success());
    }

    /// Adds the access-list entry `rights` to the folder `path` alone.
    #[cfg(windows)]
    fn grant(path: &Path, rights: &str) {
        icacls(path, &["/grant", rights]);
    }

    /// Runs `icacls` on `path` with `arguments`.
    #[cfg(windows)]
    fn icacls(path: &Path, arguments: &[&str]) {
        let status = std::process::Command::new(
            super::platform::system_directory()
                .unwrap()
                .join("icacls.exe"),
        )
        .arg(path)
        .args(arguments)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
        assert!(status.success());
    }

    #[cfg(unix)]
    #[test]
    fn an_empty_search_path_entry_is_left_out() {
        let parent = trusted_tempdir();
        let folder = parent.path().display().to_string();
        let (kept, left_out) = safe_search_path(&format!("{folder}:")).unwrap();
        assert_eq!(kept, folder);
        assert_eq!(left_out, ["\"\": it is empty or relative"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_output_chain_is_rejected() {
        let parent = trusted_tempdir();
        let real = parent.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, parent.path().join("link")).unwrap();
        let error = check_folder_chain(&parent.path().join("link/out"), true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("link"), "{error}");
    }
}
