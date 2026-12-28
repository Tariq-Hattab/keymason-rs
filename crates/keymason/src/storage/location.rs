// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Storage classification used to decide whether a path permits writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageKind {
    /// An ordinary local disk.
    Local,
    /// A network file system, such as `SMB`, `CIFS`, `NFS`, Lustre or `GPFS`.
    Network,
    /// A folder that a sync client manages: a known sync root, or Windows
    /// files with recall attributes.
    CloudSync,
    /// Could not be determined. Callers must not treat this as network storage.
    Unknown,
}

/// Classifies the storage backing `path`, which need not exist yet.
///
/// A path inside a known sync root is [`StorageKind::CloudSync`] even when
/// its files are already downloaded. The known roots are the folders that the
/// Windows `OneDrive`, `OneDriveConsumer` and `OneDriveCommercial` variables
/// name, the Dropbox folders that Dropbox's `info.json` names, and on macOS
/// `~/Library/CloudStorage` and `~/Library/Mobile Documents`.
pub fn classify(path: &Path) -> StorageKind {
    let Ok(absolute) = std::path::absolute(path) else {
        return StorageKind::Unknown;
    };
    #[cfg(windows)]
    if windows_drive(&absolute) == Err(StorageKind::Network) {
        return StorageKind::Network;
    }
    if in_sync_root(&absolute, &sync_roots(&|name| std::env::var_os(name))) {
        return StorageKind::CloudSync;
    }
    classify_impl(&absolute)
}

/// The folders that known sync clients manage. `variable` reads an
/// environment variable.
fn sync_roots(variable: &dyn Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if cfg!(windows) {
        for name in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            roots.extend(
                variable(name)
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from),
            );
        }
    }
    let home = variable(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let mut dropbox_files = Vec::new();
    if cfg!(windows) {
        for name in ["APPDATA", "LOCALAPPDATA"] {
            dropbox_files.extend(
                variable(name)
                    .filter(|value| !value.is_empty())
                    .map(|folder| PathBuf::from(folder).join("Dropbox").join("info.json")),
            );
        }
    } else if let Some(home) = &home {
        dropbox_files.push(home.join(".dropbox").join("info.json"));
    }
    for file in dropbox_files {
        if let Ok(text) = std::fs::read_to_string(file) {
            roots.extend(dropbox_folders(&text));
        }
    }
    if cfg!(target_os = "macos")
        && let Some(home) = &home
    {
        roots.push(home.join("Library").join("CloudStorage"));
        roots.push(home.join("Library").join("Mobile Documents"));
    }
    roots
}

/// The account folders in Dropbox's `info.json`, such as
/// `{"personal": {"path": "C:\\Users\\me\\Dropbox"}}`.
fn dropbox_folders(info: &str) -> Vec<PathBuf> {
    let Ok(serde_json::Value::Object(accounts)) = serde_json::from_str(info) else {
        return Vec::new();
    };
    accounts
        .values()
        .filter_map(|account| account.get("path")?.as_str())
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// Windows matches sync roots without regard to case.
fn in_sync_root(path: &Path, roots: &[PathBuf]) -> bool {
    let names = |path: &Path| -> Vec<String> {
        path.components()
            .map(|component| {
                let name = component.as_os_str().to_string_lossy();
                if cfg!(windows) {
                    name.to_lowercase()
                } else {
                    name.into_owned()
                }
            })
            .collect()
    };
    let original = names(path);
    let has_parent = path
        .components()
        .any(|part| part == std::path::Component::ParentDir);
    let resolved = std::cell::OnceCell::new();
    roots.iter().any(|root| {
        std::path::absolute(root).is_ok_and(|root| {
            if !has_parent && original.starts_with(&names(&root)) {
                return true;
            }
            #[cfg(windows)]
            if windows_drive(&root) == Err(StorageKind::Network) {
                return false;
            }
            resolved
                .get_or_init(|| names(&resolve_existing_prefix(path)))
                .starts_with(&names(&resolve_existing_prefix(&root)))
        })
    })
}

/// Classifies Windows storage by the path's prefix, then by the drive of the
/// path with its links resolved.
#[cfg(windows)]
fn classify_impl(path: &Path) -> StorageKind {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

    // Recognize network shares from the path alone.
    if windows_drive(path) == Err(StorageKind::Network) {
        return StorageKind::Network;
    }
    // A local directory link can point to a network share. Classify the
    // resolved target.
    let resolved = resolve_existing_prefix(path);
    let letter = match windows_drive(&resolved) {
        Ok(letter) => letter,
        Err(kind) => return kind,
    };
    if is_cloud_placeholder(&resolved) {
        return StorageKind::CloudSync;
    }
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: `root` is a NUL-terminated UTF-16 drive root that outlives the call.
    match unsafe { GetDriveTypeW(root.as_ptr()) } {
        DRIVE_REMOTE => StorageKind::Network,
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK => StorageKind::Local,
        _ => StorageKind::Unknown,
    }
}

/// The drive letter of a Windows path, or the storage that its prefix names
/// without reading the disk or the network. Every spelling of a share is
/// network storage: `\\server\share`, `\\?\UNC\server\share`,
/// `\\.\UNC\server\share`, and the network redirector devices under `GLOBALROOT`,
/// such as `\\?\GLOBALROOT\Device\Mup\server\share`. Any other prefix is
/// [`StorageKind::Unknown`].
#[cfg(windows)]
fn windows_drive(path: &Path) -> Result<u8, StorageKind> {
    use std::path::{Component, Prefix};

    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(StorageKind::Unknown);
    };
    match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Ok(letter),
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => Err(StorageKind::Network),
        Prefix::DeviceNS(name) if name.eq_ignore_ascii_case("UNC") => Err(StorageKind::Network),
        Prefix::Verbatim(name) | Prefix::DeviceNS(name)
            if name.eq_ignore_ascii_case("GLOBALROOT") =>
        {
            let device: Vec<_> = components
                .filter_map(|component| match component {
                    Component::Normal(name) => Some(name),
                    _ => None,
                })
                .take(2)
                .collect();
            let redirector = matches!(
                device.as_slice(),
                [first, second] if first.eq_ignore_ascii_case("Device")
                    && (second.eq_ignore_ascii_case("Mup")
                        || second.eq_ignore_ascii_case("LanmanRedirector"))
            );
            Err(if redirector {
                StorageKind::Network
            } else {
                StorageKind::Unknown
            })
        }
        _ => Err(StorageKind::Unknown),
    }
}

// GetDriveTypeW results (fileapi.h).
#[cfg(windows)]
const DRIVE_REMOVABLE: u32 = 2;
#[cfg(windows)]
const DRIVE_FIXED: u32 = 3;
#[cfg(windows)]
const DRIVE_REMOTE: u32 = 4;
#[cfg(windows)]
const DRIVE_RAMDISK: u32 = 6;

/// Recall attributes describe data that may need to be fetched by a filesystem
/// filter. They do not identify a specific service, or detect all sync folders.
#[cfg(windows)]
fn is_cloud_placeholder(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN, GetFileAttributesW,
        INVALID_FILE_ATTRIBUTES,
    };

    let candidates = [Some(path), path.parent()];
    for candidate in candidates.into_iter().flatten() {
        let Some(wide) = to_wide(candidate) else {
            continue;
        };
        // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call.
        let attributes = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attributes == INVALID_FILE_ATTRIBUTES {
            continue;
        }
        let cloud = FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        if attributes & cloud != 0 {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn to_wide(path: &Path) -> Option<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return None;
    }
    wide.push(0);
    Some(wide)
}

/// Classifies macOS storage by the `statfs` file system type name of the
/// nearest existing folder.
#[cfg(target_os = "macos")]
fn classify_impl(path: &Path) -> StorageKind {
    let existing = resolve_existing_prefix(path);
    let mut ancestor = existing.as_path();
    loop {
        if ancestor.exists() {
            break;
        }
        match ancestor.parent() {
            Some(parent) => ancestor = parent,
            None => return StorageKind::Unknown,
        }
    }
    match rustix::fs::statfs(ancestor) {
        Ok(stat) => {
            let name: Vec<u8> = stat
                .f_fstypename
                .iter()
                .take_while(|byte| **byte != 0)
                .map(|byte| byte.cast_unsigned())
                .collect();
            classify_macos_filesystem_name(&String::from_utf8_lossy(&name))
        }
        Err(_) => StorageKind::Unknown,
    }
}

/// Maps a macOS `f_fstypename` to a storage class.
#[cfg(any(target_os = "macos", test))]
fn classify_macos_filesystem_name(name: &str) -> StorageKind {
    match name {
        "nfs" | "smbfs" | "afpfs" | "webdav" => StorageKind::Network,
        "apfs" | "hfs" => StorageKind::Local,
        _ => StorageKind::Unknown,
    }
}

/// Classifies Linux mounts via `/proc/self/mountinfo`. Returns `Unknown` elsewhere.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn classify_impl(path: &Path) -> StorageKind {
    let Ok(mounts) = std::fs::read("/proc/self/mountinfo") else {
        return StorageKind::Unknown;
    };
    match filesystem_type_from_mountinfo(&mounts, &resolve_existing_prefix(path)) {
        Some(fs_type) => classify_filesystem_name(&fs_type),
        None => StorageKind::Unknown,
    }
}

/// Match the Linux `MAXSYMLINKS` limit when resolving the existing prefix.
const MAX_LINKS: usize = 40;

/// An unreachable share can leave a link unresolved. Classify the target path
/// so that the link's local parent cannot make a remote destination look
/// local. Resolve the nearest existing directory and append the remaining
/// components.
fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let mut path = path.to_path_buf();
    for _ in 0..MAX_LINKS {
        // A broken link can name a share. Once its target is known, keep
        // the network prefix without another request to the server.
        #[cfg(windows)]
        if windows_drive(&path) == Err(StorageKind::Network) {
            return path;
        }
        match resolve_once(&path, |name| std::fs::read_link(name)) {
            Ok(resolved) => return resolved,
            Err(next) => path = next,
        }
    }
    path
}

/// Return the path with its nearest existing ancestor resolved. If that
/// ancestor is an unresolved link, return the target path for the next
/// attempt.
fn resolve_once(
    path: &Path,
    read_link: impl Fn(&Path) -> std::io::Result<PathBuf>,
) -> Result<PathBuf, PathBuf> {
    let mut tail = Vec::new();
    let mut ancestor = path;
    loop {
        if let Ok(mut resolved) = std::fs::canonicalize(ancestor) {
            resolved.extend(tail.iter().rev());
            return Ok(resolved);
        }
        if let Ok(target) = read_link(ancestor) {
            let mut next = match ancestor.parent() {
                Some(parent) => parent.join(target),
                None => target,
            };
            next.extend(tail.iter().rev());
            return Err(next);
        }
        match (ancestor.parent(), ancestor.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name);
                ancestor = parent;
            }
            _ => return Ok(path.to_path_buf()),
        }
    }
}

/// The most specific mount determines the filesystem type after `-`. A later
/// mount at the same location hides the earlier one.
#[cfg(any(all(not(windows), not(target_os = "macos")), test))]
fn filesystem_type_from_mountinfo(contents: &[u8], path: &Path) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for line in contents.split(|&byte| byte == b'\n') {
        let mut fields = line.split(|&byte| byte == b' ');
        let Some(name) = fields.nth(4) else { continue };
        if !fields.any(|field| field == b"-") {
            continue;
        }
        let Some(kind) = fields.next() else { continue };
        let fs_type = String::from_utf8_lossy(kind);
        let mut decoded = Vec::with_capacity(name.len());
        let mut rest = name;
        while let Some((&byte, tail)) = rest.split_first() {
            if byte == b'\\'
                && let Some((code, after)) = tail.split_first_chunk::<3>()
            {
                let escaped = match code {
                    b"040" => b' ',
                    b"011" => b'\t',
                    b"012" => b'\n',
                    b"134" => b'\\',
                    _ => {
                        decoded.push(byte);
                        rest = tail;
                        continue;
                    }
                };
                decoded.push(escaped);
                rest = after;
            } else {
                decoded.push(byte);
                rest = tail;
            }
        }
        #[cfg(unix)]
        let mount_point = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&decoded);
        #[cfg(windows)]
        let Ok(mount_point) = std::str::from_utf8(&decoded) else {
            continue;
        };
        if !path.starts_with(mount_point) {
            continue;
        }
        let depth = mount_point.len();
        let better = match &best {
            Some((best_depth, _)) => depth >= *best_depth,
            None => true,
        };
        if better {
            best = Some((depth, fs_type.to_string()));
        }
    }
    best.map(|(_, fs_type)| fs_type)
}

/// Maps a file system type name to a storage class. Network names are the set
/// of systemd's `fstype_is_network()`, plus `9p`, `GPFS` and BeeGFS. A `fuse.`
/// prefix is ignored.
#[cfg(any(all(not(windows), not(target_os = "macos")), test))]
fn classify_filesystem_name(fs_type: &str) -> StorageKind {
    let name = fs_type.strip_prefix("fuse.").unwrap_or(fs_type);
    if matches!(
        name,
        "afs"
            | "ceph"
            | "cifs"
            | "gfs"
            | "gfs2"
            | "ncp"
            | "ncpfs"
            | "nfs"
            | "nfs4"
            | "ocfs2"
            | "orangefs"
            | "pvfs2"
            | "smb3"
            | "smbfs"
            | "davfs"
            | "glusterfs"
            | "lustre"
            | "sshfs"
            | "9p"
            | "gpfs"
            | "beegfs"
    ) {
        return StorageKind::Network;
    }
    if matches!(
        fs_type,
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "zfs"
            | "f2fs"
            | "apfs"
            | "hfs"
            | "tmpfs"
            | "overlay"
    ) {
        return StorageKind::Local;
    }
    // Other file systems of Filesystem in Userspace (FUSE) can be local,
    // encrypted, virtual or remote.
    StorageKind::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn a_temporary_directory_is_local_storage() {
        let dir = std::env::temp_dir();
        assert_eq!(classify(&dir.join("missing/child")), StorageKind::Local);
    }

    #[cfg(windows)]
    #[test]
    fn unc_paths_are_network_storage_without_contacting_the_server() {
        let started = std::time::Instant::now();
        for path in [
            r"\\server.invalid\share\cache",
            r"\\?\UNC\server.invalid\share\cache",
            r"\\.\UNC\server.invalid\share\cache",
            r"\\?\GLOBALROOT\Device\Mup\server.invalid\share\cache",
            r"\\.\GLOBALROOT\Device\LanmanRedirector\server.invalid\share\cache",
        ] {
            assert_eq!(classify(Path::new(path)), StorageKind::Network, "{path}");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    /// A folder link that leads to a share puts the path on network storage,
    /// even while the share cannot be reached.
    #[cfg(windows)]
    #[test]
    fn a_path_through_a_folder_link_to_a_share_is_network_storage() {
        use windows_sys::Win32::Foundation::ERROR_PRIVILEGE_NOT_HELD;

        let folder = crate::storage::file_permissions::test_directory().unwrap();
        let link = folder.path().join("link");
        let target = Path::new(r"\\server.invalid\share\target");
        let child = link.join("cache");
        match std::os::windows::fs::symlink_dir(target, &link) {
            Ok(()) => assert_eq!(classify(&child), StorageKind::Network),
            Err(error)
                if std::env::var_os("CI").is_none()
                    && error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD as i32) =>
            {
                // This account cannot create a symbolic link. Supply only
                // its target and exercise the unresolved parent and suffix
                // handling against the missing child. Continuous integration
                // still requires the operating system to create the link.
                eprintln!(
                    "Using a supplied link target because Windows denied link creation: {error}"
                );
                let next = resolve_once(&child, |name| {
                    if name == link {
                        Ok(target.to_owned())
                    } else {
                        std::fs::read_link(name)
                    }
                })
                .expect_err("the parent redirects to a share");
                assert_eq!(next, target.join("cache"));
                assert_eq!(resolve_existing_prefix(&next), next);
                assert_eq!(classify(&next), StorageKind::Network);
            }
            Err(error) => panic!("Cannot create the folder link: {error}"),
        }
    }

    /// A link that cannot be resolved is replaced by its target.
    #[cfg(unix)]
    #[test]
    fn a_link_that_cannot_be_resolved_gives_its_target() {
        let folder = tempfile::tempdir().expect("temporary folder");
        let real = std::fs::canonicalize(folder.path()).expect("real folder");
        let link = real.join("link");
        std::os::unix::fs::symlink(real.join("missing"), &link).expect("a link");
        assert_eq!(
            resolve_existing_prefix(&link.join("cache")),
            real.join("missing").join("cache")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_mount_table_resolves_an_existing_directory() {
        let contents = std::fs::read("/proc/self/mountinfo").expect("read Linux mount table");
        let dir = std::env::temp_dir();
        let path = std::fs::canonicalize(&dir).expect("absolute path");
        assert!(filesystem_type_from_mountinfo(&contents, &path).is_some());
    }

    #[test]
    fn a_path_in_a_known_sync_root_is_cloud_sync_even_when_downloaded() {
        let dir = std::env::temp_dir();
        let synced = dir.join("Sync Root");
        let roots = sync_roots(&|name| match name {
            "OneDrive" if cfg!(windows) => Some(synced.clone().into_os_string()),
            "HOME" | "USERPROFILE" => Some(dir.as_os_str().to_owned()),
            _ => None,
        });
        if cfg!(windows) {
            assert!(in_sync_root(&synced.join("keystore.json"), &roots));
            let upper = PathBuf::from(synced.to_string_lossy().to_uppercase());
            assert!(in_sync_root(&upper.join("keystore.json"), &roots));
        }
        if cfg!(target_os = "macos") {
            let cloud = dir.join("Library/CloudStorage/Box/keystore.json");
            assert!(in_sync_root(&cloud, &roots));
        }
        assert!(!in_sync_root(&dir.join("Sync Rootx/file"), &roots));
        assert!(!in_sync_root(&dir.join("elsewhere"), &roots));

        let work = dir.join("Dropbox (Work)");
        let info = serde_json::json!({
            "personal": {"path": dir.join("Dropbox"), "host": 1},
            "business": {"path": work},
        })
        .to_string();
        let folders = dropbox_folders(&info);
        assert_eq!(folders, [work.clone(), dir.join("Dropbox")]);
        assert!(dropbox_folders("not json").is_empty());
        assert!(in_sync_root(&work.join("keys/keystore.json"), &folders));
    }

    #[test]
    fn macos_file_system_names_map_to_the_right_class() {
        for name in ["nfs", "smbfs", "afpfs", "webdav"] {
            assert_eq!(classify_macos_filesystem_name(name), StorageKind::Network);
        }
        for name in ["apfs", "hfs"] {
            assert_eq!(classify_macos_filesystem_name(name), StorageKind::Local);
        }
        assert_eq!(
            classify_macos_filesystem_name("osxfuse"),
            StorageKind::Unknown
        );
    }

    #[test]
    fn sync_roots_match_the_resolved_path() {
        let dir = crate::storage::file_permissions::test_directory().unwrap();
        let root = dir.path().join("target");
        std::fs::create_dir(&root).unwrap();
        let check = |path: &Path, folder: &Path| {
            assert!(in_sync_root(&path.join("keys"), &[folder.to_owned()]));
        };
        check(&std::fs::canonicalize(&root).unwrap(), &root);
        check(&root.join("../target"), &root);
        assert!(!in_sync_root(
            &root.join("../outside/keys"),
            std::slice::from_ref(&root)
        ));
        let alias = dir.path().join("alias");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        #[cfg(windows)]
        crate::storage::file_permissions::test_junction(dir.path());
        check(&alias, &root);
        check(&root, &alias);
    }

    #[cfg(unix)]
    #[test]
    fn mount_names_are_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let table = b"1 0 8:1 / / rw - ext4 x rw\n2 1 8:2 / /x\xff rw - nfs y rw\n";
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/x\xff/f"));
        assert_eq!(
            filesystem_type_from_mountinfo(table, path).as_deref(),
            Some("nfs")
        );
        assert_eq!(
            filesystem_type_from_mountinfo(table, Path::new("/x")).as_deref(),
            Some("ext4")
        );
    }

    #[test]
    fn the_deepest_and_latest_mount_decides() {
        let table = "\
22 1 8:1 / / rw - ext4 /dev/sda1 rw
40 22 0:50 / /scratch rw - lustre 10.0.0.1@tcp:/fs rw
41 40 0:51 / /scratch/local\\040disk rw - xfs /dev/sdb1 rw
42 22 0:52 / /home rw - ext4 /dev/sda2 rw
43 22 0:53 / /home rw - nfs4 server:/home rw
";
        for (path, expected) in [
            ("/opt/cache", "ext4"),
            ("/scratch/job/cache", "lustre"),
            ("/scratch/local disk/cache", "xfs"),
            ("/scratch/localdisk", "lustre"),
            ("/home/user/.cache", "nfs4"),
        ] {
            assert_eq!(
                filesystem_type_from_mountinfo(table.as_bytes(), Path::new(path)).as_deref(),
                Some(expected),
                "{path}"
            );
        }
    }

    #[test]
    fn filesystem_names_map_to_the_right_class() {
        for name in ["ext4", "xfs", "btrfs", "zfs", "tmpfs"] {
            assert_eq!(classify_filesystem_name(name), StorageKind::Local, "{name}");
        }
        for name in [
            "nfs",
            "nfs4",
            "cifs",
            "smb3",
            "9p",
            "lustre",
            "gpfs",
            "beegfs",
            "ceph",
            "ocfs2",
            "orangefs",
            "fuse.glusterfs",
            "fuse.sshfs",
        ] {
            assert_eq!(
                classify_filesystem_name(name),
                StorageKind::Network,
                "{name}"
            );
        }
        // The name FUSE alone can't separate local encryption, remote mounts
        // and sync.
        for name in ["fuse.boxfs", "fuse.rclone", "fuse.dropbox", "fuse"] {
            assert_eq!(
                classify_filesystem_name(name),
                StorageKind::Unknown,
                "{name}"
            );
        }
        assert_eq!(
            classify_filesystem_name("something-new"),
            StorageKind::Unknown
        );
    }
}
