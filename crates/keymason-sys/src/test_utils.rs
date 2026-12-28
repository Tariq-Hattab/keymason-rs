// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::{Path, PathBuf};

use crate::config::PEDANTIC_SETTINGS;
use crate::protection::{check_folder_chain, create_private_directory, entries};

/// A valid `fipsmodule.cnf`, followed by `extra`.
pub(crate) fn fips_config(extra: &str) -> String {
    let mut text = String::from("[fips_sect]\nactivate = 1\n");
    for name in PEDANTIC_SETTINGS {
        text.push_str(name);
        text.push_str(" = 1\n");
    }
    text.push_str("module-mac = ");
    text.push_str(&["ab"; 32].join(":"));
    text.push('\n');
    text.push_str(extra);
    text
}

/// Lets every account change `path` and the entries under it.
pub(crate) fn open_to_everyone(path: &Path) {
    #[cfg(windows)]
    {
        let icacls = crate::protection::system_directory()
            .unwrap()
            .join("icacls.exe");
        for path in entries(path).unwrap() {
            let grant = if path.is_dir() {
                "*S-1-5-32-545:(OI)(CI)M"
            } else {
                "*S-1-5-32-545:M"
            };
            let status = std::process::Command::new(&icacls)
                .arg(&path)
                .args(["/grant", grant])
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in entries(path).unwrap() {
            let mode = if path.is_dir() { 0o777 } else { 0o666 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

/// A private folder whose parent folders pass the chain check. The system
/// temporary folder may let other accounts rename what it holds, so it
/// can't serve. The test output stays after the test.
pub(crate) struct ProtectedDir {
    _parent: tempfile::TempDir,
    path: PathBuf,
}

impl ProtectedDir {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

/// A new private folder for one test, under `KEYMASON_TEST_DIRECTORY` or else
/// the build's `OUT_DIR`. The folder is never deleted. Tests change
/// permissions and create folders of any shape, and a folder's name alone
/// gives no right to delete what is in it.
pub(crate) fn test_directory() -> tempfile::TempDir {
    let root = std::env::var_os("KEYMASON_TEST_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("OUT_DIR")));
    let root = check_folder_chain(&root, true).expect("trusted test directory");
    let mut builder = tempfile::Builder::new();
    builder.prefix("sys-").disable_cleanup(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(root).expect("new test directory")
}

/// A [`ProtectedDir`] in a new test folder.
pub(crate) fn trusted_tempdir() -> ProtectedDir {
    let parent = test_directory();
    let path = parent.path().join("private");
    create_private_directory(&path).unwrap();
    ProtectedDir {
        _parent: parent,
        path,
    }
}
