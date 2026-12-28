// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Apply patches only at the recorded line numbers. A context mismatch
//! can indicate that the source has changed. Check every file before
//! writing any changes and reject links along the path.

use std::path::{Component, Path, PathBuf};

use crate::Error;

/// Text with `\r\n` and lone `\r` read as `\n`, split after each newline.
fn lines(text: &str) -> Vec<String> {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    text.split_inclusive('\n').map(str::to_owned).collect()
}

/// The `(old_start, old_count, new_start, new_count)` of a
/// `@@ -a[,b] +c[,d] @@` header.
fn hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old, rest) = rest.split_once(" +")?;
    let (new, _) = rest.split_once(" @@")?;
    let range = |text: &str| -> Option<(usize, usize)> {
        let (start, count) = text.split_once(',').unwrap_or((text, "1"));
        let digits = |value: &str| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
        if !digits(start) || !digits(count) {
            return None;
        }
        Some((start.parse().ok()?, count.parse().ok()?))
    };
    let (old_start, old_count) = range(old)?;
    let (new_start, new_count) = range(new)?;
    Some((old_start, old_count, new_start, new_count))
}

/// Where a hunk of `count` lines starting at line `start` begins, counted
/// from 0. A hunk with no lines gives the line before it.
fn hunk_start(start: usize, count: usize) -> usize {
    if count == 0 {
        start
    } else {
        start.saturating_sub(1)
    }
}

/// Check every component below `root` so a link cannot redirect the patch.
fn regular_file_in_tree(root: &Path, relative: &Path) -> bool {
    let mut path = root.to_path_buf();
    let mut parts = relative.components().peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            return false;
        };
        let wanted = if parts.peek().is_some() {
            metadata.is_dir()
        } else {
            metadata.is_file()
        };
        if !wanted {
            return false;
        }
    }
    true
}

/// Applies the unified diff `text` (named `label` in errors) under `root`.
pub(crate) fn apply_unified_patch(root: &Path, label: &str, text: &str) -> Result<(), Error> {
    let patch = lines(text);
    let fail = |message: &str| Error::new(format!("{message}: {label}"));
    let mut index = 0;
    // Every file's new text, written only once all of them apply.
    let mut changed: Vec<(PathBuf, String)> = Vec::new();
    while index < patch.len() {
        if patch[index].trim().is_empty() {
            index += 1;
            continue;
        }
        if !patch[index].starts_with("--- ") || index + 1 >= patch.len() {
            return Err(fail("Malformed patch header"));
        }
        index += 1;
        let Some(target) = patch[index].strip_prefix("+++ b/") else {
            return Err(fail("Patch must target a relative b/ path"));
        };
        let relative =
            Path::new(target.trim().split('\t').next().unwrap_or_default()).to_path_buf();
        index += 1;
        if !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(fail("Unsafe patch path"));
        }
        let path = root.join(&relative);
        if !regular_file_in_tree(root, &relative) {
            return Err(fail("Patch target is not a regular file in the tree"));
        }
        if changed.iter().any(|(done, _)| *done == path) {
            return Err(fail("Patch changes a file twice"));
        }
        let original = lines(
            &std::fs::read_to_string(&path).map_err(|error| Error::io(path.display(), &error))?,
        );
        let mut output: Vec<&str> = Vec::new();
        let mut cursor = 0;
        let mut hunks = 0;
        while index < patch.len() && patch[index].starts_with("@@ ") {
            let (old_start, old_count, new_start, new_count) =
                hunk_header(&patch[index]).ok_or_else(|| fail("Malformed patch hunk"))?;
            let start = hunk_start(old_start, old_count);
            if start < cursor || start > original.len() {
                return Err(fail("Overlapping or out-of-range patch hunks"));
            }
            output.extend(original[cursor..start].iter().map(String::as_str));
            if hunk_start(new_start, new_count) != output.len() {
                return Err(fail("Patch hunk names another new line"));
            }
            cursor = start;
            index += 1;
            let (mut old_seen, mut new_seen) = (0, 0);
            while old_seen < old_count || new_seen < new_count {
                let line = patch
                    .get(index)
                    .ok_or_else(|| fail("Truncated patch hunk"))?;
                let (operation, value) = match line.chars().next() {
                    Some(operation @ (' ' | '+' | '-')) => (operation, &line[1..]),
                    _ => return Err(fail("Truncated patch hunk")),
                };
                if operation != '+' {
                    if original.get(cursor).map(String::as_str) != Some(value) {
                        return Err(Error::new(format!(
                            "Patch context differs at {}:{}: {label}",
                            relative.display(),
                            cursor + 1
                        )));
                    }
                    if operation == ' ' {
                        output.push(value);
                    }
                    cursor += 1;
                    old_seen += 1;
                }
                if operation != '-' {
                    if operation == '+' {
                        output.push(value);
                    }
                    new_seen += 1;
                }
                index += 1;
            }
            hunks += 1;
        }
        if hunks == 0 {
            return Err(fail("Patch contains no hunks"));
        }
        output.extend(original[cursor..].iter().map(String::as_str));
        changed.push((path, output.concat()));
    }
    if changed.is_empty() {
        return Err(fail("Patch contains no file changes"));
    }
    for (path, text) in changed {
        std::fs::write(&path, text).map_err(|error| Error::io(path.display(), &error))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{apply_unified_patch, hunk_header};

    #[test]
    fn parses_hunk_headers() {
        assert_eq!(hunk_header("@@ -31,0 +32,2 @@"), Some((31, 0, 32, 2)));
        assert_eq!(hunk_header("@@ -206 +209,19 @@"), Some((206, 1, 209, 19)));
        assert_eq!(hunk_header("@@ -x +1 @@"), None);
    }

    /// Use the smallest possible replacement to isolate the new line number
    /// check.
    fn change_b(name: &str, new_start: usize) -> String {
        format!("--- a/{name}\n+++ b/{name}\n@@ -2 +{new_start} @@\n-b\n+B\n")
    }

    #[test]
    fn applies_nothing_unless_every_file_applies() {
        let root = tempfile::tempdir().expect("root");
        std::fs::write(root.path().join("one"), "a\nb\nc\n").expect("one");
        std::fs::write(root.path().join("two"), "a\nx\nc\n").expect("two");
        let patch = [change_b("one", 2), change_b("two", 2)].concat();
        assert!(apply_unified_patch(root.path(), "test", &patch).is_err());
        let one = std::fs::read_to_string(root.path().join("one")).expect("one");
        assert_eq!(one, "a\nb\nc\n", "the first file is unchanged");
        apply_unified_patch(root.path(), "test", &change_b("one", 2)).expect("apply");
        let one = std::fs::read_to_string(root.path().join("one")).expect("one");
        assert_eq!(one, "a\nB\nc\n");
    }

    #[test]
    fn rejects_a_hunk_with_another_new_line_number() {
        let root = tempfile::tempdir().expect("root");
        std::fs::write(root.path().join("one"), "a\nb\nc\n").expect("one");
        assert!(apply_unified_patch(root.path(), "test", &change_b("one", 7)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn never_patches_through_a_link() {
        let root = tempfile::tempdir().expect("root");
        let outside = tempfile::tempdir().expect("outside");
        std::fs::write(outside.path().join("one"), "a\nb\nc\n").expect("one");
        std::os::unix::fs::symlink(outside.path().join("one"), root.path().join("file"))
            .expect("file link");
        std::os::unix::fs::symlink(outside.path(), root.path().join("folder"))
            .expect("folder link");
        for name in ["file", "folder/one"] {
            assert!(
                apply_unified_patch(root.path(), "test", &change_b(name, 2)).is_err(),
                "{name}"
            );
        }
        let one = std::fs::read_to_string(outside.path().join("one")).expect("one");
        assert_eq!(one, "a\nb\nc\n");
    }
}
