// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::collections::BTreeMap;
use std::path::Path;

use super::manifest::{GithubSource, Manifest, OpensslSource, PatchSource};
use super::tree;
use crate::files::{sha256_hex, write_new};
use crate::platform::Host;
use crate::protection::{check_tree, create_private_directory};
use crate::{Error, SOURCE_DIR_VARIABLE};

/// Reopening an archive after verification could pick up different bytes. Keep
/// the verified contents in memory for all subsequent steps.
pub(crate) struct Inputs {
    pub(crate) libcrypto: Vec<u8>,
    pub(crate) provider: Vec<u8>,
    pub(crate) jitterentropy: Vec<u8>,
    pub(crate) softhsm2: Vec<u8>,
    pub(crate) fuzz_corpora: Vec<u8>,
    pub(crate) wycheproof: Vec<u8>,
    /// Patch text by its manifest path.
    pub(crate) patches: BTreeMap<String, &'static str>,
}

fn check_pinned(label: &str, bytes: &[u8], expected: &str) -> Result<(), Error> {
    let actual = sha256_hex(bytes);
    if actual != expected {
        return Err(Error::new(format!(
            "Pinned SHA-256 mismatch: {label}: expected {expected}, found {actual}"
        )));
    }
    Ok(())
}

const PATCHES: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/patches.rs"));

fn embedded_patch(path: &str, expected: &str) -> Result<&'static str, Error> {
    let &(_, text) = PATCHES
        .iter()
        .find(|(name, _)| *name == path)
        .ok_or_else(|| Error::new(format!("Missing embedded patch: {path}")))?;
    check_pinned(path, text.as_bytes(), expected)?;
    Ok(text)
}

enum Pin<'a> {
    /// The SHA-256 of the archive file.
    Archive(&'a str),
    /// The tree hash of the files in the top folder `root`.
    Tree { root: &'a str, sha256: &'a str },
}

impl Pin<'_> {
    fn check(&self, label: &str, bytes: &[u8]) -> Result<(), Error> {
        match *self {
            Self::Archive(expected) => check_pinned(label, bytes, expected),
            Self::Tree { root, sha256 } => {
                let actual = tree::tree_sha256(bytes, root, label)?;
                if actual != sha256 {
                    return Err(Error::new(format!(
                        "Pinned tree SHA-256 mismatch: {label}: expected {sha256}, found {actual}"
                    )));
                }
                Ok(())
            }
        }
    }

    fn describe(&self) -> String {
        match *self {
            Self::Archive(sha256) => format!("SHA-256 {sha256}"),
            Self::Tree { sha256, .. } => format!("tree SHA-256 {sha256}"),
        }
    }
}

/// The largest source archive a download may return.
const MAX_ARCHIVE_BYTES: u64 = 256 << 20;

/// Downloads `url`, up to [`MAX_ARCHIVE_BYTES`].
fn download(url: &str) -> Result<Vec<u8>, Error> {
    let offline = format!("To build offline, set {SOURCE_DIR_VARIABLE} to a directory holding it.");
    let mut response = ureq::get(url)
        .call()
        .map_err(|error| Error::new(format!("Cannot download {url}: {error}. {offline}")))?;
    response
        .body_mut()
        .with_config()
        .limit(MAX_ARCHIVE_BYTES)
        .read_to_vec()
        .map_err(|error| Error::new(format!("Cannot download {url}: {error}. {offline}")))
}

/// Read the pinned archive from `source_dir` when supplied. Otherwise download
/// it on first use into a private directory. Check an existing download
/// directory with [`check_tree`] before reuse.
fn pinned_archive(
    name: &str,
    url: &str,
    pin: &Pin<'_>,
    source_dir: Option<&Path>,
    download_dir: &Path,
) -> Result<Vec<u8>, Error> {
    let read = |path: &Path| -> Result<Vec<u8>, Error> {
        let bytes = std::fs::read(path).map_err(|error| Error::io(path.display(), &error))?;
        pin.check(&path.display().to_string(), &bytes)?;
        Ok(bytes)
    };
    if let Some(directory) = source_dir {
        let path = directory.join(name);
        if !path.is_file() {
            return Err(Error::new(format!(
                "{SOURCE_DIR_VARIABLE} names a directory without {name}: {}. Download it from \
                 {url} ({}).",
                directory.display(),
                pin.describe()
            )));
        }
        return read(&path);
    }
    // Private, so no other account can plant a link or a file in it.
    if std::fs::symlink_metadata(download_dir).is_ok() {
        check_tree(download_dir)?;
    } else {
        create_private_directory(download_dir)?;
    }
    let path = download_dir.join(name);
    if path.is_file() {
        return read(&path);
    }
    let bytes = download(url)?;
    pin.check(url, &bytes)?;
    // Write under a new name first so an interrupted write is never
    // mistaken for the archive.
    let partial = download_dir.join(format!("{name}.{}.partial", std::process::id()));
    write_new(&partial, &bytes)?;
    std::fs::rename(&partial, &path).map_err(|error| Error::io(path.display(), &error))?;
    Ok(bytes)
}

/// The OpenSSL release archive, `openssl-<version>.tar.gz`.
fn openssl_archive(
    source: &OpensslSource,
    source_dir: Option<&Path>,
    download_dir: &Path,
) -> Result<Vec<u8>, Error> {
    pinned_archive(
        &format!("openssl-{}.tar.gz", source.version),
        &source.url,
        &Pin::Archive(&source.sha256),
        source_dir,
        download_dir,
    )
}

/// GitHub's archive of the pinned commit, `<commit>.tar.gz`.
fn github_archive(
    source: &GithubSource,
    source_dir: Option<&Path>,
    download_dir: &Path,
) -> Result<Vec<u8>, Error> {
    pinned_archive(
        &format!("{}.tar.gz", source.commit),
        &source.url,
        &Pin::Tree {
            root: &source.root,
            sha256: &source.tree_sha256,
        },
        source_dir,
        download_dir,
    )
}

/// Reads and checks every archive and every patch in the manifest.
pub(crate) fn verify_inputs(
    manifest: &Manifest,
    source_dir: Option<&Path>,
    download_dir: &Path,
) -> Result<Inputs, Error> {
    let libcrypto = openssl_archive(&manifest.libcrypto, source_dir, download_dir)?;
    let provider = if manifest.provider.version == manifest.libcrypto.version {
        if manifest.provider.sha256 != manifest.libcrypto.sha256 {
            return Err(Error::new(
                "openssl-sources.json pins one release under two SHA-256 values",
            ));
        }
        libcrypto.clone()
    } else {
        openssl_archive(&manifest.provider, source_dir, download_dir)?
    };
    let jitterentropy = github_archive(&manifest.jitterentropy, source_dir, download_dir)?;
    let softhsm2 = github_archive(&manifest.softhsm2, source_dir, download_dir)?;
    let fuzz_corpora = github_archive(&manifest.fuzz_corpora, source_dir, download_dir)?;
    let wycheproof = github_archive(&manifest.wycheproof, source_dir, download_dir)?;
    let mut patches = BTreeMap::new();
    let all = manifest
        .libcrypto
        .patches
        .iter()
        .chain(&manifest.provider.patches)
        .chain(&manifest.jitterentropy.patches)
        .chain(&manifest.softhsm2.patches)
        .chain(&manifest.fuzz_corpora.patches)
        .chain(&manifest.wycheproof.patches);
    for patch in all {
        let text = embedded_patch(&patch.path, &patch.sha256)?;
        patches.insert(patch.path.clone(), text);
    }
    Ok(Inputs {
        libcrypto,
        provider,
        jitterentropy,
        softhsm2,
        fuzz_corpora,
        wycheproof,
        patches,
    })
}

/// Applies the patches in `declared` that apply to `host`, in order.
pub(crate) fn apply_declared_patches(
    tree: &Path,
    declared: &[PatchSource],
    inputs: &Inputs,
    host: Host,
) -> Result<(), Error> {
    for patch in declared.iter().filter(|patch| patch.applies_to(host)) {
        let text = inputs
            .patches
            .get(&patch.path)
            .ok_or_else(|| Error::new(format!("Patch was not verified: {}", patch.path)))?;
        crate::patch::apply_unified_patch(tree, &patch.path, text)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        GithubSource, Manifest, PATCHES, PatchSource, check_pinned, download, embedded_patch,
        github_archive,
    };

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn rejects_bytes_with_another_hash() {
        let error = check_pinned("x", b"abc", &"0".repeat(64)).unwrap_err();
        assert!(error.to_string().contains("Pinned SHA-256 mismatch"));
    }

    /// Ties the manifest to the patches the crate ships, without the network.
    #[test]
    fn every_shipped_patch_is_listed_and_matches_its_pin() {
        let manifest = Manifest::load().unwrap();
        let patches: Vec<&PatchSource> = manifest
            .libcrypto
            .patches
            .iter()
            .chain(&manifest.provider.patches)
            .chain(&manifest.jitterentropy.patches)
            .chain(&manifest.softhsm2.patches)
            .chain(&manifest.fuzz_corpora.patches)
            .chain(&manifest.wycheproof.patches)
            .collect();
        for patch in &patches {
            embedded_patch(&patch.path, &patch.sha256).unwrap();
        }
        let listed: BTreeSet<String> = patches.iter().map(|patch| patch.path.clone()).collect();
        assert_eq!(
            listed,
            PATCHES.iter().map(|(path, _)| (*path).to_owned()).collect()
        );
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let shipped: BTreeSet<String> = std::fs::read_dir(root.join("third_party/patches"))
            .unwrap()
            .map(|entry| {
                let name = entry.unwrap().file_name();
                format!("third_party/patches/{}", name.to_string_lossy())
            })
            .collect();
        assert_eq!(listed, shipped);
        assert_eq!(listed.len(), patches.len(), "a patch is listed twice");
    }

    #[test]
    fn embedded_patches_require_the_exact_name_and_digest() {
        let (path, text) = PATCHES[0];
        let digest = crate::files::sha256_hex(text.as_bytes());
        assert_eq!(embedded_patch(path, &digest).unwrap(), text);
        assert!(embedded_patch("missing.patch", &digest).is_err());
        assert!(embedded_patch(path, &"0".repeat(64)).is_err());
    }

    #[test]
    fn rejects_a_download_folder_other_accounts_can_change() {
        let parent = crate::test_utils::test_directory();
        let folder = parent.path().join("download");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("openssl-0.tar.gz"), b"x").unwrap();
        crate::test_utils::open_to_everyone(&folder);
        let source = super::OpensslSource {
            version: "0".to_owned(),
            url: "https://invalid.example/openssl-0.tar.gz".to_owned(),
            sha256: crate::files::sha256_hex(b"x"),
            patches: Vec::new(),
        };
        let error = super::openssl_archive(&source, None, &folder)
            .unwrap_err()
            .to_string();
        assert!(error.contains("may change it"), "{error}");
    }

    /// A GitHub archive in the source folder is read by its commit name and
    /// checked by its tree hash.
    #[test]
    fn reads_a_github_archive_from_the_source_folder_by_its_tree_hash() {
        let root = format!("repo-{COMMIT}");
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut folder = tar::Header::new_ustar();
        folder.set_path(format!("{root}/")).unwrap();
        folder.set_entry_type(tar::EntryType::Directory);
        folder.set_mode(0o775);
        folder.set_size(0);
        folder.set_cksum();
        builder.append(&folder, &b""[..]).unwrap();
        let mut file = tar::Header::new_ustar();
        file.set_path(format!("{root}/x.c")).unwrap();
        file.set_mode(0o664);
        file.set_size(2);
        file.set_cksum();
        builder.append(&file, &b"x\n"[..]).unwrap();
        let bytes = builder.into_inner().unwrap().finish().unwrap();

        let parent = crate::test_utils::test_directory();
        let sources = parent.path().join("sources");
        std::fs::create_dir(&sources).unwrap();
        let mut source = GithubSource {
            version: "1.0".to_owned(),
            url: format!("https://invalid.example/owner/repo/archive/{COMMIT}.tar.gz"),
            commit: COMMIT.to_owned(),
            tree_sha256: super::tree::tree_sha256(&bytes, &root, "test").unwrap(),
            patches: Vec::new(),
            root,
        };
        let unused = parent.path().join("download");
        let error = github_archive(&source, Some(&sources), &unused)
            .unwrap_err()
            .to_string();
        assert!(error.contains(&format!("{COMMIT}.tar.gz")), "{error}");
        std::fs::write(sources.join(format!("{COMMIT}.tar.gz")), &bytes).unwrap();
        assert_eq!(
            github_archive(&source, Some(&sources), &unused).unwrap(),
            bytes
        );
        source.tree_sha256 = "0".repeat(64);
        let error = github_archive(&source, Some(&sources), &unused)
            .unwrap_err()
            .to_string();
        assert!(error.contains("Pinned tree SHA-256 mismatch"), "{error}");
        assert!(!unused.exists());
    }

    #[test]
    fn downloads_the_pinned_archives() {
        let manifest = Manifest::load().unwrap();
        let fetch = |url: &str| {
            download(url).unwrap_or_else(|error| panic!("This test needs network access: {error}"))
        };
        check_pinned(
            &manifest.libcrypto.url,
            &fetch(&manifest.libcrypto.url),
            &manifest.libcrypto.sha256,
        )
        .unwrap();
        for source in [
            &manifest.jitterentropy,
            &manifest.softhsm2,
            &manifest.fuzz_corpora,
            &manifest.wycheproof,
        ] {
            let actual = super::tree::tree_sha256(&fetch(&source.url), &source.root, &source.url);
            assert_eq!(actual.unwrap(), source.tree_sha256, "{}", source.url);
        }
    }
}
