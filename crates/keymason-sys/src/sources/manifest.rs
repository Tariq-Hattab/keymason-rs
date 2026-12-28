// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use crate::Error;
use crate::platform::Host;

/// The pinned manifest, compiled in so the hashes travel with the code.
pub(crate) const MANIFEST: &str = include_str!("../../openssl-sources.json");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub(crate) libcrypto: OpensslSource,
    pub(crate) provider: OpensslSource,
    pub(crate) jitterentropy: GithubSource,
    pub(crate) softhsm2: GithubSource,
    /// The saved fuzz inputs that OpenSSL's fuzz tests replay, at the commit
    /// that the OpenSSL release gives for its `fuzz/corpora` folder.
    pub(crate) fuzz_corpora: GithubSource,
    /// The Wycheproof test vectors that the tests of `keymason` read from
    /// the install.
    pub(crate) wycheproof: GithubSource,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpensslSource {
    #[serde(deserialize_with = "version")]
    pub(crate) version: String,
    #[serde(deserialize_with = "https_url")]
    pub(crate) url: String,
    #[serde(deserialize_with = "sha256")]
    pub(crate) sha256: String,
    /// The provider tree is built from the unmodified source, so it lists
    /// none.
    #[serde(default)]
    pub(crate) patches: Vec<PatchSource>,
}

/// The manifest fields of a [`GithubSource`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubFields {
    #[serde(deserialize_with = "version")]
    version: String,
    url: String,
    #[serde(deserialize_with = "commit")]
    commit: String,
    #[serde(deserialize_with = "sha256")]
    tree_sha256: String,
    patches: Vec<PatchSource>,
}

/// A source pinned by its Git commit and by the tree hash of its files. It
/// comes from GitHub's archive of that commit, `<commit>.tar.gz`.
#[derive(Debug, Deserialize)]
#[serde(try_from = "GithubFields")]
pub(crate) struct GithubSource {
    pub(crate) version: String,
    pub(crate) url: String,
    pub(crate) commit: String,
    pub(crate) tree_sha256: String,
    pub(crate) patches: Vec<PatchSource>,
    /// The top folder of the archive, `<repository>-<commit>`.
    pub(crate) root: String,
}

impl TryFrom<GithubFields> for GithubSource {
    type Error = String;

    /// Accepts only the address
    /// `https://github.com/<owner>/<repository>/archive/<commit>.tar.gz`,
    /// so the download always fetches the pinned commit.
    fn try_from(fields: GithubFields) -> Result<Self, String> {
        let suffix = format!("/archive/{}.tar.gz", fields.commit);
        let repository = fields
            .url
            .strip_prefix("https://github.com/")
            .and_then(|rest| rest.strip_suffix(&suffix))
            .and_then(|rest| rest.split_once('/'))
            .filter(|(owner, repository)| plain_name(owner) && plain_name(repository))
            .map(|(_, repository)| repository.to_owned())
            .ok_or_else(|| {
                format!(
                    "{:?} is not https://github.com/<owner>/<repository>{suffix}",
                    fields.url
                )
            })?;
        Ok(Self {
            root: format!("{repository}-{}", fields.commit),
            version: fields.version,
            url: fields.url,
            commit: fields.commit,
            tree_sha256: fields.tree_sha256,
            patches: fields.patches,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchSource {
    #[serde(deserialize_with = "relative_path")]
    pub(crate) path: String,
    #[serde(deserialize_with = "sha256")]
    pub(crate) sha256: String,
    /// The hosts the patch applies to, or every host when absent.
    #[serde(default, deserialize_with = "platforms")]
    pub(crate) platforms: Option<Vec<Host>>,
}

impl PatchSource {
    pub(crate) fn applies_to(&self, host: Host) -> bool {
        self.platforms
            .as_ref()
            .is_none_or(|platforms| platforms.contains(&host))
    }
}

/// Include the expected format when a manifest string fails validation.
fn checked<'de, D: Deserializer<'de>>(
    deserializer: D,
    valid: fn(&str) -> bool,
    expected: &str,
) -> Result<String, D::Error> {
    let text = String::deserialize(deserializer)?;
    if !valid(&text) {
        return Err(D::Error::custom(format!("{text:?} is not {expected}")));
    }
    Ok(text)
}

/// A release name, which becomes part of a file and folder name.
fn version<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    checked(
        deserializer,
        |text| {
            !text.is_empty()
                && !text.contains("..")
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        },
        "a version of letters, digits, `.`, `_` and `-`",
    )
}

/// Whether `part` is one name of letters, digits, `.`, `_` and `-`, other
/// than `.` and `..`.
fn plain_name(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// A file below this crate's folder.
fn relative_path<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    checked(
        deserializer,
        |text| text.split('/').all(plain_name),
        "a relative path of plain names joined by `/`",
    )
}

fn https_url<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    checked(
        deserializer,
        |text| {
            text.starts_with("https://")
                && !text.chars().any(|c| c.is_whitespace() || c.is_control())
        },
        "an https URL",
    )
}

fn lowercase_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn sha256<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    checked(
        deserializer,
        |text| lowercase_hex(text, 64),
        "64 lower-case hexadecimal digits",
    )
}

/// A full Git commit ID.
fn commit<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    checked(
        deserializer,
        |text| lowercase_hex(text, 40),
        "a commit ID of 40 lower-case hexadecimal digits",
    )
}

fn platforms<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<Host>>, D::Error> {
    let platforms = Vec::<Host>::deserialize(deserializer)?;
    if platforms.is_empty() {
        return Err(D::Error::custom(
            "a patch that applies to no platform is listed",
        ));
    }
    Ok(Some(platforms))
}

impl Manifest {
    pub(crate) fn load() -> Result<Self, Error> {
        serde_json::from_str(MANIFEST)
            .map_err(|error| Error::new(format!("Invalid openssl-sources.json: {error}")))
    }
}

#[cfg(test)]
mod tests {
    use super::{GithubSource, OpensslSource, PatchSource};

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn the_source_manifest_keeps_its_line_endings_on_every_platform() {
        assert!(!super::MANIFEST.contains('\r'));
    }

    #[test]
    fn rejects_a_manifest_entry_of_the_wrong_shape() {
        let hash = "0".repeat(64);
        let upper = "A".repeat(64);
        let short = "0".repeat(63);
        let patch = |path: &str, sha256: &str, platforms: &str| {
            serde_json::from_str::<PatchSource>(&format!(
                r#"{{"path": "{path}", "sha256": "{sha256}"{platforms}}}"#
            ))
        };
        let good = "third_party/patches/x.patch";
        patch(good, &hash, "").unwrap();
        patch(good, &hash, r#", "platforms": ["linux", "windows"]"#).unwrap();
        for (path, sha256, platforms) in [
            ("/etc/x.patch", hash.as_str(), ""),
            ("third_party/../x.patch", hash.as_str(), ""),
            (good, upper.as_str(), ""),
            (good, short.as_str(), ""),
            (good, hash.as_str(), r#", "platforms": ["Linux"]"#),
            (good, hash.as_str(), r#", "platforms": []"#),
        ] {
            assert!(
                patch(path, sha256, platforms).is_err(),
                "{path} {sha256} {platforms}"
            );
        }
        let github = |version: &str, url: &str, commit: &str, rest: &str| {
            serde_json::from_str::<GithubSource>(&format!(
                r#"{{"version": "{version}", "url": "{url}", "commit": "{commit}",
                    "tree_sha256": "{hash}"{rest}}}"#
            ))
        };
        let url = format!("https://github.com/owner/repo/archive/{COMMIT}.tar.gz");
        let patches = r#", "patches": []"#;
        let source = github("1.0", &url, COMMIT, patches).unwrap();
        assert_eq!(source.root, format!("repo-{COMMIT}"));
        let other = "f".repeat(40);
        let upper_commit = COMMIT.to_uppercase();
        for (version, url, commit, rest) in [
            ("1.0", url.clone(), COMMIT, ""),
            (
                "1.0",
                url.clone(),
                COMMIT,
                r#", "patches": [], "sha256": "0""#,
            ),
            ("../1.0", url.clone(), COMMIT, patches),
            ("1.0", url.clone(), &COMMIT[..39], patches),
            ("1.0", url.to_uppercase(), upper_commit.as_str(), patches),
            (
                "1.0",
                format!("https://github.com/owner/repo/archive/{other}.tar.gz"),
                COMMIT,
                patches,
            ),
            (
                "1.0",
                "https://github.com/owner/repo/archive/main.tar.gz".to_owned(),
                COMMIT,
                patches,
            ),
            (
                "1.0",
                "https://github.com/owner/repo/archive/refs/tags/v1.0.tar.gz".to_owned(),
                COMMIT,
                patches,
            ),
            ("1.0", url.replace("https://", "http://"), COMMIT, patches),
            (
                "1.0",
                url.replace("github.com", "example.org"),
                COMMIT,
                patches,
            ),
            (
                "1.0",
                url.replace("owner/repo", "owner/../repo"),
                COMMIT,
                patches,
            ),
            ("1.0", url.replace("owner/repo", "repo"), COMMIT, patches),
        ] {
            assert!(
                github(version, &url, commit, rest).is_err(),
                "{version} {url} {commit} {rest}"
            );
        }
        let openssl = |version: &str, url: &str| {
            serde_json::from_str::<OpensslSource>(&format!(
                r#"{{"version": "{version}", "url": "{url}", "sha256": "{hash}"}}"#
            ))
        };
        openssl("3.5.9", "https://example.org/openssl-3.5.9.tar.gz").unwrap();
        assert!(openssl("3.5.9", "http://example.org/openssl-3.5.9.tar.gz").is_err());
        assert!(openssl("3.5.9/..", "https://example.org/openssl.tar.gz").is_err());
    }
}
