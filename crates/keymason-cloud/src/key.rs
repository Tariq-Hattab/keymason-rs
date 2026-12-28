// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::tool::{self, EMULATOR_REMOVED_VARIABLES, EMULATOR_SET_VARIABLES, Failure};
use crate::{Error, ErrorKind};

const MAX_URI_BYTES: usize = 512;
/// Reserve a separate scheme for the local Amazon Web Services (AWS)
/// Key Management Service (KMS) emulator.
pub(crate) const AWS_EMULATOR_SCHEME: &str = "aws-kms-emulator://";

/// True while only emulator keys are accepted.
static EMULATOR_ONLY: AtomicBool = AtomicBool::new(false);

/// Switches the process between cloud keys and emulator keys.
///
/// By default the process accepts only cloud keys. Enabling this setting
/// restricts it to `aws-kms-emulator://` keys.
///
/// The two modes are mutually exclusive so a local test key cannot
/// silently replace a cloud key.
pub fn set_emulator_only(enabled: bool) {
    EMULATOR_ONLY.store(enabled, Ordering::SeqCst);
}

/// One key in a cloud key service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CloudKey {
    /// `gcp-kms://projects/P/locations/L/keyRings/R/cryptoKeys/K`
    Gcp {
        project: String,
        location: String,
        key_ring: String,
        key: String,
    },
    /// `aws-kms://arn:PARTITION:kms:REGION:ACCOUNT:key/ID`, or
    /// `aws-kms-emulator://PORT/arn:...` for a KMS emulator on this computer.
    Aws {
        arn: String,
        region: String,
        /// Emulator port on `127.0.0.1`. An `aws-kms://` key cannot override
        /// the service endpoint.
        emulator_port: Option<u16>,
    },
    /// `azure-kv://VAULT.vault.azure.net/keys/K[/VERSION]`
    Azure {
        vault: String,
        key: String,
        version: Option<String>,
    },
}

fn all(text: &str, allowed: impl Fn(u8) -> bool) -> bool {
    text.bytes().all(allowed)
}

fn lower_or_digit(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

/// A Google Cloud project ID: 6 to 30 lowercase letters, digits and hyphens,
/// starting with a letter and not ending with a hyphen.
fn gcp_project(text: &str) -> bool {
    (6..=30).contains(&text.len())
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && !text.ends_with('-')
        && all(text, |byte| lower_or_digit(byte) || byte == b'-')
}

/// A Google Cloud location, key ring or key ID: 1 to 63 letters, digits, `_` and `-`.
fn gcp_id(text: &str) -> bool {
    (1..=63).contains(&text.len())
        && all(text, |byte| {
            byte.is_ascii_alphanumeric() || b"_-".contains(&byte)
        })
}

fn parse_gcp(rest: &str) -> Option<CloudKey> {
    let parts: Vec<&str> = rest.split('/').collect();
    let [
        "projects",
        project,
        "locations",
        location,
        "keyRings",
        key_ring,
        "cryptoKeys",
        key,
    ] = parts.as_slice()
    else {
        return None;
    };
    (gcp_project(project) && gcp_id(location) && gcp_id(key_ring) && gcp_id(key)).then(|| {
        CloudKey::Gcp {
            project: (*project).to_string(),
            location: (*location).to_string(),
            key_ring: (*key_ring).to_string(),
            key: (*key).to_string(),
        }
    })
}

/// An AWS KMS key ID: a universally unique identifier (UUID), or `mrk-` and
/// 32 hexadecimal digits.
fn aws_key_id(text: &str) -> bool {
    let hex = |text: &str| all(text, |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if let Some(digits) = text.strip_prefix("mrk-") {
        return digits.len() == 32 && hex(digits);
    }
    let groups: Vec<&str> = text.split('-').collect();
    groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups.iter().all(|group| hex(group))
}

/// An AWS Region, such as `us-east-1`.
fn aws_region(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    (3..=5).contains(&groups.len())
        && groups[..groups.len() - 1]
            .iter()
            .all(|group| !group.is_empty() && all(group, |byte| byte.is_ascii_lowercase()))
        && groups
            .last()
            .is_some_and(|last| (1..=2).contains(&last.len()) && all(last, |b| b.is_ascii_digit()))
}

fn parse_aws(rest: &str, emulator_port: Option<u16>) -> Option<CloudKey> {
    let parts: Vec<&str> = rest.split(':').collect();
    let ["arn", partition, "kms", region, account, resource] = parts.as_slice() else {
        return None;
    };
    let key_id = resource.strip_prefix("key/")?;
    let valid = ["aws", "aws-cn", "aws-us-gov"].contains(partition)
        && aws_region(region)
        && account.len() == 12
        && all(account, |byte| byte.is_ascii_digit())
        && aws_key_id(key_id);
    valid.then(|| CloudKey::Aws {
        arn: rest.to_string(),
        region: (*region).to_string(),
        emulator_port,
    })
}

/// A host supplied by the key could redirect emulator requests. Accept only a
/// decimal port from 1 to 65535 without leading zeros in the uniform resource
/// identifier (URI) `aws-kms-emulator://PORT/arn:...`.
fn parse_aws_emulator(rest: &str) -> Option<CloudKey> {
    let (port, arn) = rest.split_once('/')?;
    let port = (!port.starts_with('0') && all(port, |byte| byte.is_ascii_digit()))
        .then(|| port.parse::<u16>().ok())
        .flatten()
        .filter(|port| *port != 0)?;
    parse_aws(arn, Some(port))
}

/// An Azure Key Vault name: 3 to 24 letters, digits and single hyphens,
/// starting with a letter and ending with a letter or digit.
fn azure_vault(text: &str) -> bool {
    (3..=24).contains(&text.len())
        && text.starts_with(|c: char| c.is_ascii_alphabetic())
        && !text.ends_with('-')
        && !text.contains("--")
        && all(text, |byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// An Azure Key Vault key name: 1 to 127 letters, digits and hyphens.
fn azure_key(text: &str) -> bool {
    (1..=127).contains(&text.len())
        && all(text, |byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// An Azure Key Vault key version: 32 hexadecimal digits.
pub(crate) fn azure_version(text: &str) -> bool {
    text.len() == 32 && all(text, |byte| byte.is_ascii_hexdigit())
}

fn parse_azure(rest: &str) -> Option<CloudKey> {
    let parts: Vec<&str> = rest.split('/').collect();
    let (host, key, version) = match parts.as_slice() {
        [host, "keys", key] => (*host, *key, None),
        [host, "keys", key, version] => (*host, *key, Some(*version)),
        _ => return None,
    };
    let vault = host.strip_suffix(".vault.azure.net")?;
    let valid = azure_vault(vault) && azure_key(key) && version.is_none_or(azure_version);
    valid.then(|| CloudKey::Azure {
        vault: vault.to_string(),
        key: key.to_string(),
        version: version.map(str::to_string),
    })
}

/// Google Cloud KMS requires a URI ending in `/cryptoKeyVersions/N`. Return
/// that version separately and `None` for other providers.
pub(crate) fn parse_versioned(text: &str) -> Option<(CloudKey, Option<String>)> {
    if text.len() > MAX_URI_BYTES {
        return None;
    }
    if let Some(rest) = text.strip_prefix("gcp-kms://") {
        let (key, version) = rest.rsplit_once("/cryptoKeyVersions/")?;
        let version_ok = (1..=10).contains(&version.len())
            && !version.starts_with('0')
            && all(version, |byte| byte.is_ascii_digit());
        return parse_gcp(key)
            .filter(|_| version_ok)
            .map(|key| (key, Some(version.to_string())));
    }
    CloudKey::parse(text).map(|key| (key, None))
}

pub(crate) fn versioned_uri(key: &CloudKey, gcp_version: Option<&str>) -> String {
    match gcp_version {
        Some(version) => format!("{}/cryptoKeyVersions/{version}", key.uri()),
        None => key.uri(),
    }
}

impl CloudKey {
    /// Parses a cloud key URI without a Google Cloud KMS key version.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_URI_BYTES {
            return None;
        }
        if let Some(rest) = text.strip_prefix("gcp-kms://") {
            parse_gcp(rest)
        } else if let Some(rest) = text.strip_prefix("aws-kms://") {
            parse_aws(rest, None)
        } else if let Some(rest) = text.strip_prefix(AWS_EMULATOR_SCHEME) {
            parse_aws_emulator(rest)
        } else if let Some(rest) = text.strip_prefix("azure-kv://") {
            parse_azure(rest)
        } else {
            None
        }
    }

    /// Canonical key URI.
    pub(crate) fn uri(&self) -> String {
        match self {
            Self::Gcp {
                project,
                location,
                key_ring,
                key,
            } => format!(
                "gcp-kms://projects/{project}/locations/{location}/keyRings/{key_ring}/cryptoKeys/{key}"
            ),
            Self::Aws {
                arn,
                emulator_port: None,
                ..
            } => format!("aws-kms://{arn}"),
            Self::Aws {
                arn,
                emulator_port: Some(port),
                ..
            } => format!("{AWS_EMULATOR_SCHEME}{port}/{arn}"),
            Self::Azure { .. } => format!(
                "azure-kv://{}",
                self.azure_id().trim_start_matches("https://")
            ),
        }
    }

    /// An Azure URI without a version matches every version of that key.
    pub(crate) fn matches(&self, stored: &Self) -> bool {
        match (self, stored) {
            (
                Self::Azure {
                    vault,
                    key,
                    version: None,
                },
                Self::Azure {
                    vault: stored_vault,
                    key: stored_key,
                    ..
                },
            ) => vault == stored_vault && key == stored_key,
            _ => self == stored,
        }
    }

    /// The Azure Key Vault key identifier, an `https://` address.
    pub(crate) fn azure_id(&self) -> String {
        match self {
            Self::Azure {
                vault,
                key,
                version: Some(version),
            } => format!("https://{vault}.vault.azure.net/keys/{key}/{version}"),
            Self::Azure {
                vault,
                key,
                version: None,
            } => format!("https://{vault}.vault.azure.net/keys/{key}"),
            _ => String::new(),
        }
    }

    /// Builds the resource name for a specific Cloud KMS key version.
    pub(crate) fn gcp_version_name(&self, version: &str) -> String {
        let Self::Gcp {
            project,
            location,
            key_ring,
            key,
        } = self
        else {
            return String::new();
        };
        format!(
            "projects/{project}/locations/{location}/keyRings/{key_ring}/cryptoKeys/{key}/cryptoKeyVersions/{version}"
        )
    }

    /// Selects the project, location, key ring and key for `gcloud`.
    pub(crate) fn gcp_key_arguments(&self) -> Vec<String> {
        let Self::Gcp {
            project,
            location,
            key_ring,
            key,
        } = self
        else {
            return Vec::new();
        };
        tool::strings(&[
            "--project",
            project,
            "--location",
            location,
            "--keyring",
            key_ring,
            "--key",
            key,
        ])
    }

    pub(crate) fn tool(&self) -> &'static str {
        match self {
            Self::Gcp { .. } => "gcloud",
            Self::Aws { .. } => "aws",
            Self::Azure { .. } => "az",
        }
    }

    pub(crate) fn emulator_port(&self) -> Option<u16> {
        match self {
            Self::Aws { emulator_port, .. } => *emulator_port,
            _ => None,
        }
    }

    /// Rejects cloud keys in emulator mode and emulator keys in normal use.
    pub(crate) fn check_emulator_setting(&self, emulator_only: bool) -> Result<(), Error> {
        match (self.emulator_port().is_some(), emulator_only) {
            (true, false) => Err(Error::EmulatorSetting(format!(
                "{} is a KMS emulator key, which protects nothing. Only the emulator-only setting accepts it.",
                self.uri()
            ))),
            (false, true) => Err(Error::EmulatorSetting(format!(
                "The emulator-only setting accepts only {AWS_EMULATOR_SCHEME} keys, so it rejects {}.",
                self.uri()
            ))),
            _ => Ok(()),
        }
    }

    /// Keep emulator requests on the local machine. Override the endpoint
    /// and exclude proxy settings, configuration files, profiles and the user's AWS
    /// credentials from the child process. `roots` selects the trust store.
    pub(crate) fn tool_invocation(
        &self,
        arguments: &[String],
        roots: &str,
    ) -> (
        Vec<OsString>,
        Vec<&'static str>,
        Vec<(&'static str, String)>,
    ) {
        let mut arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        let mut removed = Vec::new();
        let mut set = tool::SET_VARIABLES.to_vec();
        if let Some(port) = self.emulator_port() {
            arguments.push("--endpoint-url".into());
            arguments.push(format!("http://127.0.0.1:{port}").into());
            removed.extend_from_slice(EMULATOR_REMOVED_VARIABLES);
            set.extend_from_slice(EMULATOR_SET_VARIABLES);
        }
        let set = set
            .into_iter()
            .map(|(name, value)| (name, value.to_string()))
            .chain(
                tool::ROOTS_VARIABLES
                    .iter()
                    .map(|name| (*name, roots.to_string())),
            )
            .collect();
        (arguments, removed, set)
    }

    /// Runs the cloud tool with `input` on stdin and returns its stdout.
    pub(crate) fn run(
        &self,
        arguments: &[String],
        input: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.check_emulator_setting(EMULATOR_ONLY.load(Ordering::SeqCst))?;
        let tool = self.tool();
        let executable = tool::resolve_program(tool)?;
        let (_held, roots) = tool::certificate_file()?;
        let (arguments, removed, set) = self.tool_invocation(arguments, &roots);
        let set: Vec<(&str, &str)> = set
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let failed = |failure: Failure| {
            let kind = failure_kind(tool, &failure);
            Error::ToolFailed {
                tool,
                uri: self.uri(),
                reason: failure.into_reason(),
                kind,
            }
        };
        let timeout = Duration::from_secs(keymason::ResourceLimits::active().helper_timeout_secs);
        let run = |arguments: &[OsString], input: &[u8]| {
            tool::run(&executable, arguments, input, (&removed, &set), timeout)
        };
        // The AWS command-line interface (CLI) can save decrypted keys in
        // `~/.aws/cli/history`. Block calls when history is enabled.
        //
        // `aws configure get` exits with status 1 for an absent setting. The
        // emulator reads configuration from the null device.
        if matches!(
            self,
            Self::Aws {
                emulator_port: None,
                ..
            }
        ) {
            match run(&AWS_HISTORY_QUERY.map(OsString::from), &[]) {
                Ok(value) if value.trim_ascii() == b"enabled" => return Err(Error::AwsCliHistory),
                Ok(_) => {}
                Err(failure) if failure.exit_code == Some(1) => {}
                Err(failure) => return Err(failed(failure)),
            }
        }
        let output = run(&arguments, input).map_err(failed)?;
        if output.is_empty() {
            return Err(failed("it printed nothing.".into()));
        }
        Ok(output)
    }
}

const AWS_HISTORY_QUERY: [&str; 3] = ["configure", "get", "cli_history"];

/// AWS CLI exits with 255 for several unrelated failures. Check the
/// start of the diagnostic for a known botocore connection error.
const AWS_CONNECTION_FAILURES: [&str; 5] = [
    "Could not connect to the endpoint URL: ",
    "Connect timeout on endpoint URL: ",
    "Read timeout on endpoint URL: ",
    "Failed to connect to proxy URL: ",
    "Connection was closed before we received a valid response from endpoint URL: ",
];

/// Classifies a failure using the service code and exit status.
///
/// The CLIs report service codes in plain text on standard error. Match only
/// the expected position so unrelated words cannot change the error
/// classification.
///
/// - AWS: `An error occurred (CODE)`, or else the start of a botocore
///   connection error.
/// - gcloud: `ERROR: (gcloud.COMMAND) STATUS:`. For `FAILED_PRECONDITION` it
///   also reads Cloud KMS's `current state is: STATE`.
/// - Azure: `ERROR: (CODE)`, with Key Vault's inner error code.
pub(crate) fn failure_kind(tool: &str, failure: &Failure) -> ErrorKind {
    let Some(exit_code) = failure.exit_code else {
        return ErrorKind::Other;
    };
    let stderr = String::from_utf8_lossy(&failure.stderr);
    match tool {
        "aws" => match aws_error_code(&stderr) {
            Some("DisabledException") => ErrorKind::KeyDisabled,
            // AWS KMS: the key state does not allow the operation, such as
            // pending deletion, pending import, unavailable or creating.
            Some("KMSInvalidStateException") => ErrorKind::KeyState,
            Some(
                "AccessDeniedException"
                | "UnrecognizedClientException"
                | "InvalidClientTokenId"
                | "ExpiredTokenException",
            ) => ErrorKind::AccessDenied,
            // A wrong secret access key, or a signature past its time.
            Some("InvalidSignatureException") => ErrorKind::SignatureRejected,
            Some("RequestExpired") => ErrorKind::ClockSkew,
            Some(_) => ErrorKind::Other,
            // Exit code 255 alone cannot identify a connection failure.
            // Certificate errors can produce it too.
            None if exit_code == 255
                && stderr.lines().any(|line| {
                    AWS_CONNECTION_FAILURES
                        .iter()
                        .any(|start| line.trim_start().starts_with(start))
                }) =>
            {
                ErrorKind::Network
            }
            None => ErrorKind::Other,
        },
        "gcloud" => google_status_kind(gcloud_status(&stderr), &stderr),
        "az" => match (azure_error_code(&stderr), azure_inner_error_code(&stderr)) {
            (Some("Forbidden"), Some("KeyDisabled")) => ErrorKind::KeyDisabled,
            (Some("Forbidden" | "Unauthorized" | "AuthorizationFailed"), _) => {
                ErrorKind::AccessDenied
            }
            _ => ErrorKind::Other,
        },
        _ => ErrorKind::Other,
    }
}

/// Google reports several key states as `FAILED_PRECONDITION`. Read
/// the reported version state to distinguish them.
pub(crate) fn google_status_kind(status: Option<&str>, message: &str) -> ErrorKind {
    match status {
        Some("FAILED_PRECONDITION") => match gcloud_version_state(message) {
            Some("DISABLED") => ErrorKind::KeyDisabled,
            Some("DESTROY_SCHEDULED" | "DESTROYED") => ErrorKind::KeyPendingDeletion,
            _ => ErrorKind::Other,
        },
        Some("PERMISSION_DENIED" | "UNAUTHENTICATED") => ErrorKind::AccessDenied,
        Some("UNAVAILABLE" | "DEADLINE_EXCEEDED") => ErrorKind::Network,
        _ => ErrorKind::Other,
    }
}

/// The error code in the AWS CLI's `An error occurred (CODE) when calling`.
fn aws_error_code(stderr: &str) -> Option<&str> {
    let rest = stderr.split("An error occurred (").nth(1)?;
    let code = rest.split(')').next()?;
    error_code_shape(code).then_some(code)
}

/// The status in gcloud's `ERROR: (gcloud.COMMAND) STATUS:`.
fn gcloud_status(stderr: &str) -> Option<&str> {
    let rest = stderr.split("ERROR: (gcloud.").nth(1)?;
    let after = rest.split_once(") ")?.1;
    let status = after.split(':').next()?;
    (!status.is_empty()
        && status
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'_'))
    .then_some(status)
}

/// gcloud reports a disabled key version in the text of `FAILED_PRECONDITION`.
/// Read the state only after the exact phrase `is not enabled, current state
/// is:`.
fn gcloud_version_state(stderr: &str) -> Option<&str> {
    let rest = stderr.split("current state is: ").nth(1)?;
    let state = rest.split('.').next()?;
    (!state.is_empty()
        && state
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'_'))
    .then_some(state)
}

/// The inner error code in the Azure CLI's `Inner error: { "code": "CODE" }`,
/// which Key Vault sets, for example to `KeyDisabled`.
fn azure_inner_error_code(stderr: &str) -> Option<&str> {
    let rest = stderr.split("Inner error:").nth(1)?;
    let rest = rest.split("\"code\":").nth(1)?;
    let code = rest.trim_start().strip_prefix('"')?.split('"').next()?;
    error_code_shape(code).then_some(code)
}

/// The error code in the Azure CLI's `ERROR: (CODE)`.
fn azure_error_code(stderr: &str) -> Option<&str> {
    let rest = stderr.split("ERROR: (").nth(1)?;
    let code = rest.split(')').next()?;
    error_code_shape(code).then_some(code)
}

/// An error code: 1 to 64 ASCII letters and digits.
fn error_code_shape(code: &str) -> bool {
    (1..=64).contains(&code.len()) && code.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::CloudKey;
    use crate::test_utils::{AWS, AWS_MAC, AWS_SIGNER, AZURE, GCP, Service, signer};
    use crate::tool::{NULL_DEVICE, SET_VARIABLES};
    use crate::{Error, ErrorKind, MacKey, WrappingKey, tool};
    use std::ffi::OsString;

    /// An AWS KMS emulator key on port 4566.
    const EMULATOR: &str = "aws-kms-emulator://4566/arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    #[test]
    fn each_cloud_uri_form_parses_and_prints_back() {
        for uri in [
            GCP,
            AWS,
            AZURE,
            EMULATOR,
            "aws-kms://arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/mrk-0123456789abcdef0123456789abcdef",
            "azure-kv://test-vault.vault.azure.net/keys/wrapper/0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(WrappingKey::parse(uri).expect(uri).uri(), uri);
        }
    }

    #[test]
    fn a_uri_outside_the_accepted_forms_is_rejected_without_echoing_it() {
        for uri in [
            "",
            "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/k;rm",
            "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/k/cryptoKeyVersions/1",
            "gcp-kms://projects/UPPER-case/locations/global/keyRings/keys/cryptoKeys/k",
            "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/",
            "GCP-KMS://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/k",
            "aws-kms://arn:aws:kms:us-east-1:111122223333:alias/backup",
            "aws-kms://arn:aws:kms:us-east-1:1111:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "aws-kms://arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab&x",
            "aws-kms://arn:other:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "azure-kv://test-vault.vault.azure.net/keys/wrapper/",
            "azure-kv://test-vault.example.org/keys/wrapper",
            "azure-kv://test--vault.vault.azure.net/keys/wrapper",
            "azure-kv://test-vault.vault.azure.net/keys/wrap$per",
            "azure-kv://test-vault.vault.azure.net/keys/wrapper/1",
            "https://test-vault.vault.azure.net/keys/wrapper",
            "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/k ",
            "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/k%20",
        ] {
            let error = WrappingKey::parse(uri).expect_err(uri);
            assert!(matches!(error, Error::InvalidUri { .. }), "{uri}: {error}");
            let error = error.to_string();
            assert!(error.starts_with("Not a cloud key URI"), "{uri}: {error}");
            assert!(uri.is_empty() || !error.contains(uri), "{error}");
        }
    }

    #[test]
    fn an_emulator_uri_takes_only_a_port_and_an_arn() {
        let key = CloudKey::parse(EMULATOR).expect("emulator URI");
        assert_eq!(key.uri(), EMULATOR);
        assert_eq!(key.emulator_port(), Some(4566));
        assert!(MacKey::parse(EMULATOR).is_ok());
        for uri in [
            "aws-kms-emulator://0/arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "aws-kms-emulator://04566/arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "aws-kms-emulator://65536/arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "aws-kms-emulator://+4566/arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "aws-kms-emulator://localhost:4566/arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "aws-kms-emulator://127.0.0.1:4566/arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "aws-kms-emulator://example.org/arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "aws-kms-emulator://4566/arn:aws:kms:us-east-1:111122223333:alias/backup",
            "aws-kms-emulator://4566",
            "aws-kms-emulator://4566/",
        ] {
            assert!(CloudKey::parse(uri).is_none(), "{uri}");
        }
    }

    #[test]
    fn an_emulator_key_never_passes_as_the_real_key_of_its_arn() {
        let emulator = WrappingKey::parse(EMULATOR).expect("emulator URI");
        let real = WrappingKey::parse(AWS).expect("AWS URI");
        assert_ne!(emulator, real);
        assert!(!emulator.matches(&real) && !real.matches(&emulator));
        assert_ne!(
            signer(EMULATOR).uri_sha256().expect("digest"),
            signer(AWS).uri_sha256().expect("digest")
        );
    }

    #[test]
    fn only_the_emulator_only_setting_accepts_emulator_keys() {
        let emulator = CloudKey::parse(EMULATOR).expect("emulator URI");
        let error = emulator
            .check_emulator_setting(false)
            .expect_err("refused by default")
            .to_string();
        assert!(
            error.contains("Only the emulator-only setting accepts it"),
            "{error}"
        );
        emulator
            .check_emulator_setting(true)
            .expect("the emulator-only setting accepts it");
        for uri in [GCP, AWS, AZURE] {
            let real = CloudKey::parse(uri).expect(uri);
            real.check_emulator_setting(false).expect(uri);
            let error = real
                .check_emulator_setting(true)
                .expect_err(uri)
                .to_string();
            assert!(
                error.contains("accepts only aws-kms-emulator:// keys"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_real_aws_key_never_gets_an_endpoint() {
        let (arguments, removed, set) = CloudKey::parse(AWS)
            .expect("AWS URI")
            .tool_invocation(&tool::strings(&["kms", "decrypt"]), "roots.pem");
        assert_eq!(arguments, ["kms", "decrypt"]);
        assert!(removed.is_empty(), "{removed:?}");
        let expected: Vec<(&str, String)> = SET_VARIABLES
            .iter()
            .map(|(name, value)| (*name, (*value).to_string()))
            .chain(
                tool::ROOTS_VARIABLES
                    .iter()
                    .map(|name| (*name, "roots.pem".to_string())),
            )
            .collect();
        assert_eq!(set, expected);
    }

    #[test]
    fn an_emulator_tool_gets_no_proxy_config_or_real_credentials() {
        let (arguments, removed, set) = CloudKey::parse(EMULATOR)
            .expect("emulator URI")
            .tool_invocation(&tool::strings(&["kms", "decrypt"]), "roots.pem");
        assert_eq!(
            arguments,
            ["kms", "decrypt", "--endpoint-url", "http://127.0.0.1:4566"]
        );
        // The account's proxy and credentials, as the caller's environment holds them.
        let parent = [
            ("HTTPS_PROXY", "http://proxy.example:3128"),
            ("https_proxy", "http://proxy.example:3128"),
            ("ALL_PROXY", "http://proxy.example:3128"),
            ("no_proxy", "example.org"),
            ("AWS_PROFILE", "production"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            ("AWS_SESSION_TOKEN", "session"),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "token"),
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                "http://169.254.170.23/v1/credentials",
            ),
            ("HOME", "home"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        let set: Vec<(&str, &str)> = set
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let child = tool::child_environment(parent, &removed, &set, Vec::new());
        let value = |name: &str| {
            child
                .iter()
                .find(|(child_name, _)| child_name == name)
                .map(|(_, value)| value.to_str().expect("UTF-8 value"))
        };
        for (name, expected) in [
            ("NO_PROXY", "*"),
            ("AWS_CONFIG_FILE", NULL_DEVICE),
            ("AWS_SHARED_CREDENTIALS_FILE", NULL_DEVICE),
            ("AWS_ACCESS_KEY_ID", "emulator"),
            ("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true"),
            ("HOME", "home"),
        ] {
            assert_eq!(value(name), Some(expected), "{name}: {child:?}");
        }
        for name in [
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "no_proxy",
            "AWS_PROFILE",
            "AWS_SESSION_TOKEN",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        ] {
            assert_eq!(value(name), None, "{name}: {child:?}");
        }
        // Windows variable names ignore case, so a name given twice would be
        // ambiguous.
        for (index, (name, _)) in child.iter().enumerate() {
            assert!(
                !child[..index]
                    .iter()
                    .any(|(prior, _)| prior.eq_ignore_ascii_case(name)),
                "{name:?} is given twice"
            );
        }
    }

    #[test]
    fn a_failed_tool_call_is_classified_by_its_error_code_and_never_shows_its_text() {
        let message = "the secret detail of this failure";
        for (code, exit, expected) in [
            ("DisabledException", "254", ErrorKind::KeyDisabled),
            // AWS KMS also returns it for a key pending import, unavailable or being created.
            ("KMSInvalidStateException", "254", ErrorKind::KeyState),
            ("AccessDeniedException", "254", ErrorKind::AccessDenied),
            // A wrong secret access key, or a signature too old.
            (
                "InvalidSignatureException",
                "254",
                ErrorKind::SignatureRejected,
            ),
            ("RequestExpired", "254", ErrorKind::ClockSkew),
            ("InvalidCiphertextException", "254", ErrorKind::Other),
        ] {
            let text =
                format!("An error occurred ({code}) when calling the Decrypt operation: {message}");
            let _service =
                Service::install_with(&[("FAKE_KMS_FAIL", &text), ("FAKE_KMS_EXIT", exit)]);
            let error = WrappingKey::parse(AWS)
                .expect("URI")
                .unwrap(b"wrapped", None)
                .expect_err("the stand-in fails");
            let Error::ToolFailed { kind, .. } = &error else {
                panic!("{error:?}");
            };
            assert_eq!(*kind, expected, "{code}");
            assert!(!error.to_string().contains(message), "{error}");
        }
        // Distinguish connection failures from certificate verification
        // failures in botocore diagnostics.
        for (text, expected) in [
            // The test tool's batch file can't hold the quotes around the address.
            (
                "Could not connect to the endpoint URL: https://kms.us-east-1.amazonaws.com/",
                ErrorKind::Network,
            ),
            (
                "Connect timeout on endpoint URL: https://kms.us-east-1.amazonaws.com/",
                ErrorKind::Network,
            ),
            (
                "SSL validation failed for https://kms.us-east-1.amazonaws.com/ [SSL: CERTIFICATE_VERIFY_FAILED]",
                ErrorKind::Other,
            ),
            ("Unable to locate credentials.", ErrorKind::Other),
        ] {
            // The AWS CLI's exit code 255 is any failure no service reported.
            let _service =
                Service::install_with(&[("FAKE_KMS_FAIL", text), ("FAKE_KMS_EXIT", "255")]);
            let error = WrappingKey::parse(AWS)
                .expect("URI")
                .unwrap(b"wrapped", None)
                .expect_err("a failure");
            let Error::ToolFailed { kind, .. } = &error else {
                panic!("{error:?}");
            };
            assert_eq!(*kind, expected, "{text}");
            if expected == ErrorKind::Network {
                assert!(
                    error.to_string().contains("Check the network connection"),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn gcloud_and_azure_errors_are_classified_by_their_status_codes() {
        let failure = |stderr: &str, exit_code| tool::Failure {
            reason: String::new(),
            exit_code: Some(exit_code),
            stderr: zeroize::Zeroizing::new(stderr.as_bytes().to_vec()),
        };
        for (stderr, expected) in [
            (
                "ERROR: (gcloud.kms.decrypt) FAILED_PRECONDITION: projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1 is not enabled, current state is: DESTROY_SCHEDULED.",
                ErrorKind::KeyPendingDeletion,
            ),
            (
                "ERROR: (gcloud.kms.decrypt) FAILED_PRECONDITION: projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1 is not enabled, current state is: DESTROYED.",
                ErrorKind::KeyPendingDeletion,
            ),
            (
                "ERROR: (gcloud.kms.decrypt) FAILED_PRECONDITION: projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1 is not enabled, current state is: DISABLED.",
                ErrorKind::KeyDisabled,
            ),
            (
                "ERROR: (gcloud.kms.decrypt) FAILED_PRECONDITION: another precondition.",
                ErrorKind::Other,
            ),
            (
                "ERROR: (gcloud.kms.decrypt) PERMISSION_DENIED: no access.",
                ErrorKind::AccessDenied,
            ),
            (
                "ERROR: (gcloud.kms.decrypt) UNAVAILABLE: down.",
                ErrorKind::Network,
            ),
            (
                "ERROR: (gcloud.kms.decrypt) something else",
                ErrorKind::Other,
            ),
        ] {
            assert_eq!(
                crate::key::failure_kind("gcloud", &failure(stderr, 1)),
                expected,
                "{stderr}"
            );
        }
        assert_eq!(
            crate::key::failure_kind("az", &failure("ERROR: (Forbidden) Not allowed.", 1)),
            ErrorKind::AccessDenied
        );
        assert_eq!(
            crate::key::failure_kind(
                "az",
                &failure(
                    "ERROR: (Forbidden) Operation decrypt is not allowed on a disabled key.\nCode: Forbidden\nMessage: Operation decrypt is not allowed on a disabled key.\nInner error: {\n    \"code\": \"KeyDisabled\"\n}",
                    1
                )
            ),
            ErrorKind::KeyDisabled
        );
        assert_eq!(
            crate::key::failure_kind("aws", &failure("no code here", 254)),
            ErrorKind::Other
        );
        let not_exited = tool::Failure {
            exit_code: None,
            ..failure("An error occurred (DisabledException) when", 254)
        };
        assert_eq!(
            crate::key::failure_kind("aws", &not_exited),
            ErrorKind::Other
        );
    }

    /// The AWS CLI's `cli_history = enabled` writes each response, a decrypted
    /// key included, to a file. Keymason rejects the call before the AWS CLI
    /// runs.
    #[test]
    fn an_aws_call_is_rejected_while_the_aws_cli_history_is_on() {
        let service = Service::install_with(&[("FAKE_AWS_CLI_HISTORY", "enabled")]);
        let wrapping = WrappingKey::parse(AWS).expect("AWS URI");
        for error in [
            wrapping
                .unwrap(b"wrapped", None)
                .expect_err("history is on"),
            wrapping.wrap_new_key(32, None).expect_err("history is on"),
            MacKey::parse(AWS_MAC)
                .expect("AWS HMAC key")
                .mac(b"input")
                .expect_err("history is on"),
            signer(AWS_SIGNER)
                .sign(b"statement")
                .expect_err("history is on"),
        ] {
            assert!(error.to_string().contains("cli_history"), "{error}");
        }
        let calls = service.calls();
        assert!(calls.contains("\"configure\""), "{calls}");
        assert!(
            !calls.contains("\"kms\""),
            "the AWS CLI got a KMS call: {calls}"
        );
    }
}
