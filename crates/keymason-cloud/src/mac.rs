// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use serde::Deserialize;

use crate::Error;
use crate::key::{CloudKey, parse_versioned, versioned_uri};
use crate::tool::{base64, strings};

const URI_LIST: &str = "gcp-kms://projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N, aws-kms://arn:aws:kms:REGION:ACCOUNT:key/ID or aws-kms-emulator://PORT/arn:aws:kms:REGION:ACCOUNT:key/ID. Azure Key Vault has no HMAC call in az";
const AWS_MAC_ALGORITHM: &str = "HMAC_SHA_256";

/// A cloud key for HMAC-SHA-256 message authentication codes (MACs).
///
/// Google Cloud Key Management Service (KMS) requires a key version.
/// Amazon Web Services (AWS) KMS accepts the key itself.
/// Azure Key Vault is unavailable because `az` has no HMAC command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacKey {
    key: CloudKey,
    gcp_version: Option<String>,
}

impl MacKey {
    /// Parses the uniform resource identifier (URI) of an HMAC key.
    ///
    /// # Errors
    /// Returns [`Error::InvalidUri`], which lists the accepted forms and never
    /// repeats the text. A Google Cloud KMS key needs its version.
    ///
    /// # Examples
    /// ```
    /// let uri = "aws-kms://arn:aws:kms:us-east-1:111122223333:key/0e1d2c3b-4a59-4687-9a8b-7c6d5e4f3a21";
    /// assert_eq!(keymason_cloud::MacKey::parse(uri).unwrap().uri(), uri);
    /// assert!(keymason_cloud::MacKey::parse("azure-kv://example-vault.vault.azure.net/keys/k").is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Self, Error> {
        match parse_versioned(text) {
            Some((key @ (CloudKey::Gcp { .. } | CloudKey::Aws { .. }), gcp_version)) => {
                Ok(Self { key, gcp_version })
            }
            _ => Err(Error::InvalidUri { accepted: URI_LIST }),
        }
    }

    /// Canonical key URI.
    #[must_use]
    pub fn uri(&self) -> String {
        versioned_uri(&self.key, self.gcp_version.as_deref())
    }

    /// Requests an HMAC-SHA-256 tag from the cloud provider.
    ///
    /// Use only non-secret input. Other programs can read the message in
    /// the AWS command-line interface (CLI) arguments. `gcloud` reads it
    /// from standard input.
    ///
    /// # Errors
    /// Returns an error when the tool fails, prints something unexpected, or
    /// returns a MAC that is not 32 bytes.
    pub fn mac(&self, data: &[u8]) -> Result<[u8; 32], Error> {
        let mac = match &self.key {
            CloudKey::Gcp { .. } => {
                let mut arguments = strings(&["kms", "mac-sign"]);
                arguments.extend(self.key.gcp_key_arguments());
                arguments.extend(strings(&[
                    "--version",
                    self.gcp_version.as_deref().unwrap_or_default(),
                    "--input-file",
                    "-",
                    "--signature-file",
                    "-",
                ]));
                self.key.run(&arguments, data)?
            }
            CloudKey::Aws { arn, region, .. } => {
                let output = self.key.run(
                    &strings(&[
                        "kms",
                        "generate-mac",
                        "--key-id",
                        arn,
                        "--mac-algorithm",
                        AWS_MAC_ALGORITHM,
                        "--message",
                        &openssl::base64::encode_block(data),
                        // Read the message as Base64 whatever the profile's `cli_binary_format`
                        // says. AWS CLI version 1 rejects this option.
                        "--cli-binary-format",
                        "base64",
                        "--region",
                        region,
                        "--output",
                        "json",
                    ]),
                    &[],
                )?;
                let made: AwsMac = serde_json::from_slice(&output).map_err(|_| {
                    Error::UnexpectedOutput(
                        "aws kms generate-mac printed unexpected output.".into(),
                    )
                })?;
                if made.key_id != *arn || made.mac_algorithm != AWS_MAC_ALGORITHM {
                    return Err(Error::UnexpectedOutput(
                        "aws kms generate-mac used another key or algorithm.".into(),
                    ));
                }
                base64(&made.mac)?
            }
            CloudKey::Azure { .. } => {
                return Err(Error::Unsupported(
                    "Azure Key Vault has no HMAC call in az.".into(),
                ));
            }
        };
        <[u8; 32]>::try_from(mac.as_slice()).map_err(|_| {
            Error::UnexpectedOutput(format!(
                "{} returned a MAC that is not 32 bytes.",
                self.uri()
            ))
        })
    }
}

#[derive(Deserialize)]
struct AwsMac {
    #[serde(rename = "KeyId")]
    key_id: String,
    #[serde(rename = "Mac")]
    mac: String,
    #[serde(rename = "MacAlgorithm")]
    mac_algorithm: String,
}

#[cfg(test)]
mod tests {
    use super::MacKey;
    use crate::test_utils::{AWS_MAC, AZURE, GCP, GCP_MAC, Service, expected_mac};

    #[test]
    fn each_cloud_hmac_key_returns_its_mac_and_azure_is_rejected() {
        let service = Service::install();
        let gcp = MacKey::parse(GCP_MAC).expect("Google Cloud HMAC key");
        let aws = MacKey::parse(AWS_MAC).expect("AWS HMAC key");
        assert_eq!(
            gcp.mac(b"input").expect("MAC").as_slice(),
            expected_mac("keymason-test/global/keys/mac-key", b"input")
        );
        assert_ne!(
            gcp.mac(b"other").expect("MAC"),
            gcp.mac(b"input").expect("MAC")
        );
        assert_ne!(
            aws.mac(b"input").expect("MAC"),
            gcp.mac(b"input").expect("MAC")
        );
        let calls = service.calls();
        assert!(
            calls.contains("mac-sign") && calls.contains("generate-mac"),
            "{calls}"
        );
        assert_eq!(gcp.uri(), GCP_MAC);
        assert!(
            MacKey::parse(GCP).is_err(),
            "a Google Cloud key needs its version"
        );
        let error = MacKey::parse(AZURE).expect_err("Azure").to_string();
        assert!(
            error.contains("Azure Key Vault has no HMAC call"),
            "{error}"
        );
        assert!(!error.contains("test-vault"), "{error}");
    }

    /// gcloud reads the MAC input from stdin, so it is never staged in a file.
    #[test]
    fn a_google_mac_input_goes_to_gcloud_on_stdin() {
        let service = Service::install();
        MacKey::parse(GCP_MAC)
            .expect("Google Cloud HMAC key")
            .mac(b"input")
            .expect("MAC");
        let calls = service.calls();
        assert!(calls.contains("\"--input-file\", \"-\""), "{calls}");
    }
}
