// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use serde::Deserialize;
use zeroize::Zeroizing;

use keymason::SecretBytes;

use crate::Error;
use crate::key::CloudKey;
use crate::tool::{StagedInput, base64, strings};

/// Maximum wrapped key size in bytes accepted by [`WrappingKey::unwrap`].
pub const MAX_WRAPPED_KEY_BYTES: usize = 4096;

/// Uniform resource identifier (URI) formats shown in parse errors.
const URI_LIST: &str = "gcp-kms://projects/P/locations/L/keyRings/R/cryptoKeys/K, aws-kms://arn:aws:kms:REGION:ACCOUNT:key/ID, azure-kv://VAULT.vault.azure.net/keys/K[/VERSION] or aws-kms-emulator://PORT/arn:aws:kms:REGION:ACCOUNT:key/ID";
const MAX_CONTEXT_PAIRS: usize = 8;
/// Maximum length of each context name or value.
const MAX_CONTEXT_TEXT: usize = 64;

/// Binds a wrapped key to its intended use. To reject a key copied
/// from another record, reconstruct the context from the expected
/// record's identity when unwrapping.
///
/// Google Cloud Key Management Service (KMS) passes the context as
/// additional authenticated data for AES in Galois/Counter Mode (AES-GCM).
/// Amazon Web Services (AWS) KMS uses its encryption context.
/// Azure Key Vault rejects a context because RSA optimal asymmetric
/// encryption padding with SHA-256 (RSA-OAEP-256) cannot bind it.
/// See [`WrappingKey::binds_context`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrapContext {
    pairs: Vec<(String, String)>,
}

impl WrapContext {
    /// Creates a context from an ordered list of name and value pairs.
    ///
    /// # Errors
    /// Returns [`Error::InvalidContext`] in these cases:
    ///
    /// - The context is empty, or has more than 8 pairs.
    /// - A name appears twice.
    /// - A name or value is not 1 to 64 lowercase letters, digits and
    ///   hyphens.
    ///
    /// # Examples
    /// ```
    /// let context = keymason_cloud::WrapContext::new(&[("purpose", "backup-key"), ("owner", "5f2c")]);
    /// assert!(context.is_ok());
    /// assert!(keymason_cloud::WrapContext::new(&[("Purpose", "x")]).is_err());
    /// ```
    pub fn new(pairs: &[(&str, &str)]) -> Result<Self, Error> {
        let plain = |text: &str| {
            (1..=MAX_CONTEXT_TEXT).contains(&text.len())
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        };
        if !(1..=MAX_CONTEXT_PAIRS).contains(&pairs.len()) {
            return Err(Error::InvalidContext("A wrap context holds 1 to 8 pairs."));
        }
        if !pairs
            .iter()
            .all(|(name, value)| plain(name) && plain(value))
        {
            return Err(Error::InvalidContext(
                "A wrap context name or value is 1 to 64 lowercase letters, digits and hyphens.",
            ));
        }
        if pairs
            .iter()
            .enumerate()
            .any(|(index, (name, _))| pairs[..index].iter().any(|(prior, _)| prior == name))
        {
            return Err(Error::InvalidContext(
                "A wrap context names each pair once.",
            ));
        }
        Ok(Self {
            pairs: pairs
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                .collect(),
        })
    }

    /// Formats the encryption context for the AWS command-line interface (CLI).
    fn aws(&self) -> String {
        self.pairs
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Writes associated data in the form `gcloud` expects.
    fn staged(&self) -> Result<StagedInput, Error> {
        let text: String = self
            .pairs
            .iter()
            .map(|(name, value)| format!("{name}={value}\n"))
            .collect();
        StagedInput::new(text.as_bytes(), "the wrap context")
    }
}

fn aws_context_arguments(context: Option<&WrapContext>) -> Vec<String> {
    context.map_or_else(Vec::new, |context| {
        vec!["--encryption-context".to_string(), context.aws()]
    })
}

/// A wrapping key in Google Cloud KMS, AWS KMS or Azure Key Vault.
/// The AWS emulator requires [`crate::set_emulator_only`].
///
/// Plaintext keys travel through standard input and output. They never
/// appear in command arguments or files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappingKey(CloudKey);

/// Keep the wrapped key and its URI together so the key remains usable after rotation.
#[derive(Debug)]
pub struct NewKey {
    /// Plaintext key in locked memory.
    pub key: SecretBytes,
    /// Encrypted key bytes for storage.
    pub wrapped: Vec<u8>,
    /// Wrapping key URI including the exact Azure version when applicable.
    pub wrapping_key: WrappingKey,
}

impl WrappingKey {
    /// Parses a wrapping key URI.
    ///
    /// # Errors
    /// Returns [`Error::InvalidUri`], which lists the accepted forms and never
    /// repeats the text.
    ///
    /// # Examples
    /// ```
    /// let uri = "azure-kv://example-vault.vault.azure.net/keys/backup";
    /// let key = keymason_cloud::WrappingKey::parse(uri).unwrap();
    /// assert_eq!(key.uri(), uri);
    /// assert!(keymason_cloud::WrappingKey::parse("https://example.org/key").is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Self, Error> {
        CloudKey::parse(text)
            .map(Self)
            .ok_or(Error::InvalidUri { accepted: URI_LIST })
    }

    /// Canonical key URI.
    #[must_use]
    pub fn uri(&self) -> String {
        self.0.uri()
    }

    /// Checks whether `stored` identifies this key. An Azure URI without a
    /// version matches every version of the same key.
    #[must_use]
    pub fn matches(&self, stored: &Self) -> bool {
        self.0.matches(&stored.0)
    }

    /// Returns `true` for Google Cloud KMS and AWS KMS. Azure Key Vault
    /// rejects requests that include a [`WrapContext`].
    ///
    /// # Examples
    /// ```
    /// let azure = keymason_cloud::WrappingKey::parse("azure-kv://example-vault.vault.azure.net/keys/backup").unwrap();
    /// assert!(!azure.binds_context());
    /// ```
    #[must_use]
    pub fn binds_context(&self) -> bool {
        !matches!(self.0, CloudKey::Azure { .. })
    }

    /// Rejects a context that this cloud can't bind.
    fn check_context(&self, context: Option<&WrapContext>) -> Result<(), Error> {
        if context.is_some() && !self.binds_context() {
            return Err(Error::Unsupported(
                "Azure Key Vault's RSA-OAEP-256 wrap can't bind a wrap context, so an Azure key takes none.".into(),
            ));
        }
        Ok(())
    }

    /// Generate a key and verify that unwrapping recovers the original bytes
    /// before returning it.
    ///
    /// Google Cloud KMS and Azure Key Vault wrap a key from the FIPS provider.
    /// AWS KMS makes the key with `generate-data-key`.
    ///
    /// # Errors
    /// - [`Error::Unsupported`] for a context on an Azure Key Vault key.
    /// - Another error when the tool fails or prints something unexpected.
    /// - Another error when the key has the wrong length, or when the cloud
    ///   unwraps the new key to a different key.
    pub fn wrap_new_key(
        &self,
        length: usize,
        context: Option<&WrapContext>,
    ) -> Result<NewKey, Error> {
        self.check_context(context)?;
        let (key, wrapped, resolved) = match &self.0 {
            CloudKey::Gcp { .. } => {
                let key = keymason::random_key(length)?;
                let aad = context.map(WrapContext::staged).transpose()?;
                let arguments = gcp_arguments(&self.0, "encrypt", aad.as_ref());
                let wrapped = self.0.run(&arguments, &key.expose())?;
                (key, wrapped.to_vec(), self.clone())
            }
            CloudKey::Aws { arn, region, .. } => {
                let mut arguments = strings(&[
                    "kms",
                    "generate-data-key",
                    "--key-id",
                    arn,
                    "--number-of-bytes",
                    &length.to_string(),
                    "--region",
                    region,
                    "--output",
                    "json",
                ]);
                arguments.extend(aws_context_arguments(context));
                let output = self.0.run(&arguments, &[])?;
                let data_key: AwsDataKey = serde_json::from_slice(&output).map_err(|_| {
                    Error::UnexpectedOutput(
                        "aws kms generate-data-key printed unexpected output.".into(),
                    )
                })?;
                if data_key.key_id != *arn {
                    return Err(Error::UnexpectedOutput(
                        "aws kms generate-data-key used another key.".into(),
                    ));
                }
                let key = SecretBytes::from_slice(&base64(&data_key.plaintext)?)?;
                (
                    key,
                    base64(&data_key.ciphertext_blob)?.to_vec(),
                    self.clone(),
                )
            }
            CloudKey::Azure { .. } => {
                let key = keymason::random_key(length)?;
                let (wrapped, resolved) = self.azure_wrap(&key.expose())?;
                (key, wrapped, resolved)
            }
        };
        if key.len() != length {
            return Err(Error::UnexpectedOutput(
                "The cloud key service returned a key of another size.".into(),
            ));
        }
        let returned = resolved.unwrap(&wrapped, context)?;
        if returned.len() != key.len() || !openssl::memcmp::eq(&returned.expose(), &key.expose()) {
            return Err(Error::RoundTrip);
        }
        Ok(NewKey {
            key,
            wrapped,
            wrapping_key: resolved,
        })
    }

    /// Recover the key in locked memory. Supply the same `context` used to
    /// wrap it.
    ///
    /// # Errors
    /// - [`Error::Unsupported`] for a context on an Azure Key Vault key.
    /// - [`Error::WrappedKeySize`] for an empty wrapped key, or one longer
    ///   than [`MAX_WRAPPED_KEY_BYTES`].
    /// - Another error when the tool fails or prints something that is not
    ///   a key.
    pub fn unwrap(
        &self,
        wrapped: &[u8],
        context: Option<&WrapContext>,
    ) -> Result<SecretBytes, Error> {
        self.check_context(context)?;
        if wrapped.is_empty() || wrapped.len() > MAX_WRAPPED_KEY_BYTES {
            return Err(Error::WrappedKeySize);
        }
        let plain: Zeroizing<Vec<u8>> = match &self.0 {
            CloudKey::Gcp { .. } => {
                let aad = context.map(WrapContext::staged).transpose()?;
                self.0
                    .run(&gcp_arguments(&self.0, "decrypt", aad.as_ref()), wrapped)?
            }
            CloudKey::Aws { arn, region, .. } => {
                let encoded = openssl::base64::encode_block(wrapped);
                let mut arguments = strings(&[
                    "kms",
                    "decrypt",
                    "--key-id",
                    arn,
                    "--ciphertext-blob",
                    &encoded,
                    // Read the blob as Base64 whatever the profile's `cli_binary_format`
                    // says. AWS CLI version 1 rejects this option.
                    "--cli-binary-format",
                    "base64",
                    "--region",
                    region,
                    "--output",
                    "json",
                ]);
                arguments.extend(aws_context_arguments(context));
                let output = self.0.run(&arguments, &[])?;
                let unexpected = |message: &str| Error::UnexpectedOutput(message.to_string());
                let decrypted: AwsDecrypted = serde_json::from_slice(&output)
                    .map_err(|_| unexpected("aws kms decrypt printed unexpected output."))?;
                if decrypted.key_id != *arn {
                    return Err(unexpected("aws kms decrypt used another key."));
                }
                let plaintext = decrypted
                    .plaintext
                    .ok_or_else(|| unexpected("aws kms decrypt returned no plaintext."))?;
                base64(&plaintext)?
            }
            CloudKey::Azure { .. } => {
                let encoded = openssl::base64::encode_block(wrapped);
                let output = self.0.run(
                    &strings(&[
                        "keyvault",
                        "key",
                        "decrypt",
                        "--id",
                        &self.0.azure_id(),
                        "--algorithm",
                        AZURE_DECRYPT_ALGORITHM,
                        "--data-type",
                        "base64",
                        "--value",
                        &encoded,
                        "--output",
                        "json",
                    ]),
                    &[],
                )?;
                azure_plaintext(&self.0, &output)?
            }
        };
        Ok(SecretBytes::from_slice(&plain)?)
    }

    /// Wrap with the Azure RSA public key and return the exact version URI
    /// needed to unwrap it.
    fn azure_wrap(&self, key: &[u8]) -> Result<(Vec<u8>, Self), Error> {
        let (public, resolved) = azure_public_key(&self.0)?;
        let wrapped = keymason::Library::approved_only()?.asymmetric_cipher(
            &keymason::AsymmetricCipherRequest {
                algorithm: "RSA",
                action: keymason::AsymmetricCipherAction::Encrypt,
                key_pem: &public,
                data: key,
                padding: "oaep",
                digest: Some("SHA256"),
                label: None,
                purpose: Some("key-transport"),
            },
        )?;
        Ok((wrapped.expose().to_vec(), Self(resolved)))
    }
}

/// Pass key bytes through pipes so they stay out of the command line.
fn gcp_arguments(key: &CloudKey, action: &str, aad: Option<&StagedInput>) -> Vec<String> {
    let (input, output) = if action == "encrypt" {
        ("--plaintext-file", "--ciphertext-file")
    } else {
        ("--ciphertext-file", "--plaintext-file")
    };
    let mut arguments = strings(&["kms", action]);
    arguments.extend(key.gcp_key_arguments());
    arguments.extend(strings(&[input, "-", output, "-"]));
    if let Some(aad) = aad {
        arguments.extend(strings(&[
            "--additional-authenticated-data-file",
            &aad.path,
        ]));
    }
    arguments
}

/// The error for an Azure Key Vault key that is not an RSA key.
pub(crate) const AZURE_NOT_RSA: &str = "The Azure Key Vault key is not an RSA key.";

const AZURE_DECRYPT_ALGORITHM: &str = "RSA-OAEP-256";

/// Require a versioned Key Vault identifier even when the caller left
/// version selection to the service.
pub(crate) fn azure_response_key(expected: &CloudKey, kid: &str) -> Result<CloudKey, Error> {
    kid.strip_prefix("https://")
        .and_then(|id| CloudKey::parse(&format!("azure-kv://{id}")))
        .filter(|key| {
            matches!(
                key,
                CloudKey::Azure {
                    version: Some(_),
                    ..
                }
            ) && expected.matches(key)
        })
        .ok_or_else(|| {
            Error::UnexpectedOutput("Azure Key Vault returned another key or version.".into())
        })
}

fn azure_plaintext(key: &CloudKey, output: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    #[derive(Deserialize)]
    struct Decrypted {
        kid: String,
        algorithm: String,
        result: Zeroizing<String>,
    }
    let decrypted: Decrypted = serde_json::from_slice(output).map_err(|_| {
        Error::UnexpectedOutput("az keyvault key decrypt printed unexpected output.".into())
    })?;
    azure_response_key(key, &decrypted.kid)?;
    if decrypted.algorithm != AZURE_DECRYPT_ALGORITHM {
        return Err(Error::UnexpectedOutput(
            "az keyvault key decrypt used another algorithm.".into(),
        ));
    }
    base64(&decrypted.result)
}

/// Return the RSA public key and exact version reported by `az keyvault key
/// show`. Reject a different version if the caller pinned one.
pub(crate) fn azure_public_key(key: &CloudKey) -> Result<(String, CloudKey), Error> {
    if !matches!(key, CloudKey::Azure { .. }) {
        return Err(Error::WrongKeyKind("Not an Azure Key Vault key.".into()));
    }
    let output = key.run(
        &strings(&[
            "keyvault",
            "key",
            "show",
            "--id",
            &key.azure_id(),
            "--output",
            "json",
        ]),
        &[],
    )?;
    let unexpected = |message: &str| Error::UnexpectedOutput(message.to_string());
    let shown: AzureKey = serde_json::from_slice(&output)
        .map_err(|_| unexpected("az keyvault key show printed unexpected output."))?;
    let resolved = azure_response_key(key, &shown.key.kid)?;
    if !["RSA", "RSA-HSM"].contains(&shown.key.kty.as_str()) {
        return Err(Error::WrongKeyKind(AZURE_NOT_RSA.into()));
    }
    let malformed = || unexpected("The Azure key's public key is malformed.");
    let component = |text: &str| -> Result<openssl::bn::BigNum, Error> {
        openssl::bn::BigNum::from_slice(&base64(text)?).map_err(|_| malformed())
    };
    let public = openssl::rsa::Rsa::from_public_components(
        component(&shown.key.n)?,
        component(&shown.key.e)?,
    )
    .and_then(openssl::pkey::PKey::from_rsa)
    .and_then(|public| public.public_key_to_pem())
    .map_err(|_| malformed())?;
    let public = String::from_utf8(public).map_err(|_| malformed())?;
    Ok((public, resolved))
}

#[derive(Deserialize)]
struct AwsDataKey {
    #[serde(rename = "Plaintext")]
    plaintext: Zeroizing<String>,
    #[serde(rename = "CiphertextBlob")]
    ciphertext_blob: String,
    #[serde(rename = "KeyId")]
    key_id: String,
}

/// Treat both missing and null `Plaintext` as a failed decryption.
#[derive(Deserialize)]
struct AwsDecrypted {
    #[serde(rename = "KeyId")]
    key_id: String,
    #[serde(rename = "Plaintext")]
    plaintext: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct AzureKey {
    key: AzureJsonWebKey,
}

#[derive(Deserialize)]
struct AzureJsonWebKey {
    kid: String,
    kty: String,
    /// Absent from a key that is not RSA, which the key type check rejects.
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
}

#[cfg(test)]
mod tests {
    use super::{WrapContext, WrappingKey};
    use crate::test_utils::{
        AWS, AWS_MAC, AWS_SIGNER, AZURE, AZURE_VERSION, GCP, OTHER_GCP, STORE, Service, context,
        expected_mac, signer,
    };
    use crate::{Error, MacKey};

    const OTHER_STORE: &str = "0b9e7c4d-3f2a-4e1b-8c6d-9a5f1e2d7b48";

    #[test]
    fn a_wrap_context_takes_only_plain_unique_pairs() {
        assert!(WrapContext::new(&[]).is_err());
        assert!(WrapContext::new(&[("owner", "Not-An-Id")]).is_err());
        assert!(WrapContext::new(&[("owner", "")]).is_err());
        assert!(WrapContext::new(&[("owner", "a,b=c")]).is_err());
        assert!(WrapContext::new(&[("owner", "a"), ("owner", "b")]).is_err());
        assert!(WrapContext::new(&[("x", "y"); 9]).is_err());
        let long = "a".repeat(65);
        assert!(WrapContext::new(&[("owner", &long)]).is_err());
    }

    #[test]
    fn each_cloud_wraps_and_unwraps_without_a_key_in_any_argument() {
        for uri in [GCP, AWS, AZURE] {
            let service = if uri == AZURE {
                Service::install_with_azure()
            } else {
                Service::install()
            };
            let wrapping = WrappingKey::parse(uri).expect(uri);
            let context = wrapping.binds_context().then(context);
            let new = wrapping.wrap_new_key(32, context.as_ref()).expect(uri);
            assert_eq!(new.key.len(), 32);
            let plain = new.key.expose();
            assert!(
                !new.wrapped.windows(32).any(|part| part == &*plain),
                "{uri}"
            );
            let opened = new
                .wrapping_key
                .unwrap(&new.wrapped, context.as_ref())
                .expect(uri);
            assert!(*opened.expose() == *plain, "{uri}");
            assert!(wrapping.matches(&new.wrapping_key), "{uri}");
            service.assert_never_given(&plain);
        }
    }

    /// Google Cloud and AWS bind the context to the wrapped key: it does not
    /// unwrap under another owner, another purpose or no context.
    #[test]
    fn a_wrapped_key_unwraps_only_with_its_own_context() {
        let other_store = WrapContext::new(&[("purpose", "store-entry"), ("owner", OTHER_STORE)])
            .expect("context");
        let other_purpose =
            WrapContext::new(&[("purpose", "shared-entry"), ("owner", STORE)]).expect("context");
        for uri in [GCP, AWS] {
            let service = Service::install();
            let wrapping = WrappingKey::parse(uri).expect(uri);
            let new = wrapping.wrap_new_key(32, Some(&context())).expect(uri);
            for wrong in [Some(&other_store), Some(&other_purpose), None] {
                assert!(
                    wrapping.unwrap(&new.wrapped, wrong).is_err(),
                    "{uri} {wrong:?}"
                );
            }
            assert!(
                service.calls().contains(STORE),
                "{uri}: the cloud sees the owner"
            );
        }
    }

    /// Azure Key Vault cannot bind a context to RSA-OAEP ciphertext. Reject
    /// the request before contacting the service.
    #[test]
    fn an_azure_key_rejects_a_wrap_context() {
        let service = Service::install();
        let azure = WrappingKey::parse(AZURE).expect("Azure URI");
        assert!(!azure.binds_context());
        for uri in [GCP, AWS] {
            assert!(WrappingKey::parse(uri).expect(uri).binds_context(), "{uri}");
        }
        for error in [
            azure
                .wrap_new_key(32, Some(&context()))
                .expect_err("a context on Azure"),
            azure
                .unwrap(b"wrapped", Some(&context()))
                .expect_err("a context on Azure"),
        ] {
            assert!(matches!(error, Error::Unsupported(_)), "{error}");
            assert!(!error.to_string().contains("test-vault"), "{error}");
        }
        assert!(service.calls().is_empty(), "{}", service.calls());
    }

    /// A profile's `cli_binary_format = raw-in-base64-out` makes AWS CLI
    /// version 2 read a blob argument as raw text, unless the call sets the
    /// format itself.
    #[test]
    fn aws_byte_arguments_are_read_as_base64_under_any_binary_format_setting() {
        let service = Service::install_with(&[("FAKE_AWS_CLI_BINARY_FORMAT", "raw-in-base64-out")]);
        assert_eq!(
            MacKey::parse(AWS_MAC)
                .expect("AWS HMAC key")
                .mac(b"input")
                .expect("MAC")
                .as_slice(),
            expected_mac(AWS_MAC.trim_start_matches("aws-kms://"), b"input")
        );
        let wrapping = WrappingKey::parse(AWS).expect("AWS URI");
        let new = wrapping
            .wrap_new_key(32, Some(&context()))
            .expect("the AWS key unwraps the new key");
        assert_eq!(
            &*wrapping
                .unwrap(&new.wrapped, Some(&context()))
                .expect("unwrap")
                .expose(),
            &*new.key.expose()
        );
        signer(AWS_SIGNER)
            .sign(b"statement")
            .expect("the AWS key signs the digest");
        for call in service.calls().lines() {
            if ["\"generate-mac\"", "\"decrypt\"", "\"sign\""]
                .iter()
                .any(|name| call.contains(name))
            {
                assert!(
                    call.contains("\"--cli-binary-format\", \"base64\""),
                    "{call}"
                );
            }
        }
    }

    #[test]
    fn a_cloud_key_that_unwraps_a_key_of_another_length_is_an_error() {
        let _service = Service::install();
        let short =
            "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/short";
        let error = WrappingKey::parse(short)
            .expect("URI")
            .wrap_new_key(32, Some(&context()))
            .expect_err("a key of another length");
        assert!(matches!(error, Error::RoundTrip), "{error}");
    }

    #[test]
    fn azure_decrypt_requires_the_selected_key_version_and_algorithm() {
        let uri = format!("{AZURE}/{AZURE_VERSION}");
        let pinned = WrappingKey::parse(&uri).unwrap();
        let latest = WrappingKey::parse(AZURE).unwrap();
        let kid = pinned.0.azure_id();
        let response = |id: &str, algorithm: &str| {
            serde_json::to_vec(&serde_json::json!({
                "kid": id, "algorithm": algorithm, "result": "AQID"
            }))
            .unwrap()
        };
        let valid = response(&kid, "RSA-OAEP-256");
        for key in [&pinned, &latest] {
            assert!(*super::azure_plaintext(&key.0, &valid).unwrap() == [1, 2, 3]);
        }
        for invalid in [
            response(&kid.replace("test-vault", "other-vault"), "RSA-OAEP-256"),
            response(&kid.replace("wrapper", "other"), "RSA-OAEP-256"),
            response(&kid.replace("https://", "http://"), "RSA-OAEP-256"),
            response(&latest.0.azure_id(), "RSA-OAEP-256"),
            response(&kid, "RSA-OAEP"),
            br#"{"result":"AQID"}"#.to_vec(),
        ] {
            for key in [&pinned, &latest] {
                assert!(matches!(
                    super::azure_plaintext(&key.0, &invalid),
                    Err(Error::UnexpectedOutput(_))
                ));
            }
        }
        let changed = response(&kid.replace(AZURE_VERSION, &"a".repeat(32)), "RSA-OAEP-256");
        assert!(super::azure_plaintext(&pinned.0, &changed).is_err());
        assert!(super::azure_plaintext(&latest.0, &changed).is_ok());
    }

    #[test]
    fn an_azure_key_records_the_version_that_wrapped_it() {
        let service = Service::install_with_azure();
        let new = WrappingKey::parse(AZURE)
            .expect("Azure URI")
            .wrap_new_key(32, None)
            .expect("new key");
        assert_eq!(new.wrapping_key.uri(), format!("{AZURE}/{AZURE_VERSION}"));
        assert!(service.calls().contains("\"show\""));
    }

    #[test]
    fn another_cloud_key_does_not_unwrap() {
        let _service = Service::install();
        let new = WrappingKey::parse(GCP)
            .expect("URI")
            .wrap_new_key(32, Some(&context()))
            .expect("new key");
        let error = WrappingKey::parse(OTHER_GCP)
            .expect("URI")
            .unwrap(&new.wrapped, Some(&context()))
            .expect_err("another key")
            .to_string();
        assert!(error.contains("gcloud failed"), "{error}");
        assert!(error.contains("output is withheld"), "{error}");
    }

    #[test]
    fn a_wrapped_key_of_an_unsupported_size_is_rejected_before_any_call() {
        let service = Service::install();
        let wrapping = WrappingKey::parse(GCP).expect("URI");
        for wrapped in [Vec::new(), vec![1; crate::MAX_WRAPPED_KEY_BYTES + 1]] {
            let error = wrapping.unwrap(&wrapped, None).expect_err("size");
            assert!(matches!(error, Error::WrappedKeySize), "{error}");
        }
        assert!(service.calls().is_empty(), "{}", service.calls());
    }

    /// A null `Plaintext` prints `None` as text, which is valid base64 of 3 bytes.
    #[test]
    fn an_aws_unwrap_without_a_plaintext_or_by_another_key_is_an_error() {
        for mode in ["null", "other-key"] {
            let _service = Service::install_with(&[("FAKE_AWS_DECRYPT", mode)]);
            let error = WrappingKey::parse(AWS)
                .expect("AWS URI")
                .wrap_new_key(32, None)
                .expect_err(mode)
                .to_string();
            assert!(error.contains("aws kms decrypt"), "{mode}: {error}");
        }
    }

    #[test]
    fn wrapping_rejects_changes_to_the_nonce_ciphertext_and_tag() {
        for uri in [GCP, AWS] {
            let _service = Service::install();
            let key = WrappingKey::parse(uri).unwrap();
            let new = key.wrap_new_key(32, Some(&context())).unwrap();
            for position in [0, 12, new.wrapped.len() - 1] {
                let mut changed = new.wrapped.clone();
                changed[position] ^= 1;
                assert!(key.unwrap(&changed, Some(&context())).is_err());
            }
            assert!(key.unwrap(&new.wrapped[..11], Some(&context())).is_err());
        }
    }

    #[test]
    fn aws_context_is_a_map_and_each_mock_has_separate_keys() {
        let key = WrappingKey::parse(AWS).unwrap();
        let reordered = WrapContext::new(&[("owner", STORE), ("purpose", "store-entry")]).unwrap();
        let new = {
            let _service = Service::install();
            let new = key.wrap_new_key(32, Some(&context())).unwrap();
            let opened = key.unwrap(&new.wrapped, Some(&reordered)).unwrap();
            assert!(*opened.expose() == *new.key.expose());
            new
        };
        let _service = Service::install();
        assert!(key.unwrap(&new.wrapped, Some(&context())).is_err());
    }
}
