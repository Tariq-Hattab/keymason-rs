// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Verify each signature locally with the FIPS provider before returning it.
//! The Google Cloud Key Management Service (KMS) command-line interface
//! (CLI) would hash the [precomputed digest][mu] again. [`crate::cloudkms`]
//! sends it directly to the service.
//!
//! [mu]: https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign#Digest

use serde::Deserialize;

use crate::key::{CloudKey, parse_versioned, versioned_uri};
use crate::tool::{StagedInput, base64, strings};
use crate::wrap::{AZURE_NOT_RSA, azure_public_key, azure_response_key};
use crate::{Error, cloudkms};

const URI_LIST: &str = "gcp-kms://projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N, aws-kms://arn:aws:kms:REGION:ACCOUNT:key/ID or azure-kv://VAULT.vault.azure.net/keys/K[/VERSION], or for a hybrid signer the URI of its ML-DSA-65 key, a comma and the URI of its P-384 key";

/// The RSA signature scheme with appendix and probabilistic signature
/// scheme (RSASSA-PSS) allows different salt lengths. All three providers
/// use 32 bytes with SHA-256.
const PSS_SALT_BYTES: u32 = 32;
const MIN_RSA_BITS: u32 = 3072;

const AWS_RSA_SIGNING_ALGORITHM: &str = "RSASSA_PSS_SHA_256";
const AWS_ML_DSA_KEY_SPEC: &str = "ML_DSA_65";
const AWS_ML_DSA_SIGNING_ALGORITHM: &str = "ML_DSA_SHAKE_256";
const AWS_ECDSA_KEY_SPEC: &str = "ECC_NIST_P384";
const AWS_ECDSA_SIGNING_ALGORITHM: &str = "ECDSA_SHA_384";

/// Google exposes two variants of the Module-Lattice-Based Digital
/// Signature Algorithm (ML-DSA). Only the external variant accepts a
/// message representative computed with our signing context.
const GCP_ML_DSA_ALGORITHM: &str = "PQ_SIGN_ML_DSA_65_EXTERNAL_MU";
const GCP_PURE_ML_DSA_ALGORITHM: &str = "PQ_SIGN_ML_DSA_65";
const GCP_ECDSA_ALGORITHM: &str = "EC_SIGN_P384_SHA384";

/// Recognize the 2048-bit algorithm here so the key size check can
/// report why the key was rejected.
const GCP_RSA_PSS_ALGORITHMS: [&str; 3] = [
    "RSA_SIGN_PSS_2048_SHA256",
    "RSA_SIGN_PSS_3072_SHA256",
    "RSA_SIGN_PSS_4096_SHA256",
];

const AZURE_SIGNING_ALGORITHM: &str = "PS256";
/// ML-DSA-65 public key size in bytes (FIPS 204 Table 2).
const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
/// Digest size in bytes (FIPS 204 Algorithm 7).
const ML_DSA_MU_BYTES: usize = 64;
const HYBRID_SEPARATOR: char = ',';
const FINGERPRINT_MARK: &str = "#sha256=";

/// A cloud signing key identified by a uniform resource identifier (URI).
///
/// Use `RSA-PSS` with SHA-256 and at least 3072 bits, or ML-DSA-65.
/// For hybrid signatures, combine ML-DSA-65 and P-384 as specified in
/// Request for Comments (RFC) 10073.
///
/// To reject a replacement key under the same name, pin the expected
/// public key. Append `#sha256=` and the SHA-256 hash of its DER
/// `SubjectPublicKeyInfo` (RFC 5914). Every public key returned by the
/// cloud must then match this fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    /// The RSA or ML-DSA-65 key, or the ML-DSA-65 key of a hybrid signer.
    first: SignerPart,
    /// The P-384 key of a hybrid signer.
    ecdsa: Option<SignerPart>,
    /// The fingerprint given with the URI, in lowercase hexadecimal.
    fingerprint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SignerPart {
    key: CloudKey,
    gcp_version: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    /// `RSASSA-PSS` with SHA-256.
    RsaPss,
    /// Pure ML-DSA-65.
    MlDsa65,
    /// Elliptic Curve Digital Signature Algorithm (ECDSA) on P-384 with SHA-384.
    EcdsaP384,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Self::RsaPss => "RSA",
            Self::MlDsa65 => "ML-DSA-65",
            Self::EcdsaP384 => "P-384",
        }
    }
}

/// Signer roles determine which key algorithms are valid.
#[derive(Clone, Copy)]
enum Role {
    /// Single-key signatures support `RSA-PSS` and ML-DSA-65.
    Single,
    /// The first component must use ML-DSA-65.
    HybridMlDsa,
    /// The second component must use ECDSA P-384.
    HybridEcdsa,
}

impl Role {
    fn accepts(self, algorithm: Algorithm) -> bool {
        match self {
            Self::Single => algorithm != Algorithm::EcdsaP384,
            Self::HybridMlDsa => algorithm == Algorithm::MlDsa65,
            Self::HybridEcdsa => algorithm == Algorithm::EcdsaP384,
        }
    }

    fn needs(self) -> String {
        match self {
            Self::Single => format!(
                "A signer is an RSA-PSS signing key with SHA-256 of {MIN_RSA_BITS} bits or more or an ML-DSA-65 signing key, or a hybrid signer of an ML-DSA-65 key and a P-384 key."
            ),
            Self::HybridMlDsa => "A hybrid signer names an ML-DSA-65 signing key first.".into(),
            Self::HybridEcdsa => "A hybrid signer names an ECDSA P-384 signing key second.".into(),
        }
    }
}

impl Signer {
    /// Parses a signer URI. A hybrid signer has two URIs joined by a comma:
    /// first its ML-DSA-65 key, then its P-384 key. Either form may end with
    /// `#sha256=` and the fingerprint.
    ///
    /// An Azure Key Vault signer must include its key version or its
    /// fingerprint.
    ///
    /// # Errors
    /// No error repeats the text.
    ///
    /// - [`Error::InvalidFingerprint`] for a malformed fingerprint.
    /// - [`Error::InvalidUri`] for text outside the accepted forms.
    /// - [`Error::Unsupported`] for an Azure Key Vault key in a hybrid signer.
    /// - [`Error::UnpinnedAzureSigner`] for an Azure Key Vault key without a
    ///   version or a fingerprint.
    ///
    /// # Examples
    /// ```
    /// let key = "azure-kv://example-vault.vault.azure.net/keys/signer";
    /// let uri = format!("{key}/0123456789abcdef0123456789abcdef");
    /// assert_eq!(keymason_cloud::Signer::parse(&uri).unwrap().uri(), uri);
    /// assert!(keymason_cloud::Signer::parse(key).is_err());
    /// let hybrid = format!("{uri},{uri}");
    /// assert!(keymason_cloud::Signer::parse(&hybrid).is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Self, Error> {
        let (uri, fingerprint) = match text.split_once(FINGERPRINT_MARK) {
            Some((uri, fingerprint)) => {
                if fingerprint.len() != 64
                    || !fingerprint
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(Error::InvalidFingerprint);
                }
                (uri, Some(fingerprint.to_owned()))
            }
            None => (text, None),
        };
        let part =
            |uri: &str| SignerPart::parse(uri).ok_or(Error::InvalidUri { accepted: URI_LIST });
        let (first, ecdsa) = match uri.split_once(HYBRID_SEPARATOR) {
            Some((ml_dsa, ecdsa)) => {
                let (ml_dsa, ecdsa) = (part(ml_dsa)?, part(ecdsa)?);
                if [&ml_dsa, &ecdsa]
                    .iter()
                    .any(|part| matches!(part.key, CloudKey::Azure { .. }))
                {
                    return Err(Error::Unsupported(
                        "A hybrid signer names an Azure Key Vault key. Azure Key Vault offers ML-DSA only in preview, so both keys of a hybrid signer are on Google Cloud KMS or AWS KMS.".into(),
                    ));
                }
                (ml_dsa, Some(ecdsa))
            }
            None => {
                let single = part(uri)?;
                // Otherwise any new version of the key would sign and verify in its place.
                if matches!(single.key, CloudKey::Azure { version: None, .. })
                    && fingerprint.is_none()
                {
                    return Err(Error::UnpinnedAzureSigner);
                }
                (single, None)
            }
        };
        Ok(Self {
            first,
            ecdsa,
            fingerprint,
        })
    }

    /// Rejects a signer given without its fingerprint.
    ///
    /// # Errors
    /// Returns [`Error::MissingFingerprint`] when the text had no fingerprint.
    pub fn require_fingerprint(self) -> Result<Self, Error> {
        if self.fingerprint.is_none() {
            return Err(Error::MissingFingerprint);
        }
        Ok(self)
    }

    /// Omit the fingerprint but keep both key URIs for a hybrid signer.
    #[must_use]
    pub fn uri(&self) -> String {
        match &self.ecdsa {
            Some(ecdsa) => format!("{}{HYBRID_SEPARATOR}{}", self.first.uri(), ecdsa.uri()),
            None => self.first.uri(),
        }
    }

    /// Pin the current public key by appending `#sha256=` and its fingerprint
    /// to the URI.
    ///
    /// # Errors
    /// Returns an error when a public key can't be read or is the wrong kind.
    /// Also returns an error when a public key doesn't match a fingerprint in
    /// the URI.
    pub fn pinned_uri(&self) -> Result<String, Error> {
        let fingerprint = self.public_key()?.fingerprint;
        Ok(format!("{}{FINGERPRINT_MARK}{fingerprint}", self.uri()))
    }

    /// The SHA-256 digest of the URI without the fingerprint, in lowercase
    /// hexadecimal.
    ///
    /// # Errors
    /// Returns an error when the FIPS provider fails.
    pub fn uri_sha256(&self) -> Result<String, Error> {
        Ok(to_hex(&keymason::sha256(self.uri().as_bytes())?))
    }

    /// Verifies the cloud signature locally before returning it.
    ///
    /// Some tools read the message from a temporary file. Pass only
    /// non-secret data. A hybrid signer signs the same
    /// [message representative](keymason::composite_message_representative)
    /// with both keys. Both signatures must verify.
    ///
    /// # Errors
    /// Returns an error when a public key is the wrong kind, or the tool fails
    /// or prints something unexpected. Also returns an error when the
    /// signature does not verify.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let key = self.public_key()?;
        let signature = match (&self.ecdsa, &key.ecdsa) {
            (Some(part), Some(public)) => {
                let representative = keymason::composite_message_representative(message)?;
                let ml_dsa = self.first.sign(
                    &key.first,
                    &representative,
                    keymason::COMPOSITE_ML_DSA_CONTEXT,
                )?;
                [ml_dsa, part.sign(public, &representative, &[])?].concat()
            }
            _ => self.first.sign(&key.first, message, &[])?,
        };
        self.verify_by(&key, message, &signature)?;
        Ok(signature)
    }

    /// Verify the signature locally with the FIPS provider. If the URI pins a
    /// fingerprint, check the cloud's public key against it first.
    ///
    /// # Errors
    /// Returns an error when a public key can't be read, is the wrong kind or
    /// doesn't match the fingerprint. Also returns an error when the signature
    /// does not verify.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.verify_by(&self.public_key()?, message, signature)
    }

    /// Checks `signature` over `message` with `key`:
    ///
    /// - an RSA key: RSASSA-PSS with SHA-256
    /// - an ML-DSA-65 key: pure ML-DSA-65 with an empty context
    /// - a hybrid key: both parts of the composite signature
    fn verify_by(&self, key: &SignerKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        let valid = match &key.hybrid {
            Some(hybrid) => hybrid.verify(message, signature)?,
            None => verify_single(&key.first, message, signature)?,
        };
        if !valid {
            return Err(Error::SignatureInvalid { uri: self.uri() });
        }
        Ok(())
    }

    /// Fetches the public keys and checks their algorithms and any pinned fingerprint.
    fn public_key(&self) -> Result<SignerKey, Error> {
        let (first, ecdsa, hybrid, der) = match &self.ecdsa {
            None => {
                let first = self.first.public_key(Role::Single)?;
                let der = first.der.clone();
                (first, None, None, der)
            }
            Some(part) => {
                let first = self.first.public_key(Role::HybridMlDsa)?;
                let ecdsa = part.public_key(Role::HybridEcdsa)?;
                let hybrid = keymason::VerifyingKey::from_hybrid_parts(&first.der, &ecdsa.der)
                    .map_err(|_| {
                        Error::WrongKeyKind(format!(
                            "The keys of {} do not form a hybrid public key.",
                            self.uri()
                        ))
                    })?;
                let der = hybrid.public_key_der()?;
                (first, Some(ecdsa), Some(hybrid), der)
            }
        };
        let fingerprint = to_hex(&keymason::sha256(&der)?);
        if self
            .fingerprint
            .as_ref()
            .is_some_and(|expected| *expected != fingerprint)
        {
            return Err(Error::FingerprintMismatch { uri: self.uri() });
        }
        Ok(SignerKey {
            first,
            ecdsa,
            hybrid,
            fingerprint,
        })
    }
}

impl SignerPart {
    fn parse(text: &str) -> Option<Self> {
        parse_versioned(text).map(|(key, gcp_version)| Self { key, gcp_version })
    }

    fn uri(&self) -> String {
        versioned_uri(&self.key, self.gcp_version.as_deref())
    }

    /// Requests a signature using the input format each provider expects.
    ///
    /// For ML-DSA-65, compute the digest locally to include the signing
    /// context. For other algorithms, `gcloud` takes the original message
    /// while the Amazon Web Services (AWS) and Azure CLIs take its digest.
    fn sign(
        &self,
        public: &PartKey,
        message: &[u8],
        ml_dsa_context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let signed = match public.algorithm {
            Algorithm::MlDsa65 => {
                let raw = public.ml_dsa.as_deref().ok_or_else(|| {
                    Error::WrongKeyKind("An ML-DSA-65 public key is missing.".into())
                })?;
                ml_dsa_external_mu(raw, ml_dsa_context, message)?
            }
            Algorithm::RsaPss => keymason::sha256(message)?.to_vec(),
            Algorithm::EcdsaP384 => {
                let mut digest = keymason::Digest::new(keymason::DigestAlgorithm::Sha384)?;
                digest.update(message)?;
                digest.finish()?
            }
        };
        let unexpected = |message: &str| Error::UnexpectedOutput(message.to_string());
        match &self.key {
            CloudKey::Gcp { .. } => {
                let version = self.gcp_version.as_deref().unwrap_or_default();
                let digest_algorithm = match public.algorithm {
                    // Passing the external mu as a message would make gcloud hash it again.
                    Algorithm::MlDsa65 => {
                        return cloudkms::sign_external_mu(&self.key, version, &signed);
                    }
                    Algorithm::RsaPss => "sha256",
                    Algorithm::EcdsaP384 => "sha384",
                };
                let input = StagedInput::new(message, "the message to sign")?;
                let mut arguments = strings(&["kms", "asymmetric-sign"]);
                arguments.extend(self.key.gcp_key_arguments());
                arguments.extend(strings(&[
                    "--version",
                    version,
                    "--digest-algorithm",
                    digest_algorithm,
                    "--input-file",
                    &input.path,
                    "--signature-file",
                    "-",
                ]));
                Ok(self.key.run(&arguments, &[])?.to_vec())
            }
            CloudKey::Aws { arn, region, .. } => {
                let (message_type, algorithm) = match public.algorithm {
                    Algorithm::MlDsa65 => ("EXTERNAL_MU", AWS_ML_DSA_SIGNING_ALGORITHM),
                    Algorithm::RsaPss => ("DIGEST", AWS_RSA_SIGNING_ALGORITHM),
                    Algorithm::EcdsaP384 => ("DIGEST", AWS_ECDSA_SIGNING_ALGORITHM),
                };
                let output = self.key.run(
                    &strings(&[
                        "kms",
                        "sign",
                        "--key-id",
                        arn,
                        "--message",
                        &openssl::base64::encode_block(&signed),
                        // Override the profile's binary format. Version 1 of the
                        // Amazon Web Services (AWS) CLI rejects this option.
                        "--cli-binary-format",
                        "base64",
                        "--message-type",
                        message_type,
                        "--signing-algorithm",
                        algorithm,
                        "--region",
                        region,
                        "--output",
                        "json",
                    ]),
                    &[],
                )?;
                let signed: AwsSignature = serde_json::from_slice(&output)
                    .map_err(|_| unexpected("aws kms sign printed unexpected output."))?;
                if signed.key_id != *arn || signed.signing_algorithm != algorithm {
                    return Err(unexpected("aws kms sign used another key or algorithm."));
                }
                Ok(base64(&signed.signature)?.to_vec())
            }
            CloudKey::Azure { .. } => {
                if public.algorithm != Algorithm::RsaPss {
                    return Err(Error::WrongKeyKind(format!(
                        "{} is not an RSA key.",
                        self.uri()
                    )));
                }
                let output = self.key.run(
                    &strings(&[
                        "keyvault",
                        "key",
                        "sign",
                        "--id",
                        &self.key.azure_id(),
                        "--algorithm",
                        AZURE_SIGNING_ALGORITHM,
                        "--digest",
                        &openssl::base64::encode_block(&signed),
                        "--output",
                        "json",
                    ]),
                    &[],
                )?;
                let signed: AzureSignature = serde_json::from_slice(&output)
                    .map_err(|_| unexpected("az keyvault key sign printed unexpected output."))?;
                azure_response_key(&self.key, &signed.key_id)?;
                if signed.algorithm != AZURE_SIGNING_ALGORITHM {
                    return Err(unexpected(
                        "az keyvault key sign used another key or algorithm.",
                    ));
                }
                Ok(base64(&signed.signature)?.to_vec())
            }
        }
    }

    /// Reads the signing algorithm configured for this Cloud KMS version.
    fn gcp_algorithm(&self) -> Result<String, Error> {
        let version = self.gcp_version.as_deref().unwrap_or_default();
        let mut arguments = strings(&["kms", "keys", "versions", "describe", version]);
        arguments.extend(self.key.gcp_key_arguments());
        arguments.extend(strings(&["--format", "json"]));
        let output = self.key.run(&arguments, &[])?;
        let shown: GcpKeyVersion = serde_json::from_slice(&output).map_err(|_| {
            Error::UnexpectedOutput(
                "gcloud kms keys versions describe printed unexpected output.".into(),
            )
        })?;
        if shown.name != self.key.gcp_version_name(version) {
            return Err(Error::UnexpectedOutput(
                "gcloud kms keys versions describe returned another key version.".into(),
            ));
        }
        Ok(shown.algorithm)
    }

    /// Rejects a public key whose algorithm does not match its role in the signer.
    fn public_key(&self, role: Role) -> Result<PartKey, Error> {
        let uri = self.uri();
        let (algorithm, pem) = match &self.key {
            CloudKey::Gcp { .. } => {
                let name = self.gcp_algorithm()?;
                let wrong =
                    || Error::WrongKeyKind(format!("{uri} is a {name} key. {}", role.needs()));
                let algorithm = match name.as_str() {
                    GCP_ML_DSA_ALGORITHM => Algorithm::MlDsa65,
                    GCP_PURE_ML_DSA_ALGORITHM if role.accepts(Algorithm::MlDsa65) => {
                        return Err(Error::WrongKeyKind(format!(
                            "{uri} is a {GCP_PURE_ML_DSA_ALGORITHM} key, which signs only a message with an empty context. This crate signs ML-DSA-65 from the external mu, so a Google Cloud KMS ML-DSA-65 key version needs the algorithm {GCP_ML_DSA_ALGORITHM}."
                        )));
                    }
                    GCP_ECDSA_ALGORITHM => Algorithm::EcdsaP384,
                    other if GCP_RSA_PSS_ALGORITHMS.contains(&other) => Algorithm::RsaPss,
                    _ => return Err(wrong()),
                };
                if !role.accepts(algorithm) {
                    return Err(wrong());
                }
                let mut arguments = strings(&[
                    "kms",
                    "keys",
                    "versions",
                    "get-public-key",
                    self.gcp_version.as_deref().unwrap_or_default(),
                ]);
                arguments.extend(self.key.gcp_key_arguments());
                let pem = if algorithm == Algorithm::MlDsa65 {
                    // Cloud KMS returns ML-DSA keys only in their FIPS 204 encoding.
                    arguments.extend(strings(&["--public-key-format", "nist-pqc"]));
                    ml_dsa_65_pem(&self.key.run(&arguments, &[])?)?
                } else {
                    String::from_utf8(self.key.run(&arguments, &[])?.to_vec()).map_err(|_| {
                        Error::UnexpectedOutput(
                            "gcloud kms keys versions get-public-key printed unexpected output."
                                .into(),
                        )
                    })?
                };
                (algorithm, pem)
            }
            CloudKey::Aws { arn, region, .. } => {
                let output = self.key.run(
                    &strings(&[
                        "kms",
                        "get-public-key",
                        "--key-id",
                        arn,
                        "--region",
                        region,
                        "--output",
                        "json",
                    ]),
                    &[],
                )?;
                let shown: AwsPublicKey = serde_json::from_slice(&output).map_err(|_| {
                    Error::UnexpectedOutput(
                        "aws kms get-public-key printed unexpected output.".into(),
                    )
                })?;
                let (algorithm, needed) = match shown.key_spec.as_str() {
                    AWS_ML_DSA_KEY_SPEC => (Algorithm::MlDsa65, AWS_ML_DSA_SIGNING_ALGORITHM),
                    AWS_ECDSA_KEY_SPEC => (Algorithm::EcdsaP384, AWS_ECDSA_SIGNING_ALGORITHM),
                    _ => (Algorithm::RsaPss, AWS_RSA_SIGNING_ALGORITHM),
                };
                if shown.key_id != *arn
                    || shown.key_usage != "SIGN_VERIFY"
                    || !shown.signing_algorithms.iter().any(|name| name == needed)
                {
                    return Err(Error::WrongKeyKind(format!(
                        "{uri} is not an AWS KMS signing key that supports {needed}. {}",
                        role.needs()
                    )));
                }
                if !role.accepts(algorithm) {
                    return Err(Error::WrongKeyKind(format!(
                        "{uri} is an {} key. {}",
                        shown.key_spec,
                        role.needs()
                    )));
                }
                let der = base64(&shown.public_key)?;
                let public = openssl::pkey::PKey::public_key_from_der(&der)
                    .and_then(|public| public.public_key_to_pem())
                    .map_err(|_| {
                        Error::UnexpectedOutput("The AWS KMS public key is malformed.".into())
                    })?;
                let pem = String::from_utf8(public).map_err(|_| {
                    Error::UnexpectedOutput("The AWS KMS public key is malformed.".into())
                })?;
                (algorithm, pem)
            }
            CloudKey::Azure { .. } => {
                if !role.accepts(Algorithm::RsaPss) {
                    return Err(Error::WrongKeyKind(format!(
                        "{uri} is an Azure Key Vault key. {}",
                        role.needs()
                    )));
                }
                let pem = azure_public_key(&self.key)
                    .map_err(|error| match error {
                        Error::WrongKeyKind(message) if message == AZURE_NOT_RSA => {
                            Error::WrongKeyKind(format!(
                                "The signer {uri} is not an RSA key. Azure Key Vault offers ML-DSA only in preview, so an Azure signer is an RSA key of {MIN_RSA_BITS} bits or more; Google Cloud KMS and AWS KMS offer ML-DSA-65."
                            ))
                        }
                        other => other,
                    })?
                    .0;
                (Algorithm::RsaPss, pem)
            }
        };
        PartKey::read(algorithm, pem, &uri)
    }
}

/// Public keys and fingerprint used to verify a cloud signature.
struct SignerKey {
    first: PartKey,
    ecdsa: Option<PartKey>,
    hybrid: Option<keymason::VerifyingKey>,
    /// For a hybrid signer, hash the combined public key so replacing either
    /// component changes the fingerprint.
    fingerprint: String,
}

/// Public key for one component of a cloud signature.
struct PartKey {
    algorithm: Algorithm,
    pem: String,
    der: Vec<u8>,
    /// FIPS 204 public key bytes used to compute the signing digest.
    ml_dsa: Option<Vec<u8>>,
    /// Expected signature length in bytes. RSA uses the modulus size and ML-DSA-65 uses 3309.
    signature_bytes: usize,
}

impl PartKey {
    /// Check that the public key matches the algorithm reported by the cloud.
    /// Require RSA with at least 3072 bits, ML-DSA-65 or P-384.
    fn read(algorithm: Algorithm, pem: String, uri: &str) -> Result<Self, Error> {
        let not_it = || {
            Error::WrongKeyKind(format!(
                "The public key of {uri} is not the {} key the cloud reports.",
                algorithm.name()
            ))
        };
        let public =
            openssl::pkey::PKey::public_key_from_pem(pem.as_bytes()).map_err(|_| not_it())?;
        let der = public.public_key_to_der().map_err(|_| not_it())?;
        let ml_dsa = match algorithm {
            Algorithm::MlDsa65 => {
                if !public.is_a(openssl::pkey::KeyType::ML_DSA_65) {
                    return Err(not_it());
                }
                Some(
                    public
                        .raw_public_key()
                        .ok()
                        .filter(|raw| raw.len() == ML_DSA_65_PUBLIC_KEY_BYTES)
                        .ok_or_else(|| {
                            Error::WrongKeyKind(format!("The ML-DSA-65 key of {uri} is malformed."))
                        })?,
                )
            }
            Algorithm::RsaPss => {
                if public.id() != openssl::pkey::Id::RSA {
                    return Err(not_it());
                }
                let bits = public.bits();
                if bits < MIN_RSA_BITS {
                    return Err(Error::WrongKeyKind(format!(
                        "The signer {uri} has {bits} bits. Use an RSA key of {MIN_RSA_BITS} bits or more, or an ML-DSA-65 key."
                    )));
                }
                None
            }
            Algorithm::EcdsaP384 => {
                let curve = public
                    .ec_key()
                    .ok()
                    .and_then(|key| key.group().curve_name());
                if curve != Some(openssl::nid::Nid::SECP384R1) {
                    return Err(not_it());
                }
                None
            }
        };
        Ok(Self {
            algorithm,
            signature_bytes: public.size(),
            pem,
            der,
            ml_dsa,
        })
    }
}

/// Verifies single-key signatures using RSASSA-PSS with SHA-256 or
/// ML-DSA-65 with an empty context.
fn verify_single(key: &PartKey, message: &[u8], signature: &[u8]) -> Result<bool, Error> {
    // RSASSA-PSS and ML-DSA signatures have exactly the key's signature length.
    if signature.len() != key.signature_bytes {
        return Ok(false);
    }
    let rsa = key.algorithm == Algorithm::RsaPss;
    let output = keymason::Library::approved_only()?.signature(&keymason::SignatureRequest {
        algorithm: if rsa { "RSA" } else { "ML-DSA-65" },
        action: keymason::SignatureAction::Verify,
        key_pem: &key.pem,
        data: message,
        signature: Some(signature),
        digest: rsa.then_some("SHA256"),
        padding: rsa.then_some("pss"),
        salt_bytes: rsa.then_some(PSS_SALT_BYTES),
        ..Default::default()
    })?;
    Ok(matches!(
        output,
        keymason::Output::Verification { valid: true }
    ))
}

/// Converts a raw FIPS 204 public key to PEM for verification.
fn ml_dsa_65_pem(raw: &[u8]) -> Result<String, Error> {
    let malformed =
        || Error::UnexpectedOutput("The cloud returned a malformed ML-DSA-65 public key.".into());
    if raw.len() != ML_DSA_65_PUBLIC_KEY_BYTES {
        return Err(malformed());
    }
    let public = openssl::pkey::PKey::public_key_from_raw_bytes_ex(
        None,
        openssl::pkey::KeyType::ML_DSA_65,
        None,
        raw,
    )
    .and_then(|public| public.public_key_to_pem())
    .map_err(|_| malformed())?;
    String::from_utf8(public).map_err(|_| malformed())
}

/// Computes the signing digest with the caller's context (FIPS 204 Algorithms 2 and 7).
///
/// `SHAKE256(SHAKE256(public, 64) || 0 || len(context_string) || context_string || message, 64)`.
fn ml_dsa_external_mu(
    public: &[u8],
    context_string: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let length = u8::try_from(context_string.len()).map_err(|_| {
        Error::Unsupported("An ML-DSA context string is longer than 255 bytes.".into())
    })?;
    let library = keymason::Library::approved_only()?;
    let shake = |data: &[u8]| -> Result<Vec<u8>, Error> {
        let digest = library.digest(&keymason::DigestRequest {
            algorithm: "SHAKE-256",
            data,
            output_bytes: Some(ML_DSA_MU_BYTES),
        })?;
        Ok(digest.expose().to_vec())
    };
    let public_hash = shake(public)?;
    shake(
        &[
            public_hash.as_slice(),
            &[0, length],
            context_string,
            message,
        ]
        .concat(),
    )
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Deserialize)]
struct GcpKeyVersion {
    name: String,
    algorithm: String,
}

#[derive(Deserialize)]
struct AwsSignature {
    #[serde(rename = "KeyId")]
    key_id: String,
    #[serde(rename = "Signature")]
    signature: String,
    #[serde(rename = "SigningAlgorithm")]
    signing_algorithm: String,
}

#[derive(Deserialize)]
struct AwsPublicKey {
    #[serde(rename = "KeyId")]
    key_id: String,
    #[serde(rename = "PublicKey")]
    public_key: String,
    #[serde(rename = "KeyUsage")]
    key_usage: String,
    #[serde(rename = "KeySpec", default)]
    key_spec: String,
    #[serde(rename = "SigningAlgorithms", default)]
    signing_algorithms: Vec<String>,
}

#[derive(Deserialize)]
struct AzureSignature {
    #[serde(rename = "keyId")]
    key_id: String,
    signature: String,
    algorithm: String,
}

#[cfg(test)]
mod tests {
    use super::Signer;
    use crate::Error;
    use crate::test_utils::{
        AWS_HYBRID_SIGNER, AWS_ML_DSA_SIGNER, AWS_SIGNER, AZURE, AZURE_EC_SIGNER, AZURE_SIGNER,
        AZURE_VERSION, CLOUD_KMS_HOST, GCP, GCP_HYBRID_SIGNER, GCP_ML_DSA_SIGNER, GCP_SIGNER,
        OTHER_GCP_SIGNER, Service, signer,
    };

    /// ML-DSA-65 signature size in bytes (FIPS 204 Table 2).
    const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;

    #[test]
    fn each_cloud_signs_and_the_signature_verifies_only_with_its_key() {
        let service = Service::install_with_azure();
        let _cloud_kms = service.serve_cloud_kms(CLOUD_KMS_HOST);
        let other = signer(OTHER_GCP_SIGNER);
        for (uri, signature_bytes) in [
            (GCP_SIGNER, 384),
            (AWS_SIGNER, 384),
            (AZURE_SIGNER, 384),
            (GCP_ML_DSA_SIGNER, ML_DSA_65_SIGNATURE_BYTES),
            (AWS_ML_DSA_SIGNER, ML_DSA_65_SIGNATURE_BYTES),
        ] {
            let key = signer(uri);
            assert_eq!(key.uri(), uri);
            let signature = key.sign(b"statement").expect(uri);
            assert_eq!(signature.len(), signature_bytes, "{uri}");
            key.verify(b"statement", &signature).expect(uri);
            let error = key
                .verify(b"statement!", &signature)
                .expect_err("another message");
            assert!(
                matches!(error, Error::SignatureInvalid { .. }),
                "{uri}: {error}"
            );
            let error = other
                .verify(b"statement", &signature)
                .expect_err("another signer");
            assert!(
                matches!(error, Error::SignatureInvalid { .. }),
                "{uri}: {error}"
            );
        }
        // Both services must sign the same ML-DSA-65 message representative.
        // Send it through the AWS CLI or Google's HTTPS API.
        let calls = service.calls();
        assert!(
            calls.contains("\"print-access-token\"")
                && calls.contains("\"EXTERNAL_MU\"")
                && !calls.contains("\"external-mu\""),
            "{calls}"
        );
    }

    /// Cloud KMS takes an external mu only for a `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`
    /// key version. A `PQ_SIGN_ML_DSA_65` one signs the message with an empty context.
    #[test]
    fn a_google_pure_ml_dsa_key_version_is_rejected() {
        let service = Service::install();
        let key = signer(
            "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/pure-pq-signer/cryptoKeyVersions/1",
        );
        for error in [
            key.sign(b"statement").expect_err("a pure ML-DSA-65 key"),
            key.verify(b"statement", &[0; ML_DSA_65_SIGNATURE_BYTES])
                .expect_err("a pure ML-DSA-65 key"),
        ] {
            assert!(matches!(error, Error::WrongKeyKind(_)), "{error}");
            let error = error.to_string();
            assert!(
                error.contains("PQ_SIGN_ML_DSA_65 ")
                    && error.contains("PQ_SIGN_ML_DSA_65_EXTERNAL_MU"),
                "{error}"
            );
        }
        let calls = service.calls();
        assert!(
            !calls.contains("asymmetric-sign") && !calls.contains("print-access-token"),
            "{calls}"
        );
    }

    #[test]
    fn an_azure_signer_that_is_not_rsa_is_rejected_by_name() {
        let service = Service::install_with_azure();
        let key = signer(AZURE_EC_SIGNER);
        for error in [
            key.sign(b"statement").expect_err("an elliptic curve key"),
            key.pinned_uri().expect_err("an elliptic curve key"),
        ] {
            let error = error.to_string();
            assert!(
                error.contains("is not an RSA key")
                    && error.contains("Azure Key Vault offers ML-DSA only in preview"),
                "{error}"
            );
        }
        // Nothing was signed with another key or algorithm in its place.
        assert!(!service.calls().contains("\"sign\""), "{}", service.calls());
    }

    #[test]
    fn a_signer_fingerprint_binds_its_public_key() {
        let _service = Service::install();
        let key = signer(GCP_SIGNER);
        let pinned_uri = key.pinned_uri().expect("fingerprint");
        let pinned = signer(&pinned_uri)
            .require_fingerprint()
            .expect("pinned signer");
        // The fingerprint never changes the URI or its digest.
        assert_eq!(pinned.uri(), GCP_SIGNER);
        assert_eq!(
            pinned.uri_sha256().expect("digest"),
            key.uri_sha256().expect("digest")
        );
        let signature = key.sign(b"statement").expect("signature");
        pinned.verify(b"statement", &signature).expect("pinned");
        // Simulate a CLI returning a different public key for the same URI.
        let error = signer(&format!("{GCP_SIGNER}#sha256={}", "0".repeat(64)))
            .verify(b"statement", &signature)
            .expect_err("another public key");
        assert!(
            matches!(error, Error::FingerprintMismatch { .. }),
            "{error}"
        );
        let error = signer(GCP_SIGNER)
            .require_fingerprint()
            .expect_err("no fingerprint");
        assert!(matches!(error, Error::MissingFingerprint), "{error}");
        let fingerprint = pinned_uri.rsplit_once('=').expect("fingerprint").1;
        for malformed in [
            format!("{GCP_SIGNER}#sha256="),
            format!("{GCP_SIGNER}#sha256={}", fingerprint.to_uppercase()),
            format!("{GCP_SIGNER}#sha256={fingerprint}0"),
            format!("{pinned_uri}#sha256={fingerprint}"),
        ] {
            let error = Signer::parse(&malformed).expect_err("malformed fingerprint");
            assert!(matches!(error, Error::InvalidFingerprint), "{error}");
            assert!(!error.to_string().contains(fingerprint), "{error}");
        }
    }

    fn swapped(uri: &str, from: &str, to: &str) -> Signer {
        assert_eq!(uri.matches(from).count(), 1, "{uri}");
        signer(&uri.replacen(from, to, 1))
    }

    const GCP_SWAPS: [(&str, &str); 2] = [
        ("/pq-signer/", "/other-pq-signer/"),
        ("/ec-signer/", "/other-ec-signer/"),
    ];

    const AWS_SWAPS: [(&str, &str); 2] = [
        ("000000000003,", "000000000004,"),
        ("000000000005", "000000000006"),
    ];

    #[test]
    fn a_hybrid_signer_signs_with_both_cloud_keys_and_needs_both_parts() {
        let service = Service::install();
        let _cloud_kms = service.serve_cloud_kms(CLOUD_KMS_HOST);
        for (uri, swaps) in [
            (GCP_HYBRID_SIGNER, GCP_SWAPS),
            (AWS_HYBRID_SIGNER, AWS_SWAPS),
        ] {
            let key = signer(uri);
            assert_eq!(key.uri(), uri);
            let signature = key.sign(b"statement").expect(uri);
            assert!(
                (ML_DSA_65_SIGNATURE_BYTES + 8..=ML_DSA_65_SIGNATURE_BYTES + 104)
                    .contains(&signature.len()),
                "{uri}: {} bytes",
                signature.len()
            );
            key.verify(b"statement", &signature).expect(uri);
            let (ml_dsa, ecdsa) = signature.split_at(ML_DSA_65_SIGNATURE_BYTES);
            let mut forgeries = vec![ml_dsa.to_vec(), ecdsa.to_vec()];
            for position in [
                0,
                ML_DSA_65_SIGNATURE_BYTES - 1,
                ML_DSA_65_SIGNATURE_BYTES + 8,
                signature.len() - 1,
            ] {
                let mut changed = signature.clone();
                changed[position] ^= 1;
                forgeries.push(changed);
            }
            for forged in &forgeries {
                let error = key
                    .verify(b"statement", forged)
                    .expect_err("a part removed or changed");
                assert!(
                    matches!(error, Error::SignatureInvalid { .. }),
                    "{uri}: {error}"
                );
            }
            let error = key
                .verify(b"statement!", &signature)
                .expect_err("another message");
            assert!(
                matches!(error, Error::SignatureInvalid { .. }),
                "{uri}: {error}"
            );
            for (from, to) in swaps {
                let error = swapped(uri, from, to)
                    .verify(b"statement", &signature)
                    .expect_err("another cloud key");
                assert!(
                    matches!(error, Error::SignatureInvalid { .. }),
                    "{uri} {to}: {error}"
                );
            }
        }
        // The ML-DSA-65 part alone is not a signature of the ML-DSA-65 key.
        let single = signer(GCP_ML_DSA_SIGNER);
        let hybrid = signer(GCP_HYBRID_SIGNER);
        let signature = hybrid.sign(b"statement").expect("hybrid signature");
        assert!(
            single
                .verify(b"statement", &signature[..ML_DSA_65_SIGNATURE_BYTES])
                .is_err()
        );
        assert_ne!(
            single.uri_sha256().expect("digest"),
            hybrid.uri_sha256().expect("digest")
        );
        // The ML-DSA-65 key signs the external mu, the P-384 key a SHA-384 digest.
        let calls = service.calls();
        for expected in [
            "\"print-access-token\"",
            "\"EXTERNAL_MU\"",
            "\"sha384\"",
            "\"ECDSA_SHA_384\"",
        ] {
            assert!(calls.contains(expected), "{expected}: {calls}");
        }
        assert!(!calls.contains("\"external-mu\""), "{calls}");
    }

    #[test]
    fn a_hybrid_signer_fingerprint_covers_both_keys() {
        let service = Service::install();
        let _cloud_kms = service.serve_cloud_kms(CLOUD_KMS_HOST);
        let key = signer(GCP_HYBRID_SIGNER);
        let pinned_uri = key.pinned_uri().expect("fingerprint");
        let pinned = signer(&pinned_uri)
            .require_fingerprint()
            .expect("pinned signer");
        assert_eq!(pinned.uri(), GCP_HYBRID_SIGNER);
        assert_eq!(
            pinned.uri_sha256().expect("digest"),
            key.uri_sha256().expect("digest")
        );
        let signature = key.sign(b"statement").expect("signature");
        pinned.verify(b"statement", &signature).expect("pinned");
        let single = signer(GCP_ML_DSA_SIGNER).pinned_uri().expect("fingerprint");
        let single_fingerprint = single.rsplit_once('=').expect("fingerprint").1;
        for wrong in [
            // Either cloud key replaced under the same fingerprint.
            swapped(&pinned_uri, GCP_SWAPS[0].0, GCP_SWAPS[0].1),
            swapped(&pinned_uri, GCP_SWAPS[1].0, GCP_SWAPS[1].1),
            // Another fingerprint, and the fingerprint of the ML-DSA-65 key alone.
            signer(&format!("{GCP_HYBRID_SIGNER}#sha256={}", "0".repeat(64))),
            signer(&format!("{GCP_HYBRID_SIGNER}#sha256={single_fingerprint}")),
        ] {
            let error = wrong
                .verify(b"statement", &signature)
                .expect_err("another public key");
            assert!(
                matches!(error, Error::FingerprintMismatch { .. }),
                "{error}"
            );
        }
    }

    #[test]
    fn a_hybrid_signer_rejects_azure_and_keys_of_the_wrong_kind() {
        let service = Service::install();
        let (ml_dsa, ecdsa) = GCP_HYBRID_SIGNER.split_once(',').expect("two keys");
        let (aws_ml_dsa, aws_ecdsa) = AWS_HYBRID_SIGNER.split_once(',').expect("two keys");
        // Azure Key Vault has no ML-DSA-65 key: rejected before any cloud call.
        for uri in [
            format!("{AZURE_SIGNER},{ecdsa}"),
            format!("{ml_dsa},{AZURE_SIGNER}"),
        ] {
            let error = Signer::parse(&uri).expect_err("Azure");
            assert!(matches!(error, Error::Unsupported(_)), "{error}");
            let error = error.to_string();
            assert!(
                error.contains("Azure Key Vault offers ML-DSA only in preview"),
                "{error}"
            );
            assert!(!error.contains("test-vault"), "{error}");
        }
        assert!(service.calls().is_empty(), "{}", service.calls());
        for uri in [
            format!("{ml_dsa},"),
            format!(",{ecdsa}"),
            format!("{ml_dsa},{ecdsa},{ecdsa}"),
            format!("{ml_dsa}, {ecdsa}"),
        ] {
            let error = Signer::parse(&uri).expect_err("malformed hybrid");
            assert!(matches!(error, Error::InvalidUri { .. }), "{error}");
        }
        // The ML-DSA-65 key comes first and the P-384 key second, each of its own kind.
        for (uri, needs) in [
            (
                format!("{ecdsa},{ml_dsa}"),
                "an ML-DSA-65 signing key first",
            ),
            (
                format!("{aws_ecdsa},{aws_ml_dsa}"),
                "an ML-DSA-65 signing key first",
            ),
            (
                format!("{GCP_SIGNER},{ecdsa}"),
                "an ML-DSA-65 signing key first",
            ),
            (
                format!("{ml_dsa},{ml_dsa}"),
                "an ECDSA P-384 signing key second",
            ),
            (
                format!("{ml_dsa},{GCP_SIGNER}"),
                "an ECDSA P-384 signing key second",
            ),
            (
                format!("{aws_ml_dsa},{aws_ml_dsa}"),
                "an ECDSA P-384 signing key second",
            ),
        ] {
            let key = signer(&uri);
            for error in [
                key.sign(b"statement").expect_err("a key of the wrong kind"),
                key.pinned_uri().expect_err("a key of the wrong kind"),
            ] {
                assert!(error.to_string().contains(needs), "{uri}: {error}");
            }
        }
        // A P-384 key alone is no signer.
        let error = signer(ecdsa)
            .sign(b"statement")
            .expect_err("a P-384 key alone")
            .to_string();
        assert!(error.contains("A signer is an RSA-PSS"), "{error}");
        // Nothing was signed by a key of the wrong kind.
        let calls = service.calls();
        assert!(
            !calls.contains("asymmetric-sign") && !calls.contains("\"sign\""),
            "{calls}"
        );
    }

    #[test]
    fn a_signer_needs_a_google_version_and_an_rsa_key_of_3072_bits() {
        let error = Signer::parse(GCP).expect_err("no version");
        assert!(matches!(error, Error::InvalidUri { .. }), "{error}");
        let _service = Service::install_with_azure();
        // The stand-in's Azure wrapping key is RSA-2048.
        let error = signer(&format!("{AZURE}/{AZURE_VERSION}"))
            .verify(b"statement", &[0; 256])
            .expect_err("2048 bits")
            .to_string();
        assert!(error.contains("3072 bits or more"), "{error}");
    }

    /// A new vault version can silently change which key signs and verifies.
    /// Pin the version or the public key fingerprint.
    #[test]
    fn an_azure_signer_requires_its_key_version_or_its_fingerprint() {
        let unversioned = "azure-kv://test-vault.vault.azure.net/keys/signer";
        let error = Signer::parse(unversioned)
            .expect_err("no version or fingerprint")
            .to_string();
        assert!(
            error.contains("names its key version or its fingerprint"),
            "{error}"
        );
        assert!(!error.contains("test-vault"), "{error}");
        Signer::parse(&format!("{unversioned}/{AZURE_VERSION}")).expect("a version");
        Signer::parse(&format!("{unversioned}#sha256={}", "0".repeat(64))).expect("a fingerprint");
    }

    /// Google Cloud's `RSA_SIGN_PSS_4096_SHA512` signs a SHA-512 digest with a
    /// 64-byte salt, which a SHA-256 check never verifies.
    #[test]
    fn a_google_rsa_pss_key_of_another_digest_is_rejected() {
        let service = Service::install();
        let key = signer(
            "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/pss-sha512-signer/cryptoKeyVersions/1",
        );
        for error in [
            key.sign(b"statement").expect_err("a SHA-512 key"),
            key.verify(b"statement", &[0; 384])
                .expect_err("a SHA-512 key"),
        ] {
            assert!(matches!(error, Error::WrongKeyKind(_)), "{error}");
            assert!(
                error.to_string().contains("RSA_SIGN_PSS_4096_SHA512"),
                "{error}"
            );
        }
        assert!(
            !service.calls().contains("asymmetric-sign"),
            "{}",
            service.calls()
        );
    }
}
