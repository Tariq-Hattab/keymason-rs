// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

/// Cloud operation errors omit raw tool output and rejected uniform
/// resource identifiers (URIs) to avoid exposing secrets in diagnostics.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Unrecognized key URI format.
    #[error("Not a cloud key URI of the accepted forms: {accepted}.")]
    InvalidUri {
        /// Supported URI formats for this operation.
        accepted: &'static str,
    },
    /// Expected 64 lowercase hex digits after `#sha256=`.
    #[error("The fingerprint after #sha256= must be 64 lowercase hexadecimal digits.")]
    InvalidFingerprint,
    /// Caller requires a fingerprint but the signer URI omits it.
    #[error("The signing key needs its fingerprint: URI#sha256=<64 hexadecimal digits>.")]
    MissingFingerprint,
    /// Azure signing requires a version or fingerprint to prevent silent key changes.
    #[error(
        "An Azure Key Vault signer names its key version or its fingerprint, so that no new key version takes its place: azure-kv://VAULT.vault.azure.net/keys/K/VERSION or URI#sha256=<64 hexadecimal digits>."
    )]
    UnpinnedAzureSigner,
    /// Invalid context name, value or pair count.
    #[error("{0}")]
    InvalidContext(&'static str),
    /// Wrapped key is empty or exceeds [`crate::MAX_WRAPPED_KEY_BYTES`].
    #[error("A wrapped key has an unsupported size.")]
    WrappedKeySize,
    /// The provider or key does not support this operation.
    #[error("{0}")]
    Unsupported(String),
    /// Key algorithm does not match the operation.
    #[error("{0}")]
    WrongKeyKind(String),
    /// Key URI conflicts with emulator mode.
    #[error("{0}")]
    EmulatorSetting(String),
    /// Required executable is missing or another account can modify it.
    #[error("{0}")]
    Tool(String),
    /// The Amazon Web Services (AWS) profile enables command history.
    /// Its command-line interface (CLI) would save decrypted keys to disk.
    #[error(
        "The AWS CLI's cli_history is enabled in the active profile, so it would record each response, a decrypted key included, in ~/.aws/cli/history. Turn it off with: aws configure set cli_history disabled"
    )]
    AwsCliHistory,
    /// Command failed or exceeded its time or output limit.
    #[error("{tool} failed for {uri}: {reason}{}", kind.advice())]
    ToolFailed {
        /// Command or service that failed.
        tool: &'static str,
        /// Key targeted by the request.
        uri: String,
        /// Diagnostic summary without raw command output.
        reason: String,
        /// Failure class.
        kind: ErrorKind,
    },
    /// Malformed or incomplete provider response.
    #[error("{0}")]
    UnexpectedOutput(String),
    /// Unwrapping the new key returned different bytes.
    #[error("The cloud key did not unwrap the new key to the same key.")]
    RoundTrip,
    /// Signature failed local verification.
    #[error("The signature does not verify with the public key of {uri}.")]
    SignatureInvalid {
        /// Signing key used for verification.
        uri: String,
    },
    /// Returned public key differs from the pinned fingerprint.
    #[error(
        "The cloud returned a public key for {uri} whose fingerprint is not the one you were given. The cloud tool or its connection was changed, the key was replaced, or the fingerprint is wrong."
    )]
    FingerprintMismatch {
        /// Signing key with the expected fingerprint.
        uri: String,
    },
    /// Could not prepare an input file for the cloud command.
    #[error("Cannot stage {what}: {source}")]
    Stage {
        /// Input that required a temporary file.
        what: &'static str,
        /// Underlying file error.
        source: std::io::Error,
    },
    /// Local cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] keymason::Error),
}

/// Failure categories callers can match without parsing diagnostic text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Connection to the service failed.
    Network,
    /// Provider rejected the request timestamp. Check the local clock.
    ClockSkew,
    /// Provider rejected the request signature. Check the credentials and clock.
    SignatureRejected,
    /// Key must be enabled before use.
    KeyDisabled,
    /// Key or version is scheduled for deletion or already destroyed.
    KeyPendingDeletion,
    /// Current key state prevents this operation. Creation or import may still be pending.
    KeyState,
    /// Signed-in account lacks permission to use the key.
    AccessDenied,
    /// No specific failure category matched.
    Other,
}

impl ErrorKind {
    fn advice(self) -> &'static str {
        match self {
            Self::Network => " The tool could not reach the cloud. Check the network connection.",
            Self::ClockSkew => {
                " The cloud refused the request time. Set this computer's clock to the correct time."
            }
            Self::SignatureRejected => {
                " The cloud refused the request's signature. Check the account's secret access key and this computer's clock."
            }
            Self::KeyDisabled => " The cloud key is disabled. Enable it in the cloud console.",
            Self::KeyPendingDeletion => {
                " The cloud key is scheduled for deletion or destroyed. Cancel the deletion if the cloud still allows it."
            }
            Self::KeyState => {
                " The cloud key's state does not allow this operation: it may be pending deletion, pending import, unavailable, or still being created or updated. Check its state in the cloud console."
            }
            Self::AccessDenied => {
                " The signed-in account may not use this key. Sign in with an account that may."
            }
            Self::Other => "",
        }
    }
}
