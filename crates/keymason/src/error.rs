// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

/// Use [`Error::kind`] to handle a failure and [`Error::message`] to display it.
///
/// When you convert a string into an error, Keymason keeps the text
/// verbatim. Leave secrets out of the message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Error {
    message: String,
    kind: ErrorKind,
}

/// Failure classes returned by [`Error::kind`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// No specific cause was recorded. Converting a string uses this variant.
    #[default]
    Other,
    /// An unmet system or process requirement.
    Environment(Requirement),
    /// Another account owns the file.
    NotOwner,
    /// Original error kind from a failed file operation.
    Io(std::io::ErrorKind),
}

/// System or process requirement reported by [`ErrorKind::Environment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Requirement {
    /// Windows must have hibernation disabled to keep locked memory off disk.
    HibernationOff,
    /// Linux must provide `memfd_secret` memory.
    MemfdSecret,
    /// The process must be allowed to lock enough memory for its secrets.
    LockedMemory,
    /// The FIPS provider must load and pass its self-tests.
    FipsProvider,
}

impl Error {
    /// Message shown by [`Display`](std::fmt::Display).
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Failure class.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub(crate) fn with_kind(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind,
        }
    }

    pub(crate) fn environment(requirement: Requirement, message: impl Into<String>) -> Self {
        Self::with_kind(ErrorKind::Environment(requirement), message)
    }

    /// Keeps the original requirement when a setup step reports a more
    /// specific cause, such as a memory limit during provider startup.
    pub(crate) fn into_environment(self, requirement: Requirement) -> Self {
        match self.kind {
            ErrorKind::Environment(_) => self,
            _ => Self::environment(requirement, self.message),
        }
    }
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Self::with_kind(ErrorKind::Other, message)
    }
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Self::from(message.to_owned())
    }
}

/// Drains the OpenSSL error queue before another call can add unrelated errors.
pub(crate) fn openssl_error(operation: &str) -> Error {
    format!(
        "OpenSSL {operation} failed: {}",
        openssl::error::ErrorStack::get()
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kind_comes_from_the_site_never_from_the_message() {
        // A file name that holds the text of a former class tag.
        let tag_text = "\u{1}m0123456789abcdef\u{1}";
        let made = Error::with_kind(
            ErrorKind::NotOwner,
            format!("Cannot open /tmp/{tag_text}name: another account owns it."),
        );
        let passed_on = || -> Result<(), Error> { Err(made.clone())? };
        let error = passed_on().expect_err("the error passes on");
        assert_eq!(error.kind(), ErrorKind::NotOwner);
        assert_eq!(error, made);
        let plain = Error::from(format!("Cannot open /tmp/{tag_text}name: denied."));
        assert_eq!(plain.kind(), ErrorKind::Other);
        assert_eq!(
            plain.message(),
            format!("Cannot open /tmp/{tag_text}name: denied.")
        );
    }

    #[test]
    fn an_environment_class_stays_when_a_caller_names_its_own() {
        let limit = Error::environment(Requirement::LockedMemory, "limit");
        assert_eq!(
            limit.clone().into_environment(Requirement::FipsProvider),
            limit
        );
        let provider = Error::from("self-test failed").into_environment(Requirement::FipsProvider);
        assert_eq!(
            provider.kind(),
            ErrorKind::Environment(Requirement::FipsProvider)
        );
        assert_eq!(provider.to_string(), "self-test failed");
    }
}
