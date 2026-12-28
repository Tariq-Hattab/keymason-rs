// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fmt;

/// A failed build, with the step that failed and where its logs are.
#[derive(Debug)]
pub struct Error {
    message: String,
}

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// A library such as `tar` can wrap a system error in a general message.
    /// Include the full chain to show which step failed and why.
    pub(crate) fn io(context: impl fmt::Display, error: &std::io::Error) -> Self {
        let causes =
            std::iter::successors(std::error::Error::source(error), |cause| cause.source());
        let first = format!("{context}: {error}");
        Self::new(causes.fold(first, |message, cause| format!("{message}: {cause}")))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::fmt;

    /// Model a library error that wraps an operating system error.
    #[derive(Debug)]
    struct Described {
        cause: std::io::Error,
    }

    impl fmt::Display for Described {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("failed to unpack `member`")
        }
    }

    impl std::error::Error for Described {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.cause)
        }
    }

    #[test]
    fn an_io_error_names_the_cause_beneath_it() {
        let error = std::io::Error::other(Described {
            cause: std::io::Error::other("the disk is full"),
        });
        assert_eq!(
            Error::io("Cannot read the archive", &error).to_string(),
            "Cannot read the archive: failed to unpack `member`: the disk is full"
        );
    }
}
