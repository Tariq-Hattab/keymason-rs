// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

pub(crate) const FAILED: u8 = 1;
pub(crate) const USAGE: u8 = 2;
pub(crate) const STARTUP: u8 = 3;

#[derive(Debug)]
pub(crate) struct Failure {
    message: Option<String>,
    status: u8,
}

impl Failure {
    pub(crate) fn failed(message: impl Into<String>) -> Self {
        Self {
            message: Some(message.into()),
            status: FAILED,
        }
    }

    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self {
            message: Some(message.into()),
            status: USAGE,
        }
    }

    pub(crate) fn startup(message: impl Into<String>) -> Self {
        Self {
            message: Some(message.into()),
            status: STARTUP,
        }
    }

    /// Suppress a second error when the command already printed a failure record.
    pub(crate) fn reported() -> Self {
        Self {
            message: None,
            status: FAILED,
        }
    }

    pub(crate) fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    pub(crate) fn status(&self) -> u8 {
        self.status
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self::failed(message)
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::failed(message)
    }
}

impl From<keymason::Error> for Failure {
    fn from(error: keymason::Error) -> Self {
        match error.kind() {
            keymason::ErrorKind::Environment(_) => Self::startup(error.to_string()),
            _ => Self::failed(error.to_string()),
        }
    }
}

impl From<keymason_keystore::Error> for Failure {
    fn from(error: keymason_keystore::Error) -> Self {
        if matches!(error, keymason_keystore::Error::Environment { .. }) {
            Self::startup(error.to_string())
        } else {
            Self::failed(error.to_string())
        }
    }
}

#[cfg(feature = "cloud")]
impl From<keymason_cloud::Error> for Failure {
    fn from(error: keymason_cloud::Error) -> Self {
        Self::failed(error.to_string())
    }
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        Self::failed(format!("A file operation failed: {error}"))
    }
}
