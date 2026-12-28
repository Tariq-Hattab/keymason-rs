// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::io;

/// TLS failures grouped by connection stage.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid library policy, trust roots or client credentials.
    #[error("cannot configure TLS: {0}")]
    Configuration(String),
    /// TCP connection failed before the TLS handshake.
    #[error("cannot connect: {0}")]
    Connect(#[source] io::Error),
    /// The server certificate failed the host name or certificate chain check.
    #[error("the server certificate is not trusted: {0}")]
    Certificate(String),
    /// Other handshake failures include a lack of compatible key exchange groups.
    #[error("the TLS handshake failed: {0}")]
    Handshake(String),
}

/// Keeps nested causes visible when a library reports only a generic error.
pub(crate) fn sources(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut next = error.source();
    while let Some(source) = next {
        text.push_str(": ");
        text.push_str(&source.to_string());
        next = source.source();
    }
    text
}
