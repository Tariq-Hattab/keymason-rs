// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Connects to TLS servers from Tokio using an approved-only
//! [`keymason::Library`]. [Certificate #5586][certificate] applies only to
//! the OpenSSL FIPS Provider 3.5.9 in approved mode.
//!
//! [certificate]: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586
//!
//! # Key exchange
//!
//! Keymason sets the [order of preference][groups] for key exchange.
//! The server chooses a group both sides support. Read [`Session::group`]
//! to see which one it selected.
//!
//! Keymason ranks `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` and
//! `X25519MLKEM768` in that order. These hybrid groups combine classical
//! elliptic curve key agreement with the Module-Lattice-Based
//! Key-Encapsulation Mechanism (ML-KEM).
//!
//! [groups]: https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.7
//!
//! In [`TlsClient::new`], set `require_post_quantum_key_exchange` to `true`
//! to require a hybrid group and TLS 1.3. With `false`, TLS 1.2 is also
//! available. The client lists `P-384`
//! and `P-256` as its fourth and fifth choices. Standalone X25519 falls
//! outside the certificate's approved scope.
//!
//! # Close notify
//!
//! A [`TlsStream`] reports end of stream only after receiving `close_notify`.
//! If the server disconnects without that alert, the read returns
//! [`std::io::ErrorKind::UnexpectedEof`]. The response may be incomplete.
//! Use the application protocol's framing to check for missing data.
//! For HTTP this can mean checking the body length against `Content-Length`.
//!
//! # Examples
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use keymason_tls::{Roots, TlsClient};
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//!
//! let library = keymason::Library::approved_only()?;
//! let client = TlsClient::new(&library, Roots::Mozilla, None, true)?;
//! let mut stream = client.connect(("example.com", 443), "example.com").await?;
//! println!("key exchange group: {}", stream.session().group);
//! stream.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await?;
//! // Read only a prefix. An HTTP client must also parse message framing.
//! let mut prefix = [0; 1024];
//! let bytes_read = stream.read(&mut prefix).await?;
//! # Ok(())
//! # }
//! ```

mod client;
mod error;
mod identity;
mod roots;
mod session;

pub use client::{TlsClient, TlsStream};
pub use error::Error;
pub use identity::ClientIdentity;
pub use roots::Roots;
pub use session::Session;
