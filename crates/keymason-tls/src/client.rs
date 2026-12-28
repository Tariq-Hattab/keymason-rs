// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::io;
use std::pin::Pin;
use std::sync::Once;
use std::task::{Context, Poll};

use foreign_types::ForeignTypeRef;
use keymason::Library;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslVerifyMode, SslVersion,
};
use openssl::x509::X509VerifyResult;
use openssl::x509::verify::X509CheckFlags;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, ToSocketAddrs};

use crate::error::sources;
use crate::identity::add_identity;
use crate::roots::add_roots;
use crate::session::negotiated;
use crate::{ClientIdentity, Error, Roots, Session};

unsafe extern "C" {
    fn SSL_CTX_new_ex(
        library: *mut openssl_sys::OSSL_LIB_CTX,
        properties: *const std::ffi::c_char,
        method: *const openssl_sys::SSL_METHOD,
    ) -> *mut openssl_sys::SSL_CTX;
}

/// Prefer `SecP384r1MLKEM1024` because it uses the parameter set specified
/// by the [Commercial National Security Algorithm Suite (CNSA) 2.0][suite]
/// for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).
/// The server may still select either ML-KEM-768 group.
///
/// [suite]: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF#page=7
const HYBRID_GROUPS: &str = "SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768";

/// TLS 1.2 uses ephemeral elliptic-curve Diffie-Hellman (ECDH) and AES in
/// Galois/Counter Mode (GCM). The FIPS provider lacks ChaCha20-Poly1305.
///
/// - National Institute of Standards and Technology (NIST) Special
///   Publication (SP) 800-52r2 section 3.3.1
/// - Request for Comments (RFC) 9325 section 4.2
const TLS_1_2_CIPHERS: &str = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";

/// Apply OpenSSL's [level 2 restrictions][level] to both TLS versions.
///
/// [level]: https://docs.openssl.org/3.5/man3/SSL_CTX_set_security_level/
const SECURITY_LEVEL: u32 = 2;

/// Reuse this client across connections that share trust roots, client
/// credentials and key exchange requirements.
///
/// Both [`TlsClient::connect`] and [`TlsClient::handshake`] use the
/// approved-only [`Library`] supplied at construction.
pub struct TlsClient {
    context: SslContext,
}

impl TlsClient {
    /// Builds a TLS client in `library`. The client accepts a server
    /// certificate only when it chains to `roots`. It presents `identity` when
    /// the server requests a client certificate.
    ///
    /// Set `require_post_quantum_key_exchange` to `true` for hybrid groups
    /// and TLS 1.3 only. With `false`, even a server that supports hybrid
    /// groups can select `P-384` or `P-256`.
    /// See the [client's preference order](index.html#key-exchange).
    ///
    /// Allowing classical groups also enables TLS 1.2 and logs a warning
    /// once per process. TLS 1.2 requires ephemeral ECDH with AES-GCM and
    /// the extended master secret in RFC 7627. The client rejects TLS 1.2
    /// renegotiation so the [`Session`] holds for the entire connection.
    ///
    /// # Errors
    /// Returns [`Error::Configuration`] for an unrestricted library or one
    /// with additional algorithm or key-size restrictions. The same error
    /// covers empty roots and an invalid client certificate or private key.
    pub fn new(
        library: &Library,
        roots: Roots<'_>,
        identity: Option<&ClientIdentity<'_>>,
        require_post_quantum_key_exchange: bool,
    ) -> Result<Self, Error> {
        if !library.is_approved_only() {
            return Err(Error::Configuration(
                "TLS requires an approved-only library".into(),
            ));
        }
        if library.has_restrictions() {
            return Err(Error::Configuration(
                "TLS cannot enforce additional algorithm or key-size restrictions".into(),
            ));
        }
        // SAFETY: this creates a client without changing the shared
        // process context. The query is a static C string, and the method is
        // OpenSSL's static client method.
        let raw = unsafe {
            SSL_CTX_new_ex(
                library.openssl_context().as_ptr(),
                c"fips=yes".as_ptr(),
                SslMethod::tls_client().as_ptr(),
            )
        };
        if raw.is_null() {
            return Err(Error::Configuration(format!(
                "cannot create the TLS context: {}",
                openssl::error::ErrorStack::get()
            )));
        }
        // SAFETY: `raw` is a new SSL_CTX, and the builder frees it.
        let mut builder = unsafe { SslContextBuilder::from_ptr(raw) };
        builder.set_verify(SslVerifyMode::PEER);
        // A server's HelloRequest gets a `no_renegotiation` alert (RFC 5246 7.2.2).
        builder.set_options(SslOptions::NO_RENEGOTIATION);
        // Set here, so no configuration of the library can lower it.
        builder.set_security_level(SECURITY_LEVEL);
        let (groups, minimum) = if require_post_quantum_key_exchange {
            (HYBRID_GROUPS.to_owned(), SslVersion::TLS1_3)
        } else {
            (format!("{HYBRID_GROUPS}:P-384:P-256"), SslVersion::TLS1_2)
        };
        builder
            .set_groups_list(&groups)
            .and_then(|()| builder.set_min_proto_version(Some(minimum)))
            .and_then(|()| builder.set_cipher_list(TLS_1_2_CIPHERS))
            .map_err(|error| Error::Configuration(error.to_string()))?;
        add_roots(&mut builder, roots)?;
        if let Some(identity) = identity {
            add_identity(&mut builder, library, identity)?;
        }
        if !require_post_quantum_key_exchange {
            static WARNED: Once = Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    name: "keymason_tls.classical_key_exchange_allowed",
                    target: module_path!(),
                    "post-quantum key exchange is not required, so TLS also accepts P-384 and P-256 key exchange"
                );
            });
        }
        Ok(Self {
            context: builder.build(),
        })
    }

    /// Opens a TCP connection to `address` and runs the TLS handshake with
    /// [`TlsClient::handshake`].
    ///
    /// # Errors
    /// Rejects invalid hosts before connecting. Returns
    /// [`Error::Connect`] if the TCP connection fails, and the errors
    /// of [`TlsClient::handshake`].
    pub async fn connect<A: ToSocketAddrs>(
        &self,
        address: A,
        host: &str,
    ) -> Result<TlsStream<TcpStream>, Error> {
        let ssl = self.session(host)?;
        let socket = TcpStream::connect(address).await.map_err(Error::Connect)?;
        Self::handshake_session(socket, ssl).await
    }

    /// Runs the TLS handshake on an open connection, such as a PostgreSQL
    /// connection after the server accepted its `SSLRequest`.
    ///
    /// The server's certificate chain must end at one of the client's roots.
    /// The expected identity (`host`) must match a DNS name or IP address
    /// in the certificate's [subject alternative names][names]. The client
    /// ignores the common name and rejects partial wildcards like
    /// `w*.example.com`.
    /// It also sends DNS names to the server during the handshake so the
    /// server can select the certificate for that host.
    ///
    /// Supply one ASCII DNS name or an unbracketed IP address, with no port.
    /// Use the ASCII form of internationalized names such as
    /// `xn--bcher-kva.example`. A final root dot is optional.
    ///
    /// [names]: https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.6
    ///
    /// # Errors
    /// Returns [`Error::Configuration`] for an invalid host,
    /// [`Error::Certificate`] if the server certificate is not
    /// trusted or does not name `host`, and [`Error::Handshake`] for any other
    /// handshake failure.
    pub async fn handshake<S>(&self, stream: S, host: &str) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        Self::handshake_session(stream, self.session(host)?).await
    }

    async fn handshake_session<S>(stream: S, ssl: Ssl) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let handshake = |error: &dyn std::error::Error| Error::Handshake(sources(error));
        let mut inner =
            tokio_openssl::SslStream::new(ssl, stream).map_err(|error| handshake(&error))?;
        if let Err(error) = Pin::new(&mut inner).connect().await {
            let verified = inner.ssl().verify_result();
            return Err(if verified == X509VerifyResult::OK {
                handshake(&error)
            } else {
                Error::Certificate(verified.error_string().to_owned())
            });
        }
        let session = negotiated(inner.ssl())?;
        Ok(TlsStream { inner, session })
    }

    /// Require both a trusted certificate chain and a match for `host`.
    fn session(&self, host: &str) -> Result<Ssl, Error> {
        let configure = |error: openssl::error::ErrorStack| Error::Configuration(error.to_string());
        let mut ssl = Ssl::new(&self.context).map_err(configure)?;
        ssl.set_verify(SslVerifyMode::PEER);
        let parameters = ssl.param_mut();
        // RFC 9525: only the subject alternative names identify the host, never the common name.
        parameters.set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        match host.parse() {
            Ok(address) => parameters.set_ip(address).map_err(configure)?,
            Err(_) => {
                // An empty host disables OpenSSL's identity check and a
                // leading dot matches a suffix. Reject both to require one
                // exact host. Reject NUL because the server name must fit in a
                // C string.
                if host.contains('_') || rustls_pki_types::DnsName::try_from(host).is_err() {
                    return Err(Error::Configuration(
                        "expected one DNS host name or IP address".into(),
                    ));
                }
                let host = host.strip_suffix('.').unwrap_or(host);
                parameters.set_host(host).map_err(configure)?;
                ssl.set_hostname(host).map_err(configure)?;
            }
        }
        Ok(ssl)
    }
}

/// An open TLS connection.
///
/// A read reaches the end of the stream only after the server's
/// `close_notify`. A read fails with [`io::ErrorKind::UnexpectedEof`] when
/// the server closed the connection without it. See the
/// [crate documentation](crate#close-notify). Shutting down the writer sends
/// `close_notify`.
pub struct TlsStream<S> {
    inner: tokio_openssl::SslStream<S>,
    session: Session,
}

impl<S> TlsStream<S> {
    /// Negotiated protocol, cipher suite, key exchange group and channel binding.
    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled = buffer.filled().len();
        let ready = std::task::ready!(Pin::new(&mut self.inner).poll_read(context, buffer));
        // A truncated connection and a clean shutdown can both return zero
        // bytes. Only `close_notify` sets the received-shutdown flag.
        let ended = ready.is_ok() && buffer.remaining() > 0 && buffer.filled().len() == filled;
        // SAFETY: the session is live.
        let shutdown = unsafe { openssl_sys::SSL_get_shutdown(self.inner.ssl().as_ptr()) };
        if ended && shutdown & openssl_sys::SSL_RECEIVED_SHUTDOWN == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the server closed the connection without close_notify",
            )));
        }
        Poll::Ready(ready)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
