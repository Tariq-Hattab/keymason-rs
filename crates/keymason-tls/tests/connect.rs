// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Check which TLS handshakes the client accepts and how it reports
//! truncated connections. Local OpenSSL servers control the certificate,
//! key exchange and shutdown behavior.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};

use foreign_types::ForeignTypeRef;
use keymason::Library;
use keymason_tls::{ClientIdentity, Error, Roots, Session, TlsClient};
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{Ssl, SslContext, SslMethod, SslOptions, SslVerifyMode, SslVersion};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509NameBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn tls_refuses_policy_it_cannot_enforce() {
    let approved = library();
    for require_hybrid in [true, false] {
        TlsClient::new(&approved, Roots::Mozilla, None, require_hybrid).unwrap();
    }
    for limited in [
        library().allow_only_algorithms(["sha384"]),
        library().require_min_key_bits(384),
        library()
            .allow_only_algorithms(["sha384"])
            .require_min_key_bits(384),
    ] {
        for require_hybrid in [true, false] {
            assert!(matches!(
                TlsClient::new(&limited, Roots::Mozilla, None, require_hybrid),
                Err(Error::Configuration(message)) if message.contains("restrictions")
            ));
        }
    }
}

fn library() -> Library {
    Library::approved_only().expect("approved-only library")
}

/// A P-384 key and its self-signed certificate for `name`.
fn certificate(name: &str) -> (PKey<Private>, X509) {
    certificate_naming(name, true)
}

/// Vary only the DNS entry so a match on the common name cannot pass the test.
fn certificate_naming(name: &str, dns_name: bool) -> (PKey<Private>, X509) {
    // OpenSSL fixes its entropy source on the first random draw. Initialize
    // the approved-only library before generating keys.
    library();
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
    let subject = subject.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&subject).unwrap();
    certificate.set_issuer_name(&subject).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    certificate
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if dns_name {
        let names = SubjectAlternativeName::new()
            .dns(name)
            .build(&certificate.x509v3_context(None, None))
            .unwrap();
        certificate.append_extension(names).unwrap();
    }
    certificate.sign(&key, MessageDigest::sha384()).unwrap();
    (key, certificate.build())
}

/// A TLS server for one connection on 127.0.0.1, named `localhost`.
struct Server {
    port: u16,
    certificate: X509,
    /// Whether the server's handshake succeeded, or why it failed.
    accepted: Receiver<Result<(), String>>,
}

struct Options {
    groups: &'static str,
    /// The root a client certificate must chain to, when one is required.
    client_root: Option<X509>,
    reply: &'static [u8],
    /// Whether the server sends `close_notify` after the reply.
    close_notify: bool,
    /// The TLS 1.2 cipher suites, and TLS 1.2 as the only version, when set.
    tls_1_2_ciphers: Option<&'static str>,
    /// Offer the extended master secret from Request for Comments (RFC) 7627.
    extended_master_secret: bool,
    /// Omit the DNS entry to test a certificate with `localhost` only in the
    /// common name.
    dns_name: bool,
}

impl Options {
    fn groups(groups: &'static str) -> Self {
        Self {
            groups,
            client_root: None,
            reply: b"reply",
            close_notify: true,
            tls_1_2_ciphers: None,
            extended_master_secret: true,
            dns_name: true,
        }
    }
}

fn serve(options: Options) -> Server {
    let (key, certificate) = certificate_naming("localhost", options.dns_name);
    let mut server = SslContext::builder(SslMethod::tls_server()).unwrap();
    server.set_groups_list(options.groups).unwrap();
    if let Some(ciphers) = options.tls_1_2_ciphers {
        server
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        server.set_cipher_list(ciphers).unwrap();
    }
    if !options.extended_master_secret {
        // SSL_OP_NO_EXTENDED_MASTER_SECRET in OpenSSL's ssl.h, which the bindings don't name.
        server.set_options(SslOptions::from_bits_retain(1));
    }
    server.set_certificate(&certificate).unwrap();
    server.set_private_key(&key).unwrap();
    if let Some(root) = options.client_root {
        server.cert_store_mut().add_cert(root).unwrap();
        server.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    }
    let server = server.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, accepted) = channel();
    std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut stream = match Ssl::new(&server).unwrap().accept(socket) {
            Ok(stream) => stream,
            Err(error) => {
                let _ = sender.send(Err(error.to_string()));
                return;
            }
        };
        let _ = sender.send(Ok(()));
        let _ = stream.write_all(options.reply);
        if options.close_notify {
            let _ = stream.shutdown();
        }
        // Dropping the stream closes the socket without `close_notify`.
    });
    Server {
        port,
        certificate,
        accepted,
    }
}

/// Connects to `server` as `host` and reads until the end of the stream.
async fn exchange(
    client: &TlsClient,
    server: &Server,
    host: &str,
) -> (Result<(Session, Vec<u8>), Error>, Result<(), String>) {
    let reply = async {
        let mut stream = client.connect(("127.0.0.1", server.port), host).await?;
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .await
            .map_err(|error| Error::Handshake(error.to_string()))?;
        Ok((stream.session().clone(), reply))
    }
    .await;
    (reply, server.accepted.recv().unwrap())
}

fn client_for(server: &Server, require: bool) -> TlsClient {
    let root = server.certificate.to_pem().unwrap();
    TlsClient::new(&library(), Roots::Pem(&root), None, require).unwrap()
}

/// The group a client agrees on with a server offering only `groups`.
async fn agreed_group(groups: &'static str, require: bool) -> Result<String, Error> {
    let server = serve(Options::groups(groups));
    let client = client_for(&server, require);
    let (reply, accepted) = exchange(&client, &server, "localhost").await;
    assert_eq!(reply.is_ok(), accepted.is_ok(), "{accepted:?}");
    reply.map(|(session, _)| session.group)
}

#[tokio::test]
async fn agrees_on_each_hybrid_group() {
    for group in ["SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768"] {
        assert_eq!(agreed_group(group, true).await.unwrap(), group);
    }
}

#[tokio::test]
async fn rejects_classical_servers_when_post_quantum_is_required() {
    for groups in ["P-384", "P-256"] {
        let error = agreed_group(groups, true).await.unwrap_err();
        assert!(matches!(error, Error::Handshake(_)), "{groups}: {error:?}");
    }
}

#[tokio::test]
async fn falls_back_to_p384_only_when_post_quantum_is_not_required() {
    assert_eq!(agreed_group("P-384", false).await.unwrap(), "secp384r1");
    // The hybrid group comes first even when the server lists P-384 first.
    assert_eq!(
        agreed_group("P-384:SecP384r1MLKEM1024", false)
            .await
            .unwrap(),
        "SecP384r1MLKEM1024"
    );
    // A server with both hybrids agrees on the first one the client offers.
    assert_eq!(
        agreed_group("SecP256r1MLKEM768:SecP384r1MLKEM1024", true)
            .await
            .unwrap(),
        "SecP384r1MLKEM1024"
    );
}

#[tokio::test]
async fn a_p256_only_server_negotiates_secp256r1() {
    assert_eq!(agreed_group("P-256", false).await.unwrap(), "secp256r1");
}

#[tokio::test]
async fn reports_the_protocol_cipher_and_server_certificate_digest() {
    let server = serve(Options::groups("SecP384r1MLKEM1024"));
    let client = client_for(&server, true);
    let (reply, accepted) = exchange(&client, &server, "localhost").await;
    accepted.unwrap();
    let (session, reply) = reply.unwrap();
    assert_eq!(reply, b"reply");
    assert_eq!(session.protocol, "TLSv1.3");
    assert!(session.cipher.starts_with("TLS_AES_"), "{}", session.cipher);
    // RFC 5929 section 4.1: the hash of the certificate's ecdsa-with-SHA384 signature.
    let digest = openssl::sha::sha384(&server.certificate.to_der().unwrap());
    assert_eq!(session.server_end_point, Some(digest.to_vec()));
}

unsafe extern "C" {
    fn SSL_renegotiate(ssl: *mut openssl_sys::SSL) -> std::ffi::c_int;
    fn SSL_renegotiate_pending(ssl: *const openssl_sys::SSL) -> std::ffi::c_int;
}

/// Renegotiation could invalidate the reported session details. The client
/// must reject the server's TLS 1.2 request.
#[tokio::test]
async fn rejects_a_tls_1_2_renegotiation() {
    let (key, certificate) = certificate("localhost");
    let mut server = SslContext::builder(SslMethod::tls_server()).unwrap();
    server.set_groups_list("P-384").unwrap();
    server
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    server.set_certificate(&certificate).unwrap();
    server.set_private_key(&key).unwrap();
    let server = server.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, renegotiated) = channel();
    std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut stream = Ssl::new(&server).unwrap().accept(socket).unwrap();
        // SAFETY: the session is live.
        assert_eq!(unsafe { SSL_renegotiate(stream.ssl().as_ptr()) }, 1);
        // Sends the HelloRequest.
        stream.do_handshake().unwrap();
        stream.write_all(b"hello").unwrap();
        // The client's next record either finishes a new handshake or rejects it.
        let mut ping = [0; 4];
        let read = stream.read_exact(&mut ping);
        // SAFETY: the session is live.
        let pending = unsafe { SSL_renegotiate_pending(stream.ssl().as_ptr()) };
        let _ = sender.send(read.is_ok() && pending == 0);
    });
    let root = certificate.to_pem().unwrap();
    let client = TlsClient::new(&library(), Roots::Pem(&root), None, false).unwrap();
    let mut stream = client
        .connect(("127.0.0.1", port), "localhost")
        .await
        .unwrap();
    assert_eq!(stream.session().protocol, "TLSv1.2");
    let mut hello = [0; 5];
    stream.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    assert!(!renegotiated.recv().unwrap(), "the client renegotiated");
}

#[tokio::test]
async fn presents_a_client_certificate_with_a_key_decoded_in_the_approved_only_library() {
    let (key, certificate) = certificate("client");
    let chain = certificate.to_pem().unwrap();
    let key_pem = key.private_key_to_pem_pkcs8().unwrap();
    let identity = ClientIdentity {
        certificate_chain_pem: &chain,
        private_key_pem: &key_pem,
    };
    let server = serve(Options {
        client_root: Some(certificate.clone()),
        ..Options::groups("SecP384r1MLKEM1024")
    });
    let root = server.certificate.to_pem().unwrap();
    let client = TlsClient::new(&library(), Roots::Pem(&root), Some(&identity), true).unwrap();
    let (reply, accepted) = exchange(&client, &server, "localhost").await;
    accepted.unwrap();
    assert_eq!(reply.unwrap().1, b"reply");
    // A TLS 1.3 client may finish the handshake before learning that the
    // server rejected its missing certificate. Check the first read too.
    let server = serve(Options {
        client_root: Some(certificate),
        ..Options::groups("SecP384r1MLKEM1024")
    });
    let (reply, accepted) = exchange(&client_for(&server, true), &server, "localhost").await;
    assert!(reply.is_err());
    assert!(accepted.is_err());
}

#[test]
fn a_client_key_that_is_not_a_private_key_is_rejected() {
    let (_, certificate) = certificate("client");
    let pem = certificate.to_pem().unwrap();
    let identity = ClientIdentity {
        certificate_chain_pem: &pem,
        private_key_pem: &pem,
    };
    let error = TlsClient::new(&library(), Roots::Mozilla, Some(&identity), true)
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "cannot configure TLS: the client key is not an unencrypted PEM private key"
    );
}

#[test]
fn an_unrestricted_library_and_an_empty_root_pem_are_rejected() {
    let unrestricted = Library::unrestricted().unwrap();
    let error = TlsClient::new(&unrestricted, Roots::Mozilla, None, true)
        .err()
        .unwrap();
    assert!(matches!(error, Error::Configuration(_)), "{error:?}");
    let error = TlsClient::new(&library(), Roots::Pem(b""), None, true)
        .err()
        .unwrap();
    assert!(matches!(error, Error::Configuration(_)), "{error:?}");
}

#[tokio::test]
async fn the_mozilla_roots_do_not_trust_a_self_signed_certificate() {
    let server = serve(Options::groups("SecP384r1MLKEM1024"));
    let client = TlsClient::new(&library(), Roots::Mozilla, None, true).unwrap();
    let (reply, accepted) = exchange(&client, &server, "localhost").await;
    let error = reply.unwrap_err();
    assert!(matches!(error, Error::Certificate(_)), "{error:?}");
    assert!(accepted.is_err());
}

#[tokio::test]
async fn invalid_reference_identities_fail_before_network_or_stream_io() {
    let root = certificate("localhost").1.to_pem().unwrap();
    let client = TlsClient::new(&library(), Roots::Pem(&root), None, true).unwrap();
    let no_addresses: &[std::net::SocketAddr] = &[];
    for host in [
        "",
        ".",
        ".example.com",
        "*.example.com",
        "a..example",
        "a.example..",
        "host\0",
        "host\0.example",
        "host:443",
        "[::1]",
        "127.0.0.999",
        "-invalid",
        "a_b.example",
        "é.example",
        &"x".repeat(64),
    ] {
        assert!(
            matches!(
                client.connect(no_addresses, host).await,
                Err(Error::Configuration(_))
            ),
            "{host:?}"
        );
        let (stream, peer) = tokio::io::duplex(64);
        drop(peer);
        assert!(
            matches!(
                client.handshake(stream, host).await,
                Err(Error::Configuration(_))
            ),
            "{host:?}"
        );
    }
}

#[tokio::test]
async fn absolute_dns_name_matches_the_same_certificate() {
    let server = serve(Options::groups("SecP384r1MLKEM1024"));
    let (reply, accepted) = exchange(&client_for(&server, true), &server, "LOCALHOST.").await;
    accepted.unwrap();
    reply.unwrap();
}

#[tokio::test]
async fn a_wrong_host_name_fails_with_the_certificate_error() {
    for host in ["other.example", "127.0.0.1"] {
        let server = serve(Options::groups("SecP384r1MLKEM1024"));
        let (reply, accepted) = exchange(&client_for(&server, true), &server, host).await;
        let error = reply.unwrap_err();
        assert!(matches!(error, Error::Certificate(_)), "{host}: {error:?}");
        assert!(accepted.is_err());
    }
}

/// RFC 6125 section 6.4.4 and RFC 9525: a certificate lists its host in its
/// subject alternative names. The common name is never read.
#[tokio::test]
async fn a_host_named_only_in_the_common_name_does_not_match() {
    let server = serve(Options {
        dns_name: false,
        ..Options::groups("SecP384r1MLKEM1024")
    });
    let (reply, accepted) = exchange(&client_for(&server, true), &server, "localhost").await;
    let error = reply.unwrap_err();
    assert!(matches!(error, Error::Certificate(_)), "{error:?}");
    assert!(accepted.is_err());
}

/// TLS 1.2 uses only ephemeral elliptic-curve Diffie-Hellman (ECDH) key
/// exchange with an authenticated encryption cipher. The sources are section
/// 3.3.1 of Special Publication (SP) 800-52r2 and RFC 9325 section 4.2.
#[tokio::test]
async fn tls_1_2_takes_only_ecdhe_with_an_aead_cipher() {
    for (ciphers, accepted) in [
        ("ECDHE-ECDSA-AES256-GCM-SHA384", true),
        ("ECDHE-ECDSA-AES128-GCM-SHA256", true),
        ("ECDHE-ECDSA-AES256-SHA384", false),
        ("ECDHE-ECDSA-AES128-SHA", false),
    ] {
        let server = serve(Options {
            tls_1_2_ciphers: Some(ciphers),
            ..Options::groups("P-384")
        });
        let (reply, _) = exchange(&client_for(&server, false), &server, "localhost").await;
        match reply {
            Ok((session, _)) => {
                assert!(accepted, "{ciphers} was accepted");
                assert_eq!(session.protocol, "TLSv1.2");
                assert_eq!(session.cipher, ciphers);
            }
            Err(error) => {
                assert!(!accepted, "{ciphers}: {error:?}");
                assert!(matches!(error, Error::Handshake(_)), "{error:?}");
            }
        }
    }
}

/// A TLS 1.2 session needs the extended master secret, as RFC 7627 and SP
/// 800-52r2 section 3.13 require. The FIPS provider's TLS 1.2 key derivation
/// rejects a master secret without it (`tls1-prf-ems-check`).
#[tokio::test]
async fn a_tls_1_2_server_without_the_extended_master_secret_is_rejected() {
    let server = serve(Options {
        tls_1_2_ciphers: Some("ECDHE-ECDSA-AES256-GCM-SHA384"),
        extended_master_secret: false,
        ..Options::groups("P-384")
    });
    let (reply, accepted) = exchange(&client_for(&server, false), &server, "localhost").await;
    let error = reply.unwrap_err();
    assert!(matches!(error, Error::Handshake(_)), "{error:?}");
    assert!(accepted.is_err());
}

#[tokio::test]
async fn a_refused_tcp_connection_fails_with_the_connect_error() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let client = TlsClient::new(&library(), Roots::Mozilla, None, true).unwrap();
    let error = client
        .connect(("127.0.0.1", port), "localhost")
        .await
        .err()
        .unwrap();
    assert!(matches!(error, Error::Connect(_)), "{error:?}");
}

#[tokio::test]
async fn a_missing_close_notify_is_reported_after_the_data() {
    let server = serve(Options {
        close_notify: false,
        ..Options::groups("SecP384r1MLKEM1024")
    });
    let client = client_for(&server, true);
    let mut stream = client
        .connect(("127.0.0.1", server.port), "localhost")
        .await
        .unwrap();
    server.accepted.recv().unwrap().unwrap();
    let mut reply = Vec::new();
    let error = stream.read_to_end(&mut reply).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{error}");
    // The data before the end stays readable, for the caller's framing.
    assert_eq!(reply, b"reply");
}

#[tokio::test]
async fn a_close_notify_ends_the_stream_cleanly() {
    let server = serve(Options::groups("SecP384r1MLKEM1024"));
    let client = client_for(&server, true);
    let mut stream = client
        .connect(("127.0.0.1", server.port), "localhost")
        .await
        .unwrap();
    let mut reply = Vec::new();
    assert_eq!(stream.read_to_end(&mut reply).await.unwrap(), 5);
    assert_eq!(reply, b"reply");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_connections_run_at_once_to_two_servers() {
    let first = serve(Options {
        reply: b"first",
        ..Options::groups("SecP384r1MLKEM1024")
    });
    let second = serve(Options {
        reply: b"second",
        ..Options::groups("SecP256r1MLKEM768")
    });
    let (first_client, second_client) = (client_for(&first, true), client_for(&second, true));
    let ((first_reply, first_accepted), (second_reply, second_accepted)) = tokio::join!(
        exchange(&first_client, &first, "localhost"),
        exchange(&second_client, &second, "localhost"),
    );
    first_accepted.unwrap();
    second_accepted.unwrap();
    let (first_session, first_reply) = first_reply.unwrap();
    let (second_session, second_reply) = second_reply.unwrap();
    assert_eq!(
        (first_reply.as_slice(), first_session.group.as_str()),
        (b"first".as_slice(), "SecP384r1MLKEM1024")
    );
    assert_eq!(
        (second_reply.as_slice(), second_session.group.as_str()),
        (b"second".as_slice(), "SecP256r1MLKEM768")
    );
}
