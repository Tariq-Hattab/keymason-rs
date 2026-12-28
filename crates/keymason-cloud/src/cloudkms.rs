// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Google Cloud Key Management Service (KMS) accepts a precomputed digest
//! for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA).
//! Passing it to `gcloud` as a message would hash it again and lose the
//! signing context.
//!
//! Keymason uses `gcloud` only to get an access token. It sends the
//! [digest][mu] directly to `cloudkms.googleapis.com` over TLS.
//!
//! [mu]: https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign#Digest

use std::time::Duration;

use keymason::SecretBytes;
use keymason_tls::{Roots, TlsClient};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::key::{CloudKey, google_status_kind, versioned_uri};
use crate::tool::{base64, strings};
use crate::{Error, ErrorKind};

const HOST: &str = "cloudkms.googleapis.com";
const SERVICE: &str = "Cloud KMS";
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[cfg(test)]
thread_local! {
    /// Each test thread accepts only its own server's certificate.
    pub(crate) static TEST_ENDPOINT: std::cell::RefCell<Option<(u16, Vec<u8>)>> =
        const { std::cell::RefCell::new(None) };
}

/// Requests a signature from a specific Cloud KMS key version.
///
/// Cloud KMS must confirm the digest checksum. Keymason also checks
/// the returned key version and signature checksum.
pub(crate) fn sign_external_mu(key: &CloudKey, version: &str, mu: &[u8]) -> Result<Vec<u8>, Error> {
    let name = key.gcp_version_name(version);
    let uri = versioned_uri(key, Some(version));
    let token = access_token(key)?;
    let body = format!(
        r#"{{"digest":{{"externalMu":"{}"}},"digestCrc32c":"{}"}}"#,
        openssl::base64::encode_block(mu),
        crc32c(mu)
    );
    let head = format!(
        "POST /v1/{name}:asymmetricSign HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer "
    );
    let tail = format!(
        "\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut request = SecretBytes::zeroed(head.len() + token.len() + tail.len())?;
    {
        let mut view = request.expose_mut();
        let (start, rest) = view.split_at_mut(head.len());
        start.copy_from_slice(head.as_bytes());
        let (middle, end) = rest.split_at_mut(token.len());
        middle.copy_from_slice(&token.expose());
        end.copy_from_slice(tail.as_bytes());
    }
    drop(token);
    let failed = |reason: String, kind: ErrorKind| Error::ToolFailed {
        tool: SERVICE,
        uri: uri.clone(),
        reason,
        kind,
    };
    let (status, response) = exchange(&request).map_err(|(reason, kind)| failed(reason, kind))?;
    drop(request);
    if status != 200 {
        // Google's error body: {"error": {"code", "message", "status"}}. The message is never shown.
        let error = serde_json::from_slice::<ErrorResponse>(&response)
            .map(|response| response.error)
            .unwrap_or_default();
        let code = error.status.filter(|code| {
            !code.is_empty() && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        });
        let kind = google_status_kind(code.as_deref(), &error.message);
        let shown = code.map(|code| format!(" {code}")).unwrap_or_default();
        return Err(failed(format!("it returned HTTP {status}{shown}."), kind));
    }
    let unexpected = Error::UnexpectedOutput;
    let response: SignResponse = serde_json::from_slice(&response)
        .map_err(|_| unexpected(format!("{SERVICE} returned an unexpected body for {uri}.")))?;
    if response.name != name {
        return Err(unexpected(format!(
            "{SERVICE} signed with another key version than {uri}."
        )));
    }
    if !response.verified_digest_crc32c {
        return Err(unexpected(format!(
            "{SERVICE} did not confirm the digestCrc32c of the request for {uri} (verifiedDigestCrc32c), so the external mu may have changed on the way."
        )));
    }
    let signature = base64(&response.signature)?.to_vec();
    if crc32c(&signature).to_string() != response.signature_crc32c {
        return Err(unexpected(format!(
            "The signature {SERVICE} returned for {uri} does not match its signatureCrc32c, so it changed on the way."
        )));
    }
    Ok(signature)
}

/// Reads a short-lived token for the active `gcloud` account into secret memory.
fn access_token(key: &CloudKey) -> Result<SecretBytes, Error> {
    let output = key.run(
        &strings(&["auth", "print-access-token", "--format", "value(token)"]),
        &[],
    )?;
    let token = output.trim_ascii();
    // A line break could inject another header. Accept only `b64token`
    // characters from Request for Comments (RFC) 6750 §2.1.
    if token.is_empty()
        || !token
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(byte))
    {
        return Err(Error::UnexpectedOutput(
            "gcloud auth print-access-token printed something other than an access token.".into(),
        ));
    }
    Ok(SecretBytes::from_slice(token)?)
}

#[cfg(not(test))]
fn endpoint() -> Result<(&'static str, u16, Option<Vec<u8>>), String> {
    Ok((HOST, 443, None))
}

/// A missing test server must fail the request before it can reach Google.
#[cfg(test)]
fn endpoint() -> Result<(&'static str, u16, Option<Vec<u8>>), String> {
    TEST_ENDPOINT
        .with(|cell| cell.borrow().clone())
        .map(|(port, roots)| ("127.0.0.1", port, Some(roots)))
        .ok_or_else(|| "this test thread has no Cloud KMS stand-in.".into())
}

/// Sends the request and preserves the HTTP status for error handling.
fn exchange(request: &SecretBytes) -> Result<(u16, Vec<u8>), (String, ErrorKind)> {
    let (address, port, roots) = endpoint().map_err(|reason| (reason, ErrorKind::Other))?;
    let timeout = Duration::from_secs(keymason::ResourceLimits::active().helper_timeout_secs);
    // Blocking a second Tokio runtime on the caller's thread can panic. Run
    // this request on a separate thread.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                    .map_err(|error| {
                        (
                            format!("cannot start the network runtime: {error}."),
                            ErrorKind::Other,
                        )
                    })?;
                runtime.block_on(async {
                    tokio::time::timeout(timeout, call(address, port, roots.as_deref(), request))
                        .await
                        .unwrap_or_else(|_| {
                            Err((
                                format!("it did not respond within {} seconds.", timeout.as_secs()),
                                ErrorKind::Network,
                            ))
                        })
                })
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Checks the certificate against [`HOST`] even when connecting by IP.
/// Tests supply their own trust roots. Production uses Mozilla's roots.
async fn call(
    address: &str,
    port: u16,
    roots: Option<&[u8]>,
    request: &SecretBytes,
) -> Result<(u16, Vec<u8>), (String, ErrorKind)> {
    let tls = |error: keymason_tls::Error| {
        let kind = match error {
            keymason_tls::Error::Connect(_) => ErrorKind::Network,
            _ => ErrorKind::Other,
        };
        (format!("{error}."), kind)
    };
    let network = |error: std::io::Error| (format!("{error}."), ErrorKind::Network);
    let library = keymason::Library::approved_only()
        .map_err(|error| (error.to_string(), ErrorKind::Other))?;
    // Only the hybrid post-quantum groups, over TLS 1.3.
    let client = TlsClient::new(
        &library,
        roots.map_or(Roots::Mozilla, Roots::Pem),
        None,
        true,
    )
    .map_err(tls)?;
    let mut stream = client.connect((address, port), HOST).await.map_err(tls)?;
    stream.write_all(&request.expose()).await.map_err(network)?;
    let mut response = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        if let Some(whole) =
            parse_response(&response).map_err(|reason| (reason, ErrorKind::Other))?
        {
            return Ok(whole);
        }
        let count = stream.read(&mut chunk).await.map_err(network)?;
        if count == 0 {
            return Err((
                "it closed the connection before the whole response.".into(),
                ErrorKind::Network,
            ));
        }
        if response.len() + count > MAX_RESPONSE_BYTES {
            return Err((
                format!("it sent more than {MAX_RESPONSE_BYTES} bytes."),
                ErrorKind::Other,
            ));
        }
        response.extend_from_slice(&chunk[..count]);
    }
}

/// Returns `None` until the response body is complete.
///
/// [Request for Comments (RFC) 9112](https://datatracker.ietf.org/doc/html/rfc9112#section-6.3)
/// specifies how to find the end of a body using `Content-Length` or chunked encoding.
pub(crate) fn parse_response(bytes: &[u8]) -> Result<Option<(u16, Vec<u8>)>, String> {
    let malformed = || "it sent a malformed HTTP response.".to_string();
    let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&bytes[..end]).map_err(|_| malformed())?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1.1 "))
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(malformed)?;
    let (mut length, mut chunked) = (None, false);
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(malformed)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.parse::<usize>().map_err(|_| malformed())?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(malformed());
            }
            chunked = true;
        }
    }
    let body = &bytes[end + 4..];
    if chunked {
        return Ok(dechunk(body)?.map(|body| (status, body)));
    }
    let length = length.ok_or_else(malformed)?;
    Ok(body.get(..length).map(|body| (status, body.to_vec())))
}

/// Decodes a chunked response (RFC 9112 section 7.1). Returns `None`
/// when more input is needed.
fn dechunk(mut bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let malformed = || "it sent a malformed chunked body.".to_string();
    let mut body = Vec::new();
    loop {
        let Some(line_end) = bytes.windows(2).position(|window| window == b"\r\n") else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&bytes[..line_end]).map_err(|_| malformed())?;
        let size = line.split_once(';').map_or(line, |(size, _)| size).trim();
        let size = usize::from_str_radix(size, 16).map_err(|_| malformed())?;
        if size > MAX_RESPONSE_BYTES.saturating_sub(body.len()) {
            return Err(malformed());
        }
        bytes = &bytes[line_end + 2..];
        if size == 0 {
            // The trailer section ends with an empty line.
            let ended =
                bytes.starts_with(b"\r\n") || bytes.windows(4).any(|window| window == b"\r\n\r\n");
            return Ok(ended.then_some(body));
        }
        let (Some(data), Some(after)) = (bytes.get(..size), bytes.get(size..size + 2)) else {
            return Ok(None);
        };
        if after != b"\r\n" {
            return Err(malformed());
        }
        body.extend_from_slice(data);
        bytes = &bytes[size + 2..];
    }
}

/// Cloud KMS uses the Castagnoli cyclic redundancy check (CRC32C)
/// from RFC 3720 Appendix B.4 for both request and response checksums.
pub(crate) fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82F6_3B78 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// Google's JSON encoding can omit false fields and represents 64-bit
/// integers as decimal strings.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignResponse {
    name: String,
    signature: String,
    #[serde(default)]
    verified_digest_crc32c: bool,
    signature_crc32c: String,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: ErrorStatus,
}

#[derive(Default, Deserialize)]
struct ErrorStatus {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    message: String,
}

#[cfg(test)]
mod tests {
    use super::{crc32c, parse_response};
    use crate::test_utils::{
        ACCESS_TOKEN, CLOUD_KMS_HOST, GCP_HYBRID_SIGNER, GCP_ML_DSA_SIGNER, Service,
        ml_dsa_65_public_key, signer,
    };
    use crate::{Error, ErrorKind};

    /// Compute the expected digest independently using FIPS 204 Algorithms 2 and 7.
    fn expected_external_mu(public: &[u8], context: &[u8], message: &[u8]) -> Vec<u8> {
        let shake = |data: &[u8]| {
            let mut output = vec![0; 64];
            let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::shake_256())
                .expect("SHAKE256");
            hasher.update(data).expect("SHAKE256");
            hasher.finish_xof(&mut output).expect("SHAKE256");
            output
        };
        let length = u8::try_from(context.len()).expect("a short context");
        shake(&[shake(public).as_slice(), &[0, length], context, message].concat())
    }

    /// Passing the digest through `gcloud` would replace the signing context
    /// with an empty one.
    #[test]
    fn a_google_ml_dsa_key_signs_the_external_mu_with_its_context_over_https() {
        let service = Service::install();
        let cloud_kms = service.serve_cloud_kms(CLOUD_KMS_HOST);
        let hybrid = signer(GCP_HYBRID_SIGNER).sign(b"statement");
        let single = signer(GCP_ML_DSA_SIGNER).sign(b"statement");
        let public = ml_dsa_65_public_key("pq-signer");
        let representative =
            keymason::composite_message_representative(b"statement").expect("representative");
        let expected = [
            expected_external_mu(&public, keymason::COMPOSITE_ML_DSA_CONTEXT, &representative),
            expected_external_mu(&public, &[], b"statement"),
        ];
        let requests = cloud_kms.requests();
        assert_eq!(requests.len(), expected.len(), "{requests:?}");
        for (request, mu) in requests.iter().zip(expected) {
            assert_eq!(
                request["request_line"],
                "POST /v1/projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/pq-signer/cryptoKeyVersions/1:asymmetricSign HTTP/1.1"
            );
            // The stand-in's own CRC32C of the external mu it received.
            let crc32c = request["external_mu_crc32c"].as_str().expect("a CRC32C");
            let body = format!(
                r#"{{"digest":{{"externalMu":"{}"}},"digestCrc32c":"{crc32c}"}}"#,
                openssl::base64::encode_block(&mu)
            );
            assert_eq!(request["body"], body.as_str());
            let headers = &request["headers"];
            assert_eq!(headers["host"], CLOUD_KMS_HOST);
            assert_eq!(
                headers["authorization"],
                format!("Bearer {ACCESS_TOKEN}").as_str()
            );
            assert_eq!(headers["content-type"], "application/json");
            assert_eq!(headers["content-length"], body.len().to_string().as_str());
        }
        hybrid.expect("a hybrid signature");
        single.expect("an ML-DSA-65 signature");
        // gcloud gave the token and signed only the P-384 part.
        let calls = service.calls();
        assert!(
            calls.contains(
                r#"["gcloud", "auth", "print-access-token", "--format", "value(token)"]"#
            ) && !calls.contains("external-mu"),
            "{calls}"
        );
    }

    /// RFC 3720 Appendix B.4.
    #[test]
    fn crc32c_matches_the_rfc_3720_test_vectors() {
        assert_eq!(crc32c(&[0; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFF; 32]), 0x62A8_AB43);
        let ascending: Vec<u8> = (0..32).collect();
        assert_eq!(crc32c(&ascending), 0x46DD_794E);
        let descending: Vec<u8> = (0..32).rev().collect();
        assert_eq!(crc32c(&descending), 0x113F_DB5C);
    }

    #[test]
    fn a_cloud_kms_response_is_read_by_its_framing() {
        for size in [usize::MAX, usize::MAX - 1, super::MAX_RESPONSE_BYTES + 1] {
            assert!(super::dechunk(format!("{size:x}\r\n").as_bytes()).is_err());
        }
        let sized = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";
        for cut in 0..sized.len() {
            assert_eq!(parse_response(&sized[..cut]), Ok(None), "{cut}");
        }
        assert_eq!(parse_response(sized), Ok(Some((200, b"hello".to_vec()))));
        let chunked = b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n";
        for cut in 0..chunked.len() {
            assert_eq!(parse_response(&chunked[..cut]), Ok(None), "{cut}");
        }
        assert_eq!(parse_response(chunked), Ok(Some((403, b"hello".to_vec()))));
        for malformed in [
            &b"HTTP/1.1 200 OK\r\n\r\nhello"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhello\r\n",
            b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert!(parse_response(malformed).is_err(), "{malformed:?}");
        }
    }

    #[test]
    fn a_cloud_kms_server_whose_certificate_names_another_host_gets_no_request() {
        let service = Service::install();
        let cloud_kms = service.serve_cloud_kms("other.googleapis.com");
        let error = signer(GCP_ML_DSA_SIGNER)
            .sign(b"statement")
            .expect_err("another host");
        assert!(
            matches!(error, Error::ToolFailed { .. }) && error.to_string().contains("certificate"),
            "{error}"
        );
        assert!(!error.to_string().contains(ACCESS_TOKEN), "{error}");
        let requests = cloud_kms.requests();
        assert!(
            requests
                .iter()
                .all(|entry| entry.get("request_line").is_none()),
            "{requests:?}"
        );
    }

    /// A classical-only server must never receive the access token.
    #[test]
    fn a_cloud_kms_server_without_a_post_quantum_group_gets_no_request() {
        let service = Service::install();
        for groups in ["P-384", "P-256"] {
            let cloud_kms = service.serve_cloud_kms_with_groups(CLOUD_KMS_HOST, groups);
            let error = signer(GCP_ML_DSA_SIGNER)
                .sign(b"statement")
                .expect_err(groups);
            assert!(
                matches!(error, Error::ToolFailed { .. })
                    && error.to_string().contains("handshake"),
                "{groups}: {error}"
            );
            assert!(cloud_kms.requests().is_empty(), "{groups}");
        }
        let _cloud_kms = service.serve_cloud_kms_with_groups(CLOUD_KMS_HOST, "X25519MLKEM768");
        signer(GCP_ML_DSA_SIGNER)
            .sign(b"statement")
            .expect("a signature over X25519MLKEM768");
    }

    /// Exercise each integrity check independently so one failure cannot mask another.
    #[test]
    fn a_cloud_kms_response_that_fails_a_check_is_rejected() {
        let service = Service::install();
        let cloud_kms = service.serve_cloud_kms(CLOUD_KMS_HOST);
        let key = signer(GCP_ML_DSA_SIGNER);
        for (mode, expected) in [
            ("signature-crc32c", "signatureCrc32c"),
            ("unverified", "verifiedDigestCrc32c"),
            ("other-name", "another key version"),
        ] {
            cloud_kms.set_mode(mode);
            let error = key.sign(b"statement").expect_err(mode);
            assert!(
                matches!(error, Error::UnexpectedOutput(_)) && error.to_string().contains(expected),
                "{mode}: {error}"
            );
        }
        cloud_kms.set_mode("forbidden");
        let error = key.sign(b"statement").expect_err("forbidden");
        assert!(
            matches!(
                error,
                Error::ToolFailed {
                    kind: ErrorKind::AccessDenied,
                    ..
                }
            ),
            "{error}"
        );
        // The server's message text never shows.
        assert!(!error.to_string().contains("stand-in"), "{error}");
        cloud_kms.set_mode("");
        key.sign(b"statement").expect("a signature");
    }
}
