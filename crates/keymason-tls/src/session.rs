// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::ffi::{CStr, c_int};
use std::ptr;

use foreign_types::ForeignTypeRef;
use keymason::{DigestRequest, Library};
use openssl::nid::Nid;
use openssl::ssl::SslRef;
use openssl::x509::X509Ref;

use crate::Error;

unsafe extern "C" {
    // System headers on docs.rs can predate this binding in `openssl-sys`.
    // This declaration matches the pinned OpenSSL headers.
    fn SSL_get0_group_name(ssl: *mut openssl_sys::SSL) -> *const std::ffi::c_char;

    fn X509_get_signature_info(
        certificate: *mut openssl_sys::X509,
        digest: *mut c_int,
        key: *mut c_int,
        security_bits: *mut c_int,
        flags: *mut u32,
    ) -> c_int;
}

/// Negotiated parameters for an established TLS connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Protocol version such as `TLSv1.3`.
    pub protocol: &'static str,
    /// OpenSSL cipher suite name such as `TLS_AES_256_GCM_SHA384`.
    pub cipher: &'static str,
    /// Group selected by the server, such as `SecP384r1MLKEM1024` or `secp384r1`.
    pub group: String,
    /// [`tls-server-end-point`](https://datatracker.ietf.org/doc/html/rfc5929#section-4.1)
    /// binds an application login to the server certificate. PostgreSQL
    /// uses it with `SCRAM-SHA-256-PLUS`.
    ///
    /// Returns `None` for signature algorithms without a single hash,
    /// including Ed25519 and the Module-Lattice-Based Digital Signature
    /// Algorithm (ML-DSA). For Message Digest 5 (MD5) or SHA-1, the
    /// binding uses SHA-256 instead.
    pub server_end_point: Option<Vec<u8>>,
}

pub(crate) fn negotiated(ssl: &SslRef) -> Result<Session, Error> {
    let missing = |what: &str| Error::Handshake(format!("the handshake has no {what}"));
    let cipher = ssl.current_cipher().ok_or_else(|| missing("cipher"))?;
    // SAFETY: the session is live, and OpenSSL returns a static name or null.
    let group = unsafe { SSL_get0_group_name(ssl.as_ptr()) };
    if group.is_null() {
        return Err(missing("key exchange group"));
    }
    // SAFETY: a NUL-terminated static string.
    let group = unsafe { CStr::from_ptr(group) }
        .to_string_lossy()
        .into_owned();
    let certificate = ssl
        .peer_certificate()
        .ok_or_else(|| missing("server certificate"))?;
    Ok(Session {
        protocol: ssl.version_str(),
        cipher: cipher.name(),
        group,
        server_end_point: server_end_point(&certificate)?,
    })
}

/// Follows Request for Comments (RFC) 5929 section 4.1.
fn server_end_point(certificate: &X509Ref) -> Result<Option<Vec<u8>>, Error> {
    let failed = |error: &dyn std::fmt::Display| Error::Handshake(error.to_string());
    let mut digest = 0;
    // SAFETY: the certificate is live, and OpenSSL skips the null outputs.
    // For an RSA probabilistic signature scheme (RSA-PSS) signature, OpenSSL
    // reads the hash from the signature's parameters.
    let known = unsafe {
        X509_get_signature_info(
            certificate.as_ptr(),
            &mut digest,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    let digest = match Nid::from_raw(digest) {
        _ if known != 1 => return Ok(None),
        Nid::UNDEF => return Ok(None),
        Nid::MD5 | Nid::SHA1 => Nid::SHA256,
        other => other,
    };
    let der = certificate.to_der().map_err(|error| failed(&error))?;
    let name = digest.short_name().map_err(|error| failed(&error))?;
    let hash = Library::approved_only()
        .and_then(|library| {
            library.digest(&DigestRequest {
                algorithm: name,
                data: &der,
                output_bytes: None,
            })
        })
        .map_err(|error| failed(&error))?;
    Ok(Some(hash.expose().to_vec()))
}

#[cfg(test)]
mod tests {
    use openssl::x509::X509;

    use super::*;

    /// Generated with `openssl req -x509 -sha1` because the FIPS provider
    /// cannot sign this P-256 certificate with SHA-1.
    const SHA1_SIGNED: &[u8] = br"-----BEGIN CERTIFICATE-----
MIIBYzCCAQmgAwIBAgIUE/KvLmlU4e7hl+0ThMp847/76IswCQYHKoZIzj0EATAX
MRUwEwYDVQQDDAxzaGExLmV4YW1wbGUwIBcNMjYxMjE0MDI1NTU0WhgPMjEyNjEx
MjAwMjU1NTRaMBcxFTATBgNVBAMMDHNoYTEuZXhhbXBsZTBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABHHYMBkRLVt28VjhDBelv0Lc7SV3N5qIRi0olBIUV9uHJvz5
Vvz9jX9Z5NN4UyT2xCtASCSJjl0M0AMU5lP+LoujMjAwMB0GA1UdDgQWBBTvOf6h
N4JRr7wswX3nqYWNhQcaczAPBgNVHRMBAf8EBTADAQH/MAkGByqGSM49BAEDSQAw
RgIhAJruclCQ8/3gF5kpvOJLvTPecIvZC1cR8bOrinzR9UunAiEA+1VJERgg1q0Z
IDSomh4YPPQxw03ZnNg11EyVgx9oyoo=
-----END CERTIFICATE-----
";

    /// Ed25519 has no separate hash for the channel binding.
    const ED25519_SIGNED: &[u8] = br"-----BEGIN CERTIFICATE-----
MIIBKTCB3KADAgECAhRxRM2TwUebh5sv3yNZSJe8pX4UmTAFBgMrZXAwGjEYMBYG
A1UEAwwPZWQyNTUxOS5leGFtcGxlMCAXDTI2MTIxNDAyNTU1NVoYDzIxMjYxMTIw
MDI1NTU1WjAaMRgwFgYDVQQDDA9lZDI1NTE5LmV4YW1wbGUwKjAFBgMrZXADIQCl
nFueZjcMu9nMZbuFb5+3pCJsp7/V0Y7wxrSqMjTWsKMyMDAwHQYDVR0OBBYEFChp
QiHMLKWp5/FRZKlzqKDNq/FpMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAwZSP
iNWAp5E4WFN1NCBcxGcs6Cpc5T7YAAsWXiInUA0OhUoeWuQ6ztR6+1ov4J0A+Sdp
b29P2Wiv9uPQ/NM5Bg==
-----END CERTIFICATE-----
";

    #[test]
    fn binds_sha1_with_sha256_and_ed25519_with_none() {
        let sha1 = X509::from_pem(SHA1_SIGNED).unwrap();
        let expected = openssl::sha::sha256(&sha1.to_der().unwrap());
        assert_eq!(server_end_point(&sha1).unwrap(), Some(expected.to_vec()));
        let ed25519 = X509::from_pem(ED25519_SIGNED).unwrap();
        assert_eq!(server_end_point(&ed25519).unwrap(), None);
    }
}
