// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use keymason::Library;
use openssl::ssl::SslContextBuilder;
use openssl::x509::X509;

use crate::Error;

/// Client credentials for [mutual TLS](https://datatracker.ietf.org/doc/html/rfc8446#section-4.4.2).
#[derive(Clone, Copy, Debug)]
pub struct ClientIdentity<'a> {
    /// PEM certificate chain with the client certificate first.
    pub certificate_chain_pem: &'a [u8],
    /// Unencrypted PEM private key matching the first certificate.
    pub private_key_pem: &'a [u8],
}

pub(crate) fn add_identity(
    builder: &mut SslContextBuilder,
    library: &Library,
    identity: &ClientIdentity<'_>,
) -> Result<(), Error> {
    let configuration = |message: &str| Error::Configuration(message.to_owned());
    let mut chain = X509::stack_from_pem(identity.certificate_chain_pem)
        .map_err(|_| configuration("the client certificate is not PEM"))?
        .into_iter();
    let leaf = chain
        .next()
        .ok_or_else(|| configuration("the client certificate PEM holds no certificate"))?;
    builder.set_certificate(&leaf).map_err(|error| {
        Error::Configuration(format!("cannot use the client certificate: {error}"))
    })?;
    for certificate in chain {
        builder.add_extra_chain_cert(certificate).map_err(|error| {
            Error::Configuration(format!("cannot use the client certificate chain: {error}"))
        })?;
    }
    let key = library
        .decode_private_key(identity.private_key_pem)
        .map_err(|_| configuration("the client key is not an unencrypted PEM private key"))?;
    builder
        .set_private_key(&key)
        .and_then(|()| builder.check_private_key())
        .map_err(|_| configuration("the client key does not match the client certificate"))
}
