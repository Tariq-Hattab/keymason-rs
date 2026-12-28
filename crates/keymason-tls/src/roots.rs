// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use openssl::ssl::SslContextBuilder;
use openssl::x509::X509;

use crate::Error;

/// Trusted authorities for verifying the server's certificate chain.
#[derive(Clone, Copy, Debug)]
pub enum Roots<'a> {
    /// Trust only the certificates in the supplied PEM text. The client
    /// ignores the operating system's list of trusted authorities.
    Pem(&'a [u8]),
    /// The Mozilla root program's certificates.
    Mozilla,
}

/// Adds the certificates of `roots` to the certificate store of `builder`.
pub(crate) fn add_roots(builder: &mut SslContextBuilder, roots: Roots<'_>) -> Result<(), Error> {
    let certificates = match roots {
        Roots::Pem(pem) => X509::stack_from_pem(pem)
            .map_err(|error| Error::Configuration(format!("the root PEM is invalid: {error}")))?,
        Roots::Mozilla => webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|certificate| X509::from_der(certificate.as_ref()))
            .collect::<Result<_, _>>()
            .map_err(|error| {
                Error::Configuration(format!("cannot load the Mozilla roots: {error}"))
            })?,
    };
    if certificates.is_empty() {
        return Err(Error::Configuration(
            "the root PEM holds no certificate".into(),
        ));
    }
    for certificate in certificates {
        builder
            .cert_store_mut()
            .add_cert(certificate)
            .map_err(|error| Error::Configuration(format!("cannot add a root: {error}")))?;
    }
    Ok(())
}
