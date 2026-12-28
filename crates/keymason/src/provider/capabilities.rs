// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The loaded provider may offer algorithms that Keymason does not expose.

use crate::primitives::public_key::{kem, key, signature};
use crate::primitives::{Context, cipher, digest, kdf, mac, random};
use serde::Serialize;
use std::ffi::{CStr, c_char, c_int, c_void};

// The public `OSSL_ALGORITHM` layout from OpenSSL's
// `include/openssl/core.h`. Dispatch pointers are opaque here. This crate
// never calls private provider functions.
#[repr(C)]
struct AlgorithmDescriptor {
    names: *const c_char,
    properties: *const c_char,
    implementation: *const c_void,
    description: *const c_char,
}

unsafe extern "C" {
    fn OSSL_PROVIDER_query_operation(
        provider: *const openssl_sys::OSSL_PROVIDER,
        operation: c_int,
        no_cache: *mut c_int,
    ) -> *const AlgorithmDescriptor;
    fn OSSL_PROVIDER_unquery_operation(
        provider: *const openssl_sys::OSSL_PROVIDER,
        operation: c_int,
        algorithms: *const AlgorithmDescriptor,
    );
}

struct Query<'a> {
    context: &'a Context,
    operation: c_int,
    algorithms: *const AlgorithmDescriptor,
}
impl Drop for Query<'_> {
    fn drop(&mut self) {
        // SAFETY: releases exactly the table borrowed from this live provider.
        unsafe {
            OSSL_PROVIDER_unquery_operation(
                self.context.provider_ptr(),
                self.operation,
                self.algorithms,
            )
        };
    }
}

/// One algorithm the loaded provider advertises, and whether this crate
/// implements it.
#[derive(Clone, Debug, Serialize)]
pub struct Capability {
    service: &'static str,
    names: Vec<String>,
    provider_properties: String,
    library_support: &'static str,
    approved_only_policy: &'static str,
}

impl Capability {
    /// The operation kind, such as `digest`, `cipher` or `kem`.
    #[must_use]
    pub fn service(&self) -> &str {
        self.service
    }

    /// The algorithm's names, the first one canonical.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// The provider's property string for the algorithm.
    #[must_use]
    pub fn provider_properties(&self) -> &str {
        &self.provider_properties
    }

    /// Whether this crate implements the algorithm, and how.
    #[must_use]
    pub fn library_support(&self) -> &str {
        self.library_support
    }

    /// Requirements for use under the approved-only policy.
    #[must_use]
    pub fn approved_only_policy(&self) -> &str {
        self.approved_only_policy
    }
}

pub(crate) fn inventory(context: &Context) -> Result<Vec<Capability>, crate::Error> {
    let mut inventory = Vec::new();
    // Public OSSL_OP_* identifiers from OpenSSL include/openssl/core_dispatch.h.
    for (operation, service) in [
        (1, "digest"),
        (2, "cipher"),
        (3, "mac"),
        (4, "kdf"),
        (5, "random"),
        (10, "key-management"),
        (11, "key-agreement"),
        (12, "signature"),
        (13, "asymmetric-cipher"),
        (14, "kem"),
    ] {
        let mut no_cache = 0;
        let algorithms = unsafe {
            OSSL_PROVIDER_query_operation(context.provider_ptr(), operation, &mut no_cache)
        };
        if algorithms.is_null() {
            continue;
        }
        let query = Query {
            context,
            operation,
            algorithms,
        };
        let mut terminated = false;
        for index in 0..4096 {
            // SAFETY: the provider API promises a live, NULL-name-terminated
            // array. Only the trusted packaged/static provider is loaded here.
            let descriptor = unsafe { &*query.algorithms.add(index) };
            if descriptor.names.is_null() {
                terminated = true;
                break;
            }
            let names = unsafe { CStr::from_ptr(descriptor.names) }
                .to_str()
                .map_err(|_| "Provider algorithm names are not UTF-8.")?;
            let properties = if descriptor.properties.is_null() {
                ""
            } else {
                unsafe { CStr::from_ptr(descriptor.properties) }
                    .to_str()
                    .map_err(|_| "Provider properties are not UTF-8.")?
            };
            if names.len() > 4096 || properties.len() > 4096 {
                return Err("Provider capability metadata exceeds its byte limit.".into());
            }
            let aliases: Vec<String> = names.split(':').map(str::to_string).collect();
            let implemented = match service {
                "digest" => aliases.iter().any(|name| digest::canonical(name).is_ok()),
                "mac" => aliases
                    .iter()
                    .any(|name| mac::ALGORITHMS.contains(&name.as_str())),
                "kdf" => aliases
                    .iter()
                    .any(|name| kdf::ALGORITHMS.contains(&name.as_str())),
                "cipher" => aliases.iter().any(|name| cipher::canonical(name).is_ok()),
                "random" => aliases
                    .iter()
                    .any(|name| random::ALGORITHMS.contains(&name.to_ascii_uppercase().as_str())),
                "key-management" => aliases.iter().any(|name| key::canonical(name).is_ok()),
                "signature" => aliases.iter().any(|name| {
                    signature::ALGORITHMS
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(name))
                }),
                "key-agreement" => aliases.iter().any(|name| {
                    ["DH", "ECDH", "X25519", "X448"].contains(&name.to_ascii_uppercase().as_str())
                }),
                "asymmetric-cipher" => aliases.iter().any(|name| name.eq_ignore_ascii_case("RSA")),
                "kem" => aliases
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case("RSA") || kem::canonical(name).is_ok()),
                _ => false,
            };
            // These `EVP_PKEY` entries are compatibility front ends to the
            // same message authentication code and key derivation primitives.
            // The report shows one typed adapter for each primitive.
            let compatibility_adapter = if ["key-management", "signature"].contains(&service)
                && aliases
                    .iter()
                    .any(|name| ["HMAC", "CMAC"].contains(&name.as_str()))
            {
                Some("use mac adapter; EVP_PKEY compatibility entry")
            } else if ["key-management", "key-agreement"].contains(&service)
                && aliases
                    .iter()
                    .any(|name| ["HKDF", "TLS1-PRF"].contains(&name.as_str()))
            {
                Some("use kdf adapter; EVP_PKEY compatibility entry")
            } else if service == "signature"
                && aliases.iter().any(|name| {
                    ["RSA-SHA", "ECDSA-SHA", "DSA-SHA"]
                        .iter()
                        .any(|prefix| name.starts_with(prefix))
                })
            {
                // OpenSSL 3.4 composite names: one key type with one digest.
                Some(
                    "use signature adapter with its key type and digest; composite signature entry",
                )
            } else {
                None
            };
            // `TEST-RAND` drives OpenSSL's self-tests. `CRNG-TEST` is the
            // module's internal continuous health test over its entropy source.
            let diagnostic = aliases
                .iter()
                .any(|name| matches!(name.as_str(), "TEST-RAND" | "CRNG-TEST"));
            let excluded = properties.split(',').any(|part| part.trim() == "fips=no")
                || aliases.iter().any(|name| {
                    matches!(
                        name.as_str(),
                        "X25519" | "X448" | "X448MLKEM1024" | "TEST-RAND" | "CRNG-TEST"
                    )
                });
            inventory.push(Capability {
                service, names: aliases, provider_properties: properties.to_string(),
                library_support: compatibility_adapter.unwrap_or(if diagnostic { "provider-internal test generator; no production entropy adapter" } else if implemented { "implemented; see request parameter and policy limits" } else { "not implemented" }),
                approved_only_policy: if excluded { "excluded by module policy" } else { "requires operation, parameter and deployment checks; advertisement is not approval" },
            });
        }
        if !terminated {
            return Err("Provider capability table exceeds its entry limit.".into());
        }
    }
    Ok(inventory)
}
