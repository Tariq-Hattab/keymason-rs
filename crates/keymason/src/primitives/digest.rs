// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use foreign_types::ForeignTypeRef;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::md_ctx::MdCtxRef;
use serde::Deserialize;
use std::ffi::{CStr, CString};
use zeroize::Zeroizing;

use super::{Context, SecretHex, ServiceResult, checked_output_size, maximum_input};

pub(super) const ALGORITHMS: &[&str] = &[
    "SHA1",
    "SHA2-224",
    "SHA2-256",
    "SHA2-384",
    "SHA2-512",
    "SHA2-512/224",
    "SHA2-512/256",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "SHAKE-128",
    "SHAKE-256",
    "KECCAK-KMAC-128",
    "KECCAK-KMAC-256",
];

pub(crate) fn canonical(name: &str) -> Result<&'static str, crate::Error> {
    let normalized = name.to_ascii_uppercase();
    let alias = match normalized.as_str() {
        "SHA224" | "SHA-224" => "SHA2-224",
        "SHA256" | "SHA-256" => "SHA2-256",
        "SHA384" | "SHA-384" => "SHA2-384",
        "SHA512" | "SHA-512" => "SHA2-512",
        "SHA-1" => "SHA1",
        "SHAKE128" => "SHAKE-128",
        "SHAKE256" => "SHAKE-256",
        "SHA512-224" => "SHA2-512/224",
        "SHA512-256" => "SHA2-512/256",
        other => other,
    };
    ALGORITHMS
        .iter()
        .copied()
        .find(|candidate| *candidate == alias)
        .ok_or_else(|| "Unsupported provider digest name.".into())
}

unsafe extern "C" {
    pub(crate) fn EVP_MD_get0_provider(
        digest: *const openssl_sys::EVP_MD,
    ) -> *const openssl_sys::OSSL_PROVIDER;
    pub(crate) fn EVP_MD_get0_name(
        digest: *const openssl_sys::EVP_MD,
    ) -> *const std::os::raw::c_char;
    pub(crate) fn EVP_MD_is_a(
        digest: *const openssl_sys::EVP_MD,
        name: *const std::os::raw::c_char,
    ) -> std::os::raw::c_int;
}

pub(super) fn fetch(context: &Context, algorithm: &str) -> Result<Md, crate::Error> {
    let algorithm = canonical(algorithm)?;
    if context.approved_only && algorithm.starts_with("KECCAK-KMAC") {
        return Err(
            "KECCAK-KMAC digests are internal parts of KMAC. Approved-only mode offers KMAC itself."
                .into(),
        );
    }
    let digest = Md::fetch(
        Some(context.lib_ctx()),
        algorithm,
        Some(context.property_query()),
    )
    .map_err(|error| format!("Cannot fetch the requested digest: {error}"))?;
    check(context, &digest, algorithm)?;
    Ok(digest)
}

fn check(context: &Context, digest: &MdRef, algorithm: &str) -> Result<(), crate::Error> {
    let name = CString::new(algorithm).map_err(|_| "Digest name contains a NUL byte.")?;
    // SAFETY: fetched digest/context remain alive. Getters return borrowed metadata.
    unsafe {
        let observed = EVP_MD_get0_name(digest.as_ptr());
        if observed.is_null()
            || CStr::from_ptr(observed).to_bytes().is_empty()
            || EVP_MD_get0_provider(digest.as_ptr()) != context.provider_ptr()
            || EVP_MD_is_a(digest.as_ptr(), name.as_ptr()) != 1
        {
            return Err("Digest service selected an unexpected algorithm or provider.".into());
        }
    }
    Ok(())
}

pub(super) fn check_operation(
    context: &Context,
    operation: &MdCtxRef,
    algorithm: &str,
) -> Result<(), crate::Error> {
    let actual = unsafe { openssl_sys::EVP_MD_CTX_get0_md(operation.as_ptr()) };
    if actual.is_null() {
        return Err("Digest context has no algorithm.".into());
    }
    check(
        context,
        unsafe { MdRef::from_ptr(actual.cast_mut()) },
        algorithm,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) data_hex: SecretHex,
    pub(crate) output_bytes: Option<usize>,
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    let algorithm = canonical(&request.algorithm)?;
    let variable = algorithm.starts_with("SHAKE-") || algorithm.starts_with("KECCAK-KMAC-");
    let digest = fetch(context, algorithm)?;
    let length = match (variable, request.output_bytes) {
        (true, Some(length)) => length,
        (true, None) => return Err("An extendable-output digest requires output_bytes.".into()),
        (false, Some(length)) if length != digest.size() => {
            return Err(
                "Fixed-length digest output_bytes must equal the algorithm's digest size.".into(),
            );
        }
        (false, _) => digest.size(),
    };
    checked_output_size(length)?;
    let input = request.data_hex.decode_bulk(maximum_input()?)?;
    let mut operation = MdCtx::new().map_err(|error| error.to_string())?;
    operation
        .digest_init(&digest)
        .map_err(|error| error.to_string())?;
    operation
        .digest_update(&input.expose())
        .map_err(|error| error.to_string())?;
    check_operation(context, &operation, algorithm)?;
    let mut result = Zeroizing::new(vec![0u8; length]);
    if variable {
        operation
            .digest_final_xof(&mut result)
            .map_err(|error| error.to_string())?;
    } else if operation
        .digest_final(&mut result)
        .map_err(|error| error.to_string())?
        != length
    {
        return Err("Digest service returned an unexpected output length.".into());
    }
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode(&result),
    })
}

#[cfg(test)]
mod tests {
    use crate::primitives::test_utils::{bytes, context, request};
    use crate::primitives::{ServiceResult, digest, maximum_input};
    use serde_json::json;

    #[test]
    fn all_public_sha_digest_services_match_upstream_known_answers() {
        #[derive(serde::Deserialize)]
        struct Vector {
            request: digest::Request,
            expected_hex: String,
        }
        #[derive(serde::Deserialize)]
        struct Vectors {
            vectors: Vec<Vector>,
        }
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../tests/vectors/openssl-digest-services.json"
        ))
        .unwrap();
        assert_eq!(vectors.vectors.len(), 13);
        for approved_only in [false, true] {
            let context = context(approved_only);
            for vector in &vectors.vectors {
                let output = bytes(digest::execute(&vector.request, &context).unwrap());
                assert_eq!(
                    hex::encode(&*output.expose()),
                    vector.expected_hex,
                    "{} approved_only={approved_only}",
                    vector.request.algorithm
                );
            }
        }
    }

    #[test]
    fn digest_inventory_aliases_resolve_to_the_declared_canonical_names() {
        for &algorithm in digest::ALGORITHMS {
            assert_eq!(digest::canonical(algorithm).unwrap(), algorithm);
        }
        for (alias, expected) in [
            ("sha-1", "SHA1"),
            ("sha224", "SHA2-224"),
            ("sha-224", "SHA2-224"),
            ("sha256", "SHA2-256"),
            ("sha-256", "SHA2-256"),
            ("sha384", "SHA2-384"),
            ("sha-384", "SHA2-384"),
            ("sha512", "SHA2-512"),
            ("sha-512", "SHA2-512"),
            ("sha512-224", "SHA2-512/224"),
            ("sha512-256", "SHA2-512/256"),
            ("shake128", "SHAKE-128"),
            ("shake256", "SHAKE-256"),
        ] {
            assert_eq!(digest::canonical(alias).unwrap(), expected, "alias={alias}");
        }
        assert!(digest::canonical("sha2-999").is_err());
    }

    /// Bulk payloads use the input byte limit while key buffers remain locked.
    #[test]
    fn a_four_megabyte_digest_request_is_accepted_with_locking_enabled() {
        crate::set_secret_memory_locking(true);
        let context = context(false);
        let payload = "00".repeat(4 * 1024 * 1024);
        let large: digest::Request = request(json!({"algorithm": "SHA2-256", "data_hex": payload}));
        match digest::execute(&large, &context).expect("a 4 MiB payload is accepted") {
            ServiceResult::Bytes { data_hex } => assert_eq!(data_hex.0.len(), 64),
            _ => panic!("Expected digest bytes"),
        }
    }

    #[test]
    fn extendable_digest_output_bounds_are_enforced_in_both_profiles() {
        let maximum = maximum_input().unwrap();
        for approved_only in [false, true] {
            let context = context(approved_only);
            for algorithm in ["SHAKE128", "SHAKE256"] {
                let minimum: digest::Request =
                    request(json!({"algorithm":algorithm,"data_hex":"00","output_bytes":1}));
                match digest::execute(&minimum, &context).unwrap() {
                    ServiceResult::Bytes { data_hex } => assert_eq!(data_hex.0.len(), 2),
                    _ => panic!("Expected digest bytes"),
                }
                for invalid in [0, maximum + 1] {
                    let rejected: digest::Request = request(
                        json!({"algorithm":algorithm,"data_hex":"00","output_bytes":invalid}),
                    );
                    assert!(
                        digest::execute(&rejected, &context).is_err(),
                        "{algorithm} approved_only={approved_only} output_bytes={invalid} must fail"
                    );
                }
            }

            let maximum_request: digest::Request =
                request(json!({"algorithm":"SHAKE128","data_hex":"","output_bytes":maximum}));
            match digest::execute(&maximum_request, &context).unwrap() {
                ServiceResult::Bytes { data_hex } => {
                    assert_eq!(data_hex.0.len(), maximum.checked_mul(2).unwrap())
                }
                _ => panic!("Expected digest bytes"),
            }

            let missing: digest::Request = request(json!({"algorithm":"SHAKE128","data_hex":"00"}));
            assert!(
                digest::execute(&missing, &context)
                    .err()
                    .expect("missing output length must fail")
                    .message()
                    .contains("requires output_bytes")
            );
            let wrong_fixed: digest::Request =
                request(json!({"algorithm":"SHA256","data_hex":"00","output_bytes":31}));
            assert!(
                digest::execute(&wrong_fixed, &context)
                    .err()
                    .expect("wrong fixed output length must fail")
                    .message()
                    .contains("must equal")
            );
        }

        for algorithm in ["KECCAK-KMAC-128", "KECCAK-KMAC-256"] {
            let request: digest::Request =
                request(json!({"algorithm":algorithm,"data_hex":"00","output_bytes":1}));
            match digest::execute(&request, &context(false)).unwrap() {
                ServiceResult::Bytes { data_hex } => assert_eq!(data_hex.0.len(), 2),
                _ => panic!("Expected digest bytes"),
            }
        }
    }

    #[test]
    fn sha256_and_sha3_256_abc_known_answers_in_both_contexts() {
        // The SHA examples of the National Institute of Standards and
        // Technology (NIST). OpenSSL's `evpdigest_sha*.txt` vectors include
        // them too.
        for approved_only in [false, true] {
            let context = context(approved_only);
            for (algorithm, expected) in [
                (
                    "SHA2-256",
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                ),
                (
                    "SHA3-256",
                    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
                ),
            ] {
                let result = digest::execute(
                    &request(json!({"algorithm":algorithm,"data_hex":"616263"})),
                    &context,
                )
                .unwrap();
                assert_eq!(&*bytes(result).expose(), &hex::decode(expected).unwrap());
            }
        }
    }
}
