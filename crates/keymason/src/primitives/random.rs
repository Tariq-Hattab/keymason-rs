// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::{
    Context, SecretHex, ServiceResult, checked_output_size, digest, maximum_secret,
    parameters::Parameters,
};
use crate::error::openssl_error;
use foreign_types::ForeignTypeRef;
use serde::Deserialize;
use std::ffi::{CStr, CString, c_char, c_int, c_uint};
use std::ptr::NonNull;
use zeroize::Zeroizing;

use crate::util::secret_memory::SecretBytes;

pub(crate) const ALGORITHMS: &[&str] = &["CTR-DRBG", "HASH-DRBG", "HMAC-DRBG"];

// Opaque public OpenSSL handles. The code reads only the public interface of
// the deterministic random bit generator (DRBG).
#[repr(C)]
struct EvpRand {
    private: [u8; 0],
}
#[repr(C)]
struct EvpRandContext {
    private: [u8; 0],
}
unsafe extern "C" {
    fn EVP_RAND_fetch(
        context: *mut openssl_sys::OSSL_LIB_CTX,
        algorithm: *const c_char,
        query: *const c_char,
    ) -> *mut EvpRand;
    fn EVP_RAND_free(random: *mut EvpRand);
    fn EVP_RAND_CTX_new(random: *mut EvpRand, parent: *mut EvpRandContext) -> *mut EvpRandContext;
    fn EVP_RAND_CTX_free(context: *mut EvpRandContext);
    fn EVP_RAND_CTX_get0_rand(context: *mut EvpRandContext) -> *mut EvpRand;
    fn EVP_RAND_get0_provider(random: *const EvpRand) -> *const openssl_sys::OSSL_PROVIDER;
    fn EVP_RAND_get0_name(random: *const EvpRand) -> *const c_char;
    fn EVP_RAND_is_a(random: *const EvpRand, name: *const c_char) -> c_int;
    fn EVP_RAND_CTX_settable_params(context: *mut EvpRandContext)
    -> *const openssl_sys::OSSL_PARAM;
    fn EVP_RAND_CTX_set_params(
        context: *mut EvpRandContext,
        parameters: *const openssl_sys::OSSL_PARAM,
    ) -> c_int;
    fn EVP_RAND_CTX_get_params(
        context: *mut EvpRandContext,
        parameters: *mut openssl_sys::OSSL_PARAM,
    ) -> c_int;
    fn EVP_RAND_instantiate(
        context: *mut EvpRandContext,
        strength: c_uint,
        prediction_resistance: c_int,
        personalization: *const u8,
        length: usize,
        parameters: *const openssl_sys::OSSL_PARAM,
    ) -> c_int;
    fn EVP_RAND_generate(
        context: *mut EvpRandContext,
        output: *mut u8,
        length: usize,
        strength: c_uint,
        prediction_resistance: c_int,
        additional: *const u8,
        additional_length: usize,
    ) -> c_int;
    fn EVP_RAND_uninstantiate(context: *mut EvpRandContext) -> c_int;
    fn EVP_RAND_reseed(
        context: *mut EvpRandContext,
        prediction_resistance: c_int,
        entropy: *const u8,
        entropy_length: usize,
        additional: *const u8,
        additional_length: usize,
    ) -> c_int;
    fn EVP_RAND_verify_zeroization(context: *mut EvpRandContext) -> c_int;
    fn RAND_get0_primary(context: *mut openssl_sys::OSSL_LIB_CTX) -> *mut EvpRandContext;
    fn RAND_get0_public(context: *mut openssl_sys::OSSL_LIB_CTX) -> *mut EvpRandContext;
    fn RAND_get0_private(context: *mut openssl_sys::OSSL_LIB_CTX) -> *mut EvpRandContext;
    fn RAND_priv_bytes_ex(
        context: *mut openssl_sys::OSSL_LIB_CTX,
        output: *mut u8,
        length: usize,
        strength: c_uint,
    ) -> c_int;
}

struct Random(NonNull<EvpRand>);
impl Drop for Random {
    fn drop(&mut self) {
        unsafe { EVP_RAND_free(self.0.as_ptr()) };
    }
}
struct RandomContext(NonNull<EvpRandContext>);
impl Drop for RandomContext {
    fn drop(&mut self) {
        unsafe { EVP_RAND_CTX_free(self.0.as_ptr()) };
    }
}

/// Creates the library context's primary generator if it does not exist yet.
/// An approved context must also own a primary generator from the FIPS provider.
pub(crate) fn instantiate_primary(
    context: Option<&openssl::lib_ctx::LibCtxRef>,
) -> Result<(), crate::Error> {
    require_fips_generator(context, Generator::Primary)
}

enum Generator {
    Primary,
    Public,
    Private,
}

fn require_fips_generator(
    context: Option<&openssl::lib_ctx::LibCtxRef>,
    generator: Generator,
) -> Result<(), crate::Error> {
    let library = context.map_or(std::ptr::null_mut(), ForeignTypeRef::as_ptr);
    // SAFETY: the context is borrowed or the process default. Each generator
    // belongs to that context and stays on this thread throughout the check.
    let (name, operation) = unsafe {
        match generator {
            Generator::Primary => ("primary", RAND_get0_primary(library)),
            Generator::Public => ("public", RAND_get0_public(library)),
            Generator::Private => ("private", RAND_get0_private(library)),
        }
    };
    if operation.is_null() {
        return Err(format!(
            "Cannot start the {name} generator: {}",
            openssl::error::ErrorStack::get()
        )
        .into());
    }
    let random = unsafe { EVP_RAND_CTX_get0_rand(operation) };
    if random.is_null() {
        return Err(format!("The {name} generator has no implementation.").into());
    }
    unsafe { super::service::require_fips_provider(EVP_RAND_get0_provider(random)) }.map_err(|_| {
        crate::Error::environment(
            crate::Requirement::FipsProvider,
            format!("Initialize an approved Keymason library before other OpenSSL use. The {name} generator is outside the FIPS provider."),
        )
    })
}

/// The default context's private generator belongs to the calling thread.
/// Check it at the draw even after the shared primary passed at startup.
pub(super) fn fill_private(output: &mut [u8]) -> Result<(), crate::Error> {
    require_fips_generator(None, Generator::Private)?;
    openssl::rand::rand_priv_bytes(output)
        .map_err(|error| format!("Failed to generate random key material: {error}").into())
}

/// Check the calling thread's public generator before the provider self-test.
pub(crate) fn fill_public(output: &mut [u8]) -> Result<(), crate::Error> {
    require_fips_generator(None, Generator::Public)?;
    openssl::rand::rand_bytes(output).map_err(|error| {
        format!("FIPS provider not active: random generation failed: {error}").into()
    })
}

#[cfg(test)]
#[test]
fn unrestricted_generators_are_rejected_for_approved_use() {
    let isolated = openssl::lib_ctx::LibCtx::new().unwrap();
    let _default = openssl::provider::Provider::load(Some(&isolated), "default").unwrap();
    for generator in [Generator::Primary, Generator::Public, Generator::Private] {
        let error = require_fips_generator(Some(&isolated), generator).unwrap_err();
        assert!(
            error.message().contains("outside the FIPS provider"),
            "{error}"
        );
    }
}

fn check_random_context(
    context: &Context,
    operation: *mut EvpRandContext,
    expected_name: Option<&CStr>,
) -> Result<(), crate::Error> {
    if operation.is_null() {
        return Err("Random context is unavailable.".into());
    }
    let actual = unsafe { EVP_RAND_CTX_get0_rand(operation) };
    if actual.is_null() {
        return Err("Random context has no algorithm.".into());
    }
    unsafe {
        let observed = EVP_RAND_get0_name(actual);
        if observed.is_null()
            || CStr::from_ptr(observed).to_bytes().is_empty()
            || EVP_RAND_get0_provider(actual) != context.provider_ptr()
            || expected_name.is_some_and(|name| EVP_RAND_is_a(actual, name.as_ptr()) != 1)
        {
            return Err("Random context selected an unexpected algorithm or provider.".into());
        }
    }
    Ok(())
}

/// Draws `length` bytes at `strength` bits from the private generator of
/// `context`, which comes from the context's own provider.
pub(super) fn private_bytes(
    context: &Context,
    length: usize,
    strength: u32,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    let private = unsafe { RAND_get0_private(context.lib_ctx().as_ptr()) };
    check_random_context(context, private, None)?;
    let mut output = Zeroizing::new(vec![0u8; length]);
    if unsafe {
        RAND_priv_bytes_ex(
            context.lib_ctx().as_ptr(),
            output.as_mut_ptr(),
            output.len(),
            strength,
        )
    } != 1
    {
        return Err(openssl_error("private random generation"));
    }
    check_random_context(context, private, None)?;
    Ok(output)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) output_bytes: usize,
    pub(crate) strength_bits: u32,
    pub(crate) digest: Option<String>,
    pub(crate) cipher: Option<String>,
    pub(crate) personalization_hex: Option<SecretHex>,
    pub(crate) additional_input_hex: Option<SecretHex>,
    #[serde(default)]
    pub(crate) prediction_resistance: bool,
    /// Reseed with entropy from the parent generator before producing bytes.
    #[serde(default)]
    pub(crate) reseed: bool,
    pub(crate) reseed_additional_input_hex: Option<SecretHex>,
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    checked_output_size(request.output_bytes)?;
    if !request.reseed && request.reseed_additional_input_hex.is_some() {
        return Err("reseed_additional_input_hex requires reseed=true.".into());
    }
    if ![112, 128, 192, 256].contains(&request.strength_bits) {
        return Err("DRBG strength_bits must be 112, 128, 192 or 256; this is a requested algorithm strength, not measured entropy.".into());
    }
    let algorithm = request.algorithm.to_ascii_uppercase();
    if !ALGORITHMS.contains(&algorithm.as_str()) {
        return Err("Unsupported DRBG algorithm. Use CTR-DRBG, HASH-DRBG, or HMAC-DRBG.".into());
    }
    let mut parameters = Parameters::default();
    parameters.text(c"properties", context.property_query())?;
    if algorithm == "CTR-DRBG" {
        if request.digest.is_some() {
            return Err("CTR-DRBG does not accept a digest.".into());
        }
        let cipher = request
            .cipher
            .as_deref()
            .ok_or("CTR-DRBG requires a cipher.")?
            .to_ascii_uppercase();
        if !["AES-128-CTR", "AES-192-CTR", "AES-256-CTR"].contains(&cipher.as_str()) {
            return Err("CTR-DRBG requires AES-128/192/256-CTR.".into());
        }
        parameters.text(c"cipher", &cipher)?;
        parameters.integer(c"use_derivation_function", 1);
    } else {
        if request.cipher.is_some() {
            return Err("Hash/HMAC DRBG does not accept a cipher.".into());
        }
        let name = digest::canonical(
            request
                .digest
                .as_deref()
                .ok_or("Hash/HMAC DRBG requires a digest.")?,
        )?;
        if name.starts_with("SHAKE-") || name.starts_with("KECCAK-") {
            return Err("DRBG requires a fixed-length digest.".into());
        }
        if context.approved_only
            && !["SHA1", "SHA2-256", "SHA2-512", "SHA3-256", "SHA3-512"].contains(&name)
        {
            return Err(
                "Digest is outside certificate #5586's approved Hash/HMAC DRBG choices.".into(),
            );
        }
        // Verify that this primitive can be fetched in this context.
        let _digest = digest::fetch(context, name)?;
        parameters.text(c"digest", name)?;
        if algorithm == "HMAC-DRBG" {
            parameters.text(c"mac", "HMAC")?;
        }
    }
    let personalization = request
        .personalization_hex
        .as_ref()
        .map(|value| value.decode(maximum_secret()?))
        .transpose()?
        .unwrap_or_else(SecretBytes::empty);
    let additional = request
        .additional_input_hex
        .as_ref()
        .map(|value| value.decode(maximum_secret()?))
        .transpose()?
        .unwrap_or_else(SecretBytes::empty);
    let reseed_additional = request
        .reseed_additional_input_hex
        .as_ref()
        .map(|value| value.decode(maximum_secret()?))
        .transpose()?
        .unwrap_or_else(SecretBytes::empty);
    let name = CString::new(algorithm).map_err(|_| "DRBG name contains a NUL byte.")?;
    let query = CString::new(context.property_query()).map_err(|_| "Invalid provider query.")?;
    // SAFETY: the library context that holds them remains alive until all child objects drop.
    let fetched =
        unsafe { EVP_RAND_fetch(context.lib_ctx().as_ptr(), name.as_ptr(), query.as_ptr()) };
    let fetched = Random(NonNull::new(fetched).ok_or_else(|| openssl_error("DRBG fetch"))?);
    let parent = unsafe { RAND_get0_primary(context.lib_ctx().as_ptr()) };
    if parent.is_null() {
        return Err(openssl_error("parent DRBG initialization"));
    }
    let operation = unsafe { EVP_RAND_CTX_new(fetched.0.as_ptr(), parent) };
    let operation = RandomContext(
        NonNull::new(operation).ok_or_else(|| openssl_error("DRBG context allocation"))?,
    );
    parameters.validate_supported(unsafe { EVP_RAND_CTX_settable_params(operation.0.as_ptr()) })?;
    if parameters.with(|parameters| unsafe {
        EVP_RAND_CTX_set_params(operation.0.as_ptr(), parameters.as_ptr())
    }) != 1
    {
        return Err(openssl_error("DRBG configuration"));
    }
    let mut maximum_strength = 0u32;
    let mut maximum_request = 0usize;
    let mut maximum_personalization = 0usize;
    let mut maximum_additional = 0usize;
    let mut selected_primitive = [0u8; 128];
    let primitive_parameter = if request.algorithm.eq_ignore_ascii_case("CTR-DRBG") {
        c"cipher"
    } else {
        c"digest"
    };
    let mut query_parameters = unsafe {
        [
            openssl_sys::OSSL_PARAM_construct_uint(c"strength".as_ptr(), &mut maximum_strength),
            super::parameters::OSSL_PARAM_construct_size_t(
                c"max_request".as_ptr(),
                &mut maximum_request,
            ),
            super::parameters::OSSL_PARAM_construct_size_t(
                c"max_perslen".as_ptr(),
                &mut maximum_personalization,
            ),
            super::parameters::OSSL_PARAM_construct_size_t(
                c"max_adinlen".as_ptr(),
                &mut maximum_additional,
            ),
            super::parameters::OSSL_PARAM_construct_utf8_string(
                primitive_parameter.as_ptr(),
                selected_primitive.as_mut_ptr().cast(),
                selected_primitive.len(),
            ),
            openssl_sys::OSSL_PARAM_construct_end(),
        ]
    };
    if unsafe { EVP_RAND_CTX_get_params(operation.0.as_ptr(), query_parameters.as_mut_ptr()) } != 1
        || maximum_strength == 0
        || maximum_request == 0
    {
        return Err("DRBG did not report valid strength and request limits.".into());
    }
    if request.strength_bits > maximum_strength {
        return Err(format!(
            "Requested DRBG strength exceeds the selected primitive's {maximum_strength}-bit limit."
        )
        .into());
    }
    if personalization.len() > maximum_personalization {
        return Err("DRBG personalization exceeds the selected primitive's limit.".into());
    }
    if additional.len() > maximum_additional || reseed_additional.len() > maximum_additional {
        return Err("DRBG additional input exceeds the selected primitive's limit.".into());
    }
    if request.output_bytes > maximum_request
        && (request.prediction_resistance || !additional.is_empty())
    {
        return Err(
            "A multi-request DRBG output cannot replay additional input or prediction resistance."
                .into(),
        );
    }
    let personalization = personalization.expose();
    if unsafe {
        EVP_RAND_instantiate(
            operation.0.as_ptr(),
            request.strength_bits,
            i32::from(request.prediction_resistance),
            personalization.as_ptr(),
            personalization.len(),
            std::ptr::null(),
        )
    } != 1
    {
        return Err(openssl_error("DRBG instantiation"));
    }
    drop(personalization);
    check_random_context(context, operation.0.as_ptr(), Some(name.as_c_str()))?;
    let primitive = CStr::from_bytes_until_nul(&selected_primitive)
        .map_err(|_| "DRBG primitive name is not terminated.")?
        .to_str()
        .map_err(|_| "DRBG primitive name is not UTF-8.")?;
    if primitive_parameter == c"cipher" {
        let requested = request.cipher.as_deref().ok_or("Missing DRBG cipher.")?;
        if !primitive.eq_ignore_ascii_case(requested) {
            return Err("DRBG selected an unexpected cipher.".into());
        }
        let _observed = super::cipher::fetch(context, primitive)?;
    } else {
        if digest::canonical(primitive)?
            != digest::canonical(request.digest.as_deref().ok_or("Missing DRBG digest.")?)?
        {
            return Err("DRBG selected an unexpected digest.".into());
        }
        let _observed = digest::fetch(context, primitive)?;
    }
    if request.reseed {
        let reseed_additional = reseed_additional.expose();
        // NULL entropy makes OpenSSL obtain entropy from its configured parent.
        // Caller-provided additional input is never represented as entropy.
        if unsafe {
            EVP_RAND_reseed(
                operation.0.as_ptr(),
                i32::from(request.prediction_resistance),
                std::ptr::null(),
                0,
                reseed_additional.as_ptr(),
                reseed_additional.len(),
            )
        } != 1
        {
            return Err(openssl_error("DRBG reseed"));
        }
    }
    let mut output = Zeroizing::new(vec![0u8; request.output_bytes]);
    let additional = additional.expose();
    for chunk in output.chunks_mut(maximum_request) {
        if unsafe {
            EVP_RAND_generate(
                operation.0.as_ptr(),
                chunk.as_mut_ptr(),
                chunk.len(),
                request.strength_bits,
                i32::from(request.prediction_resistance),
                additional.as_ptr(),
                additional.len(),
            )
        } != 1
        {
            return Err(openssl_error("random generation"));
        }
    }
    // OpenSSL's public zeroization check covers this DRBG's provider state.
    // Copies in the process, the caller, the system or the parent DRBG are
    // outside its reach.
    if unsafe { EVP_RAND_uninstantiate(operation.0.as_ptr()) } != 1
        || unsafe { EVP_RAND_verify_zeroization(operation.0.as_ptr()) } != 1
    {
        return Err("DRBG state zeroization check failed; output was withheld.".into());
    }
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode_secret(&output)?,
    })
}

#[cfg(test)]
mod tests {
    use super::super::maximum_input;
    use super::*;
    use crate::primitives::random;
    use crate::primitives::test_utils::{bytes, context, request};
    use serde_json::{Value, json};
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};
    use std::thread;

    const UNRESTRICTED_DIGESTS: &[(&str, u32)] = &[
        ("SHA1", 128),
        ("SHA2-224", 192),
        ("SHA2-256", 256),
        ("SHA2-384", 256),
        ("SHA2-512", 256),
        ("SHA2-512/224", 192),
        ("SHA2-512/256", 256),
        ("SHA3-224", 192),
        ("SHA3-256", 256),
        ("SHA3-384", 256),
        ("SHA3-512", 256),
    ];

    const APPROVED_ONLY_DIGESTS: &[(&str, u32)] = &[
        ("SHA1", 128),
        ("SHA2-256", 256),
        ("SHA2-512", 256),
        ("SHA3-256", 256),
        ("SHA3-512", 256),
    ];

    fn parse(value: Value) -> Request {
        serde_json::from_value(value).expect("valid random request")
    }

    fn generated(result: ServiceResult) -> Vec<u8> {
        match result {
            ServiceResult::Bytes { data_hex } => {
                hex::decode(data_hex.0.as_bytes()).expect("provider returned hexadecimal bytes")
            }
            _ => panic!("expected random bytes"),
        }
    }

    fn execute_bytes(value: Value, context: &Context) -> Result<Vec<u8>, crate::Error> {
        execute(&parse(value), context).map(generated)
    }

    fn request_for(algorithm: &str, primitive: &str, strength: u32, output: usize) -> Value {
        if algorithm == "CTR-DRBG" {
            json!({
                "algorithm": algorithm,
                "cipher": primitive,
                "output_bytes": output,
                "strength_bits": strength
            })
        } else {
            json!({
                "algorithm": algorithm,
                "digest": primitive,
                "output_bytes": output,
                "strength_bits": strength
            })
        }
    }

    #[test]
    fn every_exposed_drbg_primitive_runs_at_each_supported_strength() {
        let exposed_fixed_digests: HashSet<&str> = digest::ALGORITHMS
            .iter()
            .copied()
            .filter(|name| !name.starts_with("SHAKE-") && !name.starts_with("KECCAK-"))
            .collect();
        assert_eq!(
            UNRESTRICTED_DIGESTS
                .iter()
                .map(|(name, _)| *name)
                .collect::<HashSet<_>>(),
            exposed_fixed_digests
        );
        for approved_only in [false, true] {
            let context = context(approved_only);
            for (cipher, maximum_strength) in [
                ("AES-128-CTR", 128),
                ("AES-192-CTR", 192),
                ("AES-256-CTR", 256),
            ] {
                for strength in [112, 128, 192, 256]
                    .into_iter()
                    .filter(|strength| *strength <= maximum_strength)
                {
                    assert_eq!(
                        execute_bytes(request_for("CTR-DRBG", cipher, strength, 19), &context)
                            .expect("CTR-DRBG configuration")
                            .len(),
                        19
                    );
                }
            }

            let digests = if approved_only {
                APPROVED_ONLY_DIGESTS
            } else {
                UNRESTRICTED_DIGESTS
            };
            for algorithm in ["HASH-DRBG", "HMAC-DRBG"] {
                for &(digest, maximum_strength) in digests {
                    for strength in [112, 128, 192, 256]
                        .into_iter()
                        .filter(|strength| *strength <= maximum_strength)
                    {
                        assert_eq!(
                            execute_bytes(request_for(algorithm, digest, strength, 19), &context)
                                .unwrap_or_else(|error| {
                                    panic!("{algorithm} with {digest} failed: {error}")
                                })
                                .len(),
                            19
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn invalid_drbg_algorithms_primitives_and_strengths_fail() {
        let unrestricted = context(false);
        let approved_only = context(true);

        for algorithm in ["TEST-RAND", "CRNG-TEST", "SEED-SRC", "JITTER"] {
            assert!(
                execute_bytes(
                    json!({"algorithm":algorithm,"output_bytes":16,"strength_bits":128}),
                    &unrestricted
                )
                .is_err()
            );
        }
        for value in [
            json!({"algorithm":"CTR-DRBG","output_bytes":16,"strength_bits":128}),
            json!({"algorithm":"CTR-DRBG","cipher":"AES-256-CBC","output_bytes":16,"strength_bits":128}),
            json!({"algorithm":"CTR-DRBG","cipher":"AES-256-CTR","digest":"SHA2-256","output_bytes":16,"strength_bits":128}),
            json!({"algorithm":"HASH-DRBG","output_bytes":16,"strength_bits":128}),
            json!({"algorithm":"HMAC-DRBG","digest":"SHAKE-256","output_bytes":16,"strength_bits":128}),
            json!({"algorithm":"HASH-DRBG","digest":"SHA2-256","cipher":"AES-256-CTR","output_bytes":16,"strength_bits":128}),
        ] {
            assert!(execute_bytes(value, &unrestricted).is_err());
        }

        for &(digest, _) in UNRESTRICTED_DIGESTS {
            if !APPROVED_ONLY_DIGESTS
                .iter()
                .any(|(allowed, _)| *allowed == digest)
            {
                for algorithm in ["HASH-DRBG", "HMAC-DRBG"] {
                    assert!(
                        execute_bytes(request_for(algorithm, digest, 112, 16), &approved_only)
                            .is_err()
                    );
                }
            }
        }

        for strength in [0, 111, 129, 257, u32::MAX] {
            assert!(
                execute_bytes(
                    request_for("CTR-DRBG", "AES-256-CTR", strength, 16),
                    &unrestricted
                )
                .is_err()
            );
        }
        for value in [
            request_for("CTR-DRBG", "AES-128-CTR", 192, 16),
            request_for("CTR-DRBG", "AES-192-CTR", 256, 16),
            request_for("HASH-DRBG", "SHA1", 192, 16),
            request_for("HMAC-DRBG", "SHA2-224", 256, 16),
        ] {
            let error = execute_bytes(value, &unrestricted).expect_err("excess strength must fail");
            assert!(
                error.message().contains("selected primitive"),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn output_and_secret_input_bounds_are_enforced() {
        let context = context(true);
        for output_bytes in [0, maximum_input().expect("input limit") + 1] {
            assert!(
                execute_bytes(
                    request_for("CTR-DRBG", "AES-256-CTR", 256, output_bytes),
                    &context
                )
                .is_err()
            );
        }

        for output_bytes in [1, 65_536, 65_537] {
            assert_eq!(
                execute_bytes(
                    request_for("CTR-DRBG", "AES-256-CTR", 256, output_bytes),
                    &context
                )
                .expect("bounded exact-length output")
                .len(),
                output_bytes
            );
        }

        for extra in [
            json!({"additional_input_hex":"00"}),
            json!({"prediction_resistance":true}),
        ] {
            let mut value = request_for("CTR-DRBG", "AES-256-CTR", 256, 65_537);
            value
                .as_object_mut()
                .expect("request object")
                .extend(extra.as_object().expect("extra object").clone());
            assert!(execute_bytes(value, &context).is_err());
        }

        let too_long = "00".repeat(maximum_secret().expect("secret limit") + 1);
        for value in [
            json!({"algorithm":"HASH-DRBG","digest":"SHA2-256","output_bytes":16,"strength_bits":256,"personalization_hex":too_long.clone()}),
            json!({"algorithm":"HASH-DRBG","digest":"SHA2-256","output_bytes":16,"strength_bits":256,"additional_input_hex":too_long.clone()}),
            json!({"algorithm":"HASH-DRBG","digest":"SHA2-256","output_bytes":16,"strength_bits":256,"reseed":true,"reseed_additional_input_hex":too_long}),
        ] {
            assert!(execute_bytes(value, &context).is_err());
        }
        for value in [
            json!({"algorithm":"HASH-DRBG","digest":"SHA2-256","output_bytes":16,"strength_bits":256,"personalization_hex":"0"}),
            json!({"algorithm":"HASH-DRBG","digest":"SHA2-256","output_bytes":16,"strength_bits":256,"additional_input_hex":"zz"}),
            json!({"algorithm":"HASH-DRBG","digest":"SHA2-256","output_bytes":16,"strength_bits":256,"reseed":true,"reseed_additional_input_hex":"zz"}),
        ] {
            assert!(execute_bytes(value, &context).is_err());
        }
    }

    #[test]
    fn reseed_prediction_resistance_and_additional_inputs_run_for_each_drbg() {
        for approved_only in [false, true] {
            let context = context(approved_only);
            for (algorithm, primitive) in [
                ("CTR-DRBG", "AES-256-CTR"),
                ("HASH-DRBG", "SHA2-256"),
                ("HMAC-DRBG", "SHA2-512"),
            ] {
                let mut value = request_for(algorithm, primitive, 256, 32);
                let object = value.as_object_mut().expect("request object");
                object.insert("prediction_resistance".into(), json!(true));
                object.insert("reseed".into(), json!(true));
                object.insert("personalization_hex".into(), json!("01020304"));
                object.insert("additional_input_hex".into(), json!("05060708"));
                object.insert("reseed_additional_input_hex".into(), json!("090a0b0c"));
                let first = execute_bytes(value.clone(), &context).expect("first DRBG generation");
                let second = execute_bytes(value, &context).expect("second DRBG generation");
                assert_eq!(first.len(), 32);
                assert_eq!(second.len(), 32);
                assert!(first != second, "repeated DRBG output for {algorithm}");
            }
        }

        let context = context(false);
        assert!(
            execute_bytes(
                json!({
                    "algorithm":"HASH-DRBG",
                    "digest":"SHA2-256",
                    "output_bytes":16,
                    "strength_bits":256,
                    "reseed_additional_input_hex":"00"
                }),
                &context
            )
            .is_err()
        );
    }

    #[test]
    fn concurrent_independent_contexts_return_distinct_exact_length_outputs() {
        const WORKERS: usize = 6;
        crate::provider::init::ensure_test_fips_initialized();
        let barrier = Arc::new(Barrier::new(WORKERS));
        let mut workers = Vec::with_capacity(WORKERS);
        for index in 0..WORKERS {
            let barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                let approved_only = index % 2 == 1;
                let context = context(approved_only);
                let (algorithm, primitive) = match index % 3 {
                    0 => ("CTR-DRBG", "AES-256-CTR"),
                    1 => ("HASH-DRBG", "SHA2-256"),
                    _ => ("HMAC-DRBG", "SHA2-512"),
                };
                let mut value = request_for(algorithm, primitive, 256, 32);
                let object = value.as_object_mut().expect("request object");
                object.insert("prediction_resistance".into(), json!(true));
                object.insert("reseed".into(), json!(true));
                barrier.wait();
                execute_bytes(value, &context).expect("concurrent DRBG generation")
            }));
        }

        let outputs: Vec<Vec<u8>> = workers
            .into_iter()
            .map(|worker| worker.join().expect("random worker did not panic"))
            .collect();
        assert!(outputs.iter().all(|output| output.len() == 32));
        assert_eq!(outputs.iter().collect::<HashSet<_>>().len(), WORKERS);
    }

    #[test]
    fn drbg_operations_and_approved_only_prf_rejection() {
        for approved_only in [false, true] {
            let context = context(approved_only);
            for (algorithm, digest, cipher) in [
                ("CTR-DRBG", None, Some("AES-256-CTR")),
                ("HASH-DRBG", Some("SHA256"), None),
                ("HMAC-DRBG", Some("SHA512"), None),
            ] {
                let request: random::Request = request(
                    json!({"algorithm":algorithm,"digest":digest,"cipher":cipher,"output_bytes":64,"strength_bits":256}),
                );
                assert_eq!(
                    bytes(random::execute(&request, &context).unwrap()).len(),
                    64
                );
            }
        }
        let request: random::Request = request(
            json!({"algorithm":"HASH-DRBG","digest":"SHA384","output_bytes":32,"strength_bits":256}),
        );
        assert!(
            random::execute(&request, &context(true))
                .err()
                .expect("operation must fail")
                .message()
                .contains("approved")
        );
        assert_eq!(
            bytes(random::execute(&request, &context(false)).unwrap()).len(),
            32
        );
    }
}
