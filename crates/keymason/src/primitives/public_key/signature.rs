// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::key;
use crate::error::openssl_error;
use crate::primitives::parameters::Parameters;
use crate::primitives::{Context, SecretHex, ServiceResult, digest, maximum_input};
use crate::util::secret_memory::SecretBytes;
use foreign_types::ForeignTypeRef;
use openssl::hash::MessageDigest;
use openssl::md_ctx::MdCtx;
use openssl::pkey::{HasPublic, PKeyRef, Private, Public};
use openssl::sign::Verifier;
use serde::Deserialize;
use std::ffi::{CString, c_char, c_int};
use std::io::Read;
use std::ptr;
use zeroize::Zeroizing;

pub(crate) const ALGORITHMS: &[&str] = &[
    "RSA",
    "RSA-PSS",
    "ECDSA",
    "DSA",
    "ED25519",
    "ED448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
    "ED25519ph",
    "ED448ph",
];
/// Request for Comments (RFC) 8032: Ed25519ph prehashes with SHA-512, and
/// Ed448ph with `SHAKE256`, both to 64 bytes.
#[cfg(not(keymason_docs))]
const HASH_EDDSA_PREHASH_BYTES: usize = 64;
/// FIPS 204 and FIPS 205: a context string has at most 255 bytes.
const MAX_CONTEXT_BYTES: usize = 255;
/// The longest DER signature of P-384 with the Elliptic Curve Digital
/// Signature Algorithm (ECDSA), in bytes.
pub const MAX_P384_SIGNATURE_BYTES: usize = 104;

pub(crate) fn sign_p384_sha384(
    key: &PKeyRef<Private>,
    data: &[u8],
    approved_only: bool,
) -> Result<crate::util::secret_memory::SecretBytes, crate::Error> {
    let private = Zeroizing::new(
        key.private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?,
    );
    let private = Zeroizing::new(
        std::str::from_utf8(&private)
            .map_err(|_| "Private PEM is not UTF-8.")?
            .to_string(),
    );
    let context = Context::new(approved_only)?;
    let request = Request {
        algorithm: "ECDSA".into(),
        action: Action::Sign,
        key_pem: private,
        data_hex: SecretHex::encode(data),
        signature_hex: None,
        digest: Some("SHA384".into()),
        padding: None,
        salt_bytes: None,
        prehashed: false,
        ffc_validation: None,
        context_hex: None,
    };
    let ServiceResult::Bytes { data_hex } = execute(&request, &context)? else {
        return Err("Signature service returned an unexpected result.".into());
    };
    data_hex.decode(MAX_P384_SIGNATURE_BYTES)
}

/// Verifies a P-384/SHA-384 signature while reading the message in bounded chunks.
pub(crate) fn verify_p384_sha384(
    key: &PKeyRef<Public>,
    signature: &[u8],
    reader: &mut dyn Read,
) -> Result<(bool, u64), crate::Error> {
    let mut verifier = Verifier::new(MessageDigest::sha384(), key)
        .map_err(|error| format!("Failed to create verifier: {error}"))?;
    let mut buffer = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0u64;
    loop {
        let length = reader
            .read(&mut buffer)
            .map_err(|error| format!("Read failed: {error}"))?;
        if length == 0 {
            break;
        }
        total = total
            .checked_add(length as u64)
            .ok_or_else(|| "Input byte count overflow.".to_string())?;
        verifier
            .update(&buffer[..length])
            .map_err(|error| error.to_string())?;
    }
    if total == 0 {
        return Err("Input is empty (0 bytes).".into());
    }
    let valid = verifier
        .verify(signature)
        .map_err(|error| format!("Verification failed to run: {error}"))?;
    Ok((valid, total))
}

unsafe extern "C" {
    fn EVP_DigestSignInit_ex(
        context: *mut openssl_sys::EVP_MD_CTX,
        key_context: *mut *mut openssl_sys::EVP_PKEY_CTX,
        digest_name: *const c_char,
        library: *mut openssl_sys::OSSL_LIB_CTX,
        properties: *const c_char,
        key: *mut openssl_sys::EVP_PKEY,
        parameters: *const openssl_sys::OSSL_PARAM,
    ) -> c_int;
    fn EVP_DigestVerifyInit_ex(
        context: *mut openssl_sys::EVP_MD_CTX,
        key_context: *mut *mut openssl_sys::EVP_PKEY_CTX,
        digest_name: *const c_char,
        library: *mut openssl_sys::OSSL_LIB_CTX,
        properties: *const c_char,
        key: *mut openssl_sys::EVP_PKEY,
        parameters: *const openssl_sys::OSSL_PARAM,
    ) -> c_int;
    #[cfg(not(keymason_docs))]
    fn EVP_PKEY_sign_init_ex2(
        context: *mut openssl_sys::EVP_PKEY_CTX,
        algorithm: *mut openssl_sys::EVP_SIGNATURE,
        parameters: *const openssl_sys::OSSL_PARAM,
    ) -> c_int;
    #[cfg(not(keymason_docs))]
    fn EVP_PKEY_verify_init_ex2(
        context: *mut openssl_sys::EVP_PKEY_CTX,
        algorithm: *mut openssl_sys::EVP_SIGNATURE,
        parameters: *const openssl_sys::OSSL_PARAM,
    ) -> c_int;
}

/// Selects which key and inputs a signature request requires.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Sign with the private key.
    #[default]
    Sign,
    /// Check a supplied signature against the public key.
    Verify,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) action: Action,
    pub(crate) key_pem: Zeroizing<String>,
    pub(crate) data_hex: SecretHex,
    pub(crate) signature_hex: Option<SecretHex>,
    pub(crate) digest: Option<String>,
    /// RSA requires an explicit pkcs1, pss or x931 selection.
    pub(crate) padding: Option<String>,
    /// The salt length in bytes, which RSA with the probabilistic signature
    /// scheme (RSA-PSS) requires.
    pub(crate) salt_bytes: Option<u32>,
    /// `data_hex` contains a precomputed digest of the named algorithm.
    #[serde(default)]
    pub(crate) prehashed: bool,
    pub(crate) ffc_validation: Option<super::ffc::Validation>,
    /// The context string of the Module-Lattice-Based Digital Signature
    /// Algorithm (ML-DSA) or the Stateless Hash-Based DSA (SLH-DSA), at most
    /// 255 bytes. Empty when absent.
    pub(crate) context_hex: Option<SecretHex>,
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    let algorithm = ALGORITHMS
        .iter()
        .copied()
        .find(|known| known.eq_ignore_ascii_case(&request.algorithm))
        .ok_or("Unsupported signature algorithm.")?;
    if context.approved_only && request.prehashed {
        return Err("Approved-only signatures take the full message, not a prehash (a Keymason rule). An unrestricted library accepts prehashed input.".into());
    }
    // FIPS 186-5, and section C.K of the FIPS 140-3 Implementation Guidance,
    // keep DSA and X9.31 for verifying existing signatures only. The
    // certificate still lists FIPS 186-4 `SigGen`.
    if context.approved_only && request.action == Action::Sign && algorithm == "DSA" {
        return Err("Approved-only mode does not generate DSA signatures: FIPS 186-5 approves DSA only to verify existing signatures.".into());
    }
    if context.approved_only
        && request.action == Action::Sign
        && request.padding.as_deref() == Some("x931")
    {
        return Err("Approved-only mode does not generate ANSI X9.31 RSA signatures: FIPS 186-5 removed them. Existing signatures still verify.".into());
    }
    if (request.action == Action::Verify) != request.signature_hex.is_some() {
        return Err("Verify requires signature_hex; sign does not accept it.".into());
    }
    let key_type = match algorithm {
        "ECDSA" => "EC",
        "ED25519ph" => "ED25519",
        "ED448ph" => "ED448",
        other => other,
    };
    let context_string = context_string(request, algorithm)?;
    if request.action == Action::Sign {
        let key = key::private(context, &request.key_pem, key_type)?;
        key::validate_ffc(context, &key, key_type, request.ffc_validation.as_ref())?;
        perform(request, context, &key, algorithm, context_string.as_ref())
    } else {
        let key = key::public(context, &request.key_pem, key_type, true)?;
        key::validate_ffc(context, &key, key_type, request.ffc_validation.as_ref())?;
        perform(request, context, &key, algorithm, context_string.as_ref())
    }
}

/// The `context_hex` bytes, for ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) only.
fn context_string(request: &Request, algorithm: &str) -> Result<Option<SecretBytes>, crate::Error> {
    let Some(value) = &request.context_hex else {
        return Ok(None);
    };
    if !(algorithm.starts_with("ML-DSA-") || algorithm.starts_with("SLH-DSA-")) {
        return Err("context_hex applies only to ML-DSA and SLH-DSA.".into());
    }
    if value.0.len() > 2 * MAX_CONTEXT_BYTES {
        return Err(format!("context_hex must be at most {MAX_CONTEXT_BYTES} bytes.").into());
    }
    value.decode(MAX_CONTEXT_BYTES).map(Some)
}

fn perform<T: HasPublic>(
    request: &Request,
    context: &Context,
    key: &PKeyRef<T>,
    algorithm: &str,
    context_string: Option<&SecretBytes>,
) -> Result<ServiceResult, crate::Error> {
    if context.approved_only
        && algorithm.starts_with("RSA")
        && ![1024, 2048, 3072, 4096].contains(&key.bits())
    {
        return Err(
            "RSA signature modulus is outside certificate #5586's listed service sizes.".into(),
        );
    }
    if matches!(algorithm, "ED25519ph" | "ED448ph") {
        // The system headers on docs.rs can predate the message API.
        #[cfg(keymason_docs)]
        return Err("Documentation builds omit the OpenSSL installation.".into());
        #[cfg(not(keymason_docs))]
        return hash_eddsa(request, context, key, algorithm);
    }
    // EdDSA, pure ML-DSA (FIPS 204) and pure SLH-DSA (FIPS 205) sign the
    // message itself.
    let message_only = matches!(algorithm, "ED25519" | "ED448")
        || algorithm.starts_with("ML-DSA-")
        || algorithm.starts_with("SLH-DSA-");
    let mut parameters = Parameters::default();
    let digest = if message_only {
        if request.digest.is_some() {
            return Err(
                "EdDSA, ML-DSA and SLH-DSA select their digest internally; digest is not an input parameter."
                    .into(),
            );
        }
        None
    } else {
        let name = digest::canonical(
            request
                .digest
                .as_deref()
                .ok_or("Signature requires an explicit digest.")?,
        )?;
        if name.starts_with("SHAKE") || name.starts_with("KECCAK") {
            return Err("This signature adapter requires a fixed-length digest.".into());
        }
        if context.approved_only && request.action == Action::Sign && name == "SHA1" {
            return Err(
                "Approved-only mode does not generate SHA-1 signatures (NIST SP 800-131A Rev. 2)."
                    .into(),
            );
        }
        Some(digest::fetch(context, name)?)
    };
    if algorithm.starts_with("RSA") {
        let padding = request
            .padding
            .as_deref()
            .ok_or("RSA signature requires explicit padding.")?;
        if !["pkcs1", "pss", "x931"].contains(&padding)
            || algorithm == "RSA-PSS" && padding != "pss"
        {
            return Err("Invalid RSA signature padding for the key type.".into());
        }
        if padding == "x931"
            && !matches!(
                digest::canonical(request.digest.as_deref().ok_or("Missing digest.")?)?,
                "SHA1" | "SHA2-256" | "SHA2-384" | "SHA2-512"
            )
        {
            return Err("X9.31 signatures require SHA-1, SHA-256, SHA-384 or SHA-512. Approved-only mode does not generate SHA-1 signatures (NIST SP 800-131A Rev. 2).".into());
        }
        parameters.text(c"pad-mode", padding)?;
        if padding == "pss" {
            let salt = request
                .salt_bytes
                .ok_or("RSA-PSS requires an explicit salt_bytes value.")?;
            let digest = digest.as_ref().ok_or("RSA-PSS requires a digest.")?;
            if salt as usize > key.size().saturating_sub(digest.size() + 2) {
                return Err("RSA-PSS salt does not fit the modulus and digest.".into());
            }
            if context.approved_only && salt as usize > digest.size() {
                return Err(
                    "Approved-only RSA-PSS requires a salt no longer than the digest (FIPS 186-5)."
                        .into(),
                );
            }
            parameters.integer(
                c"saltlen",
                i32::try_from(salt).map_err(|_| "RSA-PSS salt length is too large.")?,
            );
            parameters.text(
                c"mgf1-digest",
                digest::canonical(request.digest.as_deref().ok_or("Missing digest.")?)?,
            )?;
            parameters.text(c"mgf1-properties", context.property_query())?;
        } else if request.salt_bytes.is_some() {
            return Err("Only PSS signatures accept a salt length.".into());
        }
    } else if request.padding.is_some() || request.salt_bytes.is_some() {
        return Err("RSA padding parameters do not apply to this signature algorithm.".into());
    }
    if request.prehashed {
        if message_only {
            return Err(
                "The pinned EdDSA, ML-DSA and SLH-DSA services sign messages, not externally supplied digests."
                    .into(),
            );
        }
        return prehashed(
            request,
            context,
            key,
            digest
                .as_deref()
                .ok_or("Prehashed signature requires a digest.")?,
            &mut parameters,
        );
    }
    let query = CString::new(context.property_query()).map_err(|_| "Invalid provider query.")?;
    let name = request
        .digest
        .as_deref()
        .map(digest::canonical)
        .transpose()?
        .map(CString::new)
        .transpose()
        .map_err(|_| "Invalid digest name.")?;
    // The message encoding takes the context string, so the initialization sets it.
    let mut initial = match context_string {
        Some(value) if !value.expose().is_empty() => {
            let mut initial = Parameters::default();
            initial.bytes(c"context-string", &value.expose())?;
            Some(initial)
        }
        _ => None,
    };
    let operation = MdCtx::new().map_err(|error| error.to_string())?;
    let mut key_context = ptr::null_mut();
    // Set the digest before PSS padding to avoid the SHA-1 default.
    let mut initialize = |values: *const openssl_sys::OSSL_PARAM| unsafe {
        let name = name.as_ref().map_or(ptr::null(), |name| name.as_ptr());
        if request.action == Action::Sign {
            EVP_DigestSignInit_ex(
                operation.as_ptr(),
                &mut key_context,
                name,
                context.lib_ctx().as_ptr(),
                query.as_ptr(),
                key.as_ptr(),
                values,
            )
        } else {
            EVP_DigestVerifyInit_ex(
                operation.as_ptr(),
                &mut key_context,
                name,
                context.lib_ctx().as_ptr(),
                query.as_ptr(),
                key.as_ptr(),
                values,
            )
        }
    };
    let result = match &mut initial {
        Some(initial) => initial.with(|values| initialize(values.as_ptr())),
        None => initialize(ptr::null()),
    };
    if result != 1 || key_context.is_null() {
        return Err(openssl_error("signature initialization"));
    }
    // The digest context frees this borrowed key context. Do not free it here.
    let actual = unsafe { openssl::pkey_ctx::PkeyCtxRef::<T>::from_ptr_mut(key_context) };
    key::check_operation(context, actual)?;
    // A parameter the service does not advertise would be ignored silently.
    if let Some(initial) = &initial {
        key::validate_parameters(actual, initial)?;
    }
    if algorithm.starts_with("RSA") {
        key::set_parameters(actual, &mut parameters)?;
    }
    // Getter checks refer to this initialized digest-sign/verify context.
    if let Some(name) = request.digest.as_deref() {
        digest::check_operation(context, &operation, digest::canonical(name)?)?;
    }
    let data = request.data_hex.decode_bulk(maximum_input()?)?;
    if request.action == Action::Verify {
        let signature = request
            .signature_hex
            .as_ref()
            .ok_or("Verify requires a signature.")?
            .decode(key.size())?;
        let signature = signature.expose();
        let data = data.expose();
        let result = unsafe {
            openssl_sys::EVP_DigestVerify(
                operation.as_ptr(),
                signature.as_ptr(),
                signature.len(),
                data.as_ptr(),
                data.len(),
            )
        };
        // OpenSSL can return a negative status for a malformed signature.
        // Treat it as a verification failure and clear the error queue without
        // exposing the key or message.
        if result != 1 {
            let _ = openssl::error::ErrorStack::get();
        }
        return Ok(ServiceResult::Verification { valid: result == 1 });
    }
    let mut signature = Zeroizing::new(vec![0u8; key.size()]);
    let mut length = signature.len();
    let data = data.expose();
    if unsafe {
        openssl_sys::EVP_DigestSign(
            operation.as_ptr(),
            signature.as_mut_ptr(),
            &mut length,
            data.as_ptr(),
            data.len(),
        )
    } != 1
        || length > signature.len()
    {
        return Err(openssl_error("signature generation"));
    }
    signature.truncate(length);
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode(&signature),
    })
}

fn prehashed<T: HasPublic>(
    request: &Request,
    context: &Context,
    key: &PKeyRef<T>,
    digest: &openssl::md::MdRef,
    parameters: &mut Parameters,
) -> Result<ServiceResult, crate::Error> {
    let data = request.data_hex.decode(digest.size())?;
    if data.len() != digest.size() {
        return Err("Prehashed input must exactly match the selected digest length.".into());
    }
    let mut operation = key::operation(context, key)?;
    let initialized = unsafe {
        if request.action == Action::Sign {
            openssl_sys::EVP_PKEY_sign_init(operation.as_ptr())
        } else {
            openssl_sys::EVP_PKEY_verify_init(operation.as_ptr())
        }
    };
    if initialized != 1 {
        return Err(openssl_error("prehashed signature initialization"));
    }
    key::check_operation(context, &operation)?;
    let expected = digest::canonical(request.digest.as_deref().ok_or("Missing digest.")?)?;
    parameters.text(c"digest", expected)?;
    parameters.text(c"properties", context.property_query())?;
    key::set_parameters(&mut operation, parameters)?;
    let mut name = [0u8; 128];
    let mut query = unsafe {
        [
            crate::primitives::parameters::OSSL_PARAM_construct_utf8_string(
                c"digest".as_ptr(),
                name.as_mut_ptr().cast(),
                name.len(),
            ),
            openssl_sys::OSSL_PARAM_construct_end(),
        ]
    };
    if unsafe { openssl_sys::EVP_PKEY_CTX_get_params(operation.as_ptr(), query.as_mut_ptr()) } != 1
    {
        return Err(openssl_error("signature digest observation"));
    }
    let actual = std::ffi::CStr::from_bytes_until_nul(&name)
        .map_err(|_| "Signature digest name is not terminated.")?
        .to_str()
        .map_err(|_| "Signature digest name is not UTF-8.")?;
    if digest::canonical(actual)? != expected {
        return Err("Signature selected an unexpected digest.".into());
    }
    let _observed = digest::fetch(context, actual)?;
    if request.action == Action::Verify {
        let signature = request
            .signature_hex
            .as_ref()
            .ok_or("Signature is missing.")?
            .decode(key.size())?;
        let signature = signature.expose();
        let data = data.expose();
        let result = unsafe {
            openssl_sys::EVP_PKEY_verify(
                operation.as_ptr(),
                signature.as_ptr(),
                signature.len(),
                data.as_ptr(),
                data.len(),
            )
        };
        if result != 1 {
            let _ = openssl::error::ErrorStack::get();
        }
        return Ok(ServiceResult::Verification { valid: result == 1 });
    }
    let mut signature = Zeroizing::new(vec![0; key.size()]);
    let mut length = signature.len();
    let data = data.expose();
    if unsafe {
        openssl_sys::EVP_PKEY_sign(
            operation.as_ptr(),
            signature.as_mut_ptr(),
            &mut length,
            data.as_ptr(),
            data.len(),
        )
    } != 1
        || length > signature.len()
    {
        return Err(openssl_error("prehashed signature generation"));
    }
    signature.truncate(length);
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode(&signature),
    })
}

/// A fetched signature algorithm, released on drop.
#[cfg(not(keymason_docs))]
struct FetchedSignature(ptr::NonNull<openssl_sys::EVP_SIGNATURE>);

#[cfg(not(keymason_docs))]
impl Drop for FetchedSignature {
    fn drop(&mut self) {
        unsafe { openssl_sys::EVP_SIGNATURE_free(self.0.as_ptr()) };
    }
}

/// Hash EdDSA (RFC 8032 Ed25519ph and Ed448ph) with an empty context. The
/// provider hashes the message. Prehashed input is that 64-byte hash.
#[cfg(not(keymason_docs))]
fn hash_eddsa<T: HasPublic>(
    request: &Request,
    context: &Context,
    key: &PKeyRef<T>,
    algorithm: &str,
) -> Result<ServiceResult, crate::Error> {
    if request.digest.is_some() {
        return Err(
            "Hash EdDSA selects its digest internally; digest is not an input parameter.".into(),
        );
    }
    if request.padding.is_some() || request.salt_bytes.is_some() {
        return Err("RSA padding parameters do not apply to this signature algorithm.".into());
    }
    let name = if algorithm == "ED25519ph" {
        c"ED25519ph"
    } else {
        c"ED448ph"
    };
    let query = CString::new(context.property_query()).map_err(|_| "Invalid provider query.")?;
    let fetched = unsafe {
        openssl_sys::EVP_SIGNATURE_fetch(context.lib_ctx().as_ptr(), name.as_ptr(), query.as_ptr())
    };
    let fetched = FetchedSignature(
        ptr::NonNull::new(fetched).ok_or_else(|| openssl_error("signature fetch"))?,
    );
    let operation = key::operation(context, key)?;
    let sign = request.action == Action::Sign;
    // The message interface hashes inside the provider. init_ex2 takes the
    // caller's hash.
    let initialized = unsafe {
        let (operation, fetched) = (operation.as_ptr(), fetched.0.as_ptr());
        match (sign, request.prehashed) {
            (true, false) => {
                openssl_sys::EVP_PKEY_sign_message_init(operation, fetched, ptr::null())
            }
            (false, false) => {
                openssl_sys::EVP_PKEY_verify_message_init(operation, fetched, ptr::null())
            }
            (true, true) => EVP_PKEY_sign_init_ex2(operation, fetched, ptr::null()),
            (false, true) => EVP_PKEY_verify_init_ex2(operation, fetched, ptr::null()),
        }
    };
    if initialized != 1 {
        return Err(openssl_error("hash EdDSA initialization"));
    }
    key::check_operation(context, &operation)?;
    let data = if request.prehashed {
        let data = request.data_hex.decode(HASH_EDDSA_PREHASH_BYTES)?;
        if data.len() != HASH_EDDSA_PREHASH_BYTES {
            return Err(
                "Prehashed hash EdDSA input must be the 64-byte hash of the message.".into(),
            );
        }
        data
    } else {
        request.data_hex.decode_bulk(maximum_input()?)?
    };
    let data = data.expose();
    if !sign {
        let signature = request
            .signature_hex
            .as_ref()
            .ok_or("Verify requires a signature.")?
            .decode(key.size())?;
        let signature = signature.expose();
        let result = unsafe {
            openssl_sys::EVP_PKEY_verify(
                operation.as_ptr(),
                signature.as_ptr(),
                signature.len(),
                data.as_ptr(),
                data.len(),
            )
        };
        if result != 1 {
            let _ = openssl::error::ErrorStack::get();
        }
        return Ok(ServiceResult::Verification { valid: result == 1 });
    }
    let mut signature = Zeroizing::new(vec![0; key.size()]);
    let mut length = signature.len();
    if unsafe {
        openssl_sys::EVP_PKEY_sign(
            operation.as_ptr(),
            signature.as_mut_ptr(),
            &mut length,
            data.as_ptr(),
            data.len(),
        )
    } != 1
        || length > signature.len()
    {
        return Err(openssl_error("hash EdDSA signature generation"));
    }
    signature.truncate(length);
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode(&signature),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::public_key::{cipher, key, signature};
    use crate::primitives::test_utils::{
        Source, bytes, context, key_bits, key_pair, post_quantum_vectors, raw_private_pem, request,
        text,
    };
    use crate::primitives::{Context, SecretHex, ServiceResult};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;
    use zeroize::Zeroizing;

    #[test]
    fn verification_matches_published_openssl_p384_sha384_vector() {
        crate::provider::init::ensure_test_fips_initialized();
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/openssl-p384-sha384.json"
        ))
        .unwrap();
        let public = super::super::pkcs8::load_public_key(
            vector["public_key_pem"].as_str().unwrap().as_bytes(),
        )
        .unwrap();
        let signature = hex::decode(vector["signature_der_hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            verify_p384_sha384(&public, &signature, &mut &b"123400"[..]).unwrap(),
            (true, 6)
        );
        assert_eq!(
            verify_p384_sha384(&public, &signature, &mut &b"123401"[..]).unwrap(),
            (false, 6)
        );
        assert!(
            verify_p384_sha384(&public, &signature, &mut &b""[..])
                .unwrap_err()
                .message()
                .contains("Input is empty")
        );
    }

    fn prehashed_signatures(context: &Context, algorithms: &[&str]) {
        for algorithm in algorithms {
            let key_type = if *algorithm == "ECDSA" {
                "EC"
            } else {
                algorithm
            };
            let (private, public) = key_pair(
                context,
                key_type,
                if *algorithm == "ECDSA" {
                    Some("prime256v1")
                } else {
                    None
                },
                if *algorithm == "ECDSA" {
                    None
                } else {
                    Some(2048)
                },
            );
            // SHA-256('abc'), the published digest example of the National
            // Institute of Standards and Technology (NIST).
            let mut signing: signature::Request = request(
                json!({"algorithm":algorithm,"action":"sign","key_pem":&*private,"data_hex":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","digest":"SHA256","prehashed":true}),
            );
            if *algorithm == "RSA" {
                signing.padding = Some("pkcs1".into());
            }
            let signature = bytes(
                signature::execute(&signing, context)
                    .unwrap_or_else(|error| panic!("{algorithm} prehashed sign: {error}")),
            );
            signing.action = signature::Action::Verify;
            signing.key_pem = Zeroizing::new(public);
            signing.signature_hex = Some(SecretHex::encode(&signature.expose()));
            assert!(matches!(
                signature::execute(&signing, context).unwrap(),
                ServiceResult::Verification { valid: true }
            ));
            // Cross the raw-digest/message API boundary to detect accidental rehashing.
            signing.prehashed = false;
            signing.data_hex = SecretHex::encode(b"abc");
            assert!(matches!(
                signature::execute(&signing, context).unwrap(),
                ServiceResult::Verification { valid: true }
            ));
            signing.prehashed = true;
            assert!(signature::execute(&signing, context).is_err());
        }
    }

    #[test]
    fn unrestricted_prehashed_signatures_interoperate_with_message_verification() {
        prehashed_signatures(&context(false), &["RSA", "DSA", "ECDSA"]);
    }

    #[test]
    fn approved_only_prehashed_signatures_rejected_before_reading_keys() {
        let context = context(true);
        for algorithm in ["RSA", "DSA", "ECDSA"] {
            let request = request(
                json!({"algorithm":algorithm,"action":"verify","key_pem":"invalid","data_hex":"","signature_hex":"","digest":"SHA256","prehashed":true}),
            );
            assert!(
                signature::execute(&request, &context)
                    .err()
                    .unwrap()
                    .message()
                    .contains("Approved-only signatures take the full message")
            );
        }
    }

    #[test]
    fn published_p384_signature_verifies_and_tampering_fails_in_both_contexts() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/openssl-p384-sha384.json"
        ))
        .unwrap();
        for approved_only in [false, true] {
            let context = context(approved_only);
            let mut verification: signature::Request = request(
                json!({"algorithm":"ECDSA","action":"verify","key_pem":vector["public_key_pem"],"data_hex":hex::encode(b"123400"),"signature_hex":vector["signature_der_hex"],"digest":"SHA384"}),
            );
            assert!(matches!(
                signature::execute(&verification, &context).unwrap(),
                ServiceResult::Verification { valid: true }
            ));
            verification.data_hex = SecretHex::encode(b"123401");
            assert!(matches!(
                signature::execute(&verification, &context).unwrap(),
                ServiceResult::Verification { valid: false }
            ));
        }
    }

    #[test]
    fn ecdsa_signs_and_verifies_in_both_contexts() {
        for approved_only in [false, true] {
            let context = context(approved_only);
            let (private, public) = key_pair(&context, "EC", Some("secp384r1"), None);
            let mut request = signature::Request {
                algorithm: "ECDSA".into(),
                action: signature::Action::Sign,
                key_pem: private,
                data_hex: SecretHex::encode(b"provider ECDSA round trip"),
                signature_hex: None,
                digest: Some("SHA384".into()),
                padding: None,
                salt_bytes: None,
                prehashed: false,
                ffc_validation: None,
                context_hex: None,
            };
            let signature = bytes(signature::execute(&request, &context).unwrap());
            request.action = signature::Action::Verify;
            request.key_pem = Zeroizing::new(public);
            request.signature_hex = Some(SecretHex::encode(&signature.expose()));
            assert!(matches!(
                signature::execute(&request, &context).unwrap(),
                ServiceResult::Verification { valid: true }
            ));
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vector {
        source_id: String,
        source_line: usize,
        key_type: String,
        /// Both modes reject the explicit curve parameters in this test key.
        #[serde(default)]
        explicit_curve: bool,
        operation: String,
        request: Value,
        expected_hex: Option<String>,
        verification_key_pem: Option<String>,
        upstream_result: Option<String>,
    }

    #[derive(Deserialize)]
    struct Vectors {
        sources: Vec<Source>,
        vectors: Vec<Vector>,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../tests/vectors/published-asymmetric-services.json"
        ))
        .expect("published asymmetric vectors")
    }

    impl Vector {
        fn name(&self) -> String {
            format!("{}:{}", self.source_id, self.source_line)
        }

        /// Identify the first approved-only check that should reject this
        /// case.
        fn approved_only_rejection(&self) -> Option<&'static str> {
            let request = &self.request;
            let sign = request["action"] == "sign";
            let bits = key_bits(request["key_pem"].as_str().unwrap());
            let digest = request["digest"].as_str().map(str::to_ascii_uppercase);
            if self.operation == "asymmetric-cipher" {
                return (bits < 2048).then_some("at least 2048 bits");
            }
            if request["prehashed"] == true {
                return Some("Approved-only signatures take the full message");
            }
            match (request["algorithm"].as_str().unwrap(), sign) {
                ("DSA", true) => return Some("FIPS 186-5"),
                ("RSA" | "RSA-PSS", true) if bits < 2048 => return Some("at least 2048 bits"),
                ("DSA", false) => return Some("requires ffc_validation"),
                _ => (),
            }
            match digest.as_deref() {
                Some("SHA1") if sign => Some("does not generate SHA-1"),
                _ => None,
            }
        }
    }

    fn describe(outcome: &Result<ServiceResult, crate::Error>) -> String {
        match outcome {
            Ok(ServiceResult::Verification { valid }) => format!("valid={valid}"),
            Ok(_) => "success".into(),
            Err(error) => error.to_string(),
        }
    }

    fn run(vector: &Vector, provider: &Context) -> Result<ServiceResult, crate::Error> {
        let mut value = vector.request.clone();
        if vector.operation == "asymmetric-cipher" {
            if provider.approved_only {
                value["purpose"] = json!("key-transport");
            }
            cipher::execute(&request(value), provider)
        } else {
            signature::execute(&request(value), provider)
        }
    }

    fn verify(
        vector: &Vector,
        provider: &Context,
        signature_hex: &str,
    ) -> Result<bool, crate::Error> {
        let mut value = vector.request.clone();
        value["action"] = json!("verify");
        value["key_pem"] = json!(vector.verification_key_pem.as_deref().unwrap());
        value["signature_hex"] = json!(signature_hex);
        match signature::execute(&request(value), provider)? {
            ServiceResult::Verification { valid } => Ok(valid),
            _ => Err("unexpected verification result".into()),
        }
    }

    #[test]
    fn published_signature_and_rsa_decryption_vectors_in_both_profiles() {
        let vectors = vectors();
        let expected_sources = [
            (
                "evppkey_rsa_common.txt",
                "463119e7b41eea518a8c6047a007753e526b723ec97ddfc6bce3cc7d1327037f",
            ),
            (
                "evppkey_ecdsa.txt",
                "1513e72e968fbb05ff9b3be53abdaa5e1238bdcdf9579c361be6d497b9a66a96",
            ),
            (
                "evppkey_dsa.txt",
                "22d1ce68ec9dc4df14a50fb4611445fdfcb127f770e91f13bc4f8e1723380594",
            ),
        ];
        assert_eq!(vectors.sources.len(), expected_sources.len());
        for (source, (id, sha256)) in vectors.sources.iter().zip(expected_sources) {
            assert_eq!((source.id.as_str(), source.sha256.as_str()), (id, sha256));
            assert!(source.url.starts_with("https://"));
        }
        assert_eq!(
            vectors.vectors.len(),
            122,
            "published asymmetric corpus changed"
        );

        let unrestricted = context(false);
        let approved_only = context(true);
        let mut failures = Vec::new();
        let mut passed = BTreeSet::new();
        for vector in &vectors.vectors {
            for provider in [&unrestricted, &approved_only] {
                let policy = if provider.approved_only {
                    "approved-only"
                } else {
                    "unrestricted"
                };
                let outcome = run(vector, provider);
                let summary = describe(&outcome);
                let expected_error = if vector.explicit_curve {
                    Some("must name its curve")
                } else {
                    provider
                        .approved_only
                        .then(|| vector.approved_only_rejection())
                        .flatten()
                };
                let action = vector.request["action"].as_str().unwrap();
                let problem = match (expected_error, vector.upstream_result.as_deref(), outcome) {
                    (Some(reason), _, Err(error)) if error.message().contains(reason) => None,
                    (Some(reason), _, _) => Some(format!("expected '{reason}', got {summary}")),
                    // A malformed signature or digest may also be rejected before verification.
                    (
                        None,
                        Some("VERIFY_ERROR"),
                        Ok(ServiceResult::Verification { valid: false }),
                    )
                    | (None, Some("VERIFY_ERROR"), Err(_)) => None,
                    // Upstream only checks that randomized signing succeeds. The
                    // produced signature must verify under the key.
                    (None, Some("SIGNATURE_MISMATCH"), Ok(ServiceResult::Bytes { data_hex })) => {
                        let produced = verify(vector, provider, &data_hex.0);
                        (produced != Ok(true))
                            .then(|| format!("signature verification: produced {produced:?}"))
                    }
                    (None, Some("KEYOP_ERROR"), Err(_)) => None,
                    (None, Some(result), _) => Some(format!("expected {result}, got {summary}")),
                    (None, None, Ok(ServiceResult::Verification { valid: true })) => None,
                    (None, None, Ok(ServiceResult::Bytes { data_hex })) => {
                        let expected = vector.expected_hex.as_deref().unwrap();
                        let deterministic = vector.operation == "asymmetric-cipher"
                            || vector.request["padding"] == "pkcs1";
                        if deterministic {
                            (data_hex.0.as_str() != expected)
                                .then(|| "output differs from the published answer".into())
                        } else {
                            let produced = verify(vector, provider, &data_hex.0);
                            let published = verify(vector, provider, expected);
                            (!(produced == Ok(true) && published == Ok(true))).then(|| {
                                format!("signature verification: produced {produced:?}, published {published:?}")
                            })
                        }
                    }
                    (None, None, _) => Some(format!("expected success, got {summary}")),
                };
                match problem {
                    Some(problem) => failures.push(format!(
                        "{} {} {} {action} {policy}: {problem}",
                        vector.name(),
                        vector.operation,
                        vector.key_type
                    )),
                    None if expected_error.is_none() && vector.upstream_result.is_none() => {
                        passed.insert(format!("{policy}:{}:{}", vector.operation, vector.key_type));
                    }
                    None => (),
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert_eq!(
            passed.into_iter().collect::<Vec<_>>(),
            [
                "approved-only:asymmetric-cipher:RSA",
                "approved-only:signature:EC",
                "approved-only:signature:RSA",
                "unrestricted:asymmetric-cipher:RSA",
                "unrestricted:signature:DSA",
                "unrestricted:signature:EC",
                "unrestricted:signature:RSA",
                "unrestricted:signature:RSA-PSS",
            ]
        );
    }

    #[test]
    fn approved_only_legacy_signature_generation_is_rejected_before_reading_keys() {
        let approved_only = context(true);
        for (algorithm, padding) in [("DSA", None), ("RSA", Some("x931"))] {
            let mut value = json!({"algorithm":algorithm,"action":"sign","key_pem":"not a key",
                "data_hex":"00","digest":"SHA256"});
            if let Some(padding) = padding {
                value["padding"] = json!(padding);
            }
            let error = signature::execute(&request(value), &approved_only)
                .err()
                .unwrap();
            assert!(
                error.message().contains("FIPS 186-5"),
                "{algorithm}: {error}"
            );
        }
        let error = key::execute(
            &request(
                json!({"algorithm":"DSA","action":"generate","bits":2048,"subgroup_bits":256}),
            ),
            &approved_only,
        )
        .err()
        .unwrap();
        assert!(error.message().contains("FIPS 186-5"), "{error}");
    }

    #[test]
    fn rsa_pss_and_signature_input_contracts_reject_invalid_combinations() {
        let unrestricted = context(false);
        let (private, _) = key_pair(&unrestricted, "RSA", None, Some(2048));
        let (pss_private, _) = key_pair(&unrestricted, "RSA-PSS", None, Some(2048));
        let sign = |value: Value| signature::execute(&request(value), &unrestricted);
        let base = json!({"algorithm":"RSA","action":"sign","key_pem":&*private,"data_hex":"00","digest":"SHA256"});
        for (field_values, reason) in [
            (json!({"padding":"pss"}), "explicit salt_bytes"),
            (
                json!({"padding":"pss","salt_bytes":223}),
                "does not fit the modulus",
            ),
            (json!({"padding":"pkcs1","salt_bytes":20}), "Only PSS"),
            (
                json!({"padding":"x931","digest":"SHA224"}),
                "X9.31 signatures require",
            ),
            (json!({"padding":"raw"}), "Invalid RSA signature padding"),
            (json!({}), "explicit padding"),
            (
                json!({"padding":"pkcs1","prehashed":true}),
                "exactly match the selected digest length",
            ),
            (
                json!({"padding":"pkcs1","digest":"SHAKE-256"}),
                "fixed-length digest",
            ),
        ] {
            let mut value = base.clone();
            for (field, setting) in field_values.as_object().unwrap() {
                value[field] = setting.clone();
            }
            let error = sign(value).err().unwrap();
            assert!(error.message().contains(reason), "{field_values}: {error}");
        }
        let error = sign(
            json!({"algorithm":"RSA-PSS","action":"sign","key_pem":&*pss_private,
            "data_hex":"00","digest":"SHA256","padding":"pkcs1"}),
        )
        .err()
        .unwrap();
        assert!(
            error.message().contains("Invalid RSA signature padding"),
            "{error}"
        );
        assert!(
            sign(
                json!({"algorithm":"RSA-PSS","action":"sign","key_pem":&*pss_private,
            "data_hex":"00","digest":"SHA256","padding":"pss","salt_bytes":32})
            )
            .is_ok()
        );
        let approved_only = context(true);
        let (approved_only_private, _) = key_pair(&approved_only, "RSA", None, Some(2048));
        let error = signature::execute(
            &request(
                json!({"algorithm":"RSA","action":"sign","key_pem":&*approved_only_private,
                "data_hex":"00","digest":"SHA256","padding":"pss","salt_bytes":33}),
            ),
            &approved_only,
        )
        .err()
        .unwrap();
        assert!(
            error.message().contains("a salt no longer than the digest"),
            "{error}"
        );
    }

    #[test]
    fn ml_dsa_signs_messages_and_verifies_in_both_profiles() {
        // FIPS 204 Table 2 signature sizes.
        for approved_only in [false, true] {
            let provider = context(approved_only);
            for (algorithm, size) in [
                ("ML-DSA-44", 2420),
                ("ML-DSA-65", 3309),
                ("ML-DSA-87", 4627),
            ] {
                let (private, public) = key_pair(&provider, algorithm, None, None);
                let sign = |value: Value| signature::execute(&request(value), &provider);
                let signed = bytes(
                    sign(
                        json!({"algorithm":algorithm,"action":"sign","key_pem":&*private,
                        "data_hex":"00ff"}),
                    )
                    .unwrap(),
                );
                assert_eq!(signed.expose().len(), size, "{algorithm}");
                let verify = |data: &str| {
                    match sign(json!({"algorithm":algorithm,"action":"verify",
                    "key_pem":&public,"data_hex":data,"signature_hex":hex::encode(&*signed.expose())}))
                .unwrap()
                {
                    ServiceResult::Verification { valid } => valid,
                    _ => panic!("Expected a verification"),
                }
                };
                assert!(verify("00ff"), "{algorithm}");
                assert!(!verify("00fe"), "{algorithm}");
                for value in [
                    json!({"algorithm":algorithm,"action":"sign","key_pem":&*private,"data_hex":"00","digest":"SHA256"}),
                    json!({"algorithm":algorithm,"action":"generate","bits":2048}),
                ] {
                    let error = if value["action"] == "sign" {
                        sign(value.clone()).err()
                    } else {
                        key::execute(&request(value.clone()), &provider).err()
                    };
                    assert!(error.is_some(), "{value}");
                }
            }
        }
    }

    fn export_public(provider: &Context, algorithm: &str, private: &str) -> String {
        match key::execute(
            &request(json!({"algorithm":algorithm,"action":"export-public","key_pem":private})),
            provider,
        )
        .unwrap()
        {
            ServiceResult::PublicKey { public_key_pem } => public_key_pem,
            _ => panic!("Expected a public key"),
        }
    }

    fn verification(result: Result<ServiceResult, crate::Error>) -> bool {
        match result.unwrap() {
            ServiceResult::Verification { valid } => valid,
            _ => panic!("Expected a verification"),
        }
    }

    #[test]
    fn slh_dsa_verifies_published_signatures_and_round_trips_in_both_profiles() {
        let vectors = post_quantum_vectors();
        // FIPS 205 Table 2 signature sizes.
        let size = |algorithm: &str| match &algorithm[algorithm.len() - 4..] {
            "128s" => 7856,
            "128f" => 17088,
            "192s" => 16224,
            "192f" => 35664,
            "256s" => 29792,
            "256f" => 49856,
            other => panic!("{other}"),
        };
        let mut covered = BTreeSet::new();
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let run = |value: Value| signature::execute(&request(value), &provider);
            for case in &vectors.slh_dsa_signatures {
                let algorithm = text(case, "algorithm");
                covered.insert(algorithm.to_string());
                let private = raw_private_pem(&provider, algorithm, text(case, "private_key_hex"));
                let public = export_public(&provider, algorithm, &private);
                let message = text(case, "message_hex");
                let published = text(case, "signature_hex");
                assert_eq!(published.len(), 2 * size(algorithm), "{algorithm}");
                let verify = |data: &str, signature: &str| {
                    verification(run(json!({"algorithm":algorithm,"action":"verify",
                        "key_pem":public,"data_hex":data,"signature_hex":signature})))
                };
                assert!(verify(message, published), "{algorithm}");
                let mut altered = hex::decode(message).unwrap();
                altered[0] ^= 1;
                assert!(!verify(&hex::encode(&altered), published), "{algorithm}");

                let signed = bytes(
                    run(
                        json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                        "data_hex":"00ff"}),
                    )
                    .unwrap(),
                );
                assert_eq!(signed.expose().len(), size(algorithm), "{algorithm}");
                let signed = hex::encode(&*signed.expose());
                assert!(verify("00ff", &signed), "{algorithm}");
                assert!(!verify("00fe", &signed), "{algorithm}");
                for value in [
                    json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                        "data_hex":"00","digest":"SHA256"}),
                    json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                        "data_hex":"00","prehashed":true}),
                ] {
                    assert!(run(value.clone()).is_err(), "{value}");
                }
            }
            // Generated keys of one fast and one small parameter set.
            for algorithm in ["SLH-DSA-SHA2-128f", "slh-dsa-shake-128s"] {
                let (private, public) = key_pair(&provider, algorithm, None, None);
                let signed = bytes(
                    run(
                        json!({"algorithm":algorithm,"action":"sign","key_pem":&*private,
                        "data_hex":"616263"}),
                    )
                    .unwrap(),
                );
                assert!(verification(run(
                    json!({"algorithm":algorithm,"action":"verify",
                    "key_pem":public,"data_hex":"616263",
                    "signature_hex":hex::encode(&*signed.expose())})
                )));
            }
        }
        assert_eq!(covered.len(), 12);
    }

    #[test]
    fn ml_dsa_and_slh_dsa_verify_published_context_signatures_and_sign_with_a_context() {
        let vectors = post_quantum_vectors();
        let mut covered = BTreeSet::new();
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let run = |value: Value| signature::execute(&request(value), &provider);
            for case in &vectors.context_signatures {
                let algorithm = text(case, "algorithm");
                covered.insert(algorithm.to_string());
                let private = raw_private_pem(&provider, algorithm, text(case, "private_key_hex"));
                let public = export_public(&provider, algorithm, &private);
                let message = text(case, "message_hex");
                let context_string = text(case, "context_hex");
                let verify = |signature: &str, context_string: Option<&str>| {
                    let mut value = json!({"algorithm":algorithm,"action":"verify",
                        "key_pem":public,"data_hex":message,"signature_hex":signature});
                    if let Some(context_string) = context_string {
                        value["context_hex"] = json!(context_string);
                    }
                    verification(run(value))
                };
                // Signatures of the Automated Cryptographic Validation Protocol
                // (ACVP) verify only under their context string.
                let published = text(case, "signature_hex");
                let mut altered = hex::decode(context_string).unwrap();
                altered[0] ^= 1;
                let altered = hex::encode(altered);
                assert!(verify(published, Some(context_string)), "{algorithm}");
                assert!(!verify(published, None), "{algorithm}");
                assert!(!verify(published, Some("")), "{algorithm}");
                assert!(!verify(published, Some(&altered)), "{algorithm}");
                // A new signature under the context string verifies under it only.
                let signed = hex::encode(
                    &*bytes(
                        run(
                            json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                            "data_hex":message,"context_hex":context_string}),
                        )
                        .unwrap(),
                    )
                    .expose(),
                );
                assert!(verify(&signed, Some(context_string)), "{algorithm}");
                assert!(!verify(&signed, None), "{algorithm}");
                // An empty context string is the default.
                let unspecified = hex::encode(
                    &*bytes(
                        run(
                            json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                            "data_hex":message,"context_hex":""}),
                        )
                        .unwrap(),
                    )
                    .expose(),
                );
                assert!(verify(&unspecified, None), "{algorithm}");
                for (context_string, expected) in [
                    ("00".repeat(256), "at most 255 bytes"),
                    ("0g".to_string(), "hexadecimal"),
                ] {
                    let error = run(
                        json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                        "data_hex":message,"context_hex":context_string}),
                    )
                    .err()
                    .unwrap();
                    assert!(error.message().contains(expected), "{algorithm}: {error}");
                }
            }
            // Algorithms without a context string reject one before reading the key.
            for (algorithm, digest) in [
                ("ECDSA", Some("SHA384")),
                ("RSA", Some("SHA256")),
                ("ED25519", None),
                ("ED448", None),
                ("ED25519ph", None),
            ] {
                let mut value = json!({"algorithm":algorithm,"action":"sign","key_pem":"x",
                    "data_hex":"00","context_hex":"00"});
                if let Some(digest) = digest {
                    value["digest"] = json!(digest);
                }
                let error = run(value).err().unwrap();
                assert!(
                    error
                        .message()
                        .contains("applies only to ML-DSA and SLH-DSA"),
                    "{algorithm}: {error}"
                );
            }
        }
        assert_eq!(covered.len(), 5);
    }

    #[test]
    fn hash_eddsa_reproduces_rfc_8032_signatures_and_limits_prehashed_input() {
        let vectors = post_quantum_vectors();
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let run = |value: Value| signature::execute(&request(value), &provider);
            for case in &vectors.hash_eddsa {
                let algorithm = text(case, "algorithm");
                let key_type = algorithm.trim_end_matches("ph");
                let private = raw_private_pem(&provider, key_type, text(case, "private_key_hex"));
                let public = export_public(&provider, key_type, &private);
                let message = text(case, "message_hex");
                let prehash = text(case, "prehash_hex");
                let published = text(case, "signature_hex");
                let sign = |data: &str, prehashed: bool| {
                    run(
                        json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                        "data_hex":data,"prehashed":prehashed}),
                    )
                };
                let verify = |data: &str, prehashed: bool, signature: &str| {
                    verification(run(json!({"algorithm":algorithm,"action":"verify",
                        "key_pem":public,"data_hex":data,"prehashed":prehashed,
                        "signature_hex":signature})))
                };
                // RFC 8032 HashEdDSA is deterministic.
                assert_eq!(
                    hex::encode(&*bytes(sign(message, false).unwrap()).expose()),
                    published,
                    "{algorithm}"
                );
                assert!(verify(message, false, published), "{algorithm}");
                assert!(!verify("616264", false, published), "{algorithm}");
                // Pure EdDSA over the same message gives another signature.
                let pure = bytes(
                    run(
                        json!({"algorithm":key_type,"action":"sign","key_pem":private,
                        "data_hex":message}),
                    )
                    .unwrap(),
                );
                assert_ne!(hex::encode(&*pure.expose()), published, "{algorithm}");
                if approved_only {
                    let error = sign(prehash, true).err().unwrap();
                    assert!(error.message().contains("full message"), "{error}");
                } else {
                    assert_eq!(
                        hex::encode(&*bytes(sign(prehash, true).unwrap()).expose()),
                        published,
                        "{algorithm}"
                    );
                    assert!(verify(prehash, true, published), "{algorithm}");
                    let error = sign(&prehash[2..], true).err().unwrap();
                    assert!(error.message().contains("64-byte hash"), "{error}");
                }
                for value in [
                    json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                        "data_hex":message,"digest":"SHA512"}),
                    json!({"algorithm":algorithm,"action":"sign","key_pem":private,
                        "data_hex":message,"padding":"pss"}),
                    json!({"algorithm":algorithm,"action":"sign","key_pem":public,
                        "data_hex":message}),
                ] {
                    assert!(run(value.clone()).is_err(), "{value}");
                }
            }
        }
    }
}
