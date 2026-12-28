// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::error::openssl_error;
use crate::primitives::parameters::Parameters;
use crate::primitives::{
    APPROVED_ONLY_CODEC_QUERY, Context, SecretHex, ServiceResult, maximum_input,
};
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::bn::BigNum;
use openssl::pkey::{HasPublic, PKey, PKeyRef, Params, Private, Public};
use openssl::pkey_ctx::{PkeyCtx, PkeyCtxRef};
use serde::Deserialize;
use std::ffi::{CStr, CString, c_char, c_int};
use std::ptr::{self, NonNull};
use zeroize::Zeroizing;

pub(super) const ALGORITHMS: &[&str] = &[
    "RSA",
    "RSA-PSS",
    "EC",
    "DSA",
    "DH",
    "DHX",
    "X25519",
    "X448",
    "ED25519",
    "ED448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X25519MLKEM768",
    "X448MLKEM1024",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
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
];

unsafe extern "C" {
    fn EVP_PKEY_CTX_get0_provider(
        context: *const openssl_sys::EVP_PKEY_CTX,
    ) -> *const openssl_sys::OSSL_PROVIDER;
    fn EVP_PKEY_CTX_new_from_pkey(
        library: *mut openssl_sys::OSSL_LIB_CTX,
        key: *mut openssl_sys::EVP_PKEY,
        query: *const c_char,
    ) -> *mut openssl_sys::EVP_PKEY_CTX;
    fn EVP_PKEY_CTX_settable_params(
        context: *const openssl_sys::EVP_PKEY_CTX,
    ) -> *const openssl_sys::OSSL_PARAM;
    fn EVP_PKEY_get0_type_name(key: *const openssl_sys::EVP_PKEY) -> *const c_char;
    pub(crate) fn EVP_PKEY_get0_provider(
        key: *const openssl_sys::EVP_PKEY,
    ) -> *const openssl_sys::OSSL_PROVIDER;
    fn EVP_PKEY_private_check(context: *mut openssl_sys::EVP_PKEY_CTX) -> c_int;
    fn EVP_PKEY_pairwise_check(context: *mut openssl_sys::EVP_PKEY_CTX) -> c_int;
}

pub(super) fn check_operation<T>(
    context: &Context,
    operation: &PkeyCtxRef<T>,
) -> Result<(), crate::Error> {
    if unsafe { EVP_PKEY_CTX_get0_provider(operation.as_ptr()) } != context.provider_ptr() {
        return Err("Asymmetric operation selected an unexpected provider.".into());
    }
    Ok(())
}

pub(super) fn validate_parameters<T>(
    operation: &PkeyCtxRef<T>,
    parameters: &Parameters,
) -> Result<(), crate::Error> {
    parameters.validate_supported(unsafe { EVP_PKEY_CTX_settable_params(operation.as_ptr()) })
}

/// Match algorithm names case-insensitively and return the provider's
/// spelling.
pub(crate) fn canonical(name: &str) -> Result<String, crate::Error> {
    ALGORITHMS
        .iter()
        .find(|known| known.eq_ignore_ascii_case(name))
        .map(|known| (*known).to_string())
        .ok_or_else(|| "Unsupported key algorithm.".into())
}

pub(super) fn operation<T>(
    context: &Context,
    key: &PKeyRef<T>,
) -> Result<PkeyCtx<T>, crate::Error> {
    let query = CString::new(context.property_query()).map_err(|_| "Invalid provider query.")?;
    // SAFETY: OpenSSL returns a new reference that this code releases. The key and library remain
    // alive for the operation. The safe wrapper releases exactly this reference.
    let raw = unsafe {
        EVP_PKEY_CTX_new_from_pkey(context.lib_ctx().as_ptr(), key.as_ptr(), query.as_ptr())
    };
    if raw.is_null() {
        return Err(openssl_error("key context creation"));
    }
    Ok(unsafe { PkeyCtx::from_ptr(raw) })
}

pub(super) fn generation(context: &Context, name: &str) -> Result<PkeyCtx<()>, crate::Error> {
    let query = CString::new(context.property_query()).map_err(|_| "Invalid provider query.")?;
    let name = CString::new(name).map_err(|_| "Invalid key name.")?;
    let raw = unsafe {
        openssl_sys::EVP_PKEY_CTX_new_from_name(
            context.lib_ctx().as_ptr(),
            name.as_ptr(),
            query.as_ptr(),
        )
    };
    if raw.is_null() {
        return Err(openssl_error("key generation context creation"));
    }
    Ok(unsafe { PkeyCtx::from_ptr(raw) })
}

pub(super) fn set_parameters<T>(
    operation: &mut PkeyCtxRef<T>,
    parameters: &mut Parameters,
) -> Result<(), crate::Error> {
    validate_parameters(operation, parameters)?;
    if parameters.with(|values| unsafe {
        openssl_sys::EVP_PKEY_CTX_set_params(operation.as_ptr(), values.as_ptr())
    }) != 1
    {
        return Err(openssl_error("key parameter configuration"));
    }
    Ok(())
}

struct Decoder(NonNull<openssl_sys::OSSL_DECODER_CTX>);
impl Drop for Decoder {
    fn drop(&mut self) {
        unsafe { openssl_sys::OSSL_DECODER_CTX_free(self.0.as_ptr()) };
    }
}

fn decode(
    context: &Context,
    pem: &str,
    algorithm: &str,
    selection: i32,
) -> Result<NonNull<openssl_sys::EVP_PKEY>, crate::Error> {
    if pem.len() > maximum_input()? {
        return Err("PEM key exceeds the input byte limit.".into());
    }
    // The keystore handles passphrases. Accept exactly one unencrypted PEM
    // object in canonical form here.
    let label = match selection {
        openssl_sys::EVP_PKEY_KEYPAIR => "PRIVATE KEY",
        openssl_sys::EVP_PKEY_PUBLIC_KEY => "PUBLIC KEY",
        openssl_sys::EVP_PKEY_KEY_PARAMETERS => match algorithm {
            "EC" => "EC PARAMETERS",
            "DSA" => "DSA PARAMETERS",
            "DH" => "DH PARAMETERS",
            "DHX" => "X9.42 DH PARAMETERS",
            _ => return Err("This algorithm has no separate domain parameters.".into()),
        },
        _ => return Err("Unsupported key selection.".into()),
    };
    let text = pem.trim();
    if !text.starts_with(&format!("-----BEGIN {label}-----\n"))
        && !text.starts_with(&format!("-----BEGIN {label}-----\r\n"))
    {
        return Err(format!("Expected one unencrypted {label} PEM object.").into());
    }
    if !text.ends_with(&format!("-----END {label}-----"))
        || text.matches("-----BEGIN ").count() != 1
    {
        return Err("Expected exactly one PEM key without trailing content.".into());
    }
    let name = CString::new(algorithm).map_err(|_| "Invalid key name.")?;
    // The base provider supplies approved-only decoders. Callers check which
    // provider holds the decoded key.
    let query = if context.approved_only {
        APPROVED_ONLY_CODEC_QUERY
    } else {
        c"provider=default"
    };
    let mut key = ptr::null_mut();
    let raw = unsafe {
        openssl_sys::OSSL_DECODER_CTX_new_for_pkey(
            &mut key,
            c"PEM".as_ptr(),
            ptr::null(),
            name.as_ptr(),
            selection,
            context.lib_ctx().as_ptr(),
            query.as_ptr(),
        )
    };
    let decoder = Decoder(NonNull::new(raw).ok_or_else(|| openssl_error("key decoder creation"))?);
    let mut cursor = text.as_ptr();
    let mut remaining = text.len();
    let success = unsafe {
        openssl_sys::OSSL_DECODER_from_data(decoder.0.as_ptr(), &mut cursor, &mut remaining)
    };
    if success != 1 || key.is_null() || remaining != 0 {
        if !key.is_null() {
            unsafe { openssl_sys::EVP_PKEY_free(key) };
        }
        return Err("OpenSSL could not decode exactly one key of the requested type.".into());
    }
    NonNull::new(key).ok_or_else(|| "Decoded key is missing.".into())
}

pub(crate) fn private(
    context: &Context,
    pem: &str,
    algorithm: &str,
) -> Result<PKey<Private>, crate::Error> {
    let raw = decode(context, pem, algorithm, openssl_sys::EVP_PKEY_KEYPAIR)?;
    let key = unsafe { PKey::from_ptr(raw.as_ptr()) };
    check_bits(context, &key)?;
    validate_private(context, &key, algorithm, true)?;
    Ok(key)
}

/// Apply the minimum size to domain parameters even when no public key is
/// present.
pub(super) fn check_bits<T>(context: &Context, key: &PKeyRef<T>) -> Result<(), crate::Error> {
    // SAFETY: the key is live for the call, and the getter only reads it. It
    // accepts domain-only keys too.
    let bits = unsafe { openssl_sys::EVP_PKEY_bits(key.as_ptr()) };
    context
        .restrictions
        .check_key_bits(u64::try_from(bits).unwrap_or(0))
}

/// Decode one unencrypted PEM key and enforce the caller's algorithm
/// restrictions. Supported formats include Public-Key Cryptography Standards
/// (PKCS) #8, PKCS #1 and Standards for Efficient Cryptography (SEC) 1. Apply
/// the checks in [`private`] and [`validate_ffc`].
pub(crate) fn private_any_type(
    context: &Context,
    pem: &[u8],
) -> Result<PKey<Private>, crate::Error> {
    if pem.len() > maximum_input()? {
        return Err("PEM key exceeds the input byte limit.".into());
    }
    let not_one = "Expected exactly one PEM private key without other content.";
    let text = std::str::from_utf8(pem).map_err(|_| not_one)?.trim();
    if !text.starts_with("-----BEGIN ") || text.matches("-----BEGIN ").count() != 1 {
        return Err(not_one.into());
    }
    let query = if context.approved_only {
        APPROVED_ONLY_CODEC_QUERY
    } else {
        c"provider=default"
    };
    let mut key = ptr::null_mut();
    // SAFETY: the out pointer, the static strings and the library outlive the
    // call. A null structure and key type accept any.
    let raw = unsafe {
        openssl_sys::OSSL_DECODER_CTX_new_for_pkey(
            &mut key,
            c"PEM".as_ptr(),
            ptr::null(),
            ptr::null(),
            openssl_sys::EVP_PKEY_KEYPAIR,
            context.lib_ctx().as_ptr(),
            query.as_ptr(),
        )
    };
    let decoder = Decoder(NonNull::new(raw).ok_or_else(|| openssl_error("key decoder creation"))?);
    let (mut cursor, mut remaining) = (text.as_ptr(), text.len());
    // SAFETY: the decoder is live and `cursor` holds `remaining` bytes.
    let decoded = unsafe {
        openssl_sys::OSSL_DECODER_from_data(decoder.0.as_ptr(), &mut cursor, &mut remaining)
    };
    let key = match (decoded, NonNull::new(key)) {
        // SAFETY: the decoder made a new key, and the `PKey` frees it.
        (1, Some(key)) => unsafe { PKey::from_ptr(key.as_ptr()) },
        (_, key) => {
            if let Some(key) = key {
                // SAFETY: a key the decoder made and nothing else holds.
                unsafe { openssl_sys::EVP_PKEY_free(key.as_ptr()) };
            }
            return Err("The PEM holds no unencrypted private key.".into());
        }
    };
    if remaining != 0 {
        return Err(not_one.into());
    }
    // SAFETY: the key is live. OpenSSL returns a static name or null.
    let name = unsafe { EVP_PKEY_get0_type_name(key.as_ptr()) };
    if name.is_null() {
        return Err("The decoded key has no type name.".into());
    }
    let algorithm = canonical(&unsafe { CStr::from_ptr(name) }.to_string_lossy())?;
    context
        .restrictions
        .check_algorithms(|| Ok(vec![algorithm.to_ascii_lowercase()]))?;
    check_bits(context, &key)?;
    validate_private(context, &key, &algorithm, true)?;
    validate_ffc(context, &key, &algorithm, None)?;
    Ok(key)
}

/// Some hybrid keys supply only an elliptic curve (EC) scalar. Without a
/// public component, only the private key checks apply.
pub(super) fn validate_private(
    context: &Context,
    key: &PKeyRef<Private>,
    algorithm: &str,
    has_public: bool,
) -> Result<(), crate::Error> {
    if has_public {
        check(context, key, algorithm, false)?;
    } else {
        check_domain(context, key, algorithm, false)?;
    }
    validate_private_parts(context, key, algorithm, has_public)
}

/// Check the key size and private component. Check that the pair matches when
/// a public component is available.
pub(super) fn validate_private_parts(
    context: &Context,
    key: &PKeyRef<Private>,
    algorithm: &str,
    has_public: bool,
) -> Result<(), crate::Error> {
    bound_private_components(key, algorithm)?;
    let operation = operation(context, key)?;
    if unsafe { EVP_PKEY_private_check(operation.as_ptr()) } != 1
        || has_public && unsafe { EVP_PKEY_pairwise_check(operation.as_ptr()) } != 1
    {
        return Err("Private key validation failed.".into());
    }
    Ok(())
}

/// Imports raw key material that has no PEM form, such as one part of a hybrid
/// key. The caller validates the result.
pub(in crate::primitives) fn from_data<T>(
    context: &Context,
    algorithm: &str,
    selection: c_int,
    parameters: &mut Parameters,
) -> Result<PKey<T>, crate::Error> {
    let importer = generation(context, algorithm)?;
    if unsafe { openssl_sys::EVP_PKEY_fromdata_init(importer.as_ptr()) } != 1 {
        return Err(openssl_error("key import initialization"));
    }
    let mut raw = ptr::null_mut();
    if parameters.with(|values| unsafe {
        openssl_sys::EVP_PKEY_fromdata(
            importer.as_ptr(),
            &mut raw,
            selection,
            values.as_ptr().cast_mut(),
        )
    }) != 1
        || raw.is_null()
    {
        if !raw.is_null() {
            unsafe { openssl_sys::EVP_PKEY_free(raw) };
        }
        // Do not report OpenSSL's reason: it may describe the supplied key.
        let _ = openssl::error::ErrorStack::get();
        return Err("The provider rejected the key material.".into());
    }
    let key = unsafe { PKey::from_ptr(raw) };
    check_domain(context, &key, algorithm, false)?;
    Ok(key)
}

pub(crate) fn public(
    context: &Context,
    pem: &str,
    algorithm: &str,
    legacy_verify: bool,
) -> Result<PKey<Public>, crate::Error> {
    let raw = decode(context, pem, algorithm, openssl_sys::EVP_PKEY_PUBLIC_KEY)?;
    let key = unsafe { PKey::from_ptr(raw.as_ptr()) };
    check_bits(context, &key)?;
    check(context, &key, algorithm, legacy_verify)?;
    Ok(key)
}

pub(super) fn group<T>(key: &PKeyRef<T>) -> Result<String, crate::Error> {
    let mut output = [0u8; 128];
    let mut length = 0;
    if unsafe {
        openssl_sys::EVP_PKEY_get_utf8_string_param(
            key.as_ptr(),
            c"group".as_ptr(),
            output.as_mut_ptr().cast(),
            output.len(),
            &mut length,
        )
    } != 1
        || length >= output.len()
    {
        return Err("Key does not expose a bounded named group.".into());
    }
    std::str::from_utf8(&output[..length])
        .map(str::to_string)
        .map_err(|_| "Key group is not UTF-8.".into())
}

/// Section 2.1.1 of Request for Comments (RFC) 5480 requires named curves.
/// Reject explicitly encoded parameters even when OpenSSL recognizes the
/// curve. OpenSSL preserves the original encoding flag.
pub(super) fn require_named_curve<T>(key: &PKeyRef<T>) -> Result<(), crate::Error> {
    let mut explicit = 0;
    // SAFETY: the key is live for the call, and the getter writes one integer.
    let read = unsafe {
        openssl_sys::EVP_PKEY_get_int_param(
            key.as_ptr(),
            c"decoded-from-explicit".as_ptr(),
            &mut explicit,
        )
    };
    if read != 1 {
        return Err("EC key does not report how its curve is encoded.".into());
    }
    if explicit != 0 {
        return Err("An EC key must name its curve (RFC 5480 section 2.1.1). A key with explicit curve parameters is not accepted.".into());
    }
    Ok(())
}

fn subgroup_bits<T>(key: &PKeyRef<T>) -> Result<i32, crate::Error> {
    let mut raw = ptr::null_mut();
    if unsafe { openssl_sys::EVP_PKEY_get_bn_param(key.as_ptr(), c"q".as_ptr(), &mut raw) } != 1
        || raw.is_null()
    {
        return Err("Finite-field key has no subgroup parameter.".into());
    }
    let number = unsafe { BigNum::from_ptr(raw) };
    Ok(number.num_bits())
}

fn bound_private_components(key: &PKeyRef<Private>, algorithm: &str) -> Result<(), crate::Error> {
    let bits = key.bits();
    let fields: &[&CStr] = match algorithm {
        "RSA" | "RSA-PSS" => &[
            c"d",
            c"rsa-factor1",
            c"rsa-factor2",
            c"rsa-exponent1",
            c"rsa-exponent2",
            c"rsa-coefficient1",
        ],
        "DSA" | "DH" | "DHX" | "EC" => &[c"priv"],
        _ => &[],
    };
    for name in fields {
        let mut raw = ptr::null_mut();
        if unsafe { openssl_sys::EVP_PKEY_get_bn_param(key.as_ptr(), name.as_ptr(), &mut raw) } != 1
            || raw.is_null()
        {
            // RSA allows a standard (n,e,d) form, without the fields of the
            // Chinese remainder theorem (CRT).
            if algorithm.starts_with("RSA") && *name != c"d" {
                let _ = openssl::error::ErrorStack::get();
                continue;
            }
            return Err("Required private key component is missing.".into());
        }
        struct SecretNumber(NonNull<openssl_sys::BIGNUM>);
        impl Drop for SecretNumber {
            fn drop(&mut self) {
                unsafe { openssl_sys::BN_clear_free(self.0.as_ptr()) };
            }
        }
        let value = SecretNumber(NonNull::new(raw).ok_or("Missing private component.")?);
        let length = unsafe { openssl_sys::BN_num_bits(value.0.as_ptr()) };
        if length <= 0 || length as u32 > bits {
            return Err("Private key component exceeds the supported bounds.".into());
        }
    }
    Ok(())
}

fn bound_components<T>(
    key: &PKeyRef<T>,
    algorithm: &str,
    bits: u32,
    public: bool,
) -> Result<(), crate::Error> {
    let fields: &[(&CStr, u32)] = match algorithm {
        "RSA" | "RSA-PSS" => &[(c"e", 256)],
        "DSA" => &[(c"q", 256), (c"g", bits), (c"pub", bits)],
        "DH" | "DHX" => &[(c"g", bits), (c"pub", bits)],
        _ => &[],
    };
    for (name, maximum) in fields {
        if !public && *name == c"pub" {
            continue;
        }
        let mut raw = ptr::null_mut();
        if unsafe { openssl_sys::EVP_PKEY_get_bn_param(key.as_ptr(), name.as_ptr(), &mut raw) } != 1
            || raw.is_null()
        {
            return Err("Required public key component is missing.".into());
        }
        let value = unsafe { BigNum::from_ptr(raw) };
        if value.is_negative() || value.num_bits() <= 0 || value.num_bits() as u32 > *maximum {
            return Err("Public key component exceeds the supported bounds.".into());
        }
    }
    Ok(())
}

fn check_domain<T>(
    context: &Context,
    key: &PKeyRef<T>,
    algorithm: &str,
    legacy_verify: bool,
) -> Result<(), crate::Error> {
    let name = unsafe { EVP_PKEY_get0_type_name(key.as_ptr()) };
    if name.is_null()
        || !unsafe { CStr::from_ptr(name) }
            .to_bytes()
            .eq_ignore_ascii_case(algorithm.as_bytes())
        || unsafe { EVP_PKEY_get0_provider(key.as_ptr()) } != context.provider_ptr()
    {
        return Err("Key algorithm or provider does not match the selected service.".into());
    }
    if algorithm == "EC" {
        require_named_curve(key)?;
    }
    // Oversized inputs can make parameter validation expensive. Bound their
    // sizes first (Common Vulnerabilities and Exposures (CVE) entries
    // CVE-2024-4603 and CVE-2023-6237).
    let bits = parameter_bits(key)?;
    match algorithm {
        "RSA" | "RSA-PSS" if !(1024..=8192).contains(&bits) => {
            return Err("RSA key must be between 1024 and 8192 bits.".into());
        }
        "DSA" if ![1024, 2048, 3072].contains(&bits) => {
            return Err("DSA modulus must be 1024, 2048 or 3072 bits.".into());
        }
        "DH" | "DHX" if !(1024..=8192).contains(&bits) => {
            return Err("DH modulus must be between 1024 and 8192 bits.".into());
        }
        "EC" if bits > 571 => return Err("EC group exceeds the supported field size.".into()),
        _ => (),
    }
    bound_components(key, algorithm, bits, false)?;
    if context.approved_only {
        if matches!(algorithm, "X25519" | "X448") {
            return Err("This key algorithm is outside certificate #5586's approved scope.".into());
        }
        if matches!(algorithm, "RSA" | "RSA-PSS" | "DH" | "DHX") && bits < 2048 && !legacy_verify {
            return Err("Approved-only mode requires a modulus of at least 2048 bits (NIST SP 800-131A Rev. 2).".into());
        }
        if algorithm == "DSA" {
            let subgroup = subgroup_bits(key)?;
            if !(matches!((bits, subgroup), (2048, 224 | 256) | (3072, 256))
                || legacy_verify && (bits, subgroup) == (1024, 160))
            {
                return Err(
                    "DSA modulus/subgroup combination is outside the approved service scope."
                        .into(),
                );
            }
        }
        if algorithm == "EC" {
            let group = group(key)?;
            let modern = [
                "secp224r1",
                "prime256v1",
                "secp384r1",
                "secp521r1",
                "sect233k1",
                "sect233r1",
                "sect283k1",
                "sect283r1",
                "sect409k1",
                "sect409r1",
                "sect571k1",
                "sect571r1",
            ];
            if !(modern.contains(&group.as_str())
                || legacy_verify
                    && ["prime192v1", "sect163k1", "sect163r2"].contains(&group.as_str()))
            {
                return Err("EC group is outside the approved service scope.".into());
            }
        }
    }
    Ok(())
}

pub(super) fn check<T: HasPublic>(
    context: &Context,
    key: &PKeyRef<T>,
    algorithm: &str,
    legacy_verify: bool,
) -> Result<(), crate::Error> {
    check_domain(context, key, algorithm, legacy_verify)?;
    bound_components(key, algorithm, key.bits(), true)?;
    // The FIPS provider's RSA public check is the key-establishment check of
    // Special Publication (SP) 800-56B, which rejects moduli below 2048 bits.
    // Legacy verification of such keys keeps the structural checks, as section
    // C.K of the FIPS 140-3 Implementation Guidance (IG) allows.
    if context.approved_only && legacy_verify && algorithm.starts_with("RSA") && key.bits() < 2048 {
        return legacy_rsa_structure(key);
    }
    let operation = operation(context, key)?;
    if unsafe { openssl_sys::EVP_PKEY_public_check(operation.as_ptr()) } != 1 {
        return Err("Public key validation failed.".into());
    }
    Ok(())
}

/// An odd modulus and an odd public exponent of at least 3.
fn legacy_rsa_structure<T: HasPublic>(key: &PKeyRef<T>) -> Result<(), crate::Error> {
    let rsa = key
        .rsa()
        .map_err(|_| "Legacy RSA verification key has no RSA components.")?;
    let three = BigNum::from_u32(3).map_err(|error| error.to_string())?;
    if !rsa.n().is_bit_set(0) || !rsa.e().is_bit_set(0) || rsa.e() < &three {
        return Err("Public key validation failed.".into());
    }
    Ok(())
}

/// The key management operation to run.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Generates a key pair.
    #[default]
    Generate,
    /// Validates a public key.
    ValidatePublic,
    /// Validates a private key and its key pair.
    ValidatePrivate,
    /// Returns the public key of a private key.
    ExportPublic,
    /// Generates domain parameters.
    GenerateParameters,
    /// Validates domain parameters.
    ValidateParameters,
    /// Generates a key pair from domain parameters.
    GenerateFromParameters,
}

fn domain(
    context: &Context,
    pem: &str,
    algorithm: &str,
    evidence: Option<&super::ffc::Validation>,
) -> Result<PKey<Params>, crate::Error> {
    let raw = decode(
        context,
        pem,
        algorithm,
        openssl_sys::EVP_PKEY_KEY_PARAMETERS,
    )?;
    let mut key = unsafe { PKey::from_ptr(raw.as_ptr()) };
    check_bits(context, &key)?;
    check_domain(context, &key, algorithm, false)?;
    if let Some(evidence) = evidence {
        if !matches!(algorithm, "DSA" | "DHX") {
            return Err(
                "FFC validation evidence applies only to DSA/DHX domain parameters.".into(),
            );
        }
        key = super::ffc::import(context, &key, algorithm, evidence)?;
    } else if context.approved_only && algorithm == "DSA" {
        return Err("Approved-only DSA parameter import requires ffc_validation, because standard PEM leaves out the seed and counter (NIST SP 800-89).".into());
    }
    validate_domain(context, &key, algorithm)?;
    Ok(key)
}

fn parameter_bits<T>(key: &PKeyRef<T>) -> Result<u32, crate::Error> {
    // `EVP_PKEY_bits` accepts domain parameters alone. The Rust wrapper
    // requires `HasPublic`.
    u32::try_from(unsafe { openssl_sys::EVP_PKEY_bits(key.as_ptr()) })
        .ok()
        .filter(|bits| *bits > 0)
        .ok_or_else(|| "Key parameters do not report a positive size.".into())
}

fn validate_domain(
    context: &Context,
    key: &PKeyRef<Params>,
    algorithm: &str,
) -> Result<(), crate::Error> {
    check_domain(context, key, algorithm, false)?;
    let operation = operation(context, key)?;
    if unsafe { openssl_sys::EVP_PKEY_param_check(operation.as_ptr()) } != 1 {
        return Err("Domain parameter validation failed.".into());
    }
    Ok(())
}

fn encode_domain(key: &PKeyRef<Params>, context: &Context) -> Result<ServiceResult, crate::Error> {
    struct Encoder(NonNull<openssl_sys::OSSL_ENCODER_CTX>);
    impl Drop for Encoder {
        fn drop(&mut self) {
            unsafe { openssl_sys::OSSL_ENCODER_CTX_free(self.0.as_ptr()) };
        }
    }
    let raw = unsafe {
        openssl_sys::OSSL_ENCODER_CTX_new_for_pkey(
            key.as_ptr(),
            openssl_sys::EVP_PKEY_KEY_PARAMETERS,
            c"PEM".as_ptr(),
            c"type-specific".as_ptr(),
            if context.approved_only {
                APPROVED_ONLY_CODEC_QUERY.as_ptr()
            } else {
                c"provider=default".as_ptr()
            },
        )
    };
    let encoder =
        Encoder(NonNull::new(raw).ok_or_else(|| openssl_error("parameter encoder creation"))?);
    // Query OpenSSL for the encoded size after validating the public parameters.
    let mut length = 0;
    if unsafe {
        openssl_sys::OSSL_ENCODER_to_data(encoder.0.as_ptr(), ptr::null_mut(), &mut length)
    } != 1
        || length == 0
        || length > maximum_input()?
    {
        return Err("Domain encoding exceeds its size limit or failed.".into());
    }
    let mut output = vec![0; length];
    let mut cursor = output.as_mut_ptr();
    let mut remaining = length;
    if unsafe { openssl_sys::OSSL_ENCODER_to_data(encoder.0.as_ptr(), &mut cursor, &mut remaining) }
        != 1
        || remaining != 0
    {
        return Err(openssl_error("domain parameter encoding"));
    }
    Ok(ServiceResult::Parameters {
        parameters_pem: String::from_utf8(output).map_err(|_| "Domain PEM is not UTF-8.")?,
        ffc_validation: if unsafe { openssl_sys::EVP_PKEY_is_a(key.as_ptr(), c"DSA".as_ptr()) } == 1
        {
            Some(super::ffc::export(key)?)
        } else {
            None
        },
    })
}

fn export_key_pair(key: &PKeyRef<Private>) -> Result<ServiceResult, crate::Error> {
    let private = Zeroizing::new(
        key.private_key_to_pem_pkcs8()
            .map_err(|error| error.to_string())?,
    );
    let private_text = std::str::from_utf8(&private).map_err(|_| "Private PEM is not UTF-8.")?;
    let public_key_pem =
        String::from_utf8(key.public_key_to_pem().map_err(|error| error.to_string())?)
            .map_err(|_| "Public PEM is not UTF-8.")?;
    Ok(ServiceResult::KeyPair {
        private_key_pem: Zeroizing::new(private_text.to_string()),
        public_key_pem,
        ffc_validation: if unsafe { openssl_sys::EVP_PKEY_is_a(key.as_ptr(), c"DSA".as_ptr()) } == 1
        {
            Some(super::ffc::export(key)?)
        } else {
            None
        },
    })
}

/// The usual key checks skip the prime-generation seed and counters. Check
/// them separately for imported Digital Signature Algorithm (DSA) parameters.
/// Export only public parameters for metadata.
pub(super) fn validate_ffc<T>(
    context: &Context,
    key: &PKeyRef<T>,
    algorithm: &str,
    evidence: Option<&super::ffc::Validation>,
) -> Result<(), crate::Error> {
    if algorithm != "DSA" {
        return if evidence.is_some() {
            Err("ffc_validation is only accepted for DSA.".into())
        } else {
            Ok(())
        };
    }
    if let Some(evidence) = evidence {
        let domain = super::ffc::import(context, key, algorithm, evidence)?;
        let operation = operation(context, &domain)?;
        if unsafe { openssl_sys::EVP_PKEY_param_check(operation.as_ptr()) } != 1 {
            return Err("DSA domain validation failed.".into());
        }
    } else if context.approved_only {
        return Err("Approved-only DSA key import requires ffc_validation, because standard PEM leaves out how the domain was generated (NIST SP 800-89).".into());
    } else {
        let operation = operation(context, key)?;
        if unsafe { openssl_sys::EVP_PKEY_param_check(operation.as_ptr()) } != 1 {
            return Err("DSA domain validation failed.".into());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) action: Action,
    pub(crate) key_pem: Option<Zeroizing<String>>,
    /// Use the provider's raw key layout for a hybrid key encapsulation
    /// mechanism (KEM). Private keys also support public key export.
    pub(crate) key_hex: Option<SecretHex>,
    pub(crate) bits: Option<u32>,
    pub(crate) subgroup_bits: Option<u32>,
    pub(crate) group: Option<String>,
    pub(crate) ffc_validation: Option<super::ffc::Validation>,
}

/// Hybrid KEM keys use raw bytes because they have no PEM encoding.
fn execute_hybrid(
    request: &Request,
    context: &Context,
    hybrid: &super::hybrid::Hybrid,
) -> Result<ServiceResult, crate::Error> {
    if request.key_pem.is_some() {
        return Err("Hybrid keys have no PEM form; supply key_hex.".into());
    }
    if request.bits.is_some()
        || request.subgroup_bits.is_some()
        || request.group.is_some()
        || request.ffc_validation.is_some()
    {
        return Err("Hybrid keys accept no generation parameters.".into());
    }
    if request.action == Action::Generate {
        if request.key_hex.is_some() {
            return Err("Key generation does not accept an input key.".into());
        }
        return super::hybrid::generate(context, hybrid);
    }
    let key = request
        .key_hex
        .as_ref()
        .ok_or("This hybrid key action requires key_hex.")?;
    match request.action {
        Action::ValidatePublic => {
            let public = key.decode(hybrid.public_bytes())?;
            super::hybrid::validate_public(context, hybrid, &public.expose())
        }
        Action::ValidatePrivate | Action::ExportPublic => {
            let private = key.decode(hybrid.private_bytes())?;
            let (public, key_bits) =
                super::hybrid::public_from_private(context, hybrid, &private.expose())?;
            Ok(if request.action == Action::ValidatePrivate {
                ServiceResult::KeyValidation {
                    valid: true,
                    key_bits,
                }
            } else {
                ServiceResult::RawPublicKey {
                    public_key_hex: hex::encode(&*public.expose()),
                }
            })
        }
        _ => Err("Hybrid keys have no domain parameters.".into()),
    }
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    let algorithm = canonical(&request.algorithm)?;
    if let Some(hybrid) = super::hybrid::find(&algorithm) {
        return execute_hybrid(request, context, hybrid);
    }
    if request.key_hex.is_some() {
        return Err("key_hex applies only to hybrid KEM keys; supply key_pem.".into());
    }
    // FIPS 186-5 permits DSA only for verifying existing signatures.
    // Generating new DSA keys would serve no permitted signing operation (IG
    // C.K).
    if context.approved_only
        && algorithm == "DSA"
        && matches!(
            request.action,
            Action::Generate | Action::GenerateParameters | Action::GenerateFromParameters
        )
    {
        return Err("Approved-only mode does not generate DSA keys or domains: FIPS 186-5 approves DSA only to verify existing signatures.".into());
    }
    if request.ffc_validation.is_some()
        && (algorithm != "DSA"
            || matches!(
                request.action,
                Action::Generate | Action::GenerateParameters
            ))
    {
        return Err(
            "ffc_validation is accepted only when importing DSA keys or parameters.".into(),
        );
    }
    if !matches!(
        request.action,
        Action::Generate | Action::GenerateParameters
    ) {
        if request.bits.is_some() || request.subgroup_bits.is_some() || request.group.is_some() {
            return Err("Key validation/export does not accept generation parameters.".into());
        }
        let pem = request
            .key_pem
            .as_ref()
            .ok_or("Key operation requires key_pem.")?;
        return match request.action {
            Action::ValidatePublic => {
                let key = public(context, pem, &algorithm, true)?;
                validate_ffc(context, &key, &algorithm, request.ffc_validation.as_ref())?;
                Ok(ServiceResult::KeyValidation {
                    valid: true,
                    key_bits: key.bits(),
                })
            }
            Action::ValidatePrivate => {
                let key = private(context, pem, &algorithm)?;
                validate_ffc(context, &key, &algorithm, request.ffc_validation.as_ref())?;
                Ok(ServiceResult::KeyValidation {
                    valid: true,
                    key_bits: key.bits(),
                })
            }
            Action::ExportPublic => {
                let key = private(context, pem, &algorithm)?;
                validate_ffc(context, &key, &algorithm, request.ffc_validation.as_ref())?;
                Ok(ServiceResult::PublicKey {
                    public_key_pem: String::from_utf8(
                        key.public_key_to_pem().map_err(|error| error.to_string())?,
                    )
                    .map_err(|_| "Public PEM is not UTF-8.")?,
                })
            }
            Action::ValidateParameters | Action::GenerateFromParameters => {
                let parameters = domain(context, pem, &algorithm, request.ffc_validation.as_ref())?;
                if request.action == Action::ValidateParameters {
                    return Ok(ServiceResult::KeyValidation {
                        valid: true,
                        key_bits: parameter_bits(&parameters)?,
                    });
                }
                let mut generator = operation(context, &parameters)?;
                generator.keygen_init().map_err(|error| error.to_string())?;
                check_operation(context, &generator)?;
                let key = generator.keygen().map_err(|error| error.to_string())?;
                check(context, &key, &algorithm, false)?;
                check_bits(context, &key)?;
                export_key_pair(&key)
            }
            Action::Generate | Action::GenerateParameters => unreachable!(),
        };
    }
    if request.key_pem.is_some() {
        return Err("Key generation does not accept an input key.".into());
    }
    if request.action == Action::GenerateParameters
        && !["EC", "DH", "DHX", "DSA"].contains(&algorithm.as_str())
    {
        return Err("Separate domain generation requires EC, DH, DHX or DSA.".into());
    }
    if context.approved_only && matches!(algorithm.as_str(), "X25519" | "X448") {
        return Err(
            "This key generation algorithm is outside certificate #5586's approved scope.".into(),
        );
    }
    let mut parameters = Parameters::default();
    match algorithm.as_str() {
        "RSA" | "RSA-PSS" => {
            if request.group.is_some() || request.subgroup_bits.is_some() {
                return Err("RSA does not accept group/subgroup parameters.".into());
            }
            let bits = request.bits.ok_or("RSA generation requires bits.")?;
            if ![2048, 3072, 4096, 6144, 8192].contains(&bits) {
                return Err("RSA generation requires 2048, 3072, 4096, 6144 or 8192 bits.".into());
            }
            if context.approved_only && ![2048, 3072, 4096, 8192].contains(&bits) {
                return Err("Approved-only RSA key generation accepts only the 2048, 3072, 4096 and 8192-bit sizes that certificate #5586 lists.".into());
            }
            parameters.size(c"bits", bits as usize);
        }
        "EC" | "DH" | "DHX" => {
            if request.bits.is_some() || request.subgroup_bits.is_some() {
                return Err("Named-group generation does not accept bit counts.".into());
            }
            let group = request
                .group
                .as_deref()
                .ok_or("Key generation requires a named group.")?;
            parameters.text(c"group", group)?;
        }
        "DSA" => {
            if request.group.is_some() {
                return Err("DSA does not accept a named group.".into());
            }
            let bits = request.bits.ok_or("DSA generation requires bits.")?;
            let subgroup = request
                .subgroup_bits
                .ok_or("DSA generation requires subgroup_bits.")?;
            if !matches!((bits, subgroup), (2048, 224 | 256) | (3072, 256)) {
                return Err("DSA generation requires (2048,224), (2048,256) or (3072,256).".into());
            }
            parameters.size(c"pbits", bits as usize);
            parameters.size(c"qbits", subgroup as usize);
            parameters.text(c"type", "fips186_4")?;
            parameters.text(
                c"digest",
                if subgroup == 224 {
                    "SHA2-224"
                } else {
                    "SHA2-256"
                },
            )?;
        }
        _ if request.bits.is_some()
            || request.subgroup_bits.is_some()
            || request.group.is_some() =>
        {
            return Err("This fixed-group key algorithm accepts no generation parameters.".into());
        }
        _ => (),
    }
    let mut generator = generation(context, &algorithm)?;
    let key = if algorithm == "DSA" || request.action == Action::GenerateParameters {
        generator
            .paramgen_init()
            .map_err(|error| error.to_string())?;
        check_operation(context, &generator)?;
        set_parameters(&mut generator, &mut parameters)?;
        let domain = generator.paramgen().map_err(|error| error.to_string())?;
        validate_domain(context, &domain, &algorithm)?;
        check_bits(context, &domain)?;
        if request.action == Action::GenerateParameters {
            return encode_domain(&domain, context);
        }
        let mut generator = operation(context, &domain)?;
        generator.keygen_init().map_err(|error| error.to_string())?;
        check_operation(context, &generator)?;
        generator.keygen().map_err(|error| error.to_string())?
    } else {
        generator.keygen_init().map_err(|error| error.to_string())?;
        check_operation(context, &generator)?;
        set_parameters(&mut generator, &mut parameters)?;
        generator.keygen().map_err(|error| error.to_string())?
    };
    check(context, &key, &algorithm, false)?;
    check_bits(context, &key)?;
    export_key_pair(&key)
}

#[cfg(test)]
mod tests {
    use crate::primitives::public_key::{key, signature};
    use crate::primitives::test_utils::{bytes, context, key_pair, request};
    use crate::primitives::{Context, SecretHex, ServiceResult};
    use serde_json::{Value, json};
    use zeroize::Zeroizing;

    /// A P-256 key pair as PEM, the private key first, whose curve is spelled
    /// out with explicit parameters.
    fn explicit_curve_key_pair() -> (String, String) {
        use openssl::ec::{Asn1Flag, EcGroup, EcKey};
        let mut group = EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        group.set_asn1_flag(Asn1Flag::EXPLICIT_CURVE);
        let key = openssl::pkey::PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        (
            String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap(),
            String::from_utf8(key.public_key_to_pem().unwrap()).unwrap(),
        )
    }

    /// The P-256 domain with explicit parameters, as
    /// `openssl ecparam -name prime256v1 -param_enc explicit` writes it.
    const EXPLICIT_P256_DOMAIN: &str = "-----BEGIN EC PARAMETERS-----
MIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAAAAAAAAAAAAAAAP//////////
/////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP///////////////AQgWsY12Ko6
k+ez671VdpiGvGUdBrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pmeOETnSa3gZ9+
kARBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tK
fA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////AAAAAP//////////vOb6racXnoTz
ucrC/GMlUQIBAQ==
-----END EC PARAMETERS-----
";

    #[test]
    fn an_ec_key_with_explicit_curve_parameters_is_rejected() {
        let (private, public) = explicit_curve_key_pair();
        // A P-256 public key with a named curve has under 200 characters.
        assert!(public.len() > 400, "the key does not spell out its curve");
        for approved_only in [false, true] {
            let context = context(approved_only);
            let service = |action: &str, pem: &str| {
                let request: key::Request =
                    request(json!({"algorithm":"EC","action":action,"key_pem":pem}));
                key::execute(&request, &context).err()
            };
            let rejections = [
                (
                    "public key",
                    key::public(&context, &public, "EC", false).err(),
                ),
                (
                    "public key for verification",
                    key::public(&context, &public, "EC", true).err(),
                ),
                ("private key", key::private(&context, &private, "EC").err()),
                (
                    "private key of any type",
                    key::private_any_type(&context, private.as_bytes()).err(),
                ),
                ("validate-public", service("validate-public", &public)),
                ("validate-private", service("validate-private", &private)),
                ("export-public", service("export-public", &private)),
                (
                    "validate-parameters",
                    service("validate-parameters", EXPLICIT_P256_DOMAIN),
                ),
                (
                    "generate-from-parameters",
                    service("generate-from-parameters", EXPLICIT_P256_DOMAIN),
                ),
            ];
            for (input, rejection) in rejections {
                let error = rejection.unwrap_or_else(|| {
                    panic!("approved_only={approved_only}: the {input} input is accepted")
                });
                assert!(
                    error.message().contains("must name its curve")
                        && error.message().contains("RFC 5480 section 2.1.1"),
                    "approved_only={approved_only}: {input}: {error}"
                );
            }
            let (named_private, named_public) = key_pair(&context, "EC", Some("prime256v1"), None);
            key::public(&context, &named_public, "EC", false).unwrap();
            key::private(&context, &named_private, "EC").unwrap();
        }
    }

    fn domain_parameter_roundtrips(context: &Context) {
        for (algorithm, group, bits, subgroup_bits) in [
            ("EC", Some("prime256v1"), None, None),
            ("DH", Some("ffdhe2048"), None, None),
            ("DHX", Some("ffdhe2048"), None, None),
            ("DSA", None, Some(2048), Some(256)),
        ] {
            if context.approved_only && algorithm == "DSA" {
                approved_only_dsa_verifies_unrestricted_material_but_generates_nothing(context);
                continue;
            }
            let mut request: key::Request = request(
                json!({"algorithm":algorithm,"action":"generate-parameters","group":group,"bits":bits,"subgroup_bits":subgroup_bits}),
            );
            let output = key::execute(&request, context)
                .unwrap_or_else(|error| panic!("{algorithm} parameter generation: {error}"));
            let ServiceResult::Parameters {
                parameters_pem,
                ffc_validation,
            } = output
            else {
                panic!("Expected domain parameters");
            };
            request.key_pem = Some(Zeroizing::new(parameters_pem));
            request.ffc_validation = ffc_validation;
            request.group = None;
            request.bits = None;
            request.subgroup_bits = None;
            request.action = key::Action::ValidateParameters;
            assert!(matches!(
                key::execute(&request, context)
                    .unwrap_or_else(|error| panic!("{algorithm} parameter validation: {error}")),
                ServiceResult::KeyValidation { valid: true, .. }
            ));
            if algorithm == "DSA" {
                let mut evidence = request.ffc_validation.take().unwrap();
                let original_seed = evidence.seed_hex.clone();
                let mut damaged_seed = hex::decode(&original_seed).unwrap();
                damaged_seed[0] ^= 1;
                evidence.seed_hex = hex::encode(damaged_seed);
                request.ffc_validation = Some(evidence);
                assert!(key::execute(&request, context).is_err());
                request.ffc_validation.as_mut().unwrap().seed_hex = original_seed;
            }
            request.action = key::Action::GenerateFromParameters;
            let output = key::execute(&request, context)
                .unwrap_or_else(|error| panic!("{algorithm} key generation: {error}"));
            let ServiceResult::KeyPair {
                private_key_pem,
                public_key_pem,
                ffc_validation,
            } = output
            else {
                panic!("Expected generated key pair");
            };
            key::private(context, &private_key_pem, algorithm).unwrap();
            key::public(context, &public_key_pem, algorithm, false).unwrap();
            if algorithm == "DSA" {
                let mut signing: signature::Request = serde_json::from_value(json!({
                    "algorithm":"DSA", "action":"sign", "digest":"SHA256",
                    "key_pem":&*private_key_pem, "data_hex":hex::encode(b"DSA domain assurance"),
                    "ffc_validation":ffc_validation,
                }))
                .unwrap();
                let signature = bytes(signature::execute(&signing, context).unwrap());
                signing.action = signature::Action::Verify;
                signing.key_pem = Zeroizing::new(public_key_pem);
                signing.signature_hex = Some(SecretHex::encode(&signature.expose()));
                assert!(matches!(
                    signature::execute(&signing, context).unwrap(),
                    ServiceResult::Verification { valid: true }
                ));
                signing.ffc_validation.as_mut().unwrap().pcounter ^= 1;
                assert!(signature::execute(&signing, context).is_err());
            }
        }
    }

    /// FIPS 186-5 keeps DSA for verifying existing signatures only (IG C.K).
    fn approved_only_dsa_verifies_unrestricted_material_but_generates_nothing(
        approved_only: &Context,
    ) {
        let unrestricted = context(false);
        let rejected = |result: Result<ServiceResult, crate::Error>| {
            assert!(
                result
                    .err()
                    .expect("approved-only DSA generation")
                    .message()
                    .contains("FIPS 186-5")
            )
        };
        let mut request: key::Request = request(
            json!({"algorithm":"DSA","action":"generate-parameters","bits":2048,"subgroup_bits":256}),
        );
        rejected(key::execute(&request, approved_only));
        request.action = key::Action::Generate;
        rejected(key::execute(&request, approved_only));
        request.action = key::Action::GenerateParameters;
        let ServiceResult::Parameters {
            parameters_pem,
            ffc_validation,
        } = key::execute(&request, &unrestricted).unwrap()
        else {
            panic!("Expected domain parameters");
        };
        request.key_pem = Some(Zeroizing::new(parameters_pem));
        request.bits = None;
        request.subgroup_bits = None;
        request.action = key::Action::ValidateParameters;
        assert!(
            key::execute(&request, approved_only).is_err(),
            "approved-only import requires evidence"
        );
        request.ffc_validation = ffc_validation;
        assert!(matches!(
            key::execute(&request, approved_only).unwrap(),
            ServiceResult::KeyValidation { valid: true, .. }
        ));
        request.action = key::Action::GenerateFromParameters;
        rejected(key::execute(&request, approved_only));
        let ServiceResult::KeyPair {
            private_key_pem,
            public_key_pem,
            ffc_validation,
        } = key::execute(&request, &unrestricted).unwrap()
        else {
            panic!("Expected generated key pair");
        };
        let mut signing: signature::Request = serde_json::from_value(json!({
            "algorithm":"DSA", "action":"sign", "digest":"SHA256",
            "key_pem":&*private_key_pem, "data_hex":hex::encode(b"legacy DSA verification"),
            "ffc_validation":ffc_validation,
        }))
        .unwrap();
        let error = signature::execute(&signing, approved_only).err().unwrap();
        assert!(error.message().contains("FIPS 186-5"), "{error}");
        let signature = bytes(signature::execute(&signing, &unrestricted).unwrap());
        signing.action = signature::Action::Verify;
        signing.key_pem = Zeroizing::new(public_key_pem);
        signing.signature_hex = Some(SecretHex::encode(&signature.expose()));
        assert!(matches!(
            signature::execute(&signing, approved_only).unwrap(),
            ServiceResult::Verification { valid: true }
        ));
        signing.ffc_validation.as_mut().unwrap().pcounter ^= 1;
        assert!(signature::execute(&signing, approved_only).is_err());
    }

    #[test]
    fn unrestricted_domain_parameters_generate_validate_and_generate_keys() {
        domain_parameter_roundtrips(&context(false));
    }

    #[test]
    fn approved_only_domain_parameters_generate_validate_and_generate_keys() {
        domain_parameter_roundtrips(&context(true));
    }

    #[test]
    fn key_import_rejects_malformed_mismatched_and_unexpected_material() {
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let (private, public) = key_pair(&provider, "EC", Some("prime256v1"), None);
            let (other_private, _) = key_pair(&provider, "EC", Some("prime256v1"), None);
            let (rsa_private, _) = key_pair(&provider, "RSA", None, Some(2048));
            let body = |pem: &str| pem.trim().to_string();
            let private_pem = body(&private);
            let cases = [
                ("wrong type", "EC", rsa_private.to_string()),
                ("trailing object", "EC", format!("{private_pem}\n{public}")),
                (
                    "two objects",
                    "EC",
                    format!("{private_pem}\n{}", body(&other_private)),
                ),
                (
                    "encrypted label",
                    "EC",
                    private_pem.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
                ),
                ("public label", "EC", public.clone()),
                ("corrupt base64", "EC", private_pem.replacen("MI", "!!", 1)),
                (
                    "oversized",
                    "EC",
                    format!("{private_pem}{}", " ".repeat(16 * 1024 * 1024)),
                ),
            ];
            for (case, algorithm, pem) in cases {
                assert!(
                    key::private(&provider, &pem, algorithm).is_err(),
                    "{case} was accepted"
                );
            }

            // Replace the embedded public point with another key's point. The DER
            // stays well formed, so only the pairwise consistency check can reject it.
            let der = |pem: &str| {
                openssl::base64::decode_block(
                    &pem.lines()
                        .filter(|line| !line.starts_with("-----"))
                        .collect::<String>(),
                )
                .unwrap()
            };
            let mut mismatched = der(&private);
            let other = der(&other_private);
            let point = mismatched.len() - 65;
            assert_eq!(
                mismatched[point], 0x04,
                "uncompressed P-256 point at the end"
            );
            mismatched[point..].copy_from_slice(&other[other.len() - 65..]);
            let pem = format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                openssl::base64::encode_block(&mismatched)
            );
            assert!(
                key::private(&provider, &pem, "EC").is_err(),
                "mismatched public point accepted"
            );

            // An off-curve point must not import as a public key.
            let mut off_curve = der(&public);
            let last = off_curve.len() - 1;
            off_curve[last] ^= 1;
            let pem = format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                openssl::base64::encode_block(&off_curve)
            );
            assert!(key::public(&provider, &pem, "EC", false).is_err());

            let ServiceResult::PublicKey { public_key_pem } = key::execute(
                &request(json!({"algorithm":"EC","action":"export-public","key_pem":&*private})),
                &provider,
            )
            .unwrap() else {
                panic!("public key export")
            };
            assert!(public_key_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
            assert!(!public_key_pem.contains("PRIVATE"));
        }
    }

    #[test]
    fn key_generation_rejects_sizes_and_groups_outside_each_profile() {
        let generate = |value: Value, provider: &Context| key::execute(&request(value), provider);
        for approved_only in [false, true] {
            let provider = context(approved_only);
            for value in [
                json!({"algorithm":"RSA","action":"generate","bits":1024}),
                json!({"algorithm":"RSA","action":"generate","bits":2047}),
                json!({"algorithm":"RSA","action":"generate","group":"prime256v1","bits":2048}),
                json!({"algorithm":"DSA","action":"generate","bits":1024,"subgroup_bits":160}),
                json!({"algorithm":"EC","action":"generate","group":"not-a-curve"}),
                json!({"algorithm":"EC","action":"generate","group":"prime256v1","bits":256}),
                json!({"algorithm":"DH","action":"generate"}),
            ] {
                assert!(generate(value.clone(), &provider).is_err(), "{value}");
            }
        }
        let approved_only = context(true);
        for value in [
            json!({"algorithm":"RSA","action":"generate","bits":6144}),
            json!({"algorithm":"EC","action":"generate","group":"secp256k1"}),
            json!({"algorithm":"DH","action":"generate","group":"modp_1536"}),
            json!({"algorithm":"X25519","action":"generate"}),
        ] {
            assert!(generate(value.clone(), &approved_only).is_err(), "{value}");
        }
        for algorithm in ["ED25519", "ED448"] {
            let value = json!({"algorithm":algorithm,"action":"generate"});
            assert!(generate(value.clone(), &approved_only).is_ok(), "{value}");
        }
        let unrestricted = context(false);
        for value in [
            json!({"algorithm":"EC","action":"generate","group":"secp256k1"}),
            json!({"algorithm":"X25519","action":"generate"}),
        ] {
            assert!(generate(value.clone(), &unrestricted).is_ok(), "{value}");
        }
    }
}
