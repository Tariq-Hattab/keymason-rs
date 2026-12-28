// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use foreign_types::ForeignTypeRef;
use serde::Deserialize;
use std::ffi::{CStr, CString};
use std::ptr::NonNull;

use crate::util::secret_memory::SecretBytes;

use super::{
    Context, SecretHex, ServiceResult, checked_output_size, digest, maximum_input, maximum_secret,
    parameters::Parameters,
};
use crate::error::openssl_error;

pub(crate) const ALGORITHMS: &[&str] = &[
    "HKDF",
    "TLS13-KDF",
    "SSKDF",
    "PBKDF2",
    "SSHKDF",
    "X963KDF",
    "X942KDF-ASN1",
    "TLS1-PRF",
    "KBKDF",
];

unsafe extern "C" {
    fn EVP_KDF_CTX_kdf(context: *mut openssl_sys::EVP_KDF_CTX) -> *const openssl_sys::EVP_KDF;
    fn EVP_KDF_CTX_settable_params(
        context: *mut openssl_sys::EVP_KDF_CTX,
    ) -> *const openssl_sys::OSSL_PARAM;
    fn EVP_KDF_get0_provider(kdf: *const openssl_sys::EVP_KDF)
    -> *const openssl_sys::OSSL_PROVIDER;
    fn EVP_KDF_get0_name(kdf: *const openssl_sys::EVP_KDF) -> *const std::os::raw::c_char;
    fn EVP_KDF_is_a(
        kdf: *const openssl_sys::EVP_KDF,
        name: *const std::os::raw::c_char,
    ) -> std::os::raw::c_int;
}

pub(super) struct Kdf(pub(super) NonNull<openssl_sys::EVP_KDF>);
impl Drop for Kdf {
    fn drop(&mut self) {
        unsafe { openssl_sys::EVP_KDF_free(self.0.as_ptr()) };
    }
}
pub(super) struct KdfContext(pub(super) NonNull<openssl_sys::EVP_KDF_CTX>);
impl Drop for KdfContext {
    fn drop(&mut self) {
        unsafe { openssl_sys::EVP_KDF_CTX_free(self.0.as_ptr()) };
    }
}

/// Approved-only libraries restrict which purposes each derivation function
/// can serve.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    /// Key establishment, as in Special Publication (SP) 800-56C of the
    /// National Institute of Standards and Technology (NIST).
    KeyEstablishment,
    /// Key expansion from an existing key, as in NIST SP 800-108.
    KeyExpansion,
    /// A key used directly for stored data, as in NIST SP 800-132.
    StorageDirectKey,
    /// The SSH key derivation.
    Ssh,
    /// The TLS 1.2 key derivation.
    Tls12,
    /// The TLS 1.3 key derivation.
    Tls13,
}

/// Reject unused parameters so a caller cannot accidentally rely on a setting
/// the selected key derivation function (KDF) ignores.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) output_bytes: usize,
    pub(crate) purpose: Option<Purpose>,
    pub(crate) digest: Option<String>,
    pub(crate) mac: Option<String>,
    pub(crate) cipher: Option<String>,
    pub(crate) mode: Option<String>,
    pub(crate) key_hex: Option<SecretHex>,
    pub(crate) secret_hex: Option<SecretHex>,
    pub(crate) password_hex: Option<SecretHex>,
    pub(crate) salt_hex: Option<SecretHex>,
    pub(crate) info_hex: Option<SecretHex>,
    pub(crate) seed_hex: Option<SecretHex>,
    pub(crate) prefix_hex: Option<SecretHex>,
    pub(crate) label_hex: Option<SecretHex>,
    pub(crate) data_hex: Option<SecretHex>,
    pub(crate) exchange_hash_hex: Option<SecretHex>,
    pub(crate) session_id_hex: Option<SecretHex>,
    pub(crate) ssh_type: Option<String>,
    pub(crate) iterations: Option<u32>,
    pub(crate) mac_output_bytes: Option<usize>,
    pub(crate) counter_bits: Option<i32>,
    pub(crate) use_length: Option<bool>,
    pub(crate) use_separator: Option<bool>,
    pub(crate) content_encryption_algorithm: Option<String>,
    pub(crate) party_u_hex: Option<SecretHex>,
    pub(crate) party_v_hex: Option<SecretHex>,
    pub(crate) supplemental_public_hex: Option<SecretHex>,
    pub(crate) supplemental_private_hex: Option<SecretHex>,
    pub(crate) use_key_bits: Option<bool>,
}

impl Request {
    fn reject_irrelevant(&self, allowed: &[&str]) -> Result<(), crate::Error> {
        for (present, name) in [
            (self.digest.is_some(), "digest"),
            (self.mac.is_some(), "mac"),
            (self.cipher.is_some(), "cipher"),
            (self.mode.is_some(), "mode"),
            (self.key_hex.is_some(), "key_hex"),
            (self.secret_hex.is_some(), "secret_hex"),
            (self.password_hex.is_some(), "password_hex"),
            (self.salt_hex.is_some(), "salt_hex"),
            (self.info_hex.is_some(), "info_hex"),
            (self.seed_hex.is_some(), "seed_hex"),
            (self.prefix_hex.is_some(), "prefix_hex"),
            (self.label_hex.is_some(), "label_hex"),
            (self.data_hex.is_some(), "data_hex"),
            (self.exchange_hash_hex.is_some(), "exchange_hash_hex"),
            (self.session_id_hex.is_some(), "session_id_hex"),
            (self.ssh_type.is_some(), "ssh_type"),
            (self.iterations.is_some(), "iterations"),
            (self.mac_output_bytes.is_some(), "mac_output_bytes"),
            (self.counter_bits.is_some(), "counter_bits"),
            (self.use_length.is_some(), "use_length"),
            (self.use_separator.is_some(), "use_separator"),
            (
                self.content_encryption_algorithm.is_some(),
                "content_encryption_algorithm",
            ),
            (self.party_u_hex.is_some(), "party_u_hex"),
            (self.party_v_hex.is_some(), "party_v_hex"),
            (
                self.supplemental_public_hex.is_some(),
                "supplemental_public_hex",
            ),
            (
                self.supplemental_private_hex.is_some(),
                "supplemental_private_hex",
            ),
            (self.use_key_bits.is_some(), "use_key_bits"),
        ] {
            if present && !allowed.contains(&name) {
                return Err(
                    format!("Parameter '{name}' is not applicable to the selected KDF.").into(),
                );
            }
        }
        Ok(())
    }
}

fn bytes(
    field: &Option<SecretHex>,
    name: &'static CStr,
    required: bool,
    secret: bool,
    parameters: &mut Parameters,
) -> Result<Option<usize>, crate::Error> {
    match field {
        Some(value) => {
            let decoded = value.decode(if secret {
                maximum_secret()?
            } else {
                maximum_input()?
            })?;
            let length = decoded.len();
            parameters.bytes(name, &decoded.expose())?;
            Ok(Some(length))
        }
        None if required => {
            Err(format!("KDF requires parameter '{}'.", name.to_string_lossy()).into())
        }
        None => Ok(None),
    }
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    checked_output_size(request.output_bytes)?;
    let algorithm = request.algorithm.to_ascii_uppercase();
    let allowed: &[&str] = match algorithm.as_str() {
        "HKDF" => &["digest", "key_hex", "salt_hex", "info_hex", "mode"],
        "TLS13-KDF" => &[
            "digest",
            "key_hex",
            "salt_hex",
            "prefix_hex",
            "label_hex",
            "data_hex",
            "mode",
        ],
        "SSKDF" => &[
            "digest",
            "mac",
            "mac_output_bytes",
            "salt_hex",
            "key_hex",
            "info_hex",
        ],
        "PBKDF2" => &["digest", "password_hex", "salt_hex", "iterations"],
        "SSHKDF" => &[
            "digest",
            "key_hex",
            "exchange_hash_hex",
            "session_id_hex",
            "ssh_type",
        ],
        "X963KDF" => &["digest", "key_hex", "info_hex"],
        "X942KDF-ASN1" => &[
            "digest",
            "secret_hex",
            "content_encryption_algorithm",
            "party_u_hex",
            "party_v_hex",
            "supplemental_public_hex",
            "supplemental_private_hex",
            "use_key_bits",
        ],
        "TLS1-PRF" => &["digest", "secret_hex", "seed_hex"],
        "KBKDF" => &[
            "digest",
            "mac",
            "cipher",
            "key_hex",
            "salt_hex",
            "info_hex",
            "seed_hex",
            "mode",
            "counter_bits",
            "use_length",
            "use_separator",
        ],
        _ => return Err("Unsupported KDF algorithm.".into()),
    };
    request.reject_irrelevant(allowed)?;
    if context.approved_only {
        let expected = match algorithm.as_str() {
            "PBKDF2" => Purpose::StorageDirectKey,
            "KBKDF" => Purpose::KeyExpansion,
            "SSHKDF" => Purpose::Ssh,
            "TLS1-PRF" => Purpose::Tls12,
            "TLS13-KDF" => Purpose::Tls13,
            _ => Purpose::KeyEstablishment,
        };
        if request.purpose.as_ref() != Some(&expected) {
            return Err("Approved-only key derivation requires the purpose its algorithm serves (a Keymason rule).".into());
        }
    }
    let mut parameters = Parameters::default();
    parameters.text(c"properties", context.property_query())?;
    let digest_name = if let Some(name) = &request.digest {
        if !context.approved_only
            && algorithm == "TLS1-PRF"
            && name.eq_ignore_ascii_case("MD5-SHA1")
        {
            Some("MD5-SHA1")
        } else {
            Some(digest::canonical(name)?)
        }
    } else {
        None
    };
    let mut digest_size = None;
    if let Some(name) = digest_name {
        if name != "MD5-SHA1" {
            if (name.starts_with("SHAKE-") || name.starts_with("KECCAK-"))
                && (context.approved_only || !["SSKDF", "X963KDF"].contains(&algorithm.as_str()))
            {
                return Err("The selected KDF/policy requires a fixed-length digest.".into());
            }
            if context.approved_only
                && algorithm == "TLS1-PRF"
                && !["SHA2-256", "SHA2-384", "SHA2-512"].contains(&name)
            {
                return Err("Approved-only TLS1-PRF requires SHA-256, SHA-384 or SHA-512 (NIST SP 800-135 Rev. 1).".into());
            }
            if context.approved_only
                && algorithm == "SSHKDF"
                && !["SHA1", "SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512"].contains(&name)
            {
                return Err("Approved-only SSHKDF requires SHA-1 or a SHA-2 digest (NIST SP 800-135 Rev. 1).".into());
            }
            if context.approved_only
                && algorithm == "X963KDF"
                && !matches!(
                    name,
                    "SHA2-224"
                        | "SHA2-256"
                        | "SHA2-384"
                        | "SHA2-512"
                        | "SHA2-512/224"
                        | "SHA2-512/256"
                        | "SHA3-224"
                        | "SHA3-256"
                        | "SHA3-384"
                        | "SHA3-512"
                )
            {
                return Err("Digest is outside certificate #5586's approved X963KDF scope.".into());
            }
            digest_size = Some(digest::fetch(context, name)?.size());
        }
        parameters.text(c"digest", name)?;
    }
    match algorithm.as_str() {
        "HKDF" | "TLS13-KDF" => {
            let size = digest_size.ok_or("HKDF requires a fixed-length digest.")?;
            let mode = request
                .mode
                .as_deref()
                .ok_or("HKDF requires an explicit mode.")?
                .to_ascii_uppercase()
                .replace('-', "_");
            if !["EXTRACT_ONLY", "EXPAND_ONLY", "EXTRACT_AND_EXPAND"].contains(&mode.as_str())
                || (algorithm == "TLS13-KDF" && mode == "EXTRACT_AND_EXPAND")
            {
                return Err("Unsupported HKDF mode.".into());
            }
            if (mode == "EXTRACT_ONLY" && request.output_bytes != size)
                || (mode != "EXTRACT_ONLY" && request.output_bytes > 255 * size)
            {
                return Err(
                    "HKDF output length violates the selected mode's digest-dependent limit."
                        .into(),
                );
            }
            let tls_extract = algorithm == "TLS13-KDF" && mode == "EXTRACT_ONLY";
            let key_len = bytes(
                &request.key_hex,
                c"key",
                !tls_extract,
                true,
                &mut parameters,
            )?;
            if context.approved_only && key_len.is_some_and(|length| length < 14) {
                return Err("Approved-only HKDF requires an input key of at least 112 bits (NIST SP 800-131A Rev. 2). The caller must also use HKDF as NIST SP 800-56C Rev. 2 allows.".into());
            }
            if mode == "EXPAND_ONLY" && request.salt_hex.is_some() {
                return Err("HKDF expand-only does not use a salt.".into());
            }
            if mode == "EXTRACT_ONLY" && (request.info_hex.is_some() || request.data_hex.is_some())
            {
                return Err("HKDF extract-only does not use expansion context fields.".into());
            }
            parameters.text(c"mode", &mode)?;
            let salt_length = bytes(&request.salt_hex, c"salt", false, true, &mut parameters)?;
            // The pinned provider reads a full digest's worth of bytes from
            // the prior secret during `TLS13-KDF` extraction. Check the length
            // before passing the buffer to OpenSSL.
            if tls_extract && salt_length.is_some_and(|length| length != size) {
                return Err(
                    "TLS13 extract salt must be exactly one digest-sized previous secret.".into(),
                );
            }
            bytes(&request.info_hex, c"info", false, false, &mut parameters)?;
            let needs_label =
                algorithm == "TLS13-KDF" && (mode == "EXPAND_ONLY" || salt_length.is_some());
            let prefix_length = bytes(
                &request.prefix_hex,
                c"prefix",
                needs_label,
                false,
                &mut parameters,
            )?;
            let label_length = bytes(
                &request.label_hex,
                c"label",
                needs_label,
                false,
                &mut parameters,
            )?;
            let data_length = bytes(&request.data_hex, c"data", false, false, &mut parameters)?;
            if algorithm == "TLS13-KDF" {
                if !needs_label && (prefix_length.is_some() || label_length.is_some()) {
                    return Err("TLS13 initial extract does not use prefix or label without a previous secret.".into());
                }
                if prefix_length
                    .unwrap_or(0)
                    .saturating_add(label_length.unwrap_or(0))
                    > 255
                    || data_length.unwrap_or(0) > 255
                {
                    return Err(
                        "TLS13 label or context exceeds its one-byte encoded length.".into(),
                    );
                }
                if context.approved_only
                    && needs_label
                    && (*request
                        .prefix_hex
                        .as_ref()
                        .ok_or("TLS13 prefix is missing.")?
                        .decode(255)?
                        .expose()
                        != *b"tls13 "
                        || label_length == Some(0))
                {
                    return Err(
                        "Approved-only TLS 1.3 expansion requires the prefix 'tls13 ' and a label (RFC 8446)."
                            .into(),
                    );
                }
            }
            if context.approved_only
                && algorithm == "TLS13-KDF"
                && ![Some("SHA2-256"), Some("SHA2-384")].contains(&digest_name)
            {
                return Err(
                    "Approved-only TLS 1.3 derivation requires SHA-256 or SHA-384 (RFC 8446)."
                        .into(),
                );
            }
        }
        "PBKDF2" => {
            let digest_size = digest_size.ok_or("PBKDF2 requires a digest.")?;
            let iterations = request.iterations.ok_or("PBKDF2 requires iterations.")?;
            if iterations == 0
                || u64::from(iterations)
                    > crate::util::limits::ResourceLimits::active().max_kdf_iterations
            {
                return Err("PBKDF2 iterations exceed max_kdf_iterations or are zero.".into());
            }
            let work = (request.output_bytes.div_ceil(digest_size) as u64)
                .checked_mul(u64::from(iterations))
                .ok_or("PBKDF2 work estimate overflow.")?;
            if work > crate::util::limits::ResourceLimits::active().max_pbkdf2_prf_calls {
                return Err(
                    "PBKDF2 output length and iterations exceed max_pbkdf2_prf_calls.".into(),
                );
            }
            let salt_len = bytes(&request.salt_hex, c"salt", true, false, &mut parameters)?
                .ok_or("PBKDF2 salt is missing.")?;
            bytes(&request.password_hex, c"pass", true, true, &mut parameters)?;
            if context.approved_only
                && (iterations < 1000 || salt_len < 16 || request.output_bytes < 14)
            {
                return Err("Approved-only PBKDF2 requires at least 1000 iterations, a salt of at least 128 bits and a key of at least 112 bits (NIST SP 800-132). The resource limits cap the work, including the 600000 iterations of a password envelope.".into());
            }
            parameters.unsigned(c"iter", iterations);
            parameters.integer(c"pkcs5", i32::from(!context.approved_only));
        }
        "SSKDF" | "X963KDF" => {
            bytes(&request.key_hex, c"key", true, true, &mut parameters)?;
            bytes(&request.info_hex, c"info", false, false, &mut parameters)?;
            if let Some(mac) = &request.mac {
                let mac = mac.to_ascii_uppercase();
                if !["HMAC", "KMAC-128", "KMAC-256"].contains(&mac.as_str()) {
                    return Err("SSKDF MAC must be HMAC, KMAC-128 or KMAC-256.".into());
                }
                if mac == "HMAC" {
                    digest_size.ok_or("HMAC SSKDF requires a digest.")?;
                } else if request.digest.is_some() {
                    return Err("KMAC SSKDF does not accept a digest.".into());
                }
                parameters.text(c"mac", &mac)?;
                bytes(&request.salt_hex, c"salt", false, true, &mut parameters)?;
                if let Some(length) = request.mac_output_bytes {
                    checked_output_size(length)?;
                    parameters.size(c"maclen", length);
                }
            } else {
                digest_size.ok_or("Hash-based KDF requires a digest.")?;
                if request.salt_hex.is_some() || request.mac_output_bytes.is_some() {
                    return Err(
                        "Hash-based SSKDF does not use MAC salt or output-length fields.".into(),
                    );
                }
            }
        }
        "SSHKDF" => {
            digest_size.ok_or("SSHKDF requires a digest.")?;
            bytes(&request.key_hex, c"key", true, true, &mut parameters)?;
            bytes(
                &request.exchange_hash_hex,
                c"xcghash",
                true,
                false,
                &mut parameters,
            )?;
            bytes(
                &request.session_id_hex,
                c"session_id",
                true,
                false,
                &mut parameters,
            )?;
            let kind = request
                .ssh_type
                .as_deref()
                .ok_or("SSHKDF requires ssh_type A through F.")?;
            if !["A", "B", "C", "D", "E", "F"].contains(&kind) {
                return Err("SSHKDF type must be A through F.".into());
            }
            parameters.text(c"type", kind)?;
        }
        "X942KDF-ASN1" => {
            digest_size.ok_or("X942KDF-ASN1 requires a digest.")?;
            bytes(&request.secret_hex, c"secret", true, true, &mut parameters)?;
            let cipher = request
                .content_encryption_algorithm
                .as_deref()
                .ok_or("X942KDF-ASN1 requires a content-encryption algorithm.")?
                .to_ascii_uppercase();
            if !["AES-128-WRAP", "AES-192-WRAP", "AES-256-WRAP", "DES3-WRAP"]
                .contains(&cipher.as_str())
                || (context.approved_only && cipher == "DES3-WRAP")
            {
                return Err("Unsupported content-encryption algorithm for this policy.".into());
            }
            parameters.text(c"cekalg", &cipher)?;
            bytes(
                &request.party_u_hex,
                c"partyu-info",
                false,
                false,
                &mut parameters,
            )?;
            bytes(
                &request.party_v_hex,
                c"partyv-info",
                false,
                false,
                &mut parameters,
            )?;
            bytes(
                &request.supplemental_public_hex,
                c"supp-pubinfo",
                false,
                false,
                &mut parameters,
            )?;
            bytes(
                &request.supplemental_private_hex,
                c"supp-privinfo",
                false,
                true,
                &mut parameters,
            )?;
            if let Some(value) = request.use_key_bits {
                parameters.integer(c"use-keybits", i32::from(value));
            }
        }
        "TLS1-PRF" => {
            digest_name.ok_or("TLS1-PRF requires a digest.")?;
            bytes(&request.secret_hex, c"secret", true, true, &mut parameters)?;
            bytes(&request.seed_hex, c"seed", true, false, &mut parameters)?;
        }
        "KBKDF" => {
            let mac = request
                .mac
                .as_deref()
                .ok_or("KBKDF requires a MAC.")?
                .to_ascii_uppercase();
            let mode = request
                .mode
                .as_deref()
                .ok_or("KBKDF requires counter or feedback mode.")?
                .to_ascii_uppercase();
            if !["COUNTER", "FEEDBACK"].contains(&mode.as_str()) {
                return Err("Unsupported KBKDF mode.".into());
            }
            let key_len = bytes(&request.key_hex, c"key", true, true, &mut parameters)?
                .ok_or("KBKDF key is missing.")?;
            if mac == "HMAC" {
                digest_size.ok_or("HMAC KBKDF requires a digest.")?;
                if request.cipher.is_some() {
                    return Err("HMAC KBKDF does not use a cipher.".into());
                }
                if context.approved_only && key_len < 14 {
                    return Err("Approved-only HMAC KBKDF requires an input key of at least 112 bits (NIST SP 800-131A Rev. 2).".into());
                }
            } else if mac == "CMAC" {
                if request.digest.is_some() {
                    return Err("CMAC KBKDF does not use a digest.".into());
                }
                let cipher = request
                    .cipher
                    .as_deref()
                    .ok_or("CMAC KBKDF requires an AES-CBC cipher.")?
                    .to_ascii_uppercase();
                let needed = match cipher.as_str() {
                    "AES-128-CBC" => 16,
                    "AES-192-CBC" => 24,
                    "AES-256-CBC" => 32,
                    _ => return Err("Unsupported CMAC KBKDF cipher.".into()),
                };
                if key_len != needed {
                    return Err("KBKDF key length does not match its cipher.".into());
                }
                parameters.text(c"cipher", &cipher)?;
            } else {
                return Err("KBKDF MAC must be HMAC or CMAC.".into());
            }
            parameters.text(c"mac", &mac)?;
            parameters.text(c"mode", &mode)?;
            bytes(&request.salt_hex, c"salt", false, false, &mut parameters)?;
            bytes(&request.info_hex, c"info", false, false, &mut parameters)?;
            if mode == "COUNTER" && request.seed_hex.is_some() {
                return Err("KBKDF counter mode does not use a feedback seed.".into());
            }
            bytes(&request.seed_hex, c"seed", false, true, &mut parameters)?;
            if let Some(bits) = request.counter_bits {
                if ![8, 16, 24, 32].contains(&bits) {
                    return Err("KBKDF counter_bits must be 8, 16, 24 or 32.".into());
                }
                // SP 800-108r1 §4: n = ceil(L/h) blocks need n <= 2^r - 1. The
                // pinned providers reject only floor(L/h) >= 2^r.
                let prf_bytes = if mac == "HMAC" {
                    digest_size.ok_or("HMAC KBKDF requires a digest.")?
                } else {
                    16
                };
                if request.output_bytes.div_ceil(prf_bytes) as u64 >= 1u64 << bits {
                    return Err(
                        "KBKDF output needs more blocks than counter_bits can number.".into(),
                    );
                }
                parameters.integer(c"r", bits);
            }
            if let Some(value) = request.use_length {
                parameters.integer(c"use-l", i32::from(value));
            }
            if let Some(value) = request.use_separator {
                parameters.integer(c"use-separator", i32::from(value));
            }
        }
        _ => return Err("Unsupported KDF algorithm.".into()),
    }
    // Read the service indicator from the same context that selected the
    // pseudo-random function (PRF) and provider properties.
    let prf_mac = request
        .mac
        .as_deref()
        .map(str::to_ascii_uppercase)
        .or_else(|| {
            matches!(
                algorithm.as_str(),
                "HKDF" | "TLS13-KDF" | "PBKDF2" | "TLS1-PRF"
            )
            .then(|| "HMAC".into())
        });
    let _mac_indicator = prf_mac
        .as_deref()
        .map(|name| super::mac::fetch(context, name))
        .transpose()?;
    let name = CString::new(algorithm).map_err(|_| "KDF name contains a NUL byte.")?;
    let query = CString::new(context.property_query()).map_err(|_| "Invalid provider query.")?;
    // SAFETY: the context and input strings outlive these synchronous calls.
    let fetched = unsafe {
        openssl_sys::EVP_KDF_fetch(context.lib_ctx().as_ptr(), name.as_ptr(), query.as_ptr())
    };
    let fetched = Kdf(NonNull::new(fetched).ok_or_else(|| openssl_error("KDF fetch"))?);
    let operation = unsafe { openssl_sys::EVP_KDF_CTX_new(fetched.0.as_ptr()) };
    let operation =
        KdfContext(NonNull::new(operation).ok_or_else(|| openssl_error("KDF context allocation"))?);
    parameters.validate_supported(unsafe { EVP_KDF_CTX_settable_params(operation.0.as_ptr()) })?;
    let actual = unsafe { EVP_KDF_CTX_kdf(operation.0.as_ptr()) };
    if actual.is_null() {
        return Err("KDF context has no algorithm.".into());
    }
    unsafe {
        let observed = EVP_KDF_get0_name(actual);
        if observed.is_null()
            || CStr::from_ptr(observed).to_bytes().is_empty()
            || EVP_KDF_get0_provider(actual) != context.provider_ptr()
            || EVP_KDF_is_a(actual, name.as_ptr()) != 1
        {
            return Err("KDF selected an unexpected algorithm or provider.".into());
        }
    }
    // A derived key goes straight into locked memory and leaves as locked hex.
    let mut result = SecretBytes::staging_zeroed(request.output_bytes)?;
    let derived = {
        let mut view = result.expose_mut();
        parameters.with(|parameters| unsafe {
            openssl_sys::EVP_KDF_derive(
                operation.0.as_ptr(),
                view.as_mut_ptr(),
                view.len(),
                parameters.as_ptr(),
            )
        })
    };
    if derived != 1 {
        return Err(openssl_error("key derivation"));
    }
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode_secret(&result.expose())?,
    })
}

/// Derives `output_bytes` bytes from `base_key` with the key-based KDF
/// (KBKDF) of SP 800-108 in counter mode and HMAC-SHA-256, with `info` as the
/// context.
pub(super) fn derive_hmac_sha256_kbkdf(
    context: &Context,
    base_key: &[u8],
    info: &[u8],
    output_bytes: usize,
) -> Result<crate::util::secret_memory::SecretBytes, crate::Error> {
    let request = kbkdf_request(base_key, info, output_bytes)?;
    let ServiceResult::Bytes { data_hex } = execute(&request, context)? else {
        return Err("KBKDF returned an unexpected result type.".into());
    };
    data_hex.decode(output_bytes)
}

/// The HMAC-SHA-256 counter-mode KBKDF request of [`derive_hmac_sha256_kbkdf`].
pub(super) fn kbkdf_request(
    base_key: &[u8],
    info: &[u8],
    output_bytes: usize,
) -> Result<Request, crate::Error> {
    Ok(Request {
        algorithm: "KBKDF".into(),
        output_bytes,
        purpose: Some(Purpose::KeyExpansion),
        digest: Some("SHA2-256".into()),
        mac: Some("HMAC".into()),
        cipher: None,
        mode: Some("counter".into()),
        key_hex: Some(SecretHex::encode_secret(base_key)?),
        secret_hex: None,
        password_hex: None,
        salt_hex: None,
        info_hex: Some(SecretHex::encode(info)),
        seed_hex: None,
        prefix_hex: None,
        label_hex: None,
        data_hex: None,
        exchange_hash_hex: None,
        session_id_hex: None,
        ssh_type: None,
        iterations: None,
        mac_output_bytes: None,
        counter_bits: Some(32),
        use_length: Some(true),
        use_separator: Some(true),
        content_encryption_algorithm: None,
        party_u_hex: None,
        party_v_hex: None,
        supplemental_public_hex: None,
        supplemental_private_hex: None,
        use_key_bits: None,
    })
}

#[cfg(test)]
mod tests {
    use crate::primitives::test_utils::{bytes, context, request};
    use crate::primitives::{Context, digest, kdf};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;

    #[test]
    fn unrestricted_tls13_short_prior_secret_rejected_before_openssl_derive() {
        let context = context(false);
        let request = request(
            json!({"algorithm":"TLS13-KDF","mode":"extract-only","digest":"SHA256","salt_hex":"00","key_hex":"00".repeat(32),"prefix_hex":hex::encode(b"tls13 "),"label_hex":hex::encode(b"derived"),"output_bytes":32}),
        );
        assert!(
            kdf::execute(&request, &context)
                .err()
                .unwrap()
                .message()
                .contains("digest-sized previous secret")
        );
    }

    #[test]
    fn rfc5869_hkdf_known_answers() {
        for approved_only in [false, true] {
            let context = context(approved_only);
            let result = kdf::execute(&request(json!({"algorithm":"HKDF","digest":"SHA256","mode":"EXTRACT_AND_EXPAND","purpose":"key-establishment","key_hex":"0b".repeat(22),"salt_hex":"000102030405060708090a0b0c","info_hex":"f0f1f2f3f4f5f6f7f8f9","output_bytes":42})), &context).unwrap();
            assert_eq!(
                hex::encode(&*bytes(result).expose()),
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            );
        }
    }

    #[derive(Deserialize)]
    struct Source {
        id: String,
        url: String,
        sha256: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vector {
        source_id: String,
        /// Source line for OpenSSL cases. Cryptographic Algorithm Validation
        /// Program (CAVP) cases use a name instead.
        source_line: Option<usize>,
        source_case: Option<String>,
        request: Value,
        expected_hex: String,
        upstream_pkcs5_checks_disabled: Option<bool>,
        upstream_result: Option<String>,
        upstream_fips_version: Option<String>,
    }

    #[derive(Deserialize)]
    struct Vectors {
        sources: Vec<Source>,
        vectors: Vec<Vector>,
    }

    fn field_bytes(request: &Value, field: &str) -> Option<Vec<u8>> {
        request[field]
            .as_str()
            .map(|value| hex::decode(value).unwrap())
    }

    impl Vector {
        fn name(&self) -> String {
            match (&self.source_line, &self.source_case) {
                (Some(line), _) => format!("{}:{line}", self.source_id),
                (None, Some(case)) => format!("{} {case}", self.source_id),
                _ => panic!("vector has no source location"),
            }
        }

        fn digest(&self) -> Option<&'static str> {
            self.request["digest"]
                .as_str()
                .map(|name| digest::canonical(name).unwrap())
        }

        /// Work bounds applied in both policies before any derivation.
        fn unrestricted_rejection(&self) -> Option<&'static str> {
            let iterations = self.request["iterations"].as_u64()?;
            let size = openssl::md::Md::fetch(None, self.digest()?, None)
                .ok()?
                .size() as u64;
            let blocks = (self.request["output_bytes"].as_u64()?).div_ceil(size);
            if iterations > 600_000 {
                Some("exceed max_kdf_iterations")
            } else if blocks * iterations > 600_000 {
                Some("exceed max_pbkdf2_prf_calls")
            } else {
                None
            }
        }

        /// The approved-only gate expected to reject this published case.
        fn approved_only_rejection(&self) -> Option<&'static str> {
            // OpenSSL's files write some names in lower case, and the library
            // takes any case.
            let algorithm = self.request["algorithm"]
                .as_str()
                .unwrap()
                .to_ascii_uppercase();
            let digest = self.digest();
            let key = field_bytes(&self.request, "key_hex");
            let sha2 = |allowed: &[&str]| digest.is_some_and(|name| allowed.contains(&name));
            match algorithm.as_str() {
                "PBKDF2" => {
                    let iterations = self.request["iterations"].as_u64().unwrap();
                    let salt = field_bytes(&self.request, "salt_hex").unwrap().len();
                    let output = self.request["output_bytes"].as_u64().unwrap();
                    (iterations < 1000 || salt < 16 || output < 14)
                        .then_some("Approved-only PBKDF2 requires")
                }
                "TLS1-PRF" if digest.is_some() && !sha2(&["SHA2-256", "SHA2-384", "SHA2-512"]) => {
                    Some("Approved-only TLS1-PRF requires")
                }
                "TLS1-PRF"
                    if field_bytes(&self.request, "seed_hex")
                        .is_some_and(|seed| seed.starts_with(b"master secret")) =>
                {
                    // The provider's `tls1-prf-ems-check=1` rejects the label
                    // from before the extended master secret.
                    Some("OpenSSL key derivation failed")
                }
                "SSHKDF" if !sha2(&["SHA1", "SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512"]) => {
                    Some("Approved-only SSHKDF requires")
                }
                "X963KDF" if !sha2(&["SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512"]) => {
                    Some("approved X963KDF scope")
                }
                "HKDF" | "TLS13-KDF" if key.as_ref().is_some_and(|key| key.len() < 14) => {
                    Some("Approved-only HKDF requires an input key of at least 112")
                }
                "KBKDF"
                    if self.request["mac"] == "HMAC" && key.is_some_and(|key| key.len() < 14) =>
                {
                    Some("Approved-only HMAC KBKDF requires")
                }
                "X942KDF-ASN1" if self.request["content_encryption_algorithm"] == "DES3-WRAP" => {
                    Some("Unsupported content-encryption algorithm")
                }
                _ => None,
            }
        }
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../tests/vectors/openssl-kdf-services.json"
        ))
        .expect("published KDF vectors")
    }

    fn derive(value: &Value, provider: &Context) -> Result<String, crate::Error> {
        kdf::execute(&request::<kdf::Request>(value.clone()), provider)
            .map(|output| hex::encode(&*bytes(output).expose()))
    }

    #[test]
    fn published_kdf_vectors_cover_all_nine_services_in_both_profiles() {
        let vectors = vectors();
        let expected_sources = [
            (
                "evpkdf_hkdf.txt",
                "347f7446cfdf7415e6630a5c5c7cef33fb33e97d6ff5737a94ea562c28a248a0",
            ),
            (
                "evpkdf_pbkdf2.txt",
                "b90e37195a3a79780c8b98f57028dda2115c3c040a75c079497b30381e99e527",
            ),
            (
                "evpkdf_ss.txt",
                "58165cc8220f8b4669f18d314033adfa67a00f028cff5a612f1977563a1f6e52",
            ),
            (
                "evpkdf_ssh.txt",
                "b8ddcf7b6eff2fe954a4569fd3f9dbd0e825d4c21535528df9354954b082ad6f",
            ),
            (
                "evpkdf_tls12_prf.txt",
                "f574892bb5490027a96a964aecfa90b6637f9b64e06b4ae219b17d10ca3303af",
            ),
            (
                "evpkdf_tls13_kdf.txt",
                "1caf37df6732955f057fadbe500832d6107e774ff8ef86f52115f2701899db2a",
            ),
            (
                "evpkdf_x942.txt",
                "327adf1432507b3d7fbc2d417a81fbb0e56445f37530d3968360678d0ac93da9",
            ),
            (
                "evpkdf_x963.txt",
                "ed11a398ee3930360f3490b1ffc0b2d14aff1a20e9b72376f5ca0c02e5fdd1da",
            ),
            (
                "evpkdf_kbkdf_counter.txt",
                "226eefbbbe15fab6c48cfcba10ea7bc74988b3673512cda7e357bfc9db703dca",
            ),
            // OpenSSL publishes only counter-mode results. Use CAVP SP 800-108
            // for feedback mode with the counter after the feedback value, the
            // only layout OpenSSL supports.
            (
                "nist-cavp-kbkdf-feedback-after-iter",
                "89d5d76c8d6daad958723729064e51a0b896864e5d73b3e57d160912e6b1020a",
            ),
        ];
        assert_eq!(vectors.sources.len(), expected_sources.len());
        for (source, (id, sha256)) in vectors.sources.iter().zip(expected_sources) {
            assert_eq!((source.id.as_str(), source.sha256.as_str()), (id, sha256));
            assert!(source.url.starts_with("https://"));
        }
        assert_eq!(vectors.vectors.len(), 475, "published KDF corpus changed");

        let unrestricted = context(false);
        let approved_only = context(true);
        let mut algorithms = BTreeSet::new();
        let mut approved_only_passes = BTreeSet::new();
        let mut failures = Vec::new();
        for vector in &vectors.vectors {
            let name = vector.name();
            let algorithm = vector.request["algorithm"]
                .as_str()
                .unwrap()
                .to_ascii_uppercase();
            for provider in [&unrestricted, &approved_only] {
                let policy = if provider.approved_only {
                    "approved-only"
                } else {
                    "unrestricted"
                };
                let outcome = derive(&vector.request, provider);
                let expected_error = vector.unrestricted_rejection().or_else(|| {
                    provider
                        .approved_only
                        .then(|| vector.approved_only_rejection())
                        .flatten()
                });
                let problem = match (expected_error, vector.upstream_result.as_deref(), outcome) {
                    (Some(reason), _, Err(error)) if error.message().contains(reason) => None,
                    (Some(reason), _, outcome) => {
                        Some(format!("expected '{reason}', got {outcome:?}"))
                    }
                    // Upstream derives successfully but deliberately compares a wrong result.
                    (None, Some("KDF_MISMATCH"), Ok(output)) if output != vector.expected_hex => {
                        None
                    }
                    (None, Some(_), Err(error))
                        if vector.expected_hex.is_empty()
                            || !error.message().contains(&vector.expected_hex) =>
                    {
                        None
                    }
                    (None, Some(result), outcome) => {
                        Some(format!("expected {result}, got {outcome:?}"))
                    }
                    (None, None, Ok(output)) if output == vector.expected_hex => {
                        if provider.approved_only {
                            approved_only_passes.insert(algorithm.clone());
                        } else {
                            algorithms.insert(algorithm.clone());
                        }
                        None
                    }
                    (None, None, outcome) => {
                        Some(format!("expected the known answer, got {outcome:?}"))
                    }
                };
                if let Some(problem) = problem {
                    failures.push(format!("{name} {algorithm} {policy}: {problem}"));
                }
            }
            if vector.upstream_fips_version.is_some() {
                assert_eq!(algorithm, "TLS1-PRF", "{name}");
            }
            if vector.upstream_pkcs5_checks_disabled.is_some() {
                assert_eq!(algorithm, "PBKDF2", "{name}");
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        let all = kdf::ALGORITHMS
            .iter()
            .map(|name| name.to_string())
            .collect::<BTreeSet<_>>();
        assert_eq!(algorithms, all, "unrestricted known answers per service");
        assert_eq!(
            approved_only_passes, all,
            "approved-only known answers per service"
        );
    }

    /// Request for Comments (RFC) 8018 §5.2 with the HMAC of RustCrypto, apart
    /// from the OpenSSL provider.
    fn independent_pbkdf2_sha512(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        length: usize,
    ) -> Vec<u8> {
        use hmac::{Hmac, Mac};
        type HmacSha512 = Hmac<sha2::Sha512>;
        let mut output = Vec::with_capacity(length);
        for block in 1u32.. {
            let mut mac = HmacSha512::new_from_slice(password).unwrap();
            mac.update(salt);
            mac.update(&block.to_be_bytes());
            let mut u = mac.finalize().into_bytes();
            let mut t = u;
            for _ in 1..iterations {
                let mut mac = HmacSha512::new_from_slice(password).unwrap();
                mac.update(&u);
                u = mac.finalize().into_bytes();
                t.iter_mut().zip(u.iter()).for_each(|(t, u)| *t ^= u);
            }
            output.extend_from_slice(&t);
            if output.len() >= length {
                output.truncate(length);
                return output;
            }
        }
        unreachable!()
    }

    #[test]
    fn pbkdf2_blocks_spanning_outputs_match_an_independent_implementation() {
        let password = "correct horse battery staple \u{00e9}\u{1f510}".as_bytes();
        let salt = [0x5a; 16];
        for (iterations, length) in [(1000, 14), (1000, 64), (1000, 65), (2000, 129)] {
            let expected = hex::encode(independent_pbkdf2_sha512(
                password, &salt, iterations, length,
            ));
            for approved_only in [false, true] {
                let provider = context(approved_only);
                let value = json!({
                    "algorithm": "PBKDF2", "purpose": "storage-direct-key", "digest": "SHA512",
                    "password_hex": hex::encode(password), "salt_hex": hex::encode(salt),
                    "iterations": iterations, "output_bytes": length,
                });
                assert_eq!(derive(&value, &provider).unwrap(), expected);
            }
        }
    }

    #[test]
    fn pbkdf2_fixed_work_factor_matches_the_known_answer() {
        let password = "correct horse battery staple \u{00e9}\u{1f510}";
        let salt = [0x5a; 16];
        let iterations = crate::primitives::wrap::DEFAULT_ITERATIONS;
        assert_eq!(iterations, 600_000);
        // Python hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, 600000, 32).
        let expected = "a79cdea47b3ac61f362f94915c0753452fe7bbac07c91af702a558a581e254e7";
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let value = json!({
                "algorithm": "PBKDF2", "purpose": "storage-direct-key", "digest": "SHA512",
                "password_hex": hex::encode(password.as_bytes()), "salt_hex": hex::encode(salt),
                "iterations": iterations, "output_bytes": 32,
            });
            assert_eq!(derive(&value, &provider).unwrap(), expected);
        }
        let kek = crate::primitives::wrap::derive_kek(password, &salt, iterations).unwrap();
        assert_eq!(hex::encode(&*kek.expose()), expected);
    }

    #[test]
    fn kdf_work_output_and_length_bounds_reject_before_derivation() {
        let unrestricted = context(false);
        let pbkdf2 = |iterations: u64, output: usize| {
            json!({"algorithm":"PBKDF2","digest":"SHA256","password_hex":"70617373","salt_hex":"73616c74",
                "iterations":iterations,"output_bytes":output})
        };
        for (value, reason) in [
            (pbkdf2(0, 32), "are zero"),
            (pbkdf2(600_001, 32), "max_kdf_iterations"),
            (pbkdf2(600_000, 33), "max_pbkdf2_prf_calls"),
            (pbkdf2(1, 0), "must be positive"),
            (pbkdf2(1, 16 * 1024 * 1024 + 1), "within max_input_bytes"),
            (
                json!({"algorithm":"HKDF","mode":"EXPAND_ONLY","digest":"SHA256","key_hex":"00".repeat(32),"output_bytes":255 * 32 + 1}),
                "digest-dependent limit",
            ),
            (
                json!({"algorithm":"HKDF","mode":"EXTRACT_ONLY","digest":"SHA256","key_hex":"00".repeat(32),"output_bytes":31}),
                "digest-dependent limit",
            ),
            (
                json!({"algorithm":"HKDF","mode":"EXTRACT_AND_EXPAND","digest":"SHA256","key_hex":"00".repeat(4097),"output_bytes":32}),
                "exceeds its byte limit",
            ),
            (
                json!({"algorithm":"KBKDF","mac":"HMAC","digest":"SHA256","mode":"COUNTER","key_hex":"00".repeat(32),"counter_bits":8,"output_bytes":255 * 32 + 1}),
                "more blocks than counter_bits",
            ),
            (
                json!({"algorithm":"KBKDF","mac":"CMAC","cipher":"AES-128-CBC","mode":"FEEDBACK","key_hex":"00".repeat(16),"counter_bits":8,"output_bytes":255 * 16 + 1}),
                "more blocks than counter_bits",
            ),
            (
                json!({"algorithm":"KBKDF","mac":"HMAC","digest":"SHA256","mode":"COUNTER","key_hex":"00".repeat(32),"counter_bits":12,"output_bytes":32}),
                "counter_bits must be",
            ),
            (
                json!({"algorithm":"KBKDF","mac":"KMAC-128","mode":"COUNTER","key_hex":"00".repeat(32),"output_bytes":32}),
                "HMAC or CMAC",
            ),
            (
                json!({"algorithm":"TLS13-KDF","mode":"EXPAND_ONLY","digest":"SHA256","key_hex":"00".repeat(32),"prefix_hex":"00".repeat(200),"label_hex":"00".repeat(56),"output_bytes":32}),
                "one-byte encoded length",
            ),
            (
                json!({"algorithm":"HKDF","mode":"EXTRACT_ONLY","digest":"SHA256","key_hex":"00","output_bytes":32,"label_hex":"00"}),
                "not applicable",
            ),
        ] {
            let error = derive(&value, &unrestricted).unwrap_err();
            assert!(error.message().contains(reason), "{value}: {error}");
            // Diagnostics omit secret and context bytes.
            for (field, input) in value.as_object().unwrap() {
                if let Some(input) = input
                    .as_str()
                    .filter(|input| field.ends_with("_hex") && input.len() >= 8)
                {
                    assert!(
                        !error.message().contains(input),
                        "{field} leaked into: {error}"
                    );
                }
            }
        }
        // Exactly 2^r - 1 blocks still derive.
        let limit = derive(
            &json!({"algorithm":"KBKDF","mac":"HMAC","digest":"SHA256","mode":"COUNTER","key_hex":"11".repeat(32),"counter_bits":8,"output_bytes":255 * 32}),
            &unrestricted,
        )
        .unwrap();
        assert_eq!(limit.len(), 2 * 255 * 32);
    }

    #[test]
    fn hkdf_modes_salt_forms_and_purpose_separation() {
        let key = "0b".repeat(22);
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let hkdf = |extra: Value| {
                let mut value = json!({"algorithm":"HKDF","purpose":"key-establishment","digest":"SHA256",
                    "mode":"EXTRACT_AND_EXPAND","key_hex":key,"output_bytes":42});
                for (field, setting) in extra.as_object().unwrap() {
                    value[field] = setting.clone();
                }
                derive(&value, &provider)
            };
            // RFC 5869 §2.2: an absent salt is HashLen zero octets. HMAC pads an
            // empty key the same way, so all three forms derive identical keys.
            let absent = hkdf(json!({})).unwrap();
            assert_eq!(absent, hkdf(json!({"salt_hex":""})).unwrap());
            assert_eq!(absent, hkdf(json!({"salt_hex":"00".repeat(32)})).unwrap());
            assert_ne!(absent, hkdf(json!({"salt_hex":"01"})).unwrap());
            // Distinct info separates purposes derived from one input key.
            assert_ne!(
                hkdf(json!({"info_hex":hex::encode("first purpose")})).unwrap(),
                hkdf(json!({"info_hex":hex::encode("second purpose")})).unwrap()
            );
            let extract = hkdf(json!({"mode":"EXTRACT_ONLY","output_bytes":32})).unwrap();
            let expanded = hkdf(json!({"mode":"EXPAND_ONLY","key_hex":extract})).unwrap();
            assert_eq!(expanded, absent, "extract then expand equals the full mode");
            assert!(
                hkdf(json!({"mode":"EXPAND_ONLY","salt_hex":"01"}))
                    .unwrap_err()
                    .message()
                    .contains("does not use a salt")
            );
            assert!(
                hkdf(json!({"mode":"EXTRACT_ONLY","output_bytes":32,"info_hex":"01"}))
                    .unwrap_err()
                    .message()
                    .contains("expansion context")
            );
            assert!(
                hkdf(json!({"mode":"expand"}))
                    .unwrap_err()
                    .message()
                    .contains("Unsupported HKDF mode")
            );
            if approved_only {
                for purpose in [Value::Null, json!("storage-direct-key"), json!("tls13")] {
                    assert!(
                        hkdf(json!({"purpose":purpose}))
                            .unwrap_err()
                            .message()
                            .contains("requires the purpose its algorithm serves")
                    );
                }
                assert!(
                    hkdf(json!({"key_hex":"0b".repeat(13)}))
                        .unwrap_err()
                        .message()
                        .contains("an input key of at least 112 bits")
                );
            }
        }
    }

    #[test]
    fn kbkdf_label_context_and_encoding_controls_change_the_derivation() {
        let unrestricted = context(false);
        let base = json!({"algorithm":"KBKDF","mac":"HMAC","digest":"SHA256","mode":"COUNTER",
            "key_hex":"42".repeat(32),"salt_hex":hex::encode("label"),"info_hex":hex::encode("context"),
            "output_bytes":40});
        let reference = derive(&base, &unrestricted).unwrap();
        let mut outputs = BTreeSet::from([reference.clone()]);
        for (field, setting) in [
            ("salt_hex", json!(hex::encode("other label"))),
            ("info_hex", json!(hex::encode("other context"))),
            ("counter_bits", json!(16)),
            ("use_length", json!(false)),
            ("use_separator", json!(false)),
        ] {
            let mut value = base.clone();
            value[field] = setting;
            assert!(
                outputs.insert(derive(&value, &unrestricted).unwrap()),
                "{field} did not change the derived bytes"
            );
        }
        // Explicit defaults match omitted controls. No control is silently ignored.
        let mut explicit = base.clone();
        explicit["counter_bits"] = json!(32);
        explicit["use_length"] = json!(true);
        explicit["use_separator"] = json!(true);
        assert_eq!(derive(&explicit, &unrestricted).unwrap(), reference);
        let mut seeded = base.clone();
        seeded["seed_hex"] = json!("00".repeat(32));
        assert!(
            derive(&seeded, &unrestricted)
                .unwrap_err()
                .message()
                .contains("counter mode does not use a feedback seed")
        );
        seeded["mode"] = json!("FEEDBACK");
        let feedback = derive(&seeded, &unrestricted).unwrap();
        seeded["seed_hex"] = json!("01".repeat(32));
        assert_ne!(derive(&seeded, &unrestricted).unwrap(), feedback);
        seeded["seed_hex"] = json!("01".repeat(31));
        assert!(
            derive(&seeded, &unrestricted).is_err(),
            "feedback IV must be one PRF block"
        );
    }

    #[test]
    fn the_aead_base_key_reaches_the_derivation_in_locked_memory() {
        let request = kdf::kbkdf_request(&[7; 32], b"context", 32).unwrap();
        assert!(matches!(
            request.key_hex.as_ref().map(|key| &key.0),
            Some(crate::primitives::HexText::Locked(_))
        ));
    }
}
