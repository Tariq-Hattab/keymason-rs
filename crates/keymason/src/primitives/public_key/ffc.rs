// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keep the generation record separately so OpenSSL can validate imported
//! domain parameters. The standard Digital Signature Algorithm (DSA) key
//! encoding omits that record.

use super::key;
use crate::error::openssl_error;
use crate::primitives::Context;
use crate::primitives::parameters::Parameters;
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::pkey::{PKey, PKeyRef, Params};
use serde::{Deserialize, Serialize};
use std::{ffi::CStr, ptr};

/// The FIPS 186-4 generation record of finite field domain parameters, which
/// lets a later operation check them.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Validation {
    pub(crate) seed_hex: String,
    pub(crate) pcounter: i32,
    pub(crate) gindex: i32,
    pub(crate) hindex: i32,
}

impl Validation {
    /// The seed the parameters were generated from.
    #[must_use]
    pub fn seed(&self) -> Vec<u8> {
        hex::decode(&self.seed_hex).unwrap_or_default()
    }

    /// The prime generation counter.
    #[must_use]
    pub fn pcounter(&self) -> i32 {
        self.pcounter
    }

    /// The canonical generator index.
    #[must_use]
    pub fn gindex(&self) -> i32 {
        self.gindex
    }

    /// The generator's h value.
    #[must_use]
    pub fn hindex(&self) -> i32 {
        self.hindex
    }
}

fn integer<T>(key: &PKeyRef<T>, name: &CStr) -> Result<i32, crate::Error> {
    let mut value = 0;
    if unsafe { openssl_sys::EVP_PKEY_get_int_param(key.as_ptr(), name.as_ptr(), &mut value) } != 1
    {
        return Err(openssl_error("FFC validation metadata retrieval"));
    }
    Ok(value)
}

pub(super) fn export<T>(key: &PKeyRef<T>) -> Result<Validation, crate::Error> {
    let mut seed = [0u8; 1024];
    let mut length = 0;
    if unsafe {
        openssl_sys::EVP_PKEY_get_octet_string_param(
            key.as_ptr(),
            c"seed".as_ptr(),
            seed.as_mut_ptr(),
            seed.len(),
            &mut length,
        )
    } != 1
        || length == 0
        || length > seed.len()
    {
        return Err("FFC domain generation did not retain a bounded validation seed.".into());
    }
    Ok(Validation {
        seed_hex: hex::encode(&seed[..length]),
        pcounter: integer(key, c"pcounter")?,
        gindex: integer(key, c"gindex")?,
        hindex: integer(key, c"hindex")?,
    })
}

struct OwnedParameters(*mut openssl_sys::OSSL_PARAM);
impl Drop for OwnedParameters {
    fn drop(&mut self) {
        unsafe { openssl_sys::OSSL_PARAM_free(self.0) };
    }
}

pub(super) fn import<T>(
    context: &Context,
    domain: &PKeyRef<T>,
    algorithm: &str,
    evidence: &Validation,
) -> Result<PKey<Params>, crate::Error> {
    let bits = unsafe { openssl_sys::EVP_PKEY_bits(domain.as_ptr()) };
    if bits <= 0
        || evidence.pcounter < 0
        || evidence.pcounter >= 4 * bits
        || !(-1..=255).contains(&evidence.gindex)
        || evidence.hindex < 0
        || evidence.seed_hex.is_empty()
        || evidence.seed_hex.len() > 2048
    {
        return Err("FFC validation evidence is outside its parameter bounds.".into());
    }
    let seed =
        hex::decode(&evidence.seed_hex).map_err(|_| "Invalid FFC seed hexadecimal encoding.")?;
    let mut extra = Parameters::default();
    extra.bytes(c"seed", &seed)?;
    extra.integer(c"pcounter", evidence.pcounter);
    extra.integer(c"gindex", evidence.gindex);
    extra.integer(c"hindex", evidence.hindex);
    let mut raw = ptr::null_mut();
    if unsafe {
        openssl_sys::EVP_PKEY_todata(
            domain.as_ptr(),
            openssl_sys::EVP_PKEY_KEY_PARAMETERS,
            &mut raw,
        )
    } != 1
    {
        return Err(openssl_error("public FFC domain export"));
    }
    let original = OwnedParameters(raw);
    // The merged list borrows values from `extra`. Keep them alive until the
    // import finishes.
    extra.with(|values| {
        let merged =
            OwnedParameters(unsafe { openssl_sys::OSSL_PARAM_merge(original.0, values.as_ptr()) });
        if merged.0.is_null() {
            return Err(openssl_error("FFC metadata assembly"));
        }
        let importer = key::generation(context, algorithm)?;
        if unsafe { openssl_sys::EVP_PKEY_fromdata_init(importer.as_ptr()) } != 1 {
            return Err(openssl_error("FFC domain import initialization"));
        }
        let mut output = ptr::null_mut();
        let result = unsafe {
            openssl_sys::EVP_PKEY_fromdata(
                importer.as_ptr(),
                &mut output,
                openssl_sys::EVP_PKEY_KEY_PARAMETERS,
                merged.0,
            )
        };
        if result != 1 || output.is_null() {
            if !output.is_null() {
                unsafe { openssl_sys::EVP_PKEY_free(output) };
            }
            return Err(openssl_error("FFC domain import"));
        }
        Ok(unsafe { PKey::from_ptr(output) })
    })
}
