// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! OpenSSL borrows the parameter values until the call returns.

use crate::util::secret_memory::SecretBytes;
use std::ffi::{CStr, CString};

// Public constructors absent from openssl-sys 0.9.117. Their return layout is
// supplied by openssl-sys. OpenSSL constructs the descriptors itself.
unsafe extern "C" {
    pub(crate) fn OSSL_PARAM_construct_utf8_string(
        key: *const std::ffi::c_char,
        buffer: *mut std::ffi::c_char,
        length: usize,
    ) -> openssl_sys::OSSL_PARAM;
    pub(crate) fn OSSL_PARAM_construct_int(
        key: *const std::ffi::c_char,
        buffer: *mut std::ffi::c_int,
    ) -> openssl_sys::OSSL_PARAM;
    pub(crate) fn OSSL_PARAM_construct_size_t(
        key: *const std::ffi::c_char,
        buffer: *mut usize,
    ) -> openssl_sys::OSSL_PARAM;
    fn OSSL_PARAM_construct_BN(
        key: *const std::ffi::c_char,
        buffer: *mut u8,
        length: usize,
    ) -> openssl_sys::OSSL_PARAM;
}

enum Value {
    Text(CString),
    Bytes(SecretBytes),
    /// OpenSSL reads unsigned integers in the host's byte order.
    Number(SecretBytes),
    Unsigned(u32),
    Integer(i32),
    Size(usize),
}

#[derive(Default)]
pub(super) struct Parameters(Vec<(&'static CStr, Value)>);

impl Parameters {
    pub(super) fn validate_supported(
        &self,
        descriptors: *const openssl_sys::OSSL_PARAM,
    ) -> Result<(), crate::Error> {
        if descriptors.is_null() && !self.0.is_empty() {
            return Err("OpenSSL service does not advertise input parameters.".into());
        }
        for (name, _) in &self.0 {
            // SAFETY: descriptors is the borrowed, terminated table from the
            // live OpenSSL service. The key is a static NUL-terminated string.
            if unsafe { openssl_sys::OSSL_PARAM_locate_const(descriptors, name.as_ptr()) }.is_null()
            {
                return Err(format!(
                    "The selected provider does not support parameter '{}'.",
                    name.to_string_lossy()
                )
                .into());
            }
        }
        Ok(())
    }
    pub(super) fn text(&mut self, name: &'static CStr, value: &str) -> Result<(), crate::Error> {
        if value.len() > 1024 {
            return Err("OpenSSL text parameter exceeds its supported byte limit.".into());
        }
        self.0.push((
            name,
            Value::Text(
                CString::new(value)
                    .map_err(|_| "OpenSSL text parameter contains a NUL byte.".to_string())?,
            ),
        ));
        Ok(())
    }

    pub(super) fn bytes(&mut self, name: &'static CStr, value: &[u8]) -> Result<(), crate::Error> {
        self.0
            .push((name, Value::Bytes(SecretBytes::new(value.to_vec())?)));
        Ok(())
    }

    /// An unsigned integer given as big-endian bytes, such as an elliptic curve
    /// private scalar.
    pub(super) fn big_endian(
        &mut self,
        name: &'static CStr,
        value: &[u8],
    ) -> Result<(), crate::Error> {
        let mut host_order = SecretBytes::new(value.to_vec())?;
        if cfg!(target_endian = "little") {
            host_order.expose_mut().reverse();
        }
        self.0.push((name, Value::Number(host_order)));
        Ok(())
    }

    pub(super) fn unsigned(&mut self, name: &'static CStr, value: u32) {
        self.0.push((name, Value::Unsigned(value)));
    }
    pub(super) fn integer(&mut self, name: &'static CStr, value: i32) {
        self.0.push((name, Value::Integer(value)));
    }
    pub(super) fn size(&mut self, name: &'static CStr, value: usize) {
        self.0.push((name, Value::Size(value)));
    }

    pub(super) fn with<R>(&mut self, operation: impl FnOnce(&[openssl_sys::OSSL_PARAM]) -> R) -> R {
        let mut parameters = Vec::with_capacity(self.0.len() + 1);
        // Secret bytes stay plain until operation() returns.
        let mut views = Vec::new();
        for (name, value) in &mut self.0 {
            // SAFETY: every pointee is held here, remains stationary through
            // operation(), and is used only as input by the documented set APIs.
            let parameter = unsafe {
                match value {
                    Value::Text(text) => {
                        OSSL_PARAM_construct_utf8_string(name.as_ptr(), text.as_ptr().cast_mut(), 0)
                    }
                    Value::Bytes(bytes) => {
                        let mut view = bytes.expose_mut();
                        let parameter = openssl_sys::OSSL_PARAM_construct_octet_string(
                            name.as_ptr(),
                            view.as_mut_ptr().cast(),
                            view.len(),
                        );
                        views.push(view);
                        parameter
                    }
                    Value::Number(bytes) => {
                        let mut view = bytes.expose_mut();
                        let parameter =
                            OSSL_PARAM_construct_BN(name.as_ptr(), view.as_mut_ptr(), view.len());
                        views.push(view);
                        parameter
                    }
                    Value::Unsigned(number) => {
                        openssl_sys::OSSL_PARAM_construct_uint(name.as_ptr(), number)
                    }
                    Value::Integer(number) => OSSL_PARAM_construct_int(name.as_ptr(), number),
                    Value::Size(number) => OSSL_PARAM_construct_size_t(name.as_ptr(), number),
                }
            };
            parameters.push(parameter);
        }
        // SAFETY: this is OpenSSL's own end marker constructor.
        parameters.push(unsafe { openssl_sys::OSSL_PARAM_construct_end() });
        operation(&parameters)
    }
}
