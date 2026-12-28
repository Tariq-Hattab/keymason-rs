// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use foreign_types::ForeignTypeRef;
use openssl::lib_ctx::{LibCtx, LibCtxRef};
use openssl::provider::Provider;
use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

/// The default provider also advertises `fips=yes`. Exclude it so decoded keys
/// stay with the FIPS provider.
pub(crate) const APPROVED_ONLY_CODEC_QUERY: &std::ffi::CStr = c"fips=yes,provider!=default";

/// Rust drops fields in declaration order. Release the providers before their
/// OpenSSL context.
struct Library {
    providers: Vec<Provider>,
    library: LibCtx,
}

impl Library {
    fn allocate() -> Result<LibCtx, crate::Error> {
        LibCtx::new().map_err(|error| format!("Cannot allocate an OpenSSL context: {error}").into())
    }

    fn unrestricted() -> Result<Self, crate::Error> {
        let library = Self::allocate()?;
        let providers = vec![
            Provider::load(Some(&library), "default")
                .map_err(|error| format!("Cannot load the patched default provider: {error}"))?,
        ];
        crate::provider::init::configure_entropy_source(Some(&library))?;
        Ok(Self { providers, library })
    }

    fn approved_only() -> Result<Self, crate::Error> {
        let library = Self::allocate()?;
        crate::provider::init::initialize_library_context(&library)?;
        let providers = vec![
            Provider::load(Some(&library), "fips")
                .map_err(|error| format!("Cannot load the FIPS provider: {error}"))?,
            Provider::load(Some(&library), "base")
                .map_err(|error| format!("Cannot retain the base provider: {error}"))?,
        ];
        Ok(Self { providers, library })
    }
}

/// The caller's thread can exit while other threads still use the FIPS
/// provider. Load it on a dedicated thread to keep its thread-local state alive.
fn on_lasting_thread<T: Send + 'static>(
    build: impl FnOnce() -> Result<T, crate::Error> + Send + 'static,
) -> Result<T, crate::Error> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("fips-provider".into())
        .spawn(move || {
            let built = build();
            let lasting = built.is_ok();
            let _ = sender.send(built);
            // Parking failed attempts would leave an idle thread per retry.
            if lasting {
                loop {
                    std::thread::park();
                }
            }
        })
        .map_err(|error| format!("Cannot start the FIPS provider thread: {error}"))?;
    receiver
        .recv()
        .map_err(|_| "The FIPS provider thread stopped before loading.".to_string())?
}

/// Concurrent callers share the first successful result. A failed attempt
/// leaves the slot empty so the next caller can retry.
fn kept_on_success<T: Sync>(
    cell: &Mutex<Option<&'static T>>,
    build: impl FnOnce() -> Result<T, crate::Error>,
) -> Result<&'static T, crate::Error> {
    let mut kept = cell.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(value) = *kept {
        return Ok(value);
    }
    let value: &'static T = Box::leak(Box::new(build()?));
    *kept = Some(value);
    Ok(value)
}

pub(crate) struct Context {
    library: &'static Library,
    pub(crate) approved_only: bool,
    pub(crate) restrictions: Restrictions,
}

/// Each `None` leaves that restriction disabled.
#[derive(Clone, Debug, Default)]
pub(crate) struct Restrictions {
    /// Store names in lowercase to match the normalized request.
    pub(crate) allowed_algorithms: Option<BTreeSet<String>>,
    pub(crate) min_key_bits: Option<u32>,
}

impl Restrictions {
    /// Skip collecting algorithm names when the caller hasn't restricted them.
    pub(crate) fn check_algorithms(
        &self,
        names: impl FnOnce() -> Result<Vec<String>, crate::Error>,
    ) -> Result<(), crate::Error> {
        let Some(allowed) = &self.allowed_algorithms else {
            return Ok(());
        };
        match names()?.into_iter().find(|name| !allowed.contains(name)) {
            Some(name) => Err(format!(
                "Algorithm '{name}' is not in the allowed algorithms of this library."
            )
            .into()),
            None => Ok(()),
        }
    }

    pub(crate) fn check_key_bits(&self, bits: u64) -> Result<(), crate::Error> {
        match self.min_key_bits {
            Some(minimum) if bits < u64::from(minimum) => Err(format!(
                "The key has {bits} bits, fewer than the minimum of {minimum} bits of this library."
            )
            .into()),
            _ => Ok(()),
        }
    }

    pub(crate) fn check_key_bytes(&self, bytes: usize) -> Result<(), crate::Error> {
        self.check_key_bits((bytes as u64).saturating_mul(8))
    }
}

impl Context {
    pub(crate) fn new(approved_only: bool) -> Result<Self, crate::Error> {
        crate::provider::init::initialize_crypto_runtime()?;
        let library = if approved_only {
            crate::provider::init::initialize_packaged_provider()?;
            // Loading the FIPS provider for every context would consume
            // thread-local slots and repeat the self-tests. Share one instance
            // per process.
            static APPROVED_ONLY: Mutex<Option<&'static Library>> = Mutex::new(None);
            kept_on_success(&APPROVED_ONLY, || {
                on_lasting_thread(Library::approved_only)
                    .map_err(|error| error.into_environment(crate::Requirement::FipsProvider))
            })?
        } else {
            // Decoded keys can outlive every `Context` and still point to this
            // library. Keep it alive for the rest of the process.
            static UNRESTRICTED: Mutex<Option<&'static Library>> = Mutex::new(None);
            kept_on_success(&UNRESTRICTED, Library::unrestricted)?
        };
        Ok(Self {
            library,
            approved_only,
            restrictions: Restrictions::default(),
        })
    }

    pub(crate) fn lib_ctx(&self) -> &LibCtxRef {
        &self.library.library
    }

    pub(crate) fn property_query(&self) -> &'static str {
        if self.approved_only {
            "provider=fips,fips=yes"
        } else {
            "provider=default"
        }
    }

    #[cfg(test)]
    pub(crate) fn provider_name(&self) -> &'static str {
        if self.approved_only {
            "fips"
        } else {
            "default"
        }
    }

    pub(crate) fn provider_ptr(&self) -> *mut openssl_sys::OSSL_PROVIDER {
        self.library.providers[0].as_ptr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::public_key::{key, signature};
    use crate::primitives::test_utils::{bytes, context, request};
    use crate::primitives::{Context, ServiceResult, cipher, digest, mac, random};
    use serde_json::json;

    #[test]
    fn a_failed_approved_only_library_build_is_not_kept() {
        static KEPT: std::sync::Mutex<Option<&'static u32>> = std::sync::Mutex::new(None);
        assert!(kept_on_success(&KEPT, || Err("a passing failure".into())).is_err());
        assert_eq!(kept_on_success(&KEPT, || Ok(7)).ok(), Some(&7));
        assert_eq!(kept_on_success(&KEPT, || Ok(8)).ok(), Some(&7));
    }

    #[test]
    fn a_failed_build_ends_its_lasting_thread() {
        /// Thread-local destructors run on exit. Use one to signal when the
        /// failed attempt has released its thread.
        struct Ended(std::sync::mpsc::Sender<()>);
        impl Drop for Ended {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        thread_local! {
            static ENDED: std::cell::RefCell<Option<Ended>> =
                const { std::cell::RefCell::new(None) };
        }
        let (sender, ended) = std::sync::mpsc::channel();
        let built = on_lasting_thread(move || {
            ENDED.with(|slot| *slot.borrow_mut() = Some(Ended(sender)));
            Err::<(), _>("a failed build".into())
        });
        assert!(built.is_err());
        ended
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the thread of a failed build ends");
    }

    #[test]
    fn approved_only_contexts_can_be_created_and_dropped_repeatedly() {
        crate::provider::init::ensure_test_fips_initialized();
        // FIPS 180-4's SHA-256 `"abc"` example.
        let digest: digest::Request =
            request(json!({"algorithm": "SHA2-256", "data_hex": "616263"}));
        // More rounds than the 1088 thread-local slots of a Windows process.
        for round in 0..1100 {
            for approved_only in [false, true] {
                let context = Context::new(approved_only).unwrap_or_else(|error| {
                    panic!("context {round} (approved_only={approved_only}): {error}")
                });
                digest::execute(&digest, &context).unwrap_or_else(|error| {
                    panic!("digest {round} (approved_only={approved_only}): {error}")
                });
            }
        }
    }

    #[test]
    fn approved_only_excluded_components_and_services_fail_explicitly() {
        let context = context(true);
        for algorithm in ["KECCAK-KMAC-128", "KECCAK-KMAC-256"] {
            assert!(
                digest::execute(
                    &request(json!({"algorithm":algorithm,"data_hex":"616263","output_bytes":32})),
                    &context
                )
                .err()
                .unwrap()
                .message()
                .contains("internal parts of KMAC")
            );
        }
        assert!(mac::execute(&request(json!({"algorithm":"GMAC","cipher":"AES-128-GCM","key_hex":"77BE63708971C4E240D1CB79E8D77FEB","iv_hex":"E0E00F19FED7BA0136A797F3","data_hex":"7A43EC1D9C0A5A78A0B16533A6213CAB"})), &context).err().unwrap().message().contains("Approved-only GMAC"));
        for algorithm in ["X25519", "X448"] {
            assert!(
                key::execute(
                    &request(json!({"algorithm":algorithm,"action":"generate"})),
                    &context
                )
                .err()
                .unwrap()
                .message()
                .contains("outside certificate")
            );
        }
        assert!(
            random::execute(
                &request(json!({"algorithm":"TEST-RAND","output_bytes":32,"strength_bits":256})),
                &context
            )
            .err()
            .unwrap()
            .message()
            .contains("Unsupported DRBG algorithm")
        );
    }

    #[test]
    fn concurrent_contexts_return_known_answers_and_survive_failed_requests() {
        // FIPS 180-4 `"abc"`, case 1 of Request for Comments (RFC) 4231, and
        // FIPS 197 Appendix C.1.
        let digest: digest::Request = request(json!({"algorithm":"SHA256","data_hex":"616263"}));
        let mac: mac::Request = request(
            json!({"algorithm":"HMAC","digest":"SHA256","key_hex":"0b".repeat(20),"data_hex":"4869205468657265"}),
        );
        let cipher: cipher::Request = request(
            json!({"algorithm":"AES-128-ECB","action":"encrypt","key_hex":"000102030405060708090a0b0c0d0e0f",
                "data_hex":"00112233445566778899aabbccddeeff","padding":false,"allow_unauthenticated":true}),
        );
        let short_key: cipher::Request = request(
            json!({"algorithm":"AES-128-ECB","action":"encrypt","key_hex":"0001","data_hex":"00".repeat(16),
                "padding":false,"allow_unauthenticated":true}),
        );
        let bad_key: signature::Request = request(
            json!({"algorithm":"ECDSA","action":"verify","key_pem":"-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n",
                "data_hex":"00","signature_hex":"00","digest":"SHA384"}),
        );
        std::thread::scope(|scope| {
            for worker in 0..4 {
                let (digest, mac, cipher, short_key, bad_key) =
                    (&digest, &mac, &cipher, &short_key, &bad_key);
                scope.spawn(move || {
                    for round in 0..20 {
                        let approved_only = (worker + round) % 2 == 0;
                        let context = context(approved_only);
                        assert!(cipher::execute(short_key, &context).is_err());
                        assert!(signature::execute(bad_key, &context).is_err());
                        assert_eq!(
                            hex::encode(
                                &*bytes(digest::execute(digest, &context).unwrap()).expose()
                            ),
                            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                        );
                        assert_eq!(
                            hex::encode(&*bytes(mac::execute(mac, &context).unwrap()).expose()),
                            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
                        );
                        let ServiceResult::Cipher { data_hex, .. } =
                            cipher::execute(cipher, &context).unwrap()
                        else {
                            panic!("Expected cipher output")
                        };
                        assert_eq!(data_hex.0.as_str(), "69c4e0d86a7b0430d8cdb78070b4c55a");
                        assert_eq!(
                            context.provider_name(),
                            if approved_only { "fips" } else { "default" }
                        );
                    }
                });
            }
        });
    }
}
