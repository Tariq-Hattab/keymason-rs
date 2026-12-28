// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The Public-Key Cryptography Standards (PKCS) #11 token computes the
//! shared secret Z for [`crate::ecdh`] with `CKM_ECDH1_DERIVE`.

use std::path::Path;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as CryptokiError, RvError};
use cryptoki::mechanism::vendor_defined::VendorDefinedMechanism;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use der::Decode;
use keymason::{SecretBytes, SecretString};

use crate::Error;
#[cfg(test)]
use crate::ecdh::hooks;
use crate::ecdh::{POINT_BYTES, SHARED_SECRET_BYTES, validate_point};

/// The DER of secp384r1 as `CKA_EC_PARAMS` holds it.
const SECP384R1_PARAMS: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

pub(crate) struct Module {
    context: Pkcs11,
    raw: cryptoki_sys::Pkcs11,
    #[cfg(windows)]
    _preloaded: libloading::os::windows::Library,
}

impl Module {
    /// Loads the module at `path` after checking that only administrators
    /// can change it.
    pub(crate) fn load(path: &Path) -> Result<Self, Error> {
        if !path.is_absolute() {
            return Err(Error::rejected(
                "A PKCS #11 module path must be absolute. Give the full path of the module.",
            ));
        }
        keymason::check_immutable_file(path).map_err(|error| {
            Error::rejected(format!(
                "The PKCS #11 module can't be used: {}",
                error.message()
            ))
        })?;
        let failed = || Error::ModuleLoad {
            path: path.to_path_buf(),
        };
        // SAFETY: loading a library runs its initializers. The module is a
        // PKCS #11 module that only administrators can change, as checked above.
        // The search flags keep its imports to its own folder and System32.
        #[cfg(windows)]
        let preloaded = unsafe {
            libloading::os::windows::Library::load_with_flags(
                path,
                libloading::os::windows::LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
                    | libloading::os::windows::LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map_err(|_| failed())?;
        let context = Pkcs11::new(path).map_err(|_| failed())?;
        match context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) | Err(CryptokiError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(_) => return Err(failed()),
        }
        // SAFETY: the same module is already loaded and initialized above.
        // This handle only resolves its exported `C_` functions.
        let raw = unsafe { cryptoki_sys::Pkcs11::new(path) }.map_err(|_| failed())?;
        Ok(Self {
            context,
            raw,
            #[cfg(windows)]
            _preloaded: preloaded,
        })
    }

    /// The token slots by serial number.
    pub(crate) fn tokens(&self) -> Result<Vec<(Slot, String)>, Error> {
        let mut tokens = Vec::new();
        for slot in self.context.get_slots_with_token()? {
            let info = self.context.get_token_info(slot)?;
            if info.token_initialized() {
                tokens.push((slot, info.serial_number().trim().to_owned()));
            }
        }
        Ok(tokens)
    }

    /// The slot of the token with `serial`.
    pub(crate) fn token(&self, serial: &str) -> Result<Slot, Error> {
        Ok(crate::slots::unique_device(&self.tokens()?, Some(serial), |(_, s)| s)?.0)
    }

    /// The token public key `Q_s` with `key_id`: a P-384 point.
    pub(crate) fn public_key(&self, slot: Slot, key_id: &[u8]) -> Result<[u8; POINT_BYTES], Error> {
        let session = self.context.open_ro_session(slot)?;
        Self::session_public_key(&session, key_id)
    }

    fn session_public_key(session: &Session, key_id: &[u8]) -> Result<[u8; POINT_BYTES], Error> {
        let found = session.find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Id(key_id.to_vec()),
        ])?;
        let [object] = found.as_slice() else {
            return Err(Error::rejected(
                "The token has no single public key with this key ID. Check the key ID.",
            ));
        };
        let attributes = session.get_attributes(
            *object,
            &[
                cryptoki::object::AttributeType::EcParams,
                cryptoki::object::AttributeType::EcPoint,
            ],
        )?;
        let mut params = None;
        let mut point = None;
        for attribute in attributes {
            match attribute {
                Attribute::EcParams(value) => params = Some(value),
                Attribute::EcPoint(value) => point = Some(value),
                _ => {}
            }
        }
        if params.as_deref() != Some(SECP384R1_PARAMS.as_slice()) {
            return Err(Error::rejected(
                "The token key is not a P-384 key. Make an ECCP384 key for the keystore.",
            ));
        }
        let point = point.ok_or_else(|| Error::rejected("The token key has no public point."))?;
        let raw = if point.len() == POINT_BYTES && point[0] == 4 {
            point
        } else {
            der::asn1::OctetString::from_der(&point)
                .map_err(|_| Error::rejected("The token key's public point is not readable."))?
                .into_bytes()
        };
        let q_s: [u8; POINT_BYTES] = raw
            .as_slice()
            .try_into()
            .map_err(|_| Error::rejected("The token key's public point is not a P-384 point."))?;
        validate_point(&q_s)?;
        Ok(q_s)
    }

    /// Logs in once, computes Z with the token key `key_id` and the point
    /// `q_e`, logs out, and returns Z in locked memory.
    pub(crate) fn shared_secret(
        &self,
        slot: Slot,
        key_id: &[u8],
        q_e: &[u8; POINT_BYTES],
        pin: &SecretString,
        expected_public: &[u8],
        expected_serial: &str,
    ) -> Result<SecretBytes, Error> {
        validate_point(q_e)?;
        let session = self.context.open_ro_session(slot)?;
        if self.context.get_token_info(slot)?.serial_number().trim() != expected_serial
            || Self::session_public_key(&session, key_id)? != expected_public
        {
            return Err(Error::WrongCredential);
        }
        #[cfg(test)]
        hooks::LOGIN_CALLS.with(|calls| calls.set(calls.get() + 1));
        self.login(slot, &session, pin)?;
        let result = self.derive(&session, key_id, q_e);
        // Closing the session also logs out. Log a logout failure without
        // discarding the derivation result.
        if let Err(error) = session.logout() {
            tracing::warn!(
                name: "keystore.token_logout_failed",
                target: "keymason_keystore",
                {
                    exception.message = %error,
                },
                "the token logout failed"
            );
        }
        result
    }

    fn login(&self, slot: Slot, session: &Session, pin: &SecretString) -> Result<(), Error> {
        let result = {
            let pin = AuthPin::from(pin.expose().to_string());
            session.login(UserType::User, Some(&pin))
        };
        match result {
            Ok(()) => Ok(()),
            Err(CryptokiError::Pkcs11(
                RvError::PinIncorrect | RvError::PinInvalid | RvError::PinLenRange,
                _,
            )) => {
                let retries_left = self
                    .context
                    .get_token_info(slot)
                    .ok()
                    .and_then(|info| info.user_pin_final_try().then_some(1));
                Err(Error::PinIncorrect { retries_left })
            }
            Err(CryptokiError::Pkcs11(RvError::PinLocked, _)) => Err(Error::PinLocked),
            Err(CryptokiError::Pkcs11(RvError::FunctionCanceled, _)) => Err(Error::TouchTimeout),
            Err(error) => Err(error.into()),
        }
    }

    fn derive(
        &self,
        session: &Session,
        key_id: &[u8],
        q_e: &[u8; POINT_BYTES],
    ) -> Result<SecretBytes, Error> {
        let found = session.find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(key_id.to_vec()),
        ])?;
        let [private] = found.as_slice() else {
            return Err(Error::rejected(
                "The token has no single private key with this key ID. Check the key ID.",
            ));
        };
        #[cfg(test)]
        hooks::DERIVE_CALLS.with(|calls| calls.set(calls.get() + 1));
        // cryptoki's `Ecdh1DeriveParams` is `repr(C)`, but PKCS #11 packs its
        // structures to 1 byte on Windows. So a token there reads another
        // length and rejects it. The packed `cryptoki_sys` structure fits every
        // platform. The token only reads the point.
        let params = cryptoki_sys::CK_ECDH1_DERIVE_PARAMS {
            kdf: cryptoki_sys::CKD_NULL,
            ulSharedDataLen: 0,
            pSharedData: std::ptr::null_mut(),
            ulPublicDataLen: cryptoki::types::Ulong::try_from(q_e.len())?.into(),
            pPublicData: q_e.as_ptr().cast_mut(),
        };
        let mechanism = Mechanism::VendorDefined(VendorDefinedMechanism::new(
            MechanismType::ECDH1_DERIVE,
            Some(&params),
        ));
        let template = [
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::GENERIC_SECRET),
            Attribute::Token(false),
            Attribute::Private(true),
            Attribute::Sensitive(false),
            Attribute::Extractable(true),
            Attribute::ValueLen(cryptoki::types::Ulong::try_from(SHARED_SECRET_BYTES)?),
        ];
        let derived = session.derive_key(&mechanism, *private, &template)?;
        let value = self.read_value(session, derived);
        // The derived object is a session object, which the token removes
        // when the session closes at the end of this call.
        if let Err(error) = session.destroy_object(derived) {
            tracing::warn!(
                name: "keystore.token_secret_destroy_failed",
                target: "keymason_keystore",
                {
                    exception.message = %error,
                },
                "the token kept the derived secret until the session closes"
            );
        }
        let value = value?;
        #[cfg(test)]
        hooks::TOKEN.with(|token| *token.borrow_mut() = value.expose().to_vec());
        Ok(value)
    }

    /// Reads `CKA_VALUE` of `object` straight into locked memory.
    fn read_value(&self, session: &Session, object: ObjectHandle) -> Result<SecretBytes, Error> {
        let mut value = SecretBytes::zeroed(SHARED_SECRET_BYTES)?;
        let rv = {
            let mut exposed = value.expose_mut();
            let mut template = cryptoki_sys::CK_ATTRIBUTE {
                type_: cryptoki_sys::CKA_VALUE,
                pValue: exposed.as_mut_ptr().cast(),
                ulValueLen: cryptoki_sys::CK_ULONG::try_from(SHARED_SECRET_BYTES)
                    .unwrap_or_default(),
            };
            // SAFETY: the template points at a writable buffer of the length
            // it states, which outlives the call. The session and object
            // handles come from this module.
            let rv = unsafe {
                self.raw
                    .C_GetAttributeValue(session.handle(), object.handle(), &mut template, 1)
            };
            if usize::try_from(template.ulValueLen).ok() != Some(SHARED_SECRET_BYTES) {
                return Err(Error::rejected(
                    "The token returned a shared secret of the wrong size.",
                ));
            }
            rv
        };
        if rv != cryptoki_sys::CKR_OK {
            return Err(Error::rejected(
                "The token did not return the shared secret. Check that the key allows ECDH.",
            ));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    //! PKCS #11 slots against a software token such as SoftHSM2. Each test
    //! initializes its own token on the module's free slot.

    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::error::{Error as CryptokiError, RvError};
    use cryptoki::mechanism::Mechanism;
    use cryptoki::object::{Attribute, ObjectClass};
    use cryptoki::session::{Session, UserType};
    use cryptoki::types::AuthPin;
    use keymason::SecretString;

    use crate::ecdh::hooks;
    use crate::test_utils::{
        AES, REASON, header, new_store, secret, subfolder, test_folder, usable,
    };
    use crate::{Credential, Error, Keystore, NewMaterial, NewSlot, OpenOptions, Warning};

    /// Tokens are made one at a time, and the thread-local hooks stay with
    /// one test.
    static TOKENS: Mutex<()> = Mutex::new(());
    const PIN: &str = "246810";
    const SO_PIN: &str = "13579135";
    const KEY_ID: &[u8] = b"keystore";
    /// The DER object identifier of P-384.
    const P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    /// The DER object identifier of P-256.
    const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

    /// The absolute module path from `KEYMASON_TEST_PKCS11_MODULE`.
    fn module() -> PathBuf {
        let path = std::env::var_os("KEYMASON_TEST_PKCS11_MODULE").map(PathBuf::from).unwrap_or_else(|| {
            panic!(
                "Set KEYMASON_TEST_PKCS11_MODULE to the absolute path of a PKCS #11 module, such as SoftHSM2's libsofthsm2.so."
            )
        });
        if path.to_string_lossy().contains("softhsm") && std::env::var_os("SOFTHSM2_CONF").is_none()
        {
            panic!(
                "Set SOFTHSM2_CONF to a SoftHSM2 configuration whose tokendir is an empty folder."
            );
        }
        path
    }

    fn pin() -> SecretString {
        secret(PIN)
    }

    fn pin_credential<'a>(module: &'a Path, pin: &'a SecretString) -> Credential<'a> {
        Credential::Pkcs11 { module, pin }
    }

    fn context() -> Pkcs11 {
        let context = Pkcs11::new(module()).expect("load the module");
        match context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) | Err(CryptokiError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(error) => panic!("initialize: {error}"),
        }
        context
    }

    /// A user session on the token with `serial`.
    fn user_session(context: &Pkcs11, serial: &str) -> Session {
        let slot = context
            .get_slots_with_initialized_token()
            .expect("slots")
            .into_iter()
            .find(|slot| {
                context
                    .get_token_info(*slot)
                    .is_ok_and(|info| info.serial_number().trim() == serial)
            })
            .expect("token");
        let session = context.open_rw_session(slot).expect("session");
        session
            .login(UserType::User, Some(&AuthPin::from(PIN.to_owned())))
            .expect("login");
        session
    }

    fn key_pair(session: &Session, id: &[u8], curve: &[u8]) {
        session
            .generate_key_pair(
                &Mechanism::EccKeyPairGen,
                &[
                    Attribute::Token(true),
                    Attribute::EcParams(curve.to_vec()),
                    Attribute::Id(id.to_vec()),
                ],
                &[
                    Attribute::Token(true),
                    Attribute::Private(true),
                    Attribute::Sensitive(true),
                    Attribute::Derive(true),
                    Attribute::Id(id.to_vec()),
                ],
            )
            .expect("key pair");
    }

    /// Initializes a new token with a P-384 key pair under [`KEY_ID`] and
    /// returns its serial number.
    fn new_token() -> String {
        let context = context();
        let initialized = context.get_slots_with_initialized_token().expect("slots");
        let free = context
            .get_slots_with_token()
            .expect("slots")
            .into_iter()
            .find(|slot| !initialized.contains(slot))
            .expect("the module has a free slot");
        let label = format!(
            "kks-{}",
            keymason::random_key(4)
                .map(|bytes| hex::encode(&*bytes.expose()))
                .expect("label")
        );
        context
            .init_token(free, &AuthPin::from(SO_PIN.to_owned()), &label)
            .expect("init token");
        let session = context.open_rw_session(free).expect("session");
        session
            .login(UserType::So, Some(&AuthPin::from(SO_PIN.to_owned())))
            .expect("SO login");
        session
            .init_pin(&AuthPin::from(PIN.to_owned()))
            .expect("init PIN");
        session.logout().expect("logout");
        let serial = context
            .get_token_info(free)
            .expect("info")
            .serial_number()
            .trim()
            .to_owned();
        key_pair(&user_session(&context, &serial), KEY_ID, P384);
        serial
    }

    fn new_slot<'a>(
        module: &'a Path,
        serial: &'a str,
        key_id: &'a [u8],
        pin: Option<&'a SecretString>,
    ) -> NewSlot<'a> {
        NewSlot::Pkcs11 {
            alias: "token",
            module,
            token_serial: serial,
            key_id,
            pin,
        }
    }

    #[test]
    fn a_token_slot_opens_and_the_token_computes_the_same_shared_secret() {
        let _one = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
        let module = module();
        let serial = new_token();
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        let pin = pin();
        let created = store
            .add_slot(&new_slot(&module, &serial, KEY_ID, Some(&pin)), &REASON)
            .expect("token slot");
        assert_eq!(
            created.slots[0].token_serial.as_deref(),
            Some(serial.as_str())
        );
        assert!(created.slots[0].verified_at.is_some());
        let agreed = hooks::AGREED.with(|agreed| agreed.borrow().clone());
        assert_eq!(agreed.len(), 48);
        assert_eq!(hooks::TOKEN.with(|token| token.borrow().clone()), agreed);
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let opened = Keystore::open(
            &path,
            &pin_credential(&module, &pin),
            &OpenOptions {
                token_serial: Some(&serial),
                ..OpenOptions::default()
            },
        )
        .expect("open with the token");
        assert!(usable(&opened, "k"));
        assert!(
            !opened
                .verify()
                .expect("verify")
                .warnings
                .iter()
                .any(|warning| matches!(warning, Warning::TokenNotVerified { .. }))
        );
    }

    #[test]
    fn a_second_token_never_receives_the_pin_on_the_headers_word() {
        let _one = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
        let module = module();
        let serial = new_token();
        let other = new_token();
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        let pin = pin();
        store
            .add_slot(&new_slot(&module, &serial, KEY_ID, Some(&pin)), &REASON)
            .unwrap();
        let credential = pin_credential(&module, &pin);
        hooks::LOGIN_CALLS.with(|calls| calls.set(0));
        assert!(Keystore::open(&path, &credential, &OpenOptions::default()).is_err());
        store
            .forge(|header, _| {
                for slot in &mut header.slots {
                    if slot.token_serial.as_deref() == Some(serial.as_str()) {
                        slot.token_serial = Some(other.clone());
                    }
                }
            })
            .unwrap();
        for selected in [None, Some(serial.as_str()), Some(other.as_str())] {
            let options = OpenOptions {
                token_serial: selected,
                ..OpenOptions::default()
            };
            assert!(Keystore::open(&path, &credential, &options).is_err());
            assert_eq!(hooks::LOGIN_CALLS.with(std::cell::Cell::get), 0);
        }
    }

    #[test]
    fn a_wrong_pin_wrong_serial_and_missing_or_p256_key_are_rejected() {
        let _one = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
        let module = module();
        let serial = new_token();
        key_pair(&user_session(&context(), &serial), b"p256", P256);
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        let pin = pin();
        assert!(matches!(
            store.add_slot(
                &new_slot(&module, "no-such-serial", KEY_ID, Some(&pin)),
                &REASON
            ),
            Err(Error::TokenNotFound { .. })
        ));
        assert!(matches!(
            store.add_slot(&new_slot(&module, &serial, b"missing", Some(&pin)), &REASON),
            Err(Error::Rejected { .. })
        ));
        assert!(matches!(
            store.add_slot(&new_slot(&module, &serial, b"p256", Some(&pin)), &REASON),
            Err(Error::Rejected { .. })
        ));
        assert!(matches!(
            store.add_slot(
                &new_slot(Path::new("libsofthsm2.so"), &serial, KEY_ID, None),
                &REASON
            ),
            Err(Error::Rejected { .. })
        ));
        store
            .add_slot(&new_slot(&module, &serial, KEY_ID, Some(&pin)), &REASON)
            .expect("token slot");
        let wrong = secret("000000");
        assert!(matches!(
            Keystore::open(
                &path,
                &pin_credential(&module, &wrong),
                &OpenOptions {
                    token_serial: Some(&serial),
                    ..OpenOptions::default()
                }
            ),
            Err(Error::PinIncorrect { .. })
        ));
        store
            .forge(|header, _| {
                for slot in &mut header.slots {
                    if slot.kind == crate::SlotKind::Pkcs11.as_str() {
                        slot.token_serial = Some("no-such-serial".into());
                    }
                }
            })
            .expect("forge");
        assert!(matches!(
            Keystore::open(
                &path,
                &pin_credential(&module, &pin),
                &OpenOptions {
                    token_serial: Some(&serial),
                    ..OpenOptions::default()
                }
            ),
            Err(Error::TokenNotFound { .. })
        ));
    }

    #[test]
    fn a_public_object_that_does_not_match_the_private_key_is_caught() {
        let _one = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
        let module = module();
        let serial = new_token();
        {
            let session = user_session(&context(), &serial);
            key_pair(&session, b"other", P384);
            let find = |id: &[u8]| {
                session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PUBLIC_KEY),
                        Attribute::Id(id.to_vec()),
                    ])
                    .expect("find")[0]
            };
            session.destroy_object(find(KEY_ID)).expect("destroy");
            session
                .update_attributes(find(b"other"), &[Attribute::Id(KEY_ID.to_vec())])
                .expect("move the public object");
        }
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        let pin = pin();
        assert!(matches!(
            store.add_slot(&new_slot(&module, &serial, KEY_ID, Some(&pin)), &REASON),
            Err(Error::Rejected { .. })
        ));
        store
            .add_slot(&new_slot(&module, &serial, KEY_ID, None), &REASON)
            .expect("unproved slot");
        assert!(
            store
                .verify()
                .expect("verify")
                .warnings
                .iter()
                .any(|warning| matches!(warning, Warning::TokenNotVerified { .. }))
        );
        assert!(matches!(
            Keystore::open(
                &path,
                &pin_credential(&module, &pin),
                &OpenOptions {
                    token_serial: Some(&serial),
                    ..OpenOptions::default()
                }
            ),
            Err(Error::WrongCredential)
        ));
    }

    #[test]
    fn a_bad_ephemeral_point_never_reaches_the_token() {
        let _one = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
        let module = module();
        let serial = new_token();
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        let pin = pin();
        store
            .add_slot(&new_slot(&module, &serial, KEY_ID, Some(&pin)), &REASON)
            .expect("token slot");
        type Damage = fn(&mut Vec<u8>);
        let damages: [(&str, Damage); 3] = [
            ("a point off the curve", |point| point[96] ^= 1),
            ("a point of the wrong length", |point| {
                point.pop();
            }),
            ("a compressed-point prefix", |point| point[0] = 0x02),
        ];
        for (what, damage) in damages {
            store
                .forge(|header, _| {
                    for slot in &mut header.slots {
                        if let Some(point) = slot.ephemeral_public.as_mut() {
                            damage(&mut point.0);
                        }
                    }
                })
                .expect("forge");
            hooks::DERIVE_CALLS.with(|calls| calls.set(0));
            let result = Keystore::open(
                &path,
                &pin_credential(&module, &pin),
                &OpenOptions {
                    token_serial: Some(&serial),
                    ..OpenOptions::default()
                },
            );
            assert!(
                matches!(result, Err(Error::Rejected { .. } | Error::Corrupted)),
                "{what}: {result:?}"
            );
            assert_eq!(hooks::DERIVE_CALLS.with(std::cell::Cell::get), 0, "{what}");
        }
    }

    #[test]
    fn a_planted_keystore_on_the_same_token_key_is_caught_by_the_expected_identity() {
        let _one = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
        let module = module();
        let serial = new_token();
        let folder = test_folder();
        let (path, mut store, _) = new_store(&subfolder(folder.path(), "real"));
        let pin = pin();
        store
            .add_slot(&new_slot(&module, &serial, KEY_ID, Some(&pin)), &REASON)
            .expect("token slot");
        let expected = store.anchor().identity;
        // A process serves one token folder at a time.
        drop(store);
        // Anyone can enroll the token's public key in a keystore of their
        // own. They can then swap it and its token folder for the user's.
        let planted_path = subfolder(folder.path(), "planted").join("keys.kks");
        let (planted, _) = Keystore::create(
            &planted_path,
            &new_slot(&module, &serial, KEY_ID, None),
            &OpenOptions {
                token_serial: Some(&serial),
                ..OpenOptions::default()
            },
            &REASON,
        )
        .expect("planted");
        drop(planted);
        let aside = subfolder(folder.path(), "aside");
        for (from, to) in [
            (path.clone(), aside.join("keys.kks")),
            (
                crate::files::secondary_path(&path),
                aside.join("keys.kks.secondary"),
            ),
            (crate::token::folder(&path), aside.join("keys.kks.token")),
            (planted_path.clone(), path.clone()),
            (
                crate::files::secondary_path(&planted_path),
                crate::files::secondary_path(&path),
            ),
            (
                crate::token::folder(&planted_path),
                crate::token::folder(&path),
            ),
        ] {
            if std::fs::symlink_metadata(&from).is_ok() {
                std::fs::rename(&from, &to).expect("plant");
            }
        }
        assert_ne!(header(&path).store_id.0, expected.store_id);
        let credential = pin_credential(&module, &pin);
        // Only a pinned identity or a previous record distinguishes the
        // planted keystore from the original.
        drop(
            Keystore::open(
                &path,
                &credential,
                &OpenOptions {
                    token_serial: Some(&serial),
                    ..OpenOptions::default()
                },
            )
            .expect("the planted file opens"),
        );
        assert!(matches!(
            Keystore::open(
                &path,
                &credential,
                &OpenOptions {
                    expected: Some(&expected),
                    token_serial: Some(&serial),
                    ..OpenOptions::default()
                }
            ),
            Err(Error::NotExpectedStore)
        ));
    }
}
