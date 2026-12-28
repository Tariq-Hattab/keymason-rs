// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_long, c_void};
use std::ptr::NonNull;

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::asn1::Asn1Object;
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::lib_ctx::LibCtxRef;
use openssl::md::Md;
use openssl::md_ctx::MdCtx;
use openssl::nid::Nid;
use openssl::pkey::{HasParams, HasPublic, Id, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use pkcs8::der::Decode;
use pkcs8::der::pem::LineEnding;
use pkcs8::pkcs5::{self, pbes2};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::composite::{HybridKey, check_public_key, hybrid_parts};
use super::key::{self, EVP_PKEY_get0_provider};
use crate::primitives::kdf::{Kdf, KdfContext};
use crate::primitives::parameters::Parameters;
use crate::primitives::service::OSSL_PROVIDER_get0_name;
use crate::primitives::{APPROVED_ONLY_CODEC_QUERY, Context, wrap};
use crate::provider::health;
use crate::util::secret_memory::SecretBytes;

/// Format limit independent of the operator's input-workload budget.
pub(crate) const MAX_PEM_BYTES: u64 = 64 * 1024;

// Public OpenSSL 3 APIs absent from openssl-sys 0.9.117. Opaque OpenSSL
// objects are never inspected or fabricated by this module.
unsafe extern "C" {
    fn EVP_PKCS82PKEY_ex(
        info: *const openssl_sys::PKCS8_PRIV_KEY_INFO,
        ctx: *mut openssl_sys::OSSL_LIB_CTX,
        propq: *const c_char,
    ) -> *mut openssl_sys::EVP_PKEY;
    fn i2d_PKCS8_PRIV_KEY_INFO(
        info: *const openssl_sys::PKCS8_PRIV_KEY_INFO,
        output: *mut *mut u8,
    ) -> c_int;
    fn PKCS8_pkey_add1_attr_by_OBJ(
        info: *mut openssl_sys::PKCS8_PRIV_KEY_INFO,
        object: *const openssl_sys::ASN1_OBJECT,
        kind: c_int,
        bytes: *const u8,
        length: c_int,
    ) -> c_int;
    /// Borrowed attribute stack or null if absent.
    fn PKCS8_pkey_get0_attrs(info: *const openssl_sys::PKCS8_PRIV_KEY_INFO) -> *const c_void;
    fn X509at_get_attr_count(attributes: *const c_void) -> c_int;
    /// Set `last_position` to -3 to require exactly one matching attribute
    /// with a single value of type `kind`.
    fn X509at_get0_data_by_OBJ(
        attributes: *const c_void,
        object: *const openssl_sys::ASN1_OBJECT,
        last_position: c_int,
        kind: c_int,
    ) -> *mut c_void;
    /// Writes a message authentication code (MAC) into `out`. Returns null
    /// on failure. `subalg` selects the digest or cipher.
    fn EVP_Q_mac(
        libctx: *mut openssl_sys::OSSL_LIB_CTX,
        name: *const c_char,
        propq: *const c_char,
        subalg: *const c_char,
        params: *const openssl_sys::OSSL_PARAM,
        key: *const c_void,
        keylen: usize,
        data: *const u8,
        datalen: usize,
        out: *mut u8,
        outsize: usize,
        outlen: *mut usize,
    ) -> *mut u8;
}

struct PrivateInfo(NonNull<openssl_sys::PKCS8_PRIV_KEY_INFO>);
impl Drop for PrivateInfo {
    fn drop(&mut self) {
        // OpenSSL's PKCS8_PRIV_KEY_INFO destructor cleanses private-key octets.
        unsafe { openssl_sys::PKCS8_PRIV_KEY_INFO_free(self.0.as_ptr()) };
    }
}

fn openssl_error(operation: &str) -> crate::Error {
    format!("{operation}: {}", openssl::error::ErrorStack::get()).into()
}

pub(crate) fn generate_p384() -> Result<PKey<Private>, crate::Error> {
    health::require_fips()?;
    let mut context = PkeyCtx::new_id(Id::EC).map_err(|error| error.to_string())?;
    context.keygen_init().map_err(|error| error.to_string())?;
    context
        .set_ec_paramgen_curve_nid(Nid::SECP384R1)
        .map_err(|error| error.to_string())?;
    let key = context
        .keygen()
        .map_err(|error| format!("P-384 key generation failed: {error}"))?;
    validate_key(&key, true)?;
    Ok(key)
}

pub(crate) enum SigningKey {
    /// Elliptic Curve Digital Signature Algorithm (ECDSA) on P-384.
    P384(PKey<Private>),
    /// Combines ECDSA P-384 with the Module-Lattice-Based Digital Signature
    /// Algorithm (ML-DSA-65).
    Hybrid(HybridKey),
}

pub(crate) enum VerifyingKey {
    P384(PKey<Public>),
    /// Composite `SubjectPublicKeyInfo` encoded as DER.
    Hybrid(Vec<u8>),
}

impl SigningKey {
    pub(crate) fn public_der(&self) -> Result<Vec<u8>, crate::Error> {
        match self {
            Self::P384(key) => public_der(key),
            Self::Hybrid(key) => Ok(key.public_der().to_vec()),
        }
    }
}

impl VerifyingKey {
    pub(crate) fn public_der(&self) -> Result<Vec<u8>, crate::Error> {
        match self {
            Self::P384(key) => public_der(key),
            Self::Hybrid(der) => Ok(der.clone()),
        }
    }
}

pub(crate) fn public_der<T: HasPublic>(key: &PKeyRef<T>) -> Result<Vec<u8>, crate::Error> {
    key.public_key_to_der()
        .map_err(|error| format!("Failed to encode the public key: {error}").into())
}

pub(crate) fn public_key_pem(spki: &[u8]) -> Result<String, crate::Error> {
    pkcs8::Document::try_from(spki)
        .and_then(|document| document.to_pem("PUBLIC KEY", LineEnding::LF))
        .map_err(|error| format!("Failed to encode the public key: {error}").into())
}

/// Prefix the hash with `sha384:` so callers can identify the digest algorithm.
pub(crate) fn key_id(spki: &[u8]) -> Result<String, crate::Error> {
    let digest = sha384(&Codec::PROCESS_FIPS, spki)?;
    Ok(format!("sha384:{}", hex::encode(digest)))
}

/// Require a named P-384 curve. For private keys, verify that the
/// public point matches the private scalar.
pub(crate) fn validate_key<T: HasParams>(key: &PKey<T>, private: bool) -> Result<(), crate::Error> {
    health::require_fips()?;
    if key.id() != Id::EC {
        return Err("The key is not an elliptic-curve key.".into());
    }
    let mut group = [0u8; 64];
    let mut length = 0usize;
    // All pointers refer to borrowed live OpenSSL objects or fixed buffers.
    unsafe {
        let provider = EVP_PKEY_get0_provider(key.as_ptr());
        if provider.is_null() {
            return Err("The key is not owned by an OpenSSL provider.".into());
        }
        let name = OSSL_PROVIDER_get0_name(provider);
        if name.is_null() {
            return Err("The key's provider has no name.".into());
        }
        let name = CStr::from_ptr(name).to_string_lossy();
        if name != "fips" {
            return Err(format!(
                "The key is owned by the '{name}' provider, not the FIPS provider."
            )
            .into());
        }
        if openssl_sys::EVP_PKEY_get_utf8_string_param(
            key.as_ptr(),
            c"group".as_ptr(),
            group.as_mut_ptr().cast(),
            group.len(),
            &mut length,
        ) != 1
            || length >= group.len()
        {
            return Err(openssl_error("Failed to inspect the key's curve"));
        }
    }
    if &group[..length] != b"secp384r1" && &group[..length] != b"P-384" {
        return Err("The key is not on NIST P-384 (secp384r1).".into());
    }
    key::require_named_curve(key)?;
    let context = PkeyCtx::new(key).map_err(|error| error.to_string())?;
    let result = unsafe {
        if private {
            openssl_sys::EVP_PKEY_check(context.as_ptr())
        } else {
            openssl_sys::EVP_PKEY_public_check(context.as_ptr())
        }
    };
    if result != 1 {
        return Err(openssl_error("The key failed OpenSSL validation"));
    }
    Ok(())
}

/// Keep encryption and decoding on the provider selected by the caller.
struct Codec<'a> {
    library: Option<&'a LibCtxRef>,
    query: &'static str,
    decoder: &'static CStr,
}

impl Codec<'static> {
    /// Match the provider used by [`crate::SigningKey`] when decoding its keys.
    const PROCESS_FIPS: Self = Self {
        library: None,
        query: "provider=fips,fips=yes",
        decoder: APPROVED_ONLY_CODEC_QUERY,
    };
}

impl<'a> Codec<'a> {
    fn of(context: &'a Context) -> Self {
        Self {
            library: Some(context.lib_ctx()),
            query: context.property_query(),
            decoder: if context.approved_only {
                APPROVED_ONLY_CODEC_QUERY
            } else {
                c"provider=default"
            },
        }
    }

    fn library_ptr(&self) -> *mut openssl_sys::OSSL_LIB_CTX {
        self.library
            .map_or(std::ptr::null_mut(), ForeignTypeRef::as_ptr)
    }
}

pub(crate) fn encrypt_private_key(
    key: &PKey<Private>,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    wrap::validate_new_passphrase(passphrase)?;
    validate_key(key, true)?;
    encrypt_with(&Codec::PROCESS_FIPS, key, passphrase)
}

/// Encrypts a Public-Key Cryptography Standards (PKCS) #8 private key
/// after checking that the key matches the caller's algorithm.
pub(crate) fn encrypt_pem(
    context: &Context,
    algorithm: &str,
    pem: &str,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    wrap::validate_new_passphrase(passphrase)?;
    let algorithm = key::canonical(algorithm)?;
    let private = key::private(context, pem, &algorithm)?;
    key::validate_ffc(context, &private, &algorithm, None)?;
    // Request for Comments (RFC) 9881 requires an embedded public key
    // to match the private key.
    if let Ok(("PRIVATE KEY", document)) = pkcs8::SecretDocument::from_pem(pem) {
        check_public_key_field(document.as_bytes(), &private)?;
    }
    encrypt_with(&Codec::of(context), &private, passphrase)
}

/// Decrypts a file from [`encrypt_pem`] into a single PKCS #8 PEM key.
/// Reject plaintext, algorithm mismatches and missing public key digests.
/// For compatibility, accept older files that predate [`FILE_MAC`].
pub(crate) fn decrypt_pem(
    context: &Context,
    algorithm: &str,
    pem: &[u8],
    passphrase: &str,
) -> Result<Zeroizing<String>, crate::Error> {
    wrap::validate_passphrase(passphrase)?;
    let algorithm = key::canonical(algorithm)?;
    let codec = Codec::of(context);
    // Authenticate the file before trusting its contents.
    let (private_info, public) = decrypt_info(&codec, pem, passphrase)?;
    let private = decode_info(&codec, &private_info)?;
    check_public_key_digest(&codec, public.as_deref(), &private)?;
    info_der(&private_info)
        .and_then(|der| check_public_key_field(&der, &private))
        .map_err(|_| load_failed())?;
    key::check_bits(context, &private)?;
    key::check(context, &private, &algorithm, false)?;
    //  Use the same error for invalid private components and wrong passphrases.
    //  Older files contain only the public key digest.
    key::validate_private_parts(context, &private, &algorithm, true).map_err(|_| load_failed())?;
    key::validate_ffc(context, &private, &algorithm, None)?;
    let encoded = Zeroizing::new(
        private
            .private_key_to_pem_pkcs8()
            .map_err(|error| format!("Failed to encode the private key: {error}"))?,
    );
    std::str::from_utf8(&encoded)
        .map(|text| Zeroizing::new(text.to_owned()))
        .map_err(|_| "Private PEM is not UTF-8.".into())
}

/// OpenSSL has no composite key type. Encrypt the encoded `PrivateKeyInfo`
/// from [`HybridKey::generate`] directly.
pub(crate) fn encrypt_hybrid_key(
    pem: &str,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    wrap::validate_new_passphrase(passphrase)?;
    if HybridKey::from_pem(pem)?.is_none() {
        return Err("The key is not a hybrid private key.".into());
    }
    let (_, document) = pkcs8::SecretDocument::from_pem(pem)
        .map_err(|_| "The hybrid private key is not one PEM document.".to_string())?;
    let private_info = read_info(document.as_bytes())
        .ok_or_else(|| openssl_error("Failed to read the hybrid private key"))?;
    encrypt_info(&Codec::PROCESS_FIPS, &private_info, None, passphrase)
}

/// Store the public key digest in `localKeyID` for [`decrypt_pem`].
/// Use [`seed_form`] when an ML-DSA or Module-Lattice-Based
/// Key-Encapsulation Mechanism (ML-KEM) key includes its seed.
fn encrypt_with(
    codec: &Codec<'_>,
    key: &PKeyRef<Private>,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    // The new object is immediately placed in a guard.
    let private_info = PrivateInfo(
        NonNull::new(unsafe { openssl_sys::EVP_PKEY2PKCS8(key.as_ptr()) })
            .ok_or_else(|| openssl_error("Failed to encode private key"))?,
    );
    let private_info = seed_form(private_info, key)?;
    let digest = public_key_digest(codec, key)?;
    encrypt_info(codec, &private_info, Some(&digest), passphrase)
}

/// Hash the full DER `SubjectPublicKeyInfo` with SHA-384 so the digest covers
/// the algorithm and parameters as well as the public key.
fn public_key_digest(codec: &Codec<'_>, key: &PKeyRef<Private>) -> Result<Vec<u8>, crate::Error> {
    sha384(codec, &public_der(key)?)
}

fn sha384(codec: &Codec<'_>, data: &[u8]) -> Result<Vec<u8>, crate::Error> {
    let failed = |error| format!("Failed to hash a key: {error}");
    let digest = Md::fetch(codec.library, "SHA2-384", Some(codec.query)).map_err(failed)?;
    let mut context = MdCtx::new().map_err(failed)?;
    let mut output = vec![0u8; digest.size()];
    context.digest_init(&digest).map_err(failed)?;
    context.digest_update(data).map_err(failed)?;
    context.digest_final(&mut output).map_err(failed)?;
    Ok(output)
}

/// Seed lengths for PKCS #8 keys that support seed encoding.
///
/// - ML-DSA-44, -65 and -87, per RFC 9881. The seed is the ξ of FIPS 204.
/// - ML-KEM-512, -768 and -1024, per RFC 9935. The seed is the d and z of
///   FIPS 203.
const SEEDED: [(pkcs8::ObjectIdentifier, usize); 6] = [
    (
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17"),
        32,
    ),
    (
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18"),
        32,
    ),
    (
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19"),
        32,
    ),
    (
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.1"),
        64,
    ),
    (
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2"),
        64,
    ),
    (
        pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3"),
        64,
    ),
];

/// Storing both a seed and an expanded key forces readers to check that they
/// agree. For ML-DSA and ML-KEM, store the seed alone and include `publicKey`
/// so readers can verify the regenerated key (RFC 9881 and RFC 9935). Keep
/// OpenSSL's encoding for other keys and for imports without a seed.
fn seed_form(
    private_info: PrivateInfo,
    key: &PKeyRef<Private>,
) -> Result<PrivateInfo, crate::Error> {
    use pkcs8::der::Encode;
    let failed = || openssl_error("Failed to encode the private key");
    let der = info_der(&private_info)?;
    let info = pkcs8::PrivateKeyInfo::from_der(&der).map_err(|_| failed())?;
    let Some(&(_, length)) = SEEDED.iter().find(|(oid, _)| *oid == info.algorithm.oid) else {
        return Ok(private_info);
    };
    let Some(seed) = stored_seed(key, length)? else {
        return Ok(private_info);
    };
    let mut private_key = Zeroizing::new(Vec::with_capacity(2 + length));
    private_key.extend_from_slice(&[0x80, u8::try_from(length).map_err(|_| failed())?]);
    private_key.extend_from_slice(&seed.expose());
    let spki = public_der(key)?;
    let seeded = pkcs8::PrivateKeyInfo {
        algorithm: info.algorithm,
        private_key: &private_key,
        public_key: Some(raw_public_key(&spki)?),
    }
    .to_der()
    .map(Zeroizing::new)
    .map_err(|_| failed())?;
    read_info(&seeded).ok_or_else(failed)
}

/// Return `None` when OpenSSL leaves the seed parameter untouched. An imported
/// key may contain only the expanded form.
fn stored_seed(key: &PKeyRef<Private>, length: usize) -> Result<Option<SecretBytes>, crate::Error> {
    let mut value = SecretBytes::zeroed(length)?;
    let mut written = 0;
    // OpenSSL writes at most `length` bytes into the buffer.
    let read = unsafe {
        openssl_sys::EVP_PKEY_get_octet_string_param(
            key.as_ptr(),
            c"seed".as_ptr(),
            value.expose_mut().as_mut_ptr(),
            length,
            &mut written,
        )
    };
    match (read, written == length) {
        (1, true) => Ok(Some(value)),
        (1, false) => Err("The provider did not export a key part of the expected size.".into()),
        _ => {
            let _ = openssl::error::ErrorStack::get();
            Ok(None)
        }
    }
}

/// Extract the public key bits from `spki` for the `publicKey` field.
fn raw_public_key(spki: &[u8]) -> Result<&[u8], crate::Error> {
    pkcs8::spki::SubjectPublicKeyInfoRef::from_der(spki)
        .ok()
        .and_then(|info| info.subject_public_key.as_bytes())
        .ok_or_else(|| "Failed to encode the public key.".into())
}

/// OpenSSL checks a seed against its expanded key but can decode the private
/// key without checking `publicKey`. Compare the embedded public key with the
/// derived one when present (RFC 9881).
fn check_public_key_field(der: &[u8], key: &PKeyRef<Private>) -> Result<(), crate::Error> {
    let info = pkcs8::PrivateKeyInfo::from_der(der)
        .map_err(|_| "The private key is not one PKCS#8 PrivateKeyInfo.".to_string())?;
    let Some(stored) = info.public_key else {
        return Ok(());
    };
    let spki = public_der(key)?;
    if bool::from(raw_public_key(&spki)?.ct_eq(stored)) {
        Ok(())
    } else {
        Err("The public key that the private key holds is not the one of its private key.".into())
    }
}

/// Keymason stores [`file_mac`] in a private attribute under the 2.25 arc
/// of International Telecommunication Union (ITU) recommendation X.667.
///
/// Password-Based Encryption Scheme 2 (PBES2) provides no integrity check
/// (RFC 8018). For Ed25519, X25519 and Diffie-Hellman (DH), the file can
/// otherwise lack an independent check on the private key.
///
/// Use a single error for cipher block chaining (CBC) padding and MAC
/// failures. Older files lack this attribute. For composite keys, also
/// check both components against the stored public key.
const FILE_MAC: &str = "2.25.336413505387652035516268847910964731585";

/// Use a distinct label to derive the authentication key separately from
/// the encryption key. See National Institute of Standards and Technology
/// (NIST) Special Publication (SP) 800-108.
const MAC_LABEL: &[u8] = b"Keymason PKCS#8 private-key MAC";

struct FileKeys {
    /// Keep the PBES2 encryption key compatible with other PKCS #8 readers.
    cipher: SecretBytes,
    /// HMAC-SHA-384 key for [`file_mac`].
    mac: SecretBytes,
}

/// Derive separate encryption and authentication keys from one passphrase.
///
/// Password-Based Key Derivation Function 2 (PBKDF2) with HMAC-SHA-512
/// produces a 64-byte block. The first half matches the PBES2 encryption
/// key. Only the SP 800-108 key-based key derivation function (KBKDF)
/// receives the second half. It runs in counter mode with HMAC-SHA-384
/// and [`MAC_LABEL`].
fn file_keys(codec: &Codec<'_>, passphrase: &str, salt: &[u8]) -> Result<FileKeys, crate::Error> {
    let mut pbkdf2 = Parameters::default();
    pbkdf2.bytes(c"pass", passphrase.as_bytes())?;
    pbkdf2.bytes(c"salt", salt)?;
    pbkdf2.unsigned(c"iter", wrap::DEFAULT_ITERATIONS);
    pbkdf2.text(c"digest", "SHA2-512")?;
    let block = derive(codec, c"PBKDF2", pbkdf2, 64)?;
    let block = block.expose();
    let (cipher, base) = block.split_at(32);
    let mut kbkdf = Parameters::default();
    kbkdf.text(c"mode", "counter")?;
    kbkdf.text(c"mac", "HMAC")?;
    kbkdf.text(c"digest", "SHA2-384")?;
    kbkdf.bytes(c"key", base)?;
    kbkdf.bytes(c"salt", MAC_LABEL)?;
    Ok(FileKeys {
        cipher: SecretBytes::new(cipher.to_vec())?,
        mac: derive(codec, c"KBKDF", kbkdf, 48)?,
    })
}

fn derive(
    codec: &Codec<'_>,
    algorithm: &CStr,
    mut parameters: Parameters,
    length: usize,
) -> Result<SecretBytes, crate::Error> {
    let failed = || openssl_error("Failed to derive the keys of a key file");
    let query = CString::new(codec.query).map_err(|_| "Invalid provider query.".to_string())?;
    // New objects are immediately placed in guards. The strings outlive the
    // calls.
    let fetched = Kdf(NonNull::new(unsafe {
        openssl_sys::EVP_KDF_fetch(codec.library_ptr(), algorithm.as_ptr(), query.as_ptr())
    })
    .ok_or_else(failed)?);
    let operation = KdfContext(
        NonNull::new(unsafe { openssl_sys::EVP_KDF_CTX_new(fetched.0.as_ptr()) })
            .ok_or_else(failed)?,
    );
    let mut output = SecretBytes::zeroed(length)?;
    let derived = {
        let mut view = output.expose_mut();
        // OpenSSL writes `view.len()` bytes into the view.
        parameters.with(|parameters| unsafe {
            openssl_sys::EVP_KDF_derive(
                operation.0.as_ptr(),
                view.as_mut_ptr(),
                view.len(),
                parameters.as_ptr(),
            )
        })
    };
    if derived == 1 {
        Ok(output)
    } else {
        Err(failed())
    }
}

fn file_mac(codec: &Codec<'_>, key: &SecretBytes, data: &[u8]) -> Result<[u8; 48], crate::Error> {
    let query = CString::new(codec.query).map_err(|_| "Invalid provider query.".to_string())?;
    let key = key.expose();
    let mut tag = [0u8; 48];
    let mut length = 0;
    // The strings, the key and the data outlive the call, which writes at
    // most `tag.len()` bytes into `tag`.
    let computed = unsafe {
        EVP_Q_mac(
            codec.library_ptr(),
            c"HMAC".as_ptr(),
            query.as_ptr(),
            c"SHA2-384".as_ptr(),
            std::ptr::null(),
            key.as_ptr().cast(),
            key.len(),
            data.as_ptr(),
            data.len(),
            tag.as_mut_ptr(),
            tag.len(),
            &mut length,
        )
    };
    if computed.is_null() || length != tag.len() {
        return Err(openssl_error("Failed to compute the MAC of a key file"));
    }
    Ok(tag)
}

/// PKCS #9 `localKeyID`, a static object of OpenSSL's table.
fn local_key_id() -> *const openssl_sys::ASN1_OBJECT {
    unsafe { openssl_sys::OBJ_nid2obj(openssl_sys::NID_localKeyID) }
}

/// The MAC cannot cover itself. Rebuild its input with only the optional
/// `localKeyID` attribute.
fn info_with(
    private_info: &PrivateInfo,
    public: Option<&[u8]>,
) -> Result<PrivateInfo, crate::Error> {
    let copy = read_info(&unattributed_der(private_info)?)
        .ok_or_else(|| openssl_error("Failed to copy the private key"))?;
    if let Some(public) = public
        && !add_attribute(&copy, local_key_id(), public)
    {
        return Err(openssl_error("Failed to add the public-key digest"));
    }
    Ok(copy)
}

/// Encode `private_info` as DER without attributes.
fn unattributed_der(private_info: &PrivateInfo) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    use pkcs8::der::Encode;
    let der = info_der(private_info)?;
    pkcs8::PrivateKeyInfo::from_der(&der)
        .and_then(|info| info.to_der())
        .map(Zeroizing::new)
        .map_err(|_| "Failed to encode the private key.".into())
}

/// Reject trailing bytes after the first `PrivateKeyInfo`.
fn read_info(der: &[u8]) -> Option<PrivateInfo> {
    let length = c_long::try_from(der.len()).ok()?;
    let mut cursor = der.as_ptr();
    // The new object is immediately placed in a guard.
    let info = PrivateInfo(NonNull::new(unsafe {
        openssl_sys::d2i_PKCS8_PRIV_KEY_INFO(std::ptr::null_mut(), &mut cursor, length)
    })?);
    (cursor == der.as_ptr().wrapping_add(der.len())).then_some(info)
}

/// Store `value` as the sole OCTET STRING in the attribute identified by
/// `object`. Return whether OpenSSL added it.
fn add_attribute(
    private_info: &PrivateInfo,
    object: *const openssl_sys::ASN1_OBJECT,
    value: &[u8],
) -> bool {
    let Ok(length) = c_int::try_from(value.len()) else {
        return false;
    };
    // OpenSSL copies the object and the bytes into the attribute it adds to
    // the live object.
    unsafe {
        PKCS8_pkey_add1_attr_by_OBJ(
            private_info.0.as_ptr(),
            object,
            openssl_sys::V_ASN1_OCTET_STRING,
            value.as_ptr(),
            length,
        ) == 1
    }
}

/// Accept only one matching attribute with a single OCTET STRING value.
///
/// # Safety
/// `attributes` is null or a live attribute stack, and `object` a live
/// object. The bytes are copied out before the call returns.
unsafe fn attribute_value(
    attributes: *const c_void,
    object: *const openssl_sys::ASN1_OBJECT,
) -> Option<Vec<u8>> {
    if attributes.is_null() {
        return None;
    }
    // SAFETY: as the caller promises. The value belongs to `attributes`.
    unsafe {
        let value =
            X509at_get0_data_by_OBJ(attributes, object, -3, openssl_sys::V_ASN1_OCTET_STRING)
                .cast::<openssl_sys::ASN1_STRING>();
        if value.is_null() {
            return None;
        }
        let bytes = openssl_sys::ASN1_STRING_get0_data(value);
        let length = usize::try_from(openssl_sys::ASN1_STRING_length(value)).ok()?;
        (!bytes.is_null()).then(|| std::slice::from_raw_parts(bytes, length).to_vec())
    }
}

/// Report a `localKeyID` mismatch with the same error as a wrong passphrase.
fn check_public_key_digest(
    codec: &Codec<'_>,
    stored: Option<&[u8]>,
    key: &PKeyRef<Private>,
) -> Result<(), crate::Error> {
    let Some(stored) = stored else {
        let _ = openssl::error::ErrorStack::get();
        return Err("The encrypted private key lacks the digest of its public key, so a change to the file can't be detected. A file written before Keymason stored that digest is rejected: decrypt the key with the release that wrote it, or with OpenSSL, and encrypt it again.".into());
    };
    check_stored_digest(codec, stored, &public_der(key).map_err(|_| load_failed())?)
}

/// Compare the stored digest with the SHA-384 digest of the DER `SubjectPublicKeyInfo`.
fn check_stored_digest(codec: &Codec<'_>, stored: &[u8], spki: &[u8]) -> Result<(), crate::Error> {
    match sha384(codec, spki) {
        Ok(digest) if bool::from(digest.as_slice().ct_eq(stored)) => Ok(()),
        _ => Err(load_failed()),
    }
}

/// Store the optional public key digest in PKCS #9 `localKeyID` and
/// authenticate the result with [`FILE_MAC`] before encryption. Other readers
/// such as OpenSSL can ignore both attributes.
fn encrypt_info(
    codec: &Codec<'_>,
    private_info: &PrivateInfo,
    public: Option<&[u8]>,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    let salt = wrap::random_bytes(wrap::SALT_LEN)?;
    let keys = file_keys(codec, passphrase, &salt)?;
    let sealed = info_with(private_info, public)?;
    let tag = file_mac(codec, &keys.mac, &info_der(&sealed)?)?;
    let object = Asn1Object::from_str(FILE_MAC)
        .map_err(|error| format!("Failed to add the MAC: {error}"))?;
    if !add_attribute(&sealed, object.as_ptr(), &tag) {
        return Err(openssl_error("Failed to add the MAC"));
    }
    encrypted_pem(codec, &keys.cipher, &salt, &info_der(&sealed)?)
}

/// Reusing an initialization vector (IV) can reveal repeated plaintext
/// prefixes. Generate a fresh unpredictable IV for each AES-256-CBC encryption
/// (SP 800-38A, Appendix C).
fn encrypted_pem(
    codec: &Codec<'_>,
    key: &SecretBytes,
    salt: &[u8],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    use pkcs8::der::Encode;
    let iv: [u8; 16] = wrap::random_bytes(16)?
        .as_slice()
        .try_into()
        .map_err(|_| "Failed to draw an IV.".to_string())?;
    let ciphertext = cbc(codec, true, key, &iv, plaintext)?;
    let info = pkcs8::EncryptedPrivateKeyInfo {
        encryption_algorithm: pkcs5::EncryptionScheme::Pbes2(pbes2::Parameters {
            kdf: pbes2::Kdf::Pbkdf2(pbes2::Pbkdf2Params {
                salt,
                iteration_count: wrap::DEFAULT_ITERATIONS,
                key_length: None,
                prf: pbes2::Pbkdf2Prf::HmacWithSha512,
            }),
            encryption: pbes2::EncryptionScheme::Aes256Cbc { iv: &iv },
        }),
        encrypted_data: &ciphertext,
    };
    let pem = info
        .to_der()
        .and_then(|der| pkcs8::SecretDocument::try_from(der.as_slice()))
        .and_then(|document| document.to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF))
        .map_err(|_| "Failed to encode encrypted PEM.".to_string())?;
    let pem = Zeroizing::new(pem.as_bytes().to_vec());
    // Independently decode the output and confirm every chosen parameter.
    checked_envelope(&pem)?;
    Ok(pem)
}

/// Use the selected provider for AES-256-CBC with PKCS #7 padding.
fn cbc(
    codec: &Codec<'_>,
    encrypt: bool,
    key: &SecretBytes,
    iv: &[u8; 16],
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    let failed = |error| format!("AES-256-CBC failed: {error}");
    let cipher = Cipher::fetch(codec.library, "AES-256-CBC", Some(codec.query)).map_err(failed)?;
    let mut context = CipherCtx::new().map_err(failed)?;
    let key = key.expose();
    let started = if encrypt {
        context.encrypt_init(Some(&*cipher), Some(&*key), Some(iv.as_slice()))
    } else {
        context.decrypt_init(Some(&*cipher), Some(&*key), Some(iv.as_slice()))
    };
    started.map_err(failed)?;
    let mut output = Zeroizing::new(vec![0u8; input.len() + 16]);
    let length = context
        .cipher_update(input, Some(output.as_mut_slice()))
        .map_err(failed)?;
    let length = length
        + context
            .cipher_final(&mut output[length..])
            .map_err(failed)?;
    output.truncate(length);
    Ok(output)
}

fn checked_envelope(pem: &[u8]) -> Result<pkcs8::SecretDocument, crate::Error> {
    if pem.len() as u64 > MAX_PEM_BYTES {
        return Err("Private-key PEM exceeds the format limit.".into());
    }
    let text = std::str::from_utf8(pem).map_err(|_| "Private-key PEM is not UTF-8.".to_string())?;
    let (label, document) = pkcs8::SecretDocument::from_pem(text)
        .map_err(|_| "Expected one encrypted PKCS#8 PEM document.".to_string())?;
    if label != "ENCRYPTED PRIVATE KEY" {
        return Err("Only encrypted PKCS#8 private keys are accepted; plaintext and legacy PEM keys are rejected.".into());
    }
    let info = pkcs8::EncryptedPrivateKeyInfo::from_der(document.as_bytes())
        .map_err(|_| "Malformed encrypted PKCS#8 document.".to_string())?;
    sealed_parameters(&info)?;
    Ok(document)
}

/// Accept only Keymason's PBES2 parameters before deriving a key. Require
/// PBKDF2-HMAC-SHA-512 with a 16-byte salt and 600000 iterations, then
/// AES-256-CBC with complete cipher blocks.
fn sealed_parameters<'a>(
    info: &pkcs8::EncryptedPrivateKeyInfo<'a>,
) -> Result<(&'a [u8], &'a [u8; 16]), crate::Error> {
    let pkcs5::EncryptionScheme::Pbes2(parameters) = &info.encryption_algorithm else {
        return Err("Private key requires PBES2 encryption.".into());
    };
    let pbes2::Kdf::Pbkdf2(kdf) = &parameters.kdf else {
        return Err("Private key requires PBKDF2-HMAC-SHA-512.".into());
    };
    let unsupported = || {
        crate::Error::from(
            "Unsupported private-key protection: require AES-256-CBC, PBKDF2-HMAC-SHA-512, a 16-byte salt and 600000 iterations.",
        )
    };
    let pbes2::EncryptionScheme::Aes256Cbc { iv } = parameters.encryption else {
        return Err(unsupported());
    };
    if kdf.iteration_count != wrap::DEFAULT_ITERATIONS
        || kdf.salt.len() != wrap::SALT_LEN
        || kdf.prf != pbes2::Pbkdf2Prf::HmacWithSha512
        || !matches!(kdf.key_length, None | Some(32))
        || info.encrypted_data.is_empty()
        || !info.encrypted_data.len().is_multiple_of(16)
    {
        return Err(unsupported());
    }
    Ok((kdf.salt, iv))
}

/// Decrypts a signing key file: a P-384 key that
/// [`encrypt_private_key`] encrypted, or a composite key that
/// [`encrypt_hybrid_key`] encrypted.
pub(crate) fn load_signing_key(pem: &[u8], passphrase: &str) -> Result<SigningKey, crate::Error> {
    wrap::validate_passphrase(passphrase)?;
    health::require_fips()?;
    let codec = Codec::PROCESS_FIPS;
    let (private_info, public) = decrypt_info(&codec, pem, passphrase)?;
    // Keep the failed check out of the error message.
    signing_key(&codec, &private_info, public.as_deref()).map_err(|_| load_failed())
}

/// P-384 files carry a public key digest in `localKeyID`. Composite files
/// store the public key in the key itself.
fn signing_key(
    codec: &Codec<'_>,
    private_info: &PrivateInfo,
    public: Option<&[u8]>,
) -> Result<SigningKey, crate::Error> {
    if let Some(key) = HybridKey::from_pem(&key_pem(private_info)?)? {
        if let Some(stored) = public {
            check_stored_digest(codec, stored, key.public_der())?;
        }
        return Ok(SigningKey::Hybrid(key));
    }
    let key = decode_info(codec, private_info)?;
    validate_key(&key, true)?;
    check_public_key_field(&unattributed_der(private_info)?, &key)?;
    if let Some(stored) = public {
        check_stored_digest(codec, stored, &public_der(&key)?)?;
    }
    Ok(SigningKey::P384(key))
}

/// The unencrypted PKCS #8 PEM of `private_info`, without its attributes.
fn key_pem(private_info: &PrivateInfo) -> Result<Zeroizing<String>, crate::Error> {
    pkcs8::SecretDocument::try_from(unattributed_der(private_info)?.as_slice())
        .and_then(|document| document.to_pem("PRIVATE KEY", LineEnding::LF))
        .map_err(|_| "Failed to encode the private key.".into())
}

fn info_der(private_info: &PrivateInfo) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    let failed = || openssl_error("Failed to encode the private key");
    let length = unsafe { i2d_PKCS8_PRIV_KEY_INFO(private_info.0.as_ptr(), std::ptr::null_mut()) };
    let length = usize::try_from(length)
        .ok()
        .filter(|length| *length > 0)
        .ok_or_else(failed)?;
    let mut der = Zeroizing::new(vec![0u8; length]);
    let mut cursor = der.as_mut_ptr();
    // OpenSSL writes exactly `length` bytes into the buffer.
    let written = unsafe { i2d_PKCS8_PRIV_KEY_INFO(private_info.0.as_ptr(), &mut cursor) };
    if usize::try_from(written).ok() != Some(length) {
        return Err(failed());
    }
    Ok(der)
}

fn load_failed() -> crate::Error {
    let _ = openssl::error::ErrorStack::get();
    "Failed to load private key: wrong passphrase or invalid encrypted key.".into()
}

/// Check the envelope parameters before decryption. Require a single
/// canonical `PrivateKeyInfo` and reject duplicate or unknown attributes.
///
/// Older files may contain only `localKeyID` or no attributes. Verify the
/// MAC when present. After checking the envelope, report failures as an
/// invalid key or wrong passphrase.
fn decrypt_info(
    codec: &Codec<'_>,
    pem: &[u8],
    passphrase: &str,
) -> Result<(PrivateInfo, Option<Vec<u8>>), crate::Error> {
    let document = checked_envelope(pem)?;
    let failed = load_failed;
    let info =
        pkcs8::EncryptedPrivateKeyInfo::from_der(document.as_bytes()).map_err(|_| failed())?;
    let (salt, iv) = sealed_parameters(&info).map_err(|_| failed())?;
    let keys = file_keys(codec, passphrase, salt).map_err(|_| failed())?;
    let plaintext =
        cbc(codec, false, &keys.cipher, iv, info.encrypted_data).map_err(|_| failed())?;
    // CBC alone cannot detect changes. Require the exact encoding OpenSSL
    // would write to reject trailing blocks, alternate encodings and
    // inconsistent version numbers.
    let parsed = pkcs8::PrivateKeyInfo::from_der(&plaintext).map_err(|_| failed())?;
    let private_info = read_info(&plaintext).ok_or_else(failed)?;
    let written = info_der(&private_info).map_err(|_| failed())?;
    if !bool::from(written.as_slice().ct_eq(&plaintext)) {
        return Err(failed());
    }
    let object = Asn1Object::from_str(FILE_MAC).map_err(|_| failed())?;
    // The stack borrows from `private_info`. Copy the values while both
    // `private_info` and the attribute identifier are still alive.
    let (count, public, tag) = unsafe {
        let attributes = PKCS8_pkey_get0_attrs(private_info.0.as_ptr());
        (
            if attributes.is_null() {
                0
            } else {
                X509at_get_attr_count(attributes)
            },
            attribute_value(attributes, local_key_id()),
            attribute_value(attributes, object.as_ptr()),
        )
    };
    let held = usize::from(public.is_some()) + usize::from(tag.is_some());
    if usize::try_from(count).ok() != Some(held) {
        return Err(failed());
    }
    if let Some(stored) = tag {
        let covered = info_with(&private_info, public.as_deref())
            .and_then(|covered| info_der(&covered))
            .map_err(|_| failed())?;
        match file_mac(codec, &keys.mac, &covered) {
            Ok(expected) if bool::from(expected.as_slice().ct_eq(&stored)) => {}
            _ => return Err(failed()),
        }
    } else if parsed.public_key.is_some()
        && parsed.algorithm.oid != pkcs8::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.46")
    {
        return Err(failed());
    }
    Ok((private_info, public))
}

/// Decodes `private_info` into a key of `codec`'s provider.
fn decode_info(
    codec: &Codec<'_>,
    private_info: &PrivateInfo,
) -> Result<PKey<Private>, crate::Error> {
    let raw = unsafe {
        EVP_PKCS82PKEY_ex(
            private_info.0.as_ptr(),
            codec.library_ptr(),
            codec.decoder.as_ptr(),
        )
    };
    NonNull::new(raw)
        .map(|raw| unsafe { PKey::from_ptr(raw.as_ptr()) })
        .ok_or_else(load_failed)
}

/// Read either a composite public key or a P-384 key accepted by
/// [`load_public_key`].
pub(crate) fn load_verifying_key(pem: &[u8]) -> Result<VerifyingKey, crate::Error> {
    let text = public_pem_text(pem)?;
    let (_, document) = pkcs8::Document::from_pem(text)
        .map_err(|_| "Expected exactly one PUBLIC KEY PEM object.".to_string())?;
    if hybrid_parts(document.as_bytes()).is_some() {
        check_public_key(&Context::new(true)?, document.as_bytes())?;
        return Ok(VerifyingKey::Hybrid(document.as_bytes().to_vec()));
    }
    load_public_key(pem).map(VerifyingKey::P384)
}

/// The text of exactly one PUBLIC KEY PEM object within the format limit.
fn public_pem_text(pem: &[u8]) -> Result<&str, crate::Error> {
    if pem.len() as u64 > MAX_PEM_BYTES {
        return Err("Public-key PEM exceeds the format limit.".into());
    }
    let text = std::str::from_utf8(pem)
        .map_err(|_| "Public-key PEM is not UTF-8.".to_string())?
        .trim();
    if !text.starts_with("-----BEGIN PUBLIC KEY-----")
        || !text.ends_with("-----END PUBLIC KEY-----")
        || text.matches("-----BEGIN ").count() != 1
    {
        return Err("Expected exactly one PUBLIC KEY PEM object.".into());
    }
    Ok(text)
}

/// Decode exactly one SubjectPublicKeyInfo PEM object into a key held by the FIPS provider.
pub(crate) fn load_public_key(pem: &[u8]) -> Result<PKey<Public>, crate::Error> {
    struct Decoder(NonNull<openssl_sys::OSSL_DECODER_CTX>);
    impl Drop for Decoder {
        fn drop(&mut self) {
            unsafe { openssl_sys::OSSL_DECODER_CTX_free(self.0.as_ptr()) };
        }
    }
    health::require_fips()?;
    let text = public_pem_text(pem)?;
    let mut key = std::ptr::null_mut();
    let decoder = Decoder(
        NonNull::new(unsafe {
            openssl_sys::OSSL_DECODER_CTX_new_for_pkey(
                &mut key,
                c"PEM".as_ptr(),
                c"SubjectPublicKeyInfo".as_ptr(),
                c"EC".as_ptr(),
                openssl_sys::EVP_PKEY_PUBLIC_KEY,
                std::ptr::null_mut(),
                APPROVED_ONLY_CODEC_QUERY.as_ptr(),
            )
        })
        .ok_or_else(|| openssl_error("Failed to create the public-key decoder"))?,
    );
    let mut cursor = text.as_ptr();
    let mut remaining = text.len();
    let decoded = unsafe {
        openssl_sys::OSSL_DECODER_from_data(decoder.0.as_ptr(), &mut cursor, &mut remaining)
    };
    let key = NonNull::new(key).map(|raw| unsafe { PKey::<Public>::from_ptr(raw.as_ptr()) });
    match key {
        Some(key) if decoded == 1 && remaining == 0 => {
            validate_key(&key, false)?;
            // Different encodings of the same key would give it different
            // fingerprints. Accept only the encoding Keymason writes.
            let written = public_der(&key)?;
            if !pkcs8::Document::from_pem(text)
                .is_ok_and(|(_, document)| document.as_bytes() == written.as_slice())
            {
                return Err("The P-384 public key is not in the one encoding Keymason reads: DER with an uncompressed point. Write it again with `openssl ec -pubin -pubout -conv_form uncompressed`.".into());
            }
            Ok(key)
        }
        _ => Err(openssl_error("Failed to decode one EC public key")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::test_utils::{for_each_mutation, mutation_count};

    fn load_p384(pem: &[u8], passphrase: &str) -> Result<PKey<Private>, crate::Error> {
        match load_signing_key(pem, passphrase)? {
            SigningKey::P384(key) => Ok(key),
            SigningKey::Hybrid(_) => Err("a hybrid key".into()),
        }
    }

    /// `envelope` with one bit of ciphertext byte `at`, the first of a block,
    /// flipped. AES-256-CBC has no integrity: that garbles plaintext bytes
    /// `at` to `at + 15`, flips one bit of byte `at + 16` and still decrypts.
    fn flip_ciphertext(envelope: &[u8], at: usize) -> Vec<u8> {
        let mut der = checked_envelope(envelope).unwrap().as_bytes().to_vec();
        let ciphertext = pkcs8::EncryptedPrivateKeyInfo::from_der(&der)
            .unwrap()
            .encrypted_data
            .len();
        let start = der.len() - ciphertext;
        der[start + at] ^= 1;
        pkcs8::SecretDocument::try_from(der.as_slice())
            .unwrap()
            .to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    #[test]
    fn a_p384_key_file_with_a_changed_scalar_is_rejected() {
        crate::provider::init::ensure_test_fips_initialized();
        let envelope = encrypt_private_key(&generate_p384().unwrap(), PASSPHRASE).unwrap();
        load_p384(&envelope, PASSPHRASE).unwrap();
        // The change affects bytes 48 through 64 inside the private scalar
        // (bytes 35 through 82). It must produce the same error as a wrong
        // passphrase.
        let error = load_p384(&flip_ciphertext(&envelope, 48), PASSPHRASE).unwrap_err();
        assert_eq!(error.message(), load_failed().message());
    }

    #[test]
    fn a_hybrid_key_round_trips_through_the_signing_key_envelope() {
        crate::provider::init::ensure_test_fips_initialized();
        let context = Context::new(true).unwrap();
        let pem = HybridKey::generate(&context).unwrap();
        let generated = HybridKey::from_pem(&pem).unwrap().unwrap();
        let envelope = encrypt_hybrid_key(&pem, PASSPHRASE).unwrap();
        checked_envelope(&envelope).unwrap();
        let SigningKey::Hybrid(read) = load_signing_key(&envelope, PASSPHRASE).unwrap() else {
            panic!("a hybrid key");
        };
        assert_eq!(read.public_der(), generated.public_der());
        let signature = read.sign(&context, b"message").unwrap();
        assert!(
            crate::primitives::public_key::composite::verify(
                &context,
                generated.public_der(),
                b"message",
                &signature
            )
            .unwrap()
        );
        let wrong = load_signing_key(&envelope, "a different sufficiently long passphrase")
            .err()
            .unwrap();
        assert!(wrong.message().contains("wrong passphrase"), "{wrong}");
        // A changed P-384 scalar (plaintext bytes 64 to 80) is rejected.
        let error = load_signing_key(&flip_ciphertext(&envelope, 64), PASSPHRASE)
            .err()
            .unwrap();
        assert_eq!(error.message(), wrong.message());
        // Only a composite key enters this envelope path.
        let p384 = generate_p384().unwrap();
        let plain = p384.private_key_to_pem_pkcs8().unwrap();
        let plain = std::str::from_utf8(&plain).unwrap();
        assert!(encrypt_hybrid_key(plain, PASSPHRASE).is_err());
        assert!(encrypt_hybrid_key(&pem, "short").is_err());
        // The public key reads back as a composite key with the same id.
        let public = public_key_pem(generated.public_der()).unwrap();
        let VerifyingKey::Hybrid(der) = load_verifying_key(public.as_bytes()).unwrap() else {
            panic!("a hybrid public key");
        };
        assert_eq!(der, generated.public_der());
        let p384_public = public_key_pem(&public_der(&p384).unwrap()).unwrap();
        assert_eq!(
            p384_public.as_bytes(),
            p384.public_key_to_pem().unwrap(),
            "the same PEM as OpenSSL writes"
        );
        assert!(matches!(
            load_verifying_key(p384_public.as_bytes()).unwrap(),
            VerifyingKey::P384(_)
        ));
    }

    #[test]
    fn generated_provider_key_round_trips_with_explicit_parameters() {
        crate::provider::init::ensure_test_fips_initialized();
        let key = generate_p384().unwrap();
        let passphrase = "a generated signing key test passphrase";
        let pem = encrypt_private_key(&key, passphrase).unwrap();
        let recovered = load_p384(&pem, passphrase).unwrap();
        assert_eq!(
            key.public_key_to_der().unwrap(),
            recovered.public_key_to_der().unwrap()
        );
        assert!(load_p384(&pem, "a different sufficiently long passphrase").is_err());
        // Appendix C of SP 800-38A: each encryption draws a fresh unpredictable
        // CBC IV.
        let iv = |pem: &[u8]| {
            let document = checked_envelope(pem).unwrap();
            let info = pkcs8::EncryptedPrivateKeyInfo::from_der(document.as_bytes()).unwrap();
            let pkcs5::EncryptionScheme::Pbes2(parameters) = info.encryption_algorithm else {
                panic!("PBES2")
            };
            let pbes2::EncryptionScheme::Aes256Cbc { iv } = parameters.encryption else {
                panic!("AES-256-CBC")
            };
            *iv
        };
        let again = encrypt_private_key(&key, passphrase).unwrap();
        assert_ne!(iv(&pem), iv(&again));
        assert_ne!(iv(&pem), [0; 16]);
        let plain = Zeroizing::new(key.private_key_to_pem_pkcs8().unwrap());
        assert!(
            load_p384(&plain, passphrase)
                .unwrap_err()
                .message()
                .contains("encrypted PKCS#8")
        );
        let weak = key
            .private_key_to_pem_pkcs8_passphrase(
                openssl::symm::Cipher::aes_256_cbc(),
                passphrase.as_bytes(),
            )
            .unwrap();
        assert!(load_p384(&weak, passphrase).is_err());
        // Envelope bounds and structure are checked before any password work.
        let text = std::str::from_utf8(&pem).unwrap();
        let mut oversized = pem.to_vec();
        oversized.resize(MAX_PEM_BYTES as usize + 1, b'\n');
        let truncated = &pem[..pem.len() / 2];
        let garbage = text.replacen("MI", "!!", 1);
        for (case, input) in [
            ("empty", &b""[..]),
            ("oversized", oversized.as_slice()),
            ("truncated", truncated),
            ("invalid base64", garbage.as_bytes()),
        ] {
            let error = checked_envelope(input).expect_err(case);
            assert!(
                !error.message().contains("wrong passphrase"),
                "{case}: {error}"
            );
        }

        let cases = for_each_mutation(&pem, |case, mutated| {
            let result = std::panic::catch_unwind(|| checked_envelope(mutated));
            assert!(result.is_ok(), "PKCS#8 parser panicked for {case}");
        });
        assert_eq!(cases, mutation_count(pem.len()));
    }

    const PASSPHRASE: &str = "a provider key envelope test passphrase";

    /// Return the private PEM first and keep it in a buffer that wipes on
    /// drop.
    fn generated(context: &Context, request: serde_json::Value) -> (Zeroizing<String>, String) {
        let request: key::Request = serde_json::from_value(request).unwrap();
        match key::execute(&request, context).unwrap() {
            crate::primitives::ServiceResult::KeyPair {
                private_key_pem,
                public_key_pem,
                ..
            } => (private_key_pem, public_key_pem),
            _ => panic!("Expected a key pair"),
        }
    }

    fn exported(context: &Context, algorithm: &str, private: &str) -> String {
        let request: key::Request = serde_json::from_value(serde_json::json!({
            "algorithm": algorithm, "action": "export-public", "key_pem": private
        }))
        .unwrap();
        match key::execute(&request, context).unwrap() {
            crate::primitives::ServiceResult::PublicKey { public_key_pem } => public_key_pem,
            _ => panic!("Expected a public key"),
        }
    }

    #[test]
    fn every_generated_provider_key_round_trips_through_the_encrypted_envelope() {
        use serde_json::json;
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let unrestricted = Context::new(false).unwrap();
        let mut cases = vec![
            (&approved_only, json!({"algorithm": "RSA", "bits": 2048})),
            (
                &approved_only,
                json!({"algorithm": "RSA-PSS", "bits": 2048}),
            ),
            (
                &approved_only,
                json!({"algorithm": "EC", "group": "prime256v1"}),
            ),
            (
                &approved_only,
                json!({"algorithm": "EC", "group": "secp384r1"}),
            ),
            (
                &approved_only,
                json!({"algorithm": "EC", "group": "secp521r1"}),
            ),
            (
                &approved_only,
                json!({"algorithm": "DH", "group": "ffdhe2048"}),
            ),
            (&unrestricted, json!({"algorithm": "X25519"})),
            (&unrestricted, json!({"algorithm": "X448"})),
        ];
        for algorithm in key::ALGORITHMS.iter().filter(|name| {
            name.starts_with("ED")
                || name.starts_with("ML-DSA-")
                || name.starts_with("ML-KEM-")
                || name.starts_with("SLH-DSA-")
        }) {
            cases.push((&approved_only, json!({ "algorithm": algorithm })));
        }
        assert_eq!(cases.len(), 8 + 2 + 3 + 3 + 12);
        for (context, mut request) in cases {
            request["action"] = json!("generate");
            let algorithm = request["algorithm"].as_str().unwrap().to_owned();
            let (private, public) = generated(context, request);
            let envelope = encrypt_pem(context, &algorithm, &private, PASSPHRASE)
                .unwrap_or_else(|error| panic!("{algorithm}: {error}"));
            checked_envelope(&envelope).unwrap();
            let recovered = decrypt_pem(context, &algorithm, &envelope, PASSPHRASE)
                .unwrap_or_else(|error| panic!("{algorithm}: {error}"));
            assert_eq!(
                exported(context, &algorithm, &recovered),
                public,
                "{algorithm}"
            );
        }
    }

    /// Capture the `decrypt_pem` error after changing one ciphertext bit.
    fn changed(context: &Context, algorithm: &str, envelope: &[u8], at: usize) -> String {
        decrypt_pem(
            context,
            algorithm,
            &flip_ciphertext(envelope, at),
            PASSPHRASE,
        )
        .expect_err("a changed file")
        .message()
        .to_owned()
    }

    /// Locate the private key in the decrypted `PrivateKeyInfo`. The end
    /// offset is exclusive.
    fn private_key_span(context: &Context, private: &str, envelope: &[u8]) -> (usize, usize) {
        let (_, plain) = pkcs8::SecretDocument::from_pem(private).unwrap();
        let key = pkcs8::PrivateKeyInfo::from_der(plain.as_bytes())
            .unwrap()
            .private_key;
        let encrypted = decrypted_der(&Codec::of(context), envelope);
        let start = encrypted
            .windows(key.len())
            .position(|window| window == key)
            .unwrap();
        (start, start + key.len())
    }

    #[test]
    fn a_changed_file_of_a_key_that_holds_no_public_key_is_rejected() {
        use serde_json::json;
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let unrestricted = Context::new(false).unwrap();
        // These formats accept any private key bytes of the right length.
        // Parsing alone cannot detect a substitution.
        for (context, request) in [
            (&approved_only, json!({"algorithm": "ED25519"})),
            (&approved_only, json!({"algorithm": "ED448"})),
            (&unrestricted, json!({"algorithm": "X25519"})),
            (&unrestricted, json!({"algorithm": "X448"})),
            (
                &approved_only,
                json!({"algorithm": "DH", "group": "ffdhe2048"}),
            ),
        ] {
            let algorithm = request["algorithm"].as_str().unwrap().to_owned();
            let mut request = request;
            request["action"] = json!("generate");
            // Keep both affected blocks inside the private key so a damaged
            // header cannot cause the rejection. Some Diffie-Hellman private
            // values are too short for this case.
            let (envelope, at) = (0..8)
                .find_map(|_| {
                    let (private, _) = generated(context, request.clone());
                    let envelope = encrypt_pem(context, &algorithm, &private, PASSPHRASE).unwrap();
                    let (start, end) = private_key_span(context, &private, &envelope);
                    let at = (start + 2).div_ceil(16) * 16;
                    (at + 16 < end).then_some((envelope, at))
                })
                .unwrap_or_else(|| panic!("{algorithm}: no whole cipher block in the key"));
            // It once decrypted to another valid key.
            assert_eq!(
                changed(context, &algorithm, &envelope, at),
                load_failed().message(),
                "{algorithm}"
            );
        }
    }

    /// `envelope` with `change` combined by exclusive or (XOR) into its CBC
    /// IV byte `at`. That changes plaintext byte `at` the same way, and
    /// nothing else.
    fn change_iv(envelope: &[u8], at: usize, change: u8) -> Vec<u8> {
        let mut der = checked_envelope(envelope).unwrap().as_bytes().to_vec();
        let info = pkcs8::EncryptedPrivateKeyInfo::from_der(&der).unwrap();
        let pkcs5::EncryptionScheme::Pbes2(parameters) = info.encryption_algorithm else {
            panic!("PBES2")
        };
        let pbes2::EncryptionScheme::Aes256Cbc { iv } = parameters.encryption else {
            panic!("AES-256-CBC")
        };
        let iv = *iv;
        let start = der.windows(iv.len()).position(|bytes| bytes == iv).unwrap();
        der[start + at] ^= change;
        pem_of(&der)
    }

    /// Repeat the final two blocks so the extra data still ends in valid
    /// padding.
    fn append_blocks(envelope: &[u8]) -> Vec<u8> {
        use pkcs8::der::Encode;
        let document = checked_envelope(envelope).unwrap();
        let info = pkcs8::EncryptedPrivateKeyInfo::from_der(document.as_bytes()).unwrap();
        let ciphertext = info.encrypted_data;
        let longer = [ciphertext, &ciphertext[ciphertext.len() - 32..]].concat();
        let changed = pkcs8::EncryptedPrivateKeyInfo {
            encryption_algorithm: info.encryption_algorithm,
            encrypted_data: &longer,
        };
        pem_of(&changed.to_der().unwrap())
    }

    fn pem_of(der: &[u8]) -> Vec<u8> {
        pkcs8::SecretDocument::try_from(der)
            .unwrap()
            .to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    /// Re-encrypt replacement plaintext with the original salt, IV and
    /// passphrase to model a change made with access to the passphrase.
    fn reencrypted(envelope: &[u8], plaintext: &[u8]) -> Vec<u8> {
        use pkcs8::der::Encode;
        let document = checked_envelope(envelope).unwrap();
        let info = pkcs8::EncryptedPrivateKeyInfo::from_der(document.as_bytes()).unwrap();
        let pkcs5::EncryptionScheme::Pbes2(parameters) = &info.encryption_algorithm else {
            panic!("PBES2")
        };
        let pbes2::Kdf::Pbkdf2(kdf) = &parameters.kdf else {
            panic!("PBKDF2")
        };
        let pbes2::EncryptionScheme::Aes256Cbc { iv } = parameters.encryption else {
            panic!("AES-256-CBC")
        };
        let mut key = [0; 32];
        openssl::pkcs5::pbkdf2_hmac(
            PASSPHRASE.as_bytes(),
            kdf.salt,
            wrap::DEFAULT_ITERATIONS as usize,
            openssl::hash::MessageDigest::sha512(),
            &mut key,
        )
        .unwrap();
        let ciphertext = openssl::symm::encrypt(
            openssl::symm::Cipher::aes_256_cbc(),
            &key,
            Some(iv.as_slice()),
            plaintext,
        )
        .unwrap();
        let changed = pkcs8::EncryptedPrivateKeyInfo {
            encryption_algorithm: info.encryption_algorithm,
            encrypted_data: &ciphertext,
        };
        pem_of(&changed.to_der().unwrap())
    }

    fn decrypted_der(codec: &Codec<'_>, envelope: &[u8]) -> Vec<u8> {
        let (info, _) = decrypt_info(codec, envelope, PASSPHRASE).unwrap();
        info_der(&info).unwrap().to_vec()
    }

    #[test]
    fn a_changed_file_that_still_decrypts_is_rejected() {
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let (private, _) = generated(
            &approved_only,
            serde_json::json!({"algorithm": "ED25519", "action": "generate"}),
        );
        let envelope = encrypt_pem(&approved_only, "ED25519", &private, PASSPHRASE).unwrap();
        let der = decrypted_der(&Codec::of(&approved_only), &envelope);
        // A SEQUENCE header with one length byte after 0x81, then the
        // version INTEGER 0.
        assert_eq!(der[..2], [0x30, 0x81]);
        assert_eq!(der[3..6], [2, 1, 0]);
        let (_, end) = private_key_span(&approved_only, &private, &envelope);
        decrypt_pem(
            &approved_only,
            "ED25519",
            &reencrypted(&envelope, &der),
            PASSPHRASE,
        )
        .unwrap();
        // The attribute set's tag written as primitive. OpenSSL decodes that
        // to the same key. Only the passphrase's holder can write that.
        let mut primitive = der.clone();
        assert_eq!(primitive[end], 0xa0);
        primitive[end] = 0x80;
        for (case, changed) in [
            ("another encoding", reencrypted(&envelope, &primitive)),
            // Whole blocks after the PrivateKeyInfo, which ends in valid padding.
            ("appended blocks", append_blocks(&envelope)),
            // Version 1, which declares a public key the file does not hold.
            ("version 1", change_iv(&envelope, 5, 1)),
            // The outer length cut to end at the private key, which drops the
            // attributes.
            (
                "shortened",
                change_iv(&envelope, 2, der[2] ^ u8::try_from(end - 3).unwrap()),
            ),
        ] {
            let error = decrypt_pem(&approved_only, "ED25519", &changed, PASSPHRASE)
                .err()
                .unwrap_or_else(|| panic!("{case}: loaded"));
            assert_eq!(error.message(), load_failed().message(), "{case}");
        }
        // Every changed cipher block fails as a wrong passphrase.
        let ciphertext = pkcs8::EncryptedPrivateKeyInfo::from_der(
            checked_envelope(&envelope).unwrap().as_bytes(),
        )
        .unwrap()
        .encrypted_data
        .len();
        for at in (0..ciphertext).step_by(16) {
            assert_eq!(
                changed(&approved_only, "ED25519", &envelope, at),
                load_failed().message(),
                "cipher block {}",
                at / 16
            );
        }
    }

    /// Exercise both P-384 writers and retain the plaintext DER for
    /// comparison.
    fn p384_files(
        approved_only: &Context,
        key: &PKey<Private>,
    ) -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
        let pem = key.private_key_to_pem_pkcs8().unwrap();
        let pem = std::str::from_utf8(&pem).unwrap();
        [
            (
                "encrypt_pem",
                encrypt_pem(approved_only, "EC", pem, PASSPHRASE).unwrap(),
            ),
            (
                "encrypt_private_key",
                encrypt_private_key(key, PASSPHRASE).unwrap(),
            ),
        ]
        .into_iter()
        .map(|(writer, envelope)| {
            let der = decrypted_der(&Codec::of(approved_only), &envelope);
            (writer, envelope.to_vec(), der)
        })
        .collect()
    }

    /// `envelope` with a whole cipher block inside `bytes`, which its
    /// plaintext `der` holds, changed.
    fn change_inside(envelope: &[u8], der: &[u8], bytes: &[u8]) -> Vec<u8> {
        let start = der
            .windows(bytes.len())
            .position(|window| window == bytes)
            .unwrap();
        // The changed block, and the bit after it, are inside `bytes`.
        let at = start.div_ceil(16) * 16;
        assert!(at + 16 < start + bytes.len());
        flip_ciphertext(envelope, at)
    }

    #[test]
    fn a_changed_private_part_reads_as_a_wrong_passphrase() {
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let key = generate_p384().unwrap();
        let scalar = key
            .ec_key()
            .unwrap()
            .private_key()
            .to_vec_padded(48)
            .unwrap();
        for (writer, envelope, der) in p384_files(&approved_only, &key) {
            let changed = change_inside(&envelope, &der, &scalar);
            assert_eq!(
                decrypt_pem(&approved_only, "EC", &changed, PASSPHRASE)
                    .unwrap_err()
                    .message(),
                load_failed().message(),
                "{writer}"
            );
        }
    }

    #[test]
    fn a_signing_key_file_with_a_changed_digest_is_rejected() {
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let key = generate_p384().unwrap();
        let digest = public_key_digest(&Codec::PROCESS_FIPS, &key).unwrap();
        for (writer, envelope, der) in p384_files(&approved_only, &key) {
            let changed = change_inside(&envelope, &der, &digest);
            assert_eq!(
                load_p384(&changed, PASSPHRASE).unwrap_err().message(),
                load_failed().message(),
                "{writer}"
            );
        }
    }

    /// Strip the seed from an ML-DSA or ML-KEM key to exercise imports that
    /// supply only the expanded key.
    fn expanded_only(private: &str) -> String {
        use pkcs8::der::asn1::OctetStringRef;
        use pkcs8::der::{Encode, Header, SliceReader};
        let (_, document) = pkcs8::SecretDocument::from_pem(private).unwrap();
        let info = pkcs8::PrivateKeyInfo::from_der(document.as_bytes()).unwrap();
        // `SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }`
        let mut reader = SliceReader::new(info.private_key).unwrap();
        Header::decode(&mut reader).unwrap();
        OctetStringRef::decode(&mut reader).unwrap();
        let expanded = OctetStringRef::decode(&mut reader)
            .unwrap()
            .to_der()
            .unwrap();
        let der = pkcs8::PrivateKeyInfo::new(info.algorithm, &expanded)
            .to_der()
            .unwrap();
        pkcs8::SecretDocument::try_from(der.as_slice())
            .unwrap()
            .to_pem("PRIVATE KEY", LineEnding::LF)
            .unwrap()
            .to_string()
    }

    /// The last `length` bytes of the unencrypted PEM `private`: its raw
    /// private key.
    fn raw_key(private: &str, length: usize) -> Vec<u8> {
        let (_, document) = pkcs8::SecretDocument::from_pem(private).unwrap();
        let der = document.as_bytes();
        der[der.len() - length..].to_vec()
    }

    #[test]
    fn a_changed_private_byte_that_the_public_key_does_not_fix_is_rejected() {
        use serde_json::json;
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let unrestricted = Context::new(false).unwrap();
        let generate = |context: &Context, algorithm: &str| {
            generated(
                context,
                json!({"algorithm": algorithm, "action": "generate"}),
            )
            .0
            .to_string()
        };
        // Select private bytes that can change without changing the public
        // key. A public key digest alone would miss these changes.
        let mut cases = Vec::new();
        // The Stateless Hash-Based DSA (SLH-DSA): `SK.seed`, `SK.prf`, `PK.seed`
        // and `PK.root`, n bytes each (FIPS 205).
        for (algorithm, n) in [
            ("SLH-DSA-SHA2-192s", 24),
            ("SLH-DSA-SHA2-192f", 24),
            ("SLH-DSA-SHAKE-192s", 24),
            ("SLH-DSA-SHAKE-192f", 24),
            ("SLH-DSA-SHA2-256s", 32),
            ("SLH-DSA-SHA2-256f", 32),
            ("SLH-DSA-SHAKE-256s", 32),
            ("SLH-DSA-SHAKE-256f", 32),
        ] {
            let private = generate(&approved_only, algorithm);
            let sk_prf = raw_key(&private, 4 * n)[n..2 * n].to_vec();
            cases.push((algorithm, format!("{algorithm} SK.prf"), private, sk_prf));
        }
        // An expanded ML-DSA-44 key: rho, K, tr, s1, s2, t0. 2560 bytes (FIPS 204).
        let private = expanded_only(&generate(&approved_only, "ML-DSA-44"));
        let k = raw_key(&private, 2560)[32..64].to_vec();
        cases.push(("ML-DSA-44", "expanded ML-DSA-44 K".into(), private, k));
        // An expanded ML-KEM-512 key: `dk_pke`, `ek`, `H(ek)`, `z`. 1632 bytes (FIPS 203).
        let private = expanded_only(&generate(&approved_only, "ML-KEM-512"));
        let z = raw_key(&private, 1632)[1600..].to_vec();
        cases.push(("ML-KEM-512", "expanded ML-KEM-512 z".into(), private, z));
        let mut loaded = Vec::new();
        let mut outcome =
            |label: String, result: Result<Zeroizing<String>, crate::Error>| match result {
                Ok(_) => loaded.push(label),
                Err(error) => assert_eq!(error.message(), load_failed().message(), "{label}"),
            };
        for (algorithm, label, private, secret) in cases {
            let envelope = encrypt_pem(&approved_only, algorithm, &private, PASSPHRASE).unwrap();
            let der = decrypted_der(&Codec::of(&approved_only), &envelope);
            // Keep the damage inside the secret bytes so the header still
            // parses.
            let changed = change_inside(&envelope, &der, &secret);
            outcome(
                label,
                decrypt_pem(&approved_only, algorithm, &changed, PASSPHRASE),
            );
        }
        // X25519 clears bits 0 to 2 of the first key byte and bit 7 of the
        // last. It sets bit 6, before it uses the key. A file with one of
        // them changed, as the passphrase's holder could write it.
        let private = generate(&unrestricted, "X25519");
        let envelope = encrypt_pem(&unrestricted, "X25519", &private, PASSPHRASE).unwrap();
        let der = decrypted_der(&Codec::of(&unrestricted), &envelope);
        let key = raw_key(&private, 32);
        let start = der.windows(32).position(|bytes| bytes == key).unwrap();
        for (at, bit) in [(0, 0x01), (0, 0x04), (31, 0x40), (31, 0x80)] {
            let mut changed = der.clone();
            changed[start + at] ^= bit;
            let changed = reencrypted(&envelope, &changed);
            outcome(
                format!("X25519 byte {at} bit {bit:#04x}"),
                decrypt_pem(&unrestricted, "X25519", &changed, PASSPHRASE),
            );
        }
        assert!(
            loaded.is_empty(),
            "loaded with changed secret bytes: {loaded:?}"
        );
    }

    /// Encode the file MAC attribute as its object identifier followed by
    /// a single 48-byte octet string.
    fn mac_attribute(tag: &[u8]) -> Vec<u8> {
        let oid = [
            0x69, 0x83, 0xfa, 0x96, 0xf1, 0x99, 0xc7, 0x80, 0xaa, 0xa5, 0xc5, 0xa1, 0xfd, 0xfa,
            0x8d, 0xe0, 0x88, 0xe2, 0xbd, 0x41,
        ];
        [
            &[0x30, 0x4a, 0x06, 0x14][..],
            &oid,
            &[0x31, 0x32, 0x04, 0x30],
            tag,
        ]
        .concat()
    }

    fn keys_of(codec: &Codec<'_>, envelope: &[u8]) -> FileKeys {
        let document = checked_envelope(envelope).unwrap();
        let info = pkcs8::EncryptedPrivateKeyInfo::from_der(document.as_bytes()).unwrap();
        let (salt, _) = sealed_parameters(&info).unwrap();
        file_keys(codec, PASSPHRASE, salt).unwrap()
    }

    /// Build a `PrivateKeyInfo` without Keymason's attributes.
    fn info_of(key: &PKeyRef<Private>) -> PrivateInfo {
        PrivateInfo(NonNull::new(unsafe { openssl_sys::EVP_PKEY2PKCS8(key.as_ptr()) }).unwrap())
    }

    /// Reproduce the format that predates the MAC. Include `localKeyID` when a
    /// digest is available and add `friendlyName` to exercise unknown
    /// attributes.
    fn earlier_file(
        codec: &Codec<'_>,
        info: PrivateInfo,
        public: Option<&[u8]>,
        unknown: bool,
    ) -> Vec<u8> {
        let mut attributes = Vec::new();
        attributes.extend(public.map(|digest| (openssl_sys::NID_localKeyID, digest)));
        if unknown {
            attributes.push((openssl_sys::NID_friendlyName, b"a name".as_slice()));
        }
        for (nid, value) in attributes {
            // A static object of OpenSSL's table.
            assert!(add_attribute(
                &info,
                unsafe { openssl_sys::OBJ_nid2obj(nid) },
                value
            ));
        }
        let salt = wrap::random_bytes(wrap::SALT_LEN).unwrap();
        let keys = file_keys(codec, PASSPHRASE, &salt).unwrap();
        encrypted_pem(codec, &keys.cipher, &salt, &info_der(&info).unwrap())
            .unwrap()
            .to_vec()
    }

    #[test]
    fn every_new_key_file_holds_a_mac_and_earlier_files_load() {
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let codec = Codec::of(&approved_only);
        let p384 = generate_p384().unwrap();
        let p384_public = public_key_digest(&codec, &p384).unwrap();
        let (ed25519, _) = generated(
            &approved_only,
            serde_json::json!({"algorithm": "ED25519", "action": "generate"}),
        );
        let ed25519_key = key::private(
            &approved_only,
            &ed25519,
            &key::canonical("ED25519").unwrap(),
        )
        .unwrap();
        let ed25519_public = public_key_digest(&codec, &ed25519_key).unwrap();
        let hybrid = HybridKey::generate(&approved_only).unwrap();
        for (writer, envelope, public) in [
            (
                "encrypt_pem",
                encrypt_pem(&approved_only, "ED25519", &ed25519, PASSPHRASE).unwrap(),
                Some(&ed25519_public),
            ),
            (
                "encrypt_private_key",
                encrypt_private_key(&p384, PASSPHRASE).unwrap(),
                Some(&p384_public),
            ),
            (
                "encrypt_hybrid_key",
                encrypt_hybrid_key(&hybrid, PASSPHRASE).unwrap(),
                None,
            ),
        ] {
            let der = decrypted_der(&codec, &envelope);
            // HMAC-SHA-384 of the PrivateKeyInfo with every attribute but
            // the MAC, under a key that only the passphrase gives.
            let covered = read_info(&der)
                .and_then(|info| info_with(&info, public.map(Vec::as_slice)).ok())
                .and_then(|info| info_der(&info).ok())
                .unwrap();
            let tag = file_mac(&codec, &keys_of(&codec, &envelope).mac, &covered).unwrap();
            let attribute = mac_attribute(&tag);
            let at = der
                .windows(attribute.len())
                .position(|bytes| bytes == attribute)
                .unwrap_or_else(|| panic!("{writer}: no MAC"));
            // It follows the public-key digest, which ends just before it.
            if let Some(public) = public {
                assert_eq!(&der[at - public.len()..at], public.as_slice(), "{writer}");
            }
            // A changed MAC fails as a wrong passphrase.
            let changed = change_inside(&envelope, &der, &tag);
            let error = if writer == "encrypt_pem" {
                decrypt_pem(&approved_only, "ED25519", &changed, PASSPHRASE).unwrap_err()
            } else {
                load_signing_key(&changed, PASSPHRASE).err().unwrap()
            };
            assert_eq!(error.message(), load_failed().message(), "{writer}");
        }
        // Other PKCS #8 readers read the file.
        let read = PKey::private_key_from_pem_passphrase(
            &encrypt_private_key(&p384, PASSPHRASE).unwrap(),
            PASSPHRASE.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            read.public_key_to_der().unwrap(),
            p384.public_key_to_der().unwrap()
        );
        // Files from a release before the MAC still load.
        let earlier = earlier_file(&codec, info_of(&ed25519_key), Some(&ed25519_public), false);
        decrypt_pem(&approved_only, "ED25519", &earlier, PASSPHRASE).unwrap();
        for public in [Some(p384_public.as_slice()), None] {
            let earlier = earlier_file(&codec, info_of(&p384), public, false);
            assert!(matches!(
                load_signing_key(&earlier, PASSPHRASE).unwrap(),
                SigningKey::P384(_)
            ));
        }
        let (_, document) = pkcs8::SecretDocument::from_pem(&hybrid).unwrap();
        let earlier = earlier_file(&codec, read_info(document.as_bytes()).unwrap(), None, false);
        assert!(matches!(
            load_signing_key(&earlier, PASSPHRASE).unwrap(),
            SigningKey::Hybrid(_)
        ));
        // An attribute that Keymason does not write fails as a changed file.
        let unknown = earlier_file(&codec, info_of(&ed25519_key), Some(&ed25519_public), true);
        assert_eq!(
            decrypt_pem(&approved_only, "ED25519", &unknown, PASSPHRASE)
                .unwrap_err()
                .message(),
            load_failed().message()
        );
    }

    /// `envelope`, whose plaintext is `der`, with its plaintext cut to end
    /// at `end`, and the bytes `lengths` (position, value) set. It changes
    /// only cipher blocks, as anyone can without the passphrase. Each block
    /// whose plaintext changes garbles the block before it, unless that is
    /// the first, which the IV changes.
    fn cut(envelope: &[u8], der: &[u8], end: usize, lengths: &[(usize, u8)]) -> Vec<u8> {
        use pkcs8::der::Encode;
        let document = checked_envelope(envelope).unwrap();
        let info = pkcs8::EncryptedPrivateKeyInfo::from_der(document.as_bytes()).unwrap();
        let (_, iv) = sealed_parameters(&info).unwrap();
        let padded = |bytes: &[u8]| {
            let length = 16 - bytes.len() % 16;
            [
                bytes,
                vec![u8::try_from(length).unwrap(); length].as_slice(),
            ]
            .concat()
        };
        let mut wanted = der[..end].to_vec();
        for &(at, value) in lengths {
            wanted[at] = value;
        }
        let (old, new) = (padded(der), padded(wanted.as_slice()));
        // Plaintext byte `at` is the decrypted cipher block XORed with byte
        // `at` of the IV and the cipher blocks before it.
        let mut blocks = [iv.as_slice(), &info.encrypted_data[..new.len()]].concat();
        for (block, (old, new)) in blocks.iter_mut().zip(old.iter().zip(&new)) {
            *block ^= old ^ new;
        }
        let (iv, ciphertext) = blocks.split_at(16);
        let iv: [u8; 16] = iv.try_into().unwrap();
        let pkcs5::EncryptionScheme::Pbes2(parameters) = info.encryption_algorithm else {
            panic!("PBES2")
        };
        let changed = pkcs8::EncryptedPrivateKeyInfo {
            encryption_algorithm: pkcs5::EncryptionScheme::Pbes2(pbes2::Parameters {
                kdf: parameters.kdf,
                encryption: pbes2::EncryptionScheme::Aes256Cbc { iv: &iv },
            }),
            encrypted_data: ciphertext,
        };
        pem_of(&changed.to_der().unwrap())
    }

    #[test]
    fn a_key_file_with_its_mac_cut_off_is_rejected() {
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let (private, _) = generated(
            &approved_only,
            serde_json::json!({"algorithm": "ED25519", "action": "generate"}),
        );
        let envelope = encrypt_pem(&approved_only, "ED25519", &private, PASSPHRASE).unwrap();
        let der = decrypted_der(&Codec::of(&approved_only), &envelope);
        // Older files can omit the MAC. Removing it from a newer file must
        // still fail. The private key precedes the attribute header (`A0 81`
        // and length), `localKeyID` and the 76-byte MAC attribute.
        let (_, key_end) = private_key_span(&approved_only, &private, &envelope);
        assert_eq!(der[key_end..key_end + 2], [0xa0, 0x81]);
        assert_eq!(der[..2], [0x30, 0x81]);
        let end = der.len() - 76;
        let lengths = [
            (2, u8::try_from(end - 3).unwrap()),
            (key_end + 2, u8::try_from(end - key_end - 3).unwrap()),
        ];
        let changed = cut(&envelope, &der, end, &lengths);
        let error = decrypt_pem(&approved_only, "ED25519", &changed, PASSPHRASE).unwrap_err();
        assert_eq!(error.message(), load_failed().message());
    }

    #[test]
    fn a_p384_outer_public_key_requires_a_mac_and_must_match_the_signing_key() {
        use pkcs8::der::Encode;

        crate::provider::init::ensure_test_fips_initialized();
        let approved = Context::new(true).unwrap();
        let codec = Codec::of(&approved);
        let key = generate_p384().unwrap();
        let private = Zeroizing::new(key.private_key_to_pkcs8().unwrap());
        let digest = public_key_digest(&codec, &key).unwrap();
        let public = public_der(&key).unwrap();
        let with_outer_key = |spki: &[u8]| {
            let mut info = pkcs8::PrivateKeyInfo::from_der(&private).unwrap();
            info.public_key = Some(raw_public_key(spki).unwrap());
            read_info(&Zeroizing::new(info.to_der().unwrap())).unwrap()
        };
        let rejected = |file: &[u8]| {
            let failed = load_failed();
            assert_eq!(
                crate::SigningKey::load(file, PASSPHRASE).err(),
                Some(failed.clone())
            );
            assert_eq!(
                decrypt_pem(&approved, "EC", file, PASSPHRASE).unwrap_err(),
                failed
            );
        };

        // Earlier P-384 files never carried an outer public key, even a matching one.
        rejected(&earlier_file(&codec, with_outer_key(&public), None, false));
        let authenticated = |spki: &[u8]| {
            encrypt_info(&codec, &with_outer_key(spki), Some(&digest), PASSPHRASE).unwrap()
        };
        let matching = authenticated(&public);
        let loaded = crate::SigningKey::load(&matching, PASSPHRASE).unwrap();
        assert_eq!(loaded.public_key_der().unwrap(), public);
        decrypt_pem(&approved, "EC", &matching, PASSPHRASE).unwrap();
        let other = public_der(&generate_p384().unwrap()).unwrap();
        rejected(&authenticated(&other));
    }

    fn info_pem(info: &pkcs8::PrivateKeyInfo<'_>) -> String {
        use pkcs8::der::Encode;
        pkcs8::SecretDocument::try_from(info.to_der().unwrap().as_slice())
            .unwrap()
            .to_pem("PRIVATE KEY", LineEnding::LF)
            .unwrap()
            .to_string()
    }

    #[test]
    fn an_ml_dsa_or_ml_kem_key_is_written_as_its_seed_with_its_public_key() {
        use serde_json::json;
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let codec = Codec::of(&approved_only);
        // The seed, then the expanded key that ends OpenSSL's encoding.
        for (algorithm, seed, expanded) in [("ML-DSA-44", 32, 2560), ("ML-KEM-512", 64, 1632)] {
            let request = json!({"algorithm": algorithm, "action": "generate"});
            let (private, public) = generated(&approved_only, request.clone());
            let (_, spki) = pkcs8::Document::from_pem(&public).unwrap();
            let envelope = encrypt_pem(&approved_only, algorithm, &private, PASSPHRASE).unwrap();
            let der = decrypted_der(&codec, &envelope);
            let info = pkcs8::PrivateKeyInfo::from_der(&der).unwrap();
            let mut form = vec![0x80, u8::try_from(seed).unwrap()];
            form.extend_from_slice(&raw_key(&private, expanded + 4 + seed + 2)[2..2 + seed]);
            assert_eq!(info.private_key, form.as_slice(), "{algorithm}");
            assert_eq!(
                info.public_key,
                Some(raw_public_key(spki.as_bytes()).unwrap()),
                "{algorithm}"
            );
            let read = PKey::private_key_from_pem_passphrase(&envelope, PASSPHRASE.as_bytes())
                .unwrap_or_else(|error| panic!("{algorithm}: {error}"));
            assert_eq!(
                read.public_key_to_der().unwrap(),
                spki.as_bytes(),
                "{algorithm}"
            );
            // RFC 9881 and RFC 9935: a seed and an expanded key that do not
            // match are rejected. That holds when imported, and in a file from
            // a release before the seed form.
            let (other, other_public) = generated(&approved_only, request);
            let (_, document) = pkcs8::SecretDocument::from_pem(&private).unwrap();
            let mut mismatched = document.as_bytes().to_vec();
            let length = mismatched.len();
            mismatched[length - expanded..].copy_from_slice(&raw_key(&other, expanded));
            let mismatched_pem = pkcs8::SecretDocument::try_from(mismatched.as_slice())
                .unwrap()
                .to_pem("PRIVATE KEY", LineEnding::LF)
                .unwrap();
            assert!(
                encrypt_pem(&approved_only, algorithm, &mismatched_pem, PASSPHRASE).is_err(),
                "{algorithm}"
            );
            let digest = sha384(&codec, spki.as_bytes()).unwrap();
            let earlier = earlier_file(
                &codec,
                read_info(&mismatched).unwrap(),
                Some(&digest),
                false,
            );
            assert_eq!(
                decrypt_pem(&approved_only, algorithm, &earlier, PASSPHRASE)
                    .unwrap_err()
                    .message(),
                load_failed().message(),
                "{algorithm}"
            );
            // Reject an embedded public key from a different key pair.
            let (_, other_spki) = pkcs8::Document::from_pem(&other_public).unwrap();
            let foreign = pkcs8::PrivateKeyInfo {
                public_key: Some(raw_public_key(other_spki.as_bytes()).unwrap()),
                ..info
            };
            let error = encrypt_pem(&approved_only, algorithm, &info_pem(&foreign), PASSPHRASE)
                .unwrap_err();
            assert!(
                error.message().contains("not the one of its private key"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_composite_public_key_with_an_invalid_part_is_rejected() {
        crate::provider::init::ensure_test_fips_initialized();
        let context = Context::new(true).unwrap();
        let pem = HybridKey::generate(&context).unwrap();
        let public = HybridKey::from_pem(&pem)
            .unwrap()
            .unwrap()
            .public_der()
            .to_vec();
        load_verifying_key(public_key_pem(&public).unwrap().as_bytes()).unwrap();
        let (ml_dsa, p384) = hybrid_parts(&public).unwrap();
        crate::VerifyingKey::from_hybrid_parts(&ml_dsa, &p384).unwrap();
        // The P-384 point ends the key. A changed last bit of its y
        // coordinate leaves it off the curve.
        let mut changed = public;
        *changed.last_mut().unwrap() ^= 1;
        let error = load_verifying_key(public_key_pem(&changed).unwrap().as_bytes())
            .err()
            .expect("a point off the curve");
        assert!(error.message().contains("not a valid key"), "{error}");
        let (ml_dsa, p384) = hybrid_parts(&changed).unwrap();
        assert!(crate::VerifyingKey::from_hybrid_parts(&ml_dsa, &p384).is_err());
    }

    #[test]
    fn a_key_file_without_the_digest_of_its_public_key_is_rejected() {
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let (private, _) = generated(
            &approved_only,
            serde_json::json!({"algorithm": "ED25519", "action": "generate"}),
        );
        let algorithm = key::canonical("ED25519").unwrap();
        let key = key::private(&approved_only, &private, &algorithm).unwrap();
        // The file as releases before the digest wrote it.
        let envelope =
            encrypt_info(&Codec::of(&approved_only), &info_of(&key), None, PASSPHRASE).unwrap();
        let error = decrypt_pem(&approved_only, "ED25519", &envelope, PASSPHRASE).unwrap_err();
        assert!(
            error
                .message()
                .contains("lacks the digest of its public key"),
            "{error}"
        );
    }

    #[test]
    fn an_encrypted_provider_key_needs_its_passphrase_algorithm_and_envelope() {
        crate::provider::init::ensure_test_fips_initialized();
        let approved_only = Context::new(true).unwrap();
        let unrestricted = Context::new(false).unwrap();
        let (private, _) = generated(
            &approved_only,
            serde_json::json!({"algorithm": "ML-DSA-44", "action": "generate"}),
        );
        let envelope = encrypt_pem(&approved_only, "ML-DSA-44", &private, PASSPHRASE).unwrap();
        let wrong = decrypt_pem(
            &approved_only,
            "ML-DSA-44",
            &envelope,
            "a different sufficiently long passphrase",
        )
        .unwrap_err();
        assert!(wrong.message().contains("wrong passphrase"), "{wrong}");
        let other = decrypt_pem(&approved_only, "ML-DSA-65", &envelope, PASSPHRASE).unwrap_err();
        assert!(other.message().contains("does not match"), "{other}");
        // A plain key file is rejected.
        let plain =
            decrypt_pem(&approved_only, "ML-DSA-44", private.as_bytes(), PASSPHRASE).unwrap_err();
        assert!(plain.message().contains("Only encrypted PKCS#8"), "{plain}");
        assert!(encrypt_pem(&approved_only, "ML-DSA-65", &private, PASSPHRASE).is_err());
        let short = encrypt_pem(&approved_only, "ML-DSA-44", &private, "short").unwrap_err();
        assert!(short.message().contains("at least"), "{short}");
        // A key outside the approved-only scope is rejected there even when
        // encrypted.
        let (x25519, _) = generated(
            &unrestricted,
            serde_json::json!({"algorithm": "X25519", "action": "generate"}),
        );
        let unrestricted_envelope =
            encrypt_pem(&unrestricted, "X25519", &x25519, PASSPHRASE).unwrap();
        assert!(decrypt_pem(&approved_only, "X25519", &unrestricted_envelope, PASSPHRASE).is_err());
        // The P-384 signing key envelope is the same format in both directions.
        let p384 = generate_p384().unwrap();
        let written = encrypt_private_key(&p384, PASSPHRASE).unwrap();
        let read = decrypt_pem(&approved_only, "EC", &written, PASSPHRASE).unwrap();
        let rewritten = encrypt_pem(&approved_only, "EC", &read, PASSPHRASE).unwrap();
        assert_eq!(
            load_p384(&rewritten, PASSPHRASE)
                .unwrap()
                .public_key_to_der()
                .unwrap(),
            p384.public_key_to_der().unwrap()
        );
    }

    #[test]
    fn a_p384_public_key_in_another_encoding_is_rejected() {
        crate::provider::init::ensure_test_fips_initialized();
        let pem_of = |der: &[u8]| {
            let text = openssl::base64::encode_block(der);
            let lines: Vec<&str> = text
                .as_bytes()
                .chunks(64)
                .map(|line| std::str::from_utf8(line).unwrap())
                .collect();
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                lines.join("\n")
            )
        };
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/openssl-p384-sha384.json"
        ))
        .unwrap();
        let key = load_public_key(vector["public_key_pem"].as_str().unwrap().as_bytes()).unwrap();
        // 30 76, the 18-byte algorithm, 03 62 00 04, then x and y.
        let der = public_der(&key).unwrap();
        assert_eq!(der.len(), 120);
        let (algorithm, x, y) = (&der[2..20], &der[24..72], &der[72..120]);
        let odd = y[47] & 1;
        let compressed = [
            &[0x30, 0x46][..],
            algorithm,
            &[0x03, 0x32, 0x00, 0x02 | odd],
            x,
        ]
        .concat();
        let hybrid = [
            &[0x30, 0x76][..],
            algorithm,
            &[0x03, 0x62, 0x00, 0x06 | odd],
            x,
            y,
        ]
        .concat();
        let long_length = [&[0x30, 0x81, 0x76][..], &der[2..]].concat();
        load_public_key(pem_of(&der).as_bytes()).unwrap();
        for (name, other) in [
            ("compressed point", compressed),
            ("hybrid point", hybrid),
            ("long-form length", long_length),
        ] {
            assert!(
                load_public_key(pem_of(&other).as_bytes()).is_err(),
                "{name}"
            );
            assert!(
                crate::VerifyingKey::load(pem_of(&other).as_bytes()).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_p384_key_with_explicit_curve_parameters_is_rejected() {
        use openssl::ec::{Asn1Flag, EcGroup, EcKey};
        crate::provider::init::ensure_test_fips_initialized();
        let mut group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        group.set_asn1_flag(Asn1Flag::EXPLICIT_CURVE);
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let public = key.public_key_to_pem().unwrap();
        // A P-384 public key with a named curve has under 300 characters.
        assert!(public.len() > 400, "the key does not spell out its curve");
        let names_the_rule = |error: &crate::Error| error.message().contains("must name its curve");

        let Err(error) = load_public_key(&public) else {
            panic!("the public key loads");
        };
        assert!(names_the_rule(&error), "public key: {error}");
        assert!(crate::VerifyingKey::load(&public).is_err());

        let info = read_info(&key.private_key_to_pkcs8().unwrap()).unwrap();
        let private = decode_info(&Codec::PROCESS_FIPS, &info).unwrap();
        let error = validate_key(&private, true).unwrap_err();
        assert!(names_the_rule(&error), "private key: {error}");
        let Err(error) = signing_key(&Codec::PROCESS_FIPS, &info, None) else {
            panic!("the signing key loads");
        };
        assert!(names_the_rule(&error), "signing key: {error}");
    }
}
