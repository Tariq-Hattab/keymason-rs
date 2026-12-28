// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use zeroize::Zeroizing;

use crate::Error;
use crate::primitives::public_key::{self, kem, key, key_exchange, signature};
use crate::primitives::{
    Context, Family, HexText, SecretHex, ServiceResult, aead, algorithm_name, cbc_hmac, cipher,
    digest, kdf, mac, parameter_name, random,
};
use crate::provider::config::{EXPECTED_PROVIDER_VERSION, FIPS_CERTIFICATE};
use crate::util::secret_memory::{SecretBytes, SecretString};

pub use crate::primitives::aead::Aead;
pub use crate::primitives::cipher::{Action as CipherAction, Purpose as CipherPurpose};
pub use crate::primitives::kdf::Purpose as KdfPurpose;
pub use crate::primitives::public_key::cipher::Action as AsymmetricCipherAction;
pub use crate::primitives::public_key::ffc::Validation as FfcValidation;
pub use crate::primitives::public_key::kem::Action as KemAction;
pub use crate::primitives::public_key::key::Action as KeyAction;
pub use crate::primitives::public_key::signature::Action as SignatureAction;
pub use crate::provider::capabilities::Capability;

/// Cryptographic operations subject to a [Keymason policy](index.html#keymason-policies).
///
/// [`Library::approved_only`] selects the FIPS provider for cryptographic
/// operations and uses the base provider for supporting services. It
/// fetches the seed source from the default provider with
/// `provider=default,-fips`. [`Library::unrestricted`] uses the default
/// provider for cryptographic operations.
///
/// Libraries with the same policy share one context for the lifetime of
/// the process. A key returned by [`Library::decode_private_key`] remains
/// usable after its library is dropped.
///
/// [`Library::allow_only_algorithms`] and [`Library::require_min_key_bits`]
/// can further restrict either policy. Operations outside the configured
/// limits return an error.
pub struct Library {
    context: Context,
}

impl Library {
    /// Opens a library that restricts cryptographic operations to the FIPS
    /// provider under the [approved-only policy](index.html#keymason-policies).
    ///
    /// The first call extracts the embedded FIPS module, checks its hash and
    /// the pinned libcrypto and provider versions, and runs the provider's
    /// self-tests.
    ///
    /// # Errors
    /// Returns an error if the libcrypto version is not the pinned one, the
    /// provider cache fails its checks, or the provider does not load.
    pub fn approved_only() -> Result<Self, Error> {
        Ok(Self {
            context: Context::new(true)?,
        })
    }

    /// Opens a library on OpenSSL's default provider under the
    /// [unrestricted policy](index.html#keymason-policies).
    ///
    /// # Errors
    /// Returns an error if the libcrypto version is not the pinned one or the
    /// default provider does not load.
    pub fn unrestricted() -> Result<Self, Error> {
        Ok(Self {
            context: Context::new(false)?,
        })
    }

    /// Reject algorithms outside `algorithms` before starting the operation.
    /// By default, the library applies no additional algorithm filter.
    ///
    /// Names are lowercase, as follows:
    ///
    /// - a digest, such as `sha256`, `sha384`, `sha3-256` or `shake-256`
    /// - an HMAC, as `hmac-` and its digest, such as `hmac-sha384`
    /// - another message authentication code (MAC): `cmac`, `gmac`,
    ///   `kmac-128` or `kmac-256`
    /// - a key derivation function (KDF), such as `hkdf` or `pbkdf2`
    /// - a cipher, such as `aes-256-gcm`, `aes-256-wrap` or `chacha20-poly1305`
    /// - a random generator, such as `ctr-drbg`
    /// - a key, signature or agreement algorithm, such as `ec`, `rsa`, `ecdsa`,
    ///   `ml-dsa-65`, `ecdh` or `x25519`
    /// - a key encapsulation, such as `ml-kem-768`, `rsa-rsasve` or
    ///   `secp384r1mlkem1024`
    ///
    /// Also allow any digest, cipher or MAC the caller selects as a parameter.
    ///
    /// Restrictions apply to algorithms selected by the caller. The following
    /// internal operations remain available.
    ///
    /// - Approved-only mode uses the key-based KDF (KBKDF) with HMAC-SHA-256
    ///   for AES in Galois/Counter Mode (AES-GCM) and Galois MAC (GMAC).
    ///   AES in counter with cipher block chaining MAC mode (AES-CCM)
    ///   uses the same derivation.
    /// - [`Library::encrypt_private_key`] and [`Library::decrypt_private_key`]
    ///   use Password-Based KDF 2 (PBKDF2) with HMAC-SHA-512, AES in cipher
    ///   block chaining mode (AES-256-CBC) and SHA-384.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// let library = keymason::Library::approved_only()?
    ///     .allow_only_algorithms(["sha384", "hmac-sha384", "aes-256-gcm"]);
    /// # Ok::<(), keymason::Error>(())
    /// ```
    #[must_use]
    pub fn allow_only_algorithms<I, S>(mut self, algorithms: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.context.restrictions.allowed_algorithms = Some(
            algorithms
                .into_iter()
                .map(|name| name.as_ref().to_ascii_lowercase())
                .collect(),
        );
        self
    }

    /// Set a minimum size in bits for keys this library accepts, imports or
    /// generates. By default, the library imposes no additional minimum.
    ///
    /// For symmetric keys, Keymason counts eight bits per byte. For asymmetric
    /// keys and domain parameters, it uses the size OpenSSL reports. For RSA
    /// this is the modulus size and for elliptic curve (EC) keys it is the
    /// curve size. For a hybrid key encapsulation mechanism (KEM), only the
    /// Module-Lattice-Based KEM (ML-KEM) component determines the size.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// let library = keymason::Library::approved_only()?.require_min_key_bits(256);
    /// # Ok::<(), keymason::Error>(())
    /// ```
    #[must_use]
    pub fn require_min_key_bits(mut self, bits: u32) -> Self {
        self.context.restrictions.min_key_bits = Some(bits);
        self
    }

    /// Whether this library uses the FIPS provider.
    #[must_use]
    pub fn is_approved_only(&self) -> bool {
        self.context.approved_only
    }

    /// Whether this library has a caller-supplied algorithm or key-size policy.
    #[must_use]
    pub fn has_restrictions(&self) -> bool {
        let policy = &self.context.restrictions;
        policy.allowed_algorithms.is_some() || policy.min_key_bits.is_some()
    }

    /// Access the OpenSSL context for calls such as `SSL_CTX_new_ex` that
    /// Keymason does not wrap.
    ///
    /// Direct OpenSSL calls bypass this library's algorithm and key-size
    /// restrictions. Libraries with the same policy share this context for the
    /// lifetime of the process.
    ///
    /// # Safety
    /// Use the context only to create operations. Never change its providers,
    /// default properties, configuration or lifetime, including through a
    /// derived handle. Other threads may be using it at the same time.
    ///
    /// ```compile_fail
    /// fn borrow(library: &keymason::Library) {
    ///     let _ = library.openssl_context();
    /// }
    /// ```
    #[must_use]
    pub unsafe fn openssl_context(&self) -> &openssl::lib_ctx::LibCtxRef {
        self.context.lib_ctx()
    }

    /// Decode one unencrypted PEM private key for use with this library's
    /// provider.
    ///
    /// Accepted formats include Public-Key Cryptography Standards (PKCS) #8,
    /// PKCS #1 and Standards for Efficient Cryptography (SEC) 1. The same
    /// checks apply as for other private key inputs.
    ///
    /// - Enforce the library's algorithm and key size restrictions.
    /// - Validate the private key and check that the public key matches.
    /// - Validate domain parameters for Digital Signature Algorithm (DSA) keys.
    ///
    /// Approved-only DSA validation requires a record of how the domain
    /// parameters were generated. PEM omits that record, so the import fails.
    ///
    /// # Errors
    /// - if `pem` holds anything other than one unencrypted private key that
    ///   this library's provider can decode
    /// - if the key type is outside the rules of this library
    /// - if the key is smaller than the minimum key size of this library
    /// - if the key fails validation
    pub fn decode_private_key(
        &self,
        pem: &[u8],
    ) -> Result<openssl::pkey::PKey<openssl::pkey::Private>, Error> {
        key::private_any_type(&self.context, pem)
    }

    /// Hashes data with a digest such as `SHA2-256`, `SHA3-512` or `SHAKE-256`.
    ///
    /// # Errors
    /// Returns an error if the digest is unknown, unavailable in this library
    /// or outside its rules, or the output length does not fit it.
    pub fn digest(&self, request: &DigestRequest<'_>) -> Result<SecretBytes, Error> {
        self.check_algorithms(|| names(Family::Digest, request.algorithm, None, None))?;
        let request = digest::Request {
            algorithm: request.algorithm.into(),
            data_hex: SecretHex::encode(request.data),
            output_bytes: request.output_bytes,
        };
        bytes(digest::execute(&request, &self.context)?)
    }

    /// Computes a MAC: HMAC, the cipher-based MAC (CMAC), GMAC, or the
    /// Keccak-based MAC (KMAC).
    ///
    /// Without `expected`, returns [`Output::Bytes`] or [`Output::Mac`] for
    /// approved-only GMAC. With `expected`, checks the tag length first and
    /// returns [`Output::Verification`] only if the tags match.
    ///
    /// # Errors
    /// - if the parameters do not fit the algorithm or the rules of this
    ///   library
    /// - if `expected` is not the tag of the data
    pub fn mac(&self, request: &MacRequest<'_>) -> Result<Output, Error> {
        self.check_algorithms(|| mac_names(request))?;
        self.check_key(request.key)?;
        let request = mac::Request {
            algorithm: request.algorithm.into(),
            key_hex: secret(request.key)?,
            derivation_id: request.derivation_id.map(Into::into),
            data_hex: SecretHex::encode(request.data),
            digest: request.digest.map(Into::into),
            cipher: request.cipher.map(Into::into),
            iv_hex: request.iv.map(SecretHex::encode),
            output_bytes: request.output_bytes,
            customization_hex: request.customization.map(SecretHex::encode),
            xof: request.xof,
            expected_hex: request.expected.map(SecretHex::encode),
        };
        match output(mac::execute(&request, &self.context)?)? {
            Output::Verification { valid: false } => {
                Err("MAC verification failed: the tag does not match the data.".into())
            }
            result => Ok(result),
        }
    }

    /// Derives key material with a KDF, such as the HMAC-based KDF (HKDF),
    /// PBKDF2, KBKDF or the single-step KDF (SSKDF).
    ///
    /// # Errors
    /// - if a field does not apply to the algorithm
    /// - if a required field is missing
    /// - if the rules of this library reject the parameters
    pub fn derive(&self, request: &KdfRequest<'_>) -> Result<SecretBytes, Error> {
        self.check_algorithms(|| kdf_names(request))?;
        self.check_key(request.key)?;
        self.check_key(request.secret)?;
        let encode = |value: Option<&[u8]>| value.map(SecretHex::encode);
        let request = kdf::Request {
            algorithm: request.algorithm.into(),
            output_bytes: request.output_bytes,
            purpose: request.purpose,
            digest: request.digest.map(Into::into),
            mac: request.mac.map(Into::into),
            cipher: request.cipher.map(Into::into),
            mode: request.mode.map(Into::into),
            key_hex: secret(request.key)?,
            secret_hex: secret(request.secret)?,
            password_hex: secret(request.password)?,
            salt_hex: encode(request.salt),
            info_hex: encode(request.info),
            seed_hex: encode(request.seed),
            prefix_hex: encode(request.prefix),
            label_hex: encode(request.label),
            data_hex: encode(request.data),
            exchange_hash_hex: encode(request.exchange_hash),
            session_id_hex: encode(request.session_id),
            ssh_type: request.ssh_type.map(Into::into),
            iterations: request.iterations,
            mac_output_bytes: request.mac_output_bytes,
            counter_bits: request.counter_bits,
            use_length: request.use_length,
            use_separator: request.use_separator,
            content_encryption_algorithm: request.content_encryption_algorithm.map(Into::into),
            party_u_hex: encode(request.party_u),
            party_v_hex: encode(request.party_v),
            supplemental_public_hex: encode(request.supplemental_public),
            supplemental_private_hex: secret(request.supplemental_private)?,
            use_key_bits: request.use_key_bits,
        };
        bytes(kdf::execute(&request, &self.context)?)
    }

    /// Encrypts or decrypts with a symmetric cipher such as `AES-256-GCM`.
    ///
    /// With [`Library::approved_only`], save the derivation ID from
    /// [`Output::Cipher`] alongside each AES-GCM or AES-CCM ciphertext.
    /// Pass it back in [`CipherRequest::derivation_id`] to decrypt.
    ///
    /// AES-CCM requires a unique nonce per encryption key. To guard against
    /// accidental nonce reuse, the approved-only policy derives a separate
    /// key for each message from the base key and a random ID.
    ///
    /// For the derivation method, see the National Institute of Standards
    /// and Technology (NIST) [Special Publication (SP) 800-108][kbkdf].
    ///
    /// [kbkdf]: https://csrc.nist.gov/pubs/sp/800/108/r1/upd1/final
    ///
    /// # Errors
    /// Returns an error if the parameters do not fit the cipher or the rules
    /// of this library, or if authenticated decryption fails.
    pub fn cipher(&self, request: &CipherRequest<'_>) -> Result<Output, Error> {
        self.check_algorithms(|| names(Family::Cipher, request.algorithm, None, None))?;
        self.check_key(request.key)?;
        self.check_key(request.tls.map(|tls| tls.mac_key))?;
        let request = cipher::Request {
            algorithm: request.algorithm.into(),
            action: request.action,
            key_hex: secret(request.key)?,
            derivation_id: request.derivation_id.map(Into::into),
            data_hex: SecretHex::encode(request.data),
            iv_hex: request.iv.map(SecretHex::encode),
            aad_hex: request.aad.map(SecretHex::encode),
            tag_hex: request.tag.map(SecretHex::encode),
            tag_bytes: request.tag_bytes,
            padding: request.padding,
            cts_mode: request.cts_mode.map(Into::into),
            purpose: request.purpose,
            allow_unauthenticated: request.allow_unauthenticated,
            tls: request
                .tls
                .map(|tls| -> Result<_, crate::Error> {
                    Ok(cbc_hmac::Parameters {
                        mac_key_hex: SecretHex::encode_secret(tls.mac_key)?,
                        aad_hex: SecretHex::encode(tls.aad),
                    })
                })
                .transpose()?,
        };
        output(cipher::execute(&request, &self.context)?)
    }

    /// Generates bytes from a new deterministic random bit generator (DRBG):
    /// `CTR-DRBG`, `HASH-DRBG` or `HMAC-DRBG`.
    ///
    /// The result can serve as a key under SP 800-133. It therefore counts
    /// against the process's locked memory limit.
    ///
    /// # Errors
    /// - if the parameters do not fit the generator or the rules of this
    ///   library
    /// - if the generator fails
    /// - if locked memory can't hold the output
    pub fn random(&self, request: &RandomRequest<'_>) -> Result<SecretBytes, Error> {
        self.check_algorithms(|| {
            names(
                Family::Random,
                request.algorithm,
                request.digest,
                request.cipher,
            )
        })?;
        let request = random::Request {
            algorithm: request.algorithm.into(),
            output_bytes: request.output_bytes,
            strength_bits: request.strength_bits,
            digest: request.digest.map(Into::into),
            cipher: request.cipher.map(Into::into),
            personalization_hex: request.personalization.map(SecretHex::encode),
            additional_input_hex: request.additional_input.map(SecretHex::encode),
            prediction_resistance: request.prediction_resistance,
            reseed: request.reseed,
            reseed_additional_input_hex: request.reseed_additional_input.map(SecretHex::encode),
        };
        bytes(random::execute(&request, &self.context)?)
    }

    /// Generates, validates or exports keys and domain parameters. The keys
    /// include these kinds:
    ///
    /// - ML-KEM
    /// - the Module-Lattice-Based DSA (ML-DSA)
    /// - the Stateless Hash-Based DSA (SLH-DSA)
    /// - EC, RSA and finite field keys
    /// - hybrid KEM keys
    ///
    /// # Errors
    /// Returns an error if the key or the parameters do not fit the algorithm
    /// or the rules of this library.
    pub fn key(&self, request: &KeyRequest<'_>) -> Result<Output, Error> {
        self.check_algorithms(|| names(Family::Key, request.algorithm, None, None))?;
        if let Some(bits) = request.bits {
            self.context.restrictions.check_key_bits(u64::from(bits))?;
        }
        let request = key::Request {
            algorithm: request.algorithm.into(),
            action: request.action,
            key_pem: request.key_pem.map(|pem| Zeroizing::new(pem.into())),
            key_hex: secret(request.key)?,
            bits: request.bits,
            subgroup_bits: request.subgroup_bits,
            group: request.group.map(Into::into),
            ffc_validation: request.ffc_validation.cloned(),
        };
        output(key::execute(&request, &self.context)?)
    }

    /// Signs data or verifies a signature with ML-DSA, SLH-DSA, the Elliptic
    /// Curve DSA (ECDSA), EdDSA, RSA or DSA.
    ///
    /// Returns [`Output::Bytes`] for a signature and [`Output::Verification`]
    /// for a verification.
    ///
    /// # Errors
    /// Returns an error if the key or the parameters do not fit the algorithm
    /// or the rules of this library.
    pub fn signature(&self, request: &SignatureRequest<'_>) -> Result<Output, Error> {
        self.check_algorithms(|| {
            names(Family::Signature, request.algorithm, request.digest, None)
        })?;
        let request = signature::Request {
            algorithm: request.algorithm.into(),
            action: request.action,
            key_pem: Zeroizing::new(request.key_pem.into()),
            data_hex: SecretHex::encode(request.data),
            signature_hex: request.signature.map(SecretHex::encode),
            digest: request.digest.map(Into::into),
            padding: request.padding.map(Into::into),
            salt_bytes: request.salt_bytes,
            prehashed: request.prehashed,
            ffc_validation: request.ffc_validation.cloned(),
            context_hex: request.context.map(SecretHex::encode),
        };
        output(signature::execute(&request, &self.context)?)
    }

    /// Encrypts or decrypts with RSA.
    ///
    /// Decrypted data, such as a transported key, is in locked memory. A
    /// ciphertext is in memory that is wiped on release but not locked.
    ///
    /// # Errors
    /// Returns an error if the key or the parameters do not fit RSA or the
    /// rules of this library, or if decryption fails.
    pub fn asymmetric_cipher(
        &self,
        request: &AsymmetricCipherRequest<'_>,
    ) -> Result<SecretBytes, Error> {
        self.check_algorithms(|| names(Family::Key, request.algorithm, request.digest, None))?;
        let request = public_key::cipher::Request {
            algorithm: request.algorithm.into(),
            action: request.action,
            key_pem: Zeroizing::new(request.key_pem.into()),
            data_hex: SecretHex::encode(request.data),
            padding: request.padding.into(),
            digest: request.digest.map(Into::into),
            label_hex: request.label.map(SecretHex::encode),
            purpose: request.purpose.map(Into::into),
        };
        bytes(public_key::cipher::execute(&request, &self.context)?)
    }

    /// Computes a shared secret with Diffie-Hellman (DH), elliptic curve DH
    /// (ECDH), X25519 or X448.
    ///
    /// Peers can derive different secrets if only one multiplies by the
    /// curve's cofactor. For curves with a cofactor greater than one (such as
    /// `sect233k1`), match the peer's ECDH settings. Approved-only libraries
    /// apply cofactor multiplication per NIST SP 800-56A Rev. 3 §5.7.1.2.
    /// Unrestricted libraries omit it.
    ///
    /// # Errors
    /// Returns an error if the keys do not fit the algorithm or the rules of
    /// this library.
    pub fn agree(&self, request: &AgreementRequest<'_>) -> Result<SecretBytes, Error> {
        self.check_algorithms(|| names(Family::Agreement, request.algorithm, None, None))?;
        let request = key_exchange::Request {
            algorithm: request.algorithm.into(),
            private_key_pem: Zeroizing::new(request.private_key_pem.into()),
            peer_public_key_pem: request.peer_public_key_pem.into(),
            purpose: request.purpose.map(Into::into),
            pad: request.pad,
        };
        bytes(key_exchange::execute(&request, &self.context)?)
    }

    /// Encapsulates or decapsulates a shared secret with ML-KEM, RSA or a
    /// hybrid KEM such as `X25519MLKEM768`.
    ///
    /// Encapsulation uses the recipient's public key to produce a shared
    /// secret and a ciphertext ([`Output::Encapsulation`]). Send only the
    /// ciphertext. Decapsulation uses the private key to recover the shared
    /// secret as [`Output::Bytes`].
    ///
    /// # Errors
    /// Returns an error if the key or the ciphertext does not fit the
    /// algorithm or the rules of this library.
    pub fn kem(&self, request: &KemRequest<'_>) -> Result<Output, Error> {
        self.check_algorithms(|| names(Family::Kem, request.algorithm, None, None))?;
        let request = kem::Request {
            algorithm: request.algorithm.into(),
            action: request.action,
            key_pem: request.key_pem.map(|pem| Zeroizing::new(pem.into())),
            key_hex: secret(request.key)?,
            ciphertext_hex: request.ciphertext.map(SecretHex::encode),
            purpose: request.purpose.map(Into::into),
        };
        Ok(match kem::execute(&request, &self.context)? {
            ServiceResult::Bytes { data_hex } => Output::Bytes(decode(&data_hex)?),
            ServiceResult::Encapsulation {
                ciphertext_hex,
                shared_secret_hex,
            } => Output::Encapsulation {
                ciphertext: decode_public(&ciphertext_hex)?,
                shared_secret: decode(&shared_secret_hex)?,
            },
            other => output(other)?,
        })
    }

    /// Encrypts `plaintext` and returns the [`Aead`] sealed buffer.
    ///
    /// Use `aad` for associated data such as a record ID. The tag protects
    /// these bytes but the buffer omits them. Supply the same bytes to
    /// [`Library::aead_open`] or authentication will fail.
    ///
    /// NIST SP 800-38D §8.3 limits random nonces to 2^32 messages per AES-GCM
    /// key. Each call derives a separate message key from `key` and a random
    /// 128-bit ID using the KBKDF in NIST SP 800-108. The limit applies to
    /// each derived key.
    ///
    /// # Errors
    /// - if the key is not [`Aead::KEY_BYTES`] long
    /// - if the plaintext is empty or too long
    /// - if the algorithm or the key is unavailable in this library, or
    ///   outside its rules
    pub fn aead_seal(
        &self,
        algorithm: Aead,
        key: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.check_aead(algorithm, key)?;
        Ok(aead::seal(&self.context, algorithm, key, aad, plaintext)?.to_vec())
    }

    /// Verifies the tag from [`Library::aead_seal`] before returning plaintext.
    ///
    /// The plaintext buffer is wiped on release. It uses unlocked pages
    /// so large messages do not consume the memory reserved for secrets.
    ///
    /// # Errors
    /// Returns an error if `sealed` is too short, the key is wrong or outside
    /// the rules of this library, or the data or `aad` changed. No plaintext
    /// is released on error.
    pub fn aead_open(
        &self,
        algorithm: Aead,
        key: &[u8],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, Error> {
        self.check_aead(algorithm, key)?;
        let plaintext = aead::open(&self.context, algorithm, key, aad, sealed)?;
        let mut payload = SecretBytes::bulk_zeroed(plaintext.len())?;
        payload.expose_mut().copy_from_slice(&plaintext);
        Ok(payload)
    }

    /// Recover the message key from `key` and the derivation ID at the start
    /// of `sealed`.
    ///
    /// Recovery tools can use this key even if the tag is missing. The
    /// remaining bytes are the nonce, ciphertext and tag. To authenticate the
    /// message before using its plaintext, call [`Library::aead_open`].
    ///
    /// # Errors
    /// - if `sealed` is shorter than [`Aead::DERIVATION_ID_BYTES`]
    /// - if the key is not [`Aead::KEY_BYTES`] long
    /// - if the algorithm or the key is unavailable in this library, or
    ///   outside its rules
    pub fn aead_message_key(
        &self,
        algorithm: Aead,
        key: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, Error> {
        self.check_aead(algorithm, key)?;
        aead::message_key(&self.context, algorithm, key, sealed)
    }

    /// Encrypt one PKCS #8 PEM private key of type `algorithm`. The output is
    /// PKCS #8 PEM protected with AES-256-CBC and PBKDF2-HMAC-SHA-512.
    ///
    /// To detect changes that AES-256-CBC alone would miss, Keymason stores
    /// two attributes inside the encrypted file.
    ///
    /// - `localKeyID` contains the SHA-384 hash of the public key's
    ///   `SubjectPublicKeyInfo`.
    /// - `2.25.336413505387652035516268847910964731585` contains the
    ///   HMAC-SHA-384 of the remaining `PrivateKeyInfo`. Keymason derives
    ///   a separate MAC key from the PBKDF2 output using a distinct label
    ///   with the SP 800-108 KBKDF.
    ///
    /// When available, Keymason stores the ML-DSA or ML-KEM seed with the public
    /// key. See Request for Comments (RFC) 9881 and RFC 9935. Other PKCS #8
    /// readers such as OpenSSL can skip both attributes.
    ///
    /// # Errors
    /// - if the passphrase is shorter than 20 characters, or holds control
    ///   characters
    /// - if the key is not a valid key of `algorithm` in this library, or is
    ///   outside its rules
    pub fn encrypt_private_key(
        &self,
        algorithm: &str,
        pem: &str,
        passphrase: &str,
    ) -> Result<String, Error> {
        self.check_algorithms(|| names(Family::Key, algorithm, None, None))?;
        let encrypted = public_key::pkcs8::encrypt_pem(&self.context, algorithm, pem, passphrase)?;
        Ok(String::from_utf8(encrypted.to_vec())
            .map_err(|_| "Encrypted PEM is not UTF-8.".to_string())?)
    }

    /// Decrypts a PEM from [`Library::encrypt_private_key`] and returns the
    /// unencrypted PKCS #8 private key PEM.
    ///
    /// Requires a single valid `PrivateKeyInfo`. The public key must match
    /// the private key. Any ML-DSA or ML-KEM seed must also match the
    /// expanded key stored alongside it.
    ///
    /// Keymason checks the public key digest and the MAC. Older files with
    /// only a digest still load. The digest cannot detect changes to private
    /// bytes that leave the public key unchanged. Examples include `SK.prf` in
    /// SLH-DSA, `K` in ML-DSA, `z` in expanded ML-KEM keys and bits cleared by X25519.
    ///
    /// Reporting whether a caller's file decrypted can reveal information
    /// about its contents because cipher block chaining (CBC) padding is
    /// checked before the MAC. Keep the result private when using your own
    /// passphrase on someone else's file.
    ///
    /// # Errors
    /// - if the passphrase is wrong, or the decrypted bytes fail any of the
    ///   checks above. These give the same message.
    /// - if the envelope uses other parameters, or lacks a digest of its
    ///   public key. A file from another program, or from a release before
    ///   the digest, is such a file.
    /// - if the key is not a key of `algorithm`, or is outside the rules of
    ///   this library
    pub fn decrypt_private_key(
        &self,
        algorithm: &str,
        pem: &[u8],
        passphrase: &str,
    ) -> Result<SecretString, Error> {
        self.check_algorithms(|| names(Family::Key, algorithm, None, None))?;
        let decrypted = public_key::pkcs8::decrypt_pem(&self.context, algorithm, pem, passphrase)?;
        SecretString::new(decrypted.to_string())
    }

    /// List the algorithms advertised by the active provider.
    ///
    /// # Errors
    /// Returns an error if the provider's algorithm tables cannot be read.
    pub fn algorithms(&self) -> Result<Vec<Capability>, Error> {
        crate::provider::capabilities::inventory(&self.context)
    }

    fn check_algorithms(
        &self,
        names: impl FnOnce() -> Result<Vec<String>, crate::Error>,
    ) -> Result<(), Error> {
        self.context.restrictions.check_algorithms(names)
    }

    fn check_key(&self, key: Option<&[u8]>) -> Result<(), Error> {
        match key {
            Some(key) => Ok(self.context.restrictions.check_key_bytes(key.len())?),
            None => Ok(()),
        }
    }

    fn check_aead(&self, algorithm: Aead, key: &[u8]) -> Result<(), Error> {
        self.check_algorithms(|| Ok(vec![algorithm.provider_name().to_ascii_lowercase()]))?;
        self.check_key(Some(key))
    }
}

/// The caller can select a digest or cipher as a parameter. Apply the
/// algorithm restrictions to those choices too.
fn names(
    family: Family,
    algorithm: &str,
    digest: Option<&str>,
    cipher: Option<&str>,
) -> Result<Vec<String>, crate::Error> {
    let mut names = vec![algorithm_name(family, algorithm)?];
    names.extend(digest.map(|name| parameter_name(Family::Digest, name)));
    names.extend(cipher.map(|name| parameter_name(Family::Cipher, name)));
    Ok(names)
}

fn hmac_name(digest: &str) -> String {
    format!("hmac-{}", parameter_name(Family::Digest, digest))
}

fn mac_names(request: &MacRequest<'_>) -> Result<Vec<String>, crate::Error> {
    if algorithm_name(Family::Mac, request.algorithm)? == "hmac" {
        let digest = request.digest.ok_or("HMAC requires a digest.")?;
        return Ok(vec![hmac_name(digest)]);
    }
    names(Family::Mac, request.algorithm, None, request.cipher)
}

fn kdf_names(request: &KdfRequest<'_>) -> Result<Vec<String>, crate::Error> {
    let mut names = names(
        Family::Kdf,
        request.algorithm,
        request.digest,
        request.cipher,
    )?;
    if let Some(mac) = request.mac {
        names.push(match request.digest {
            Some(digest) if mac.eq_ignore_ascii_case("HMAC") => hmac_name(digest),
            _ => mac.to_ascii_lowercase(),
        });
    }
    names.extend(
        request
            .content_encryption_algorithm
            .map(|name| parameter_name(Family::Cipher, name)),
    );
    Ok(names)
}

struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Preserve `None` in debug output so an absent secret is distinguishable
/// from a redacted one.
trait Redact {
    fn redacted(&self) -> &'static dyn std::fmt::Debug;
}

impl<T> Redact for Option<T> {
    fn redacted(&self) -> &'static dyn std::fmt::Debug {
        if self.is_some() {
            &Some(Redacted)
        } else {
            &None::<Redacted>
        }
    }
}

impl Redact for &[u8] {
    fn redacted(&self) -> &'static dyn std::fmt::Debug {
        &Redacted
    }
}

impl Redact for &str {
    fn redacted(&self) -> &'static dyn std::fmt::Debug {
        &Redacted
    }
}

/// Even a message hashed without a key can contain secrets.
/// Show only their length in debug output.
struct Length(usize);

impl std::fmt::Debug for Length {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "<{} bytes>", self.0)
    }
}

trait Measure {
    type Shown: std::fmt::Debug;
    fn measured(&self) -> Self::Shown;
}

impl Measure for &[u8] {
    type Shown = Length;
    fn measured(&self) -> Length {
        Length(self.len())
    }
}

impl Measure for Option<&[u8]> {
    type Shown = Option<Length>;
    fn measured(&self) -> Option<Length> {
        self.map(|bytes| Length(bytes.len()))
    }
}

/// Match every field so adding a request parameter forces a choice
/// between printing its value, its length or `[REDACTED]`.
macro_rules! debug_hiding_secrets {
    (
        $name:ident { $($field:ident),* $(,)? }
        bytes { $($bytes:ident),* $(,)? }
        secret { $($secret:ident),* $(,)? }
    ) => {
        impl std::fmt::Debug for $name<'_> {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let Self { $($field,)* $($bytes,)* $($secret,)* } = self;
                formatter
                    .debug_struct(stringify!($name))
                    $(.field(stringify!($field), $field))*
                    $(.field(stringify!($bytes), &$bytes.measured()))*
                    $(.field(stringify!($secret), $secret.redacted()))*
                    .finish()
            }
        }
    };
}

debug_hiding_secrets!(DigestRequest {
    algorithm, output_bytes,
} bytes { data } secret {});
debug_hiding_secrets!(MacRequest {
    algorithm, derivation_id, digest, cipher, output_bytes, xof,
} bytes { data, iv, customization, expected } secret { key });
debug_hiding_secrets!(KdfRequest {
    algorithm, output_bytes, purpose, digest, mac, cipher, mode, ssh_type, iterations,
    mac_output_bytes, counter_bits, use_length, use_separator, content_encryption_algorithm,
    use_key_bits,
} bytes {
    salt, info, seed, prefix, label, data, exchange_hash, session_id, party_u, party_v,
    supplemental_public,
} secret { key, secret, password, supplemental_private });
debug_hiding_secrets!(TlsRecord {} bytes { aad } secret { mac_key });
debug_hiding_secrets!(CipherRequest {
    algorithm, action, derivation_id, tag_bytes, padding, cts_mode, purpose,
    allow_unauthenticated, tls,
} bytes { data, iv, aad, tag } secret { key });
debug_hiding_secrets!(RandomRequest {
    algorithm, output_bytes, strength_bits, digest, cipher, prediction_resistance, reseed,
} bytes { personalization, additional_input, reseed_additional_input } secret {});
debug_hiding_secrets!(KeyRequest {
    algorithm, action, bits, subgroup_bits, group, ffc_validation,
} bytes {} secret { key_pem, key });
debug_hiding_secrets!(SignatureRequest {
    algorithm, action, digest, padding, salt_bytes, prehashed, ffc_validation,
} bytes { data, signature, context } secret { key_pem });
debug_hiding_secrets!(AsymmetricCipherRequest {
    algorithm, action, padding, digest, purpose,
} bytes { data, label } secret { key_pem });
debug_hiding_secrets!(AgreementRequest {
    algorithm, peer_public_key_pem, purpose, pad,
} bytes {} secret { private_key_pem });
debug_hiding_secrets!(KemRequest {
    algorithm, action, purpose,
} bytes { ciphertext } secret { key_pem, key });

/// Hashes a complete message with [`Library::digest`].
#[derive(Clone, Copy, Default)]
pub struct DigestRequest<'a> {
    /// Digest algorithm such as `SHA2-256`.
    pub algorithm: &'a str,
    /// Message bytes.
    pub data: &'a [u8],
    /// Required for `SHAKE`. For a fixed-length digest, omit this field or
    /// supply the exact digest size in bytes.
    pub output_bytes: Option<usize>,
}

/// Generates or verifies a tag with [`Library::mac`].
#[derive(Clone, Copy, Default)]
pub struct MacRequest<'a> {
    /// `HMAC`, `CMAC`, `GMAC`, `KMAC-128` or `KMAC-256`.
    pub algorithm: &'a str,
    /// Authentication key. Approved-only GMAC derives a fresh key for
    /// each tag from this base key.
    pub key: Option<&'a [u8]>,
    /// Use the identifier from [`Output::Mac`] to verify an approved-only GMAC tag.
    pub derivation_id: Option<&'a str>,
    /// Message covered by the tag.
    pub data: &'a [u8],
    /// Hash algorithm for HMAC.
    pub digest: Option<&'a str>,
    /// Block cipher for CMAC or GMAC.
    pub cipher: Option<&'a str>,
    /// GMAC initialization vector (IV).
    pub iv: Option<&'a [u8]>,
    /// Requested KMAC tag length in bytes.
    pub output_bytes: Option<usize>,
    /// KMAC customization string.
    pub customization: Option<&'a [u8]>,
    /// Whether KMAC runs in its extendable-output form.
    pub xof: Option<bool>,
    /// Supply the full tag to verify it. A mismatch returns an error.
    /// Omit this field to generate a tag.
    pub expected: Option<&'a [u8]>,
}

/// Parameters for [`Library::derive`]. Leave unused fields set to `None`.
#[derive(Clone, Copy, Default)]
pub struct KdfRequest<'a> {
    /// Derivation algorithm such as `HKDF`, `PBKDF2`, `KBKDF` or `SSKDF`.
    pub algorithm: &'a str,
    /// Derived key length in bytes.
    pub output_bytes: usize,
    /// Intended use checked by the approved-only policy.
    pub purpose: Option<KdfPurpose>,
    /// Hash algorithm used for derivation.
    pub digest: Option<&'a str>,
    /// Authentication algorithm for SSKDF or KBKDF.
    pub mac: Option<&'a str>,
    /// Block cipher for CMAC-based KBKDF.
    pub cipher: Option<&'a str>,
    /// Mode for HKDF, TLS 1.3 or KBKDF.
    pub mode: Option<&'a str>,
    /// Secret input to the derivation.
    pub key: Option<&'a [u8]>,
    /// Shared secret for `TLS1-PRF` or `X942KDF-ASN1`.
    pub secret: Option<&'a [u8]>,
    /// Passphrase for PBKDF2.
    pub password: Option<&'a [u8]>,
    /// Public input that lets the same password derive different keys.
    pub salt: Option<&'a [u8]>,
    /// Identifies the intended use of the derived key.
    pub info: Option<&'a [u8]>,
    /// Seed for `TLS1-PRF`.
    pub seed: Option<&'a [u8]>,
    /// TLS 1.3 label prefix.
    pub prefix: Option<&'a [u8]>,
    /// Label for TLS 1.3 or KBKDF.
    pub label: Option<&'a [u8]>,
    /// TLS 1.3 context bytes.
    pub data: Option<&'a [u8]>,
    /// SSH exchange hash.
    pub exchange_hash: Option<&'a [u8]>,
    /// SSH session identifier.
    pub session_id: Option<&'a [u8]>,
    /// The SSH key type letter, `A` to `F`.
    pub ssh_type: Option<&'a str>,
    /// Iterations per PBKDF2 derivation.
    pub iterations: Option<u32>,
    /// KMAC output length in bytes for SSKDF.
    pub mac_output_bytes: Option<usize>,
    /// KBKDF counter width in bits.
    pub counter_bits: Option<i32>,
    /// Whether KBKDF appends the output length.
    pub use_length: Option<bool>,
    /// Whether KBKDF writes the zero separator.
    pub use_separator: Option<bool>,
    /// The `X942KDF-ASN1` content encryption algorithm.
    pub content_encryption_algorithm: Option<&'a str>,
    /// The `X942KDF-ASN1` party U information.
    pub party_u: Option<&'a [u8]>,
    /// The `X942KDF-ASN1` party V information.
    pub party_v: Option<&'a [u8]>,
    /// The `X942KDF-ASN1` supplemental public information.
    pub supplemental_public: Option<&'a [u8]>,
    /// The `X942KDF-ASN1` supplemental private information.
    pub supplemental_private: Option<&'a [u8]>,
    /// Whether `X942KDF-ASN1` writes the key length in bits.
    pub use_key_bits: Option<bool>,
}

/// Additional inputs required by AES-CBC-HMAC record ciphers.
#[derive(Clone, Copy, Default)]
pub struct TlsRecord<'a> {
    /// Key for authenticating the TLS record.
    pub mac_key: &'a [u8],
    /// 13-byte header containing the sequence number, content type,
    /// protocol version and input length.
    pub aad: &'a [u8],
}

/// Encrypts or decrypts a message with [`Library::cipher`].
#[derive(Clone, Copy, Default)]
pub struct CipherRequest<'a> {
    /// Cipher name such as `AES-256-GCM`.
    pub algorithm: &'a str,
    /// Encrypt or decrypt.
    pub action: CipherAction,
    /// Cipher key. Approved-only AES-GCM and AES-CCM derive a separate
    /// key for each message from this base key.
    pub key: Option<&'a [u8]>,
    /// Return the ID from [`Output::Cipher`] when decrypting approved-only
    /// AES-GCM or AES-CCM messages.
    pub derivation_id: Option<&'a str>,
    /// Plaintext to encrypt or ciphertext to decrypt.
    pub data: &'a [u8],
    /// AES-CCM requires a nonce of 7 to 13 bytes. With [`Library::unrestricted`],
    /// [never reuse a nonce with the same key][ccm].
    ///
    /// For AES-GCM encryption, leave this field unset to let the provider
    /// generate the IV. Only unrestricted encryption accepts a caller-supplied
    /// IV of up to 128 bytes. Supply the original IV to decrypt.
    ///
    /// [ccm]: https://datatracker.ietf.org/doc/html/rfc3610#section-2.1
    pub iv: Option<&'a [u8]>,
    /// Extra bytes authenticated by GCM or CCM. Supply the same bytes on decryption.
    pub aad: Option<&'a [u8]>,
    /// Expected authentication tag for GCM or CCM decryption.
    pub tag: Option<&'a [u8]>,
    /// GCM or CCM tag length in bytes. Required for encryption. Decryption
    /// defaults to 16 bytes and rejects tags of a different length.
    pub tag_bytes: Option<usize>,
    /// Enable or disable padding for electronic codebook (ECB) and CBC modes.
    /// Omit this field for all other modes.
    pub padding: Option<bool>,
    /// The variant of CBC with ciphertext stealing (CBC-CTS): `CS1`, `CS2` or
    /// `CS3`.
    pub cts_mode: Option<&'a str>,
    /// The declared use of an `XTS` or key-wrap cipher.
    pub purpose: Option<CipherPurpose>,
    /// Allows a mode without authentication, such as CBC or counter (CTR)
    /// mode.
    pub allow_unauthenticated: bool,
    /// The record parameters of an AES-CBC-HMAC record cipher.
    pub tls: Option<TlsRecord<'a>>,
}

/// Generator settings for [`Library::random`].
#[derive(Clone, Copy, Default)]
pub struct RandomRequest<'a> {
    /// `CTR-DRBG`, `HASH-DRBG` or `HMAC-DRBG`.
    pub algorithm: &'a str,
    /// Number of random bytes to generate.
    pub output_bytes: usize,
    /// Requested security strength in bits (112, 128, 192 or 256).
    pub strength_bits: u32,
    /// Digest for a hash or HMAC generator.
    pub digest: Option<&'a str>,
    /// AES-CTR cipher for a CTR generator.
    pub cipher: Option<&'a str>,
    /// Personalization string used when initializing the generator.
    pub personalization: Option<&'a [u8]>,
    /// Additional input supplied during generation.
    pub additional_input: Option<&'a [u8]>,
    /// Whether the generator reseeds before it generates.
    pub prediction_resistance: bool,
    /// Whether to reseed explicitly before generating.
    pub reseed: bool,
    /// The additional input of the explicit reseed.
    pub reseed_additional_input: Option<&'a [u8]>,
}

/// Key generation, export or validation parameters for [`Library::key`].
#[derive(Clone, Copy, Default)]
pub struct KeyRequest<'a> {
    /// The key type, such as `ML-KEM-768`, `ML-DSA-65`, `EC`, `RSA` or a
    /// hybrid KEM name.
    pub algorithm: &'a str,
    /// Selects the operation and determines which inputs are required.
    pub action: KeyAction,
    /// The PEM key or parameters the operation reads.
    pub key_pem: Option<&'a str>,
    /// A raw hybrid KEM key in the provider's layout.
    pub key: Option<&'a [u8]>,
    /// The RSA modulus or finite field prime size in bits.
    pub bits: Option<u32>,
    /// The finite field subgroup size in bits.
    pub subgroup_bits: Option<u32>,
    /// Curve or group name.
    pub group: Option<&'a str>,
    /// Generation record used to validate finite field parameters.
    pub ffc_validation: Option<&'a FfcValidation>,
}

/// Signs a message or checks a signature with [`Library::signature`].
#[derive(Clone, Copy, Default)]
pub struct SignatureRequest<'a> {
    /// The signature algorithm, such as `ML-DSA-65`, `SLH-DSA-SHA2-128s`,
    /// `ECDSA`, `ED25519` or `RSA`.
    pub algorithm: &'a str,
    /// Sign or verify.
    pub action: SignatureAction,
    /// Private PEM key for signing or public PEM key for verification.
    pub key_pem: &'a str,
    /// Message bytes or a digest when `prehashed` is set.
    pub data: &'a [u8],
    /// Expected signature for verification.
    pub signature: Option<&'a [u8]>,
    /// Digest algorithm for ECDSA, RSA or DSA.
    pub digest: Option<&'a str>,
    /// RSA padding mode (`pkcs1`, `pss` or `x931`).
    pub padding: Option<&'a str>,
    /// Salt length in bytes for the RSA probabilistic signature scheme
    /// (RSA-PSS).
    pub salt_bytes: Option<u32>,
    /// Set when `data` already contains the hash computed with `digest`.
    pub prehashed: bool,
    /// The generation record of the DSA key's domain parameters.
    pub ffc_validation: Option<&'a FfcValidation>,
    /// The ML-DSA or SLH-DSA context string, at most 255 bytes.
    pub context: Option<&'a [u8]>,
}

/// RSA encryption and decryption parameters for [`Library::asymmetric_cipher`].
#[derive(Clone, Copy, Default)]
pub struct AsymmetricCipherRequest<'a> {
    /// `RSA`.
    pub algorithm: &'a str,
    /// Encrypt or decrypt.
    pub action: AsymmetricCipherAction,
    /// Public PEM key for encryption or private PEM key for decryption.
    pub key_pem: &'a str,
    /// Plaintext to encrypt or ciphertext to decrypt.
    pub data: &'a [u8],
    /// The padding: `oaep`, `pkcs1` or `none`.
    pub padding: &'a str,
    /// The digest of optimal asymmetric encryption padding (OAEP).
    pub digest: Option<&'a str>,
    /// OAEP label. Use the same bytes for encryption and decryption.
    pub label: Option<&'a [u8]>,
    /// Approved-only operations require `key-transport`.
    pub purpose: Option<&'a str>,
}

/// Inputs for deriving a shared secret with [`Library::agree`].
#[derive(Clone, Copy, Default)]
pub struct AgreementRequest<'a> {
    /// `ECDH`, `DH`, `DHX`, `X25519` or `X448`.
    pub algorithm: &'a str,
    /// Local private key in PEM format.
    pub private_key_pem: &'a str,
    /// Peer's public key in PEM format.
    pub peer_public_key_pem: &'a str,
    /// Approved-only operations require `ephemeral-key-establishment`.
    pub purpose: Option<&'a str>,
    /// Whether a DH secret is zero-padded to the modulus width.
    pub pad: Option<bool>,
}

/// Inputs for [`Library::kem`]. Supply the ciphertext only for decapsulation.
#[derive(Clone, Copy, Default)]
pub struct KemRequest<'a> {
    /// The KEM, such as `ML-KEM-768`, `RSA` or `X25519MLKEM768`.
    pub algorithm: &'a str,
    /// Encapsulate or decapsulate.
    pub action: KemAction,
    /// A PEM key: public to encapsulate, private to decapsulate.
    pub key_pem: Option<&'a str>,
    /// A raw hybrid key in the provider's layout: public to encapsulate,
    /// private to decapsulate.
    pub key: Option<&'a [u8]>,
    /// Ciphertext received from the sender.
    pub ciphertext: Option<&'a [u8]>,
    /// Approved-only operations require `key-establishment`.
    pub purpose: Option<&'a str>,
}

/// Check [`Output::Verification`] after verifying a signature. A successful
/// call can still report a mismatch. Secret results stay in locked memory.
#[derive(Debug)]
#[must_use]
pub enum Output {
    /// Bytes such as a digest, a tag, a signature or a shared secret.
    Bytes(SecretBytes),
    /// Cipher output and any parameters needed for decryption.
    Cipher {
        /// Ciphertext after encryption or plaintext after decryption.
        data: SecretBytes,
        /// Generated IV when the provider supplies one.
        iv: Option<Vec<u8>>,
        /// Authentication tag to keep with the ciphertext.
        tag: Option<Vec<u8>>,
        /// Pass this ID to [`CipherRequest::derivation_id`] for approved-only
        /// AES-GCM or AES-CCM decryption.
        derivation_id: Option<String>,
    },
    /// An approved-only GMAC tag with its derived key's identifier.
    Mac {
        /// Full 128-bit tag to pass as [`MacRequest::expected`].
        tag: SecretBytes,
        /// The 12-byte IV required to verify this tag.
        iv: Vec<u8>,
        /// Pass this identifier back in [`MacRequest::derivation_id`].
        derivation_id: String,
    },
    /// Private and public keys encoded separately as PEM.
    KeyPair {
        /// The unencrypted PKCS#8 private key.
        private_key_pem: SecretString,
        /// The SubjectPublicKeyInfo public key.
        public_key_pem: String,
        /// The generation record of finite field domain parameters.
        ffc_validation: Option<FfcValidation>,
    },
    /// Public key exported as PEM.
    PublicKey {
        /// The SubjectPublicKeyInfo public key.
        public_key_pem: String,
    },
    /// A hybrid KEM key pair in the provider's binary format.
    RawKeyPair {
        /// Pass as [`KemRequest::key`] for decapsulation.
        private_key: SecretBytes,
        /// Pass as [`KemRequest::key`] for encapsulation.
        public_key: Vec<u8>,
    },
    /// The public component extracted from a raw hybrid KEM private key.
    RawPublicKey {
        /// Encoded in the same layout as [`Output::RawKeyPair`].
        public_key: Vec<u8>,
    },
    /// Domain parameters as PEM.
    Parameters {
        /// Pass the PEM text as [`KeyRequest::key_pem`] for validation.
        parameters_pem: String,
        /// The generation record of finite field domain parameters.
        ffc_validation: Option<FfcValidation>,
    },
    /// Signature or tag verification outcome.
    Verification {
        /// A mismatched signature gives `false`. A mismatched MAC returns an error.
        valid: bool,
    },
    /// Key validation outcome.
    KeyValidation {
        /// Whether the key is valid.
        valid: bool,
        /// Key size in bits.
        key_bits: u32,
    },
    /// Ciphertext to send and shared secret to keep private.
    Encapsulation {
        /// Send these bytes to the peer for decapsulation.
        ciphertext: Vec<u8>,
        /// Secret the peer recovers from the ciphertext and its private key.
        shared_secret: SecretBytes,
    },
}

/// Versions and module identity reported by [`self_test`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfTestReport {
    /// Linked libcrypto version.
    pub openssl_version: String,
    /// Version reported by the loaded FIPS provider.
    pub fips_provider_version: String,
    /// Certificate reference for the expected provider version. Keymason
    /// embeds this number at build time.
    pub fips_certificate: &'static str,
    /// SHA-256 hash of the embedded FIPS module in lowercase hex.
    pub fips_module_sha256: &'static str,
}

/// Checks that OpenSSL uses the expected FIPS provider by default.
///
/// Verifies the provider version and default settings, then checks random
/// generation, HMAC-SHA-256 and SHA-256. The check fails if `MD5` succeeds.
/// These checks do not establish compliance with the provider's security policy.
///
/// # Errors
/// Returns an error that identifies the first check that fails.
pub fn self_test() -> Result<SelfTestReport, Error> {
    use crate::provider::health;

    crate::provider::init::initialize_packaged_provider()?;
    health::check_default_properties()?;
    let fips_provider_version = health::fips_provider_version()?;
    if fips_provider_version != EXPECTED_PROVIDER_VERSION {
        return Err(Error::from(format!(
            "Loaded FIPS provider reports version {fips_provider_version}, but the \
             {FIPS_CERTIFICATE} references provider version {EXPECTED_PROVIDER_VERSION}."
        )));
    }
    let test_key = health::random_test_key()?;
    health::check_hmac(&test_key)?;
    health::check_sha256()?;
    health::check_md5_rejected()?;
    Ok(SelfTestReport {
        openssl_version: openssl::version::version().to_owned(),
        fips_provider_version,
        fips_certificate: FIPS_CERTIFICATE,
        fips_module_sha256: env!("EMBED_FIPS_MODULE_SHA256"),
    })
}

/// Decodes a provider result into locked memory when the provider marked it
/// secret, and into a wiped, unlocked buffer otherwise.
fn decode(value: &SecretHex) -> Result<SecretBytes, crate::Error> {
    match value.0 {
        HexText::Locked(_) => value.decode(usize::MAX),
        HexText::Heap(_) => value.decode_bulk(usize::MAX),
    }
}

fn decode_public(value: &str) -> Result<Vec<u8>, crate::Error> {
    hex::decode(value).map_err(|_| "The provider returned invalid hexadecimal.".into())
}

fn secret_string(value: Zeroizing<String>) -> Result<SecretString, crate::Error> {
    SecretString::new(value.to_string())
}

/// Stages an optional secret input in locked memory.
fn secret(value: Option<&[u8]>) -> Result<Option<SecretHex>, crate::Error> {
    value.map(SecretHex::encode_secret).transpose()
}

/// Accept only a byte buffer. Structured results require separate handling.
fn bytes(result: ServiceResult) -> Result<SecretBytes, Error> {
    match result {
        ServiceResult::Bytes { data_hex } => Ok(decode(&data_hex)?),
        _ => Err(Error::from("The operation returned an unexpected result.")),
    }
}

fn output(result: ServiceResult) -> Result<Output, Error> {
    Ok(match result {
        ServiceResult::Bytes { data_hex } => Output::Bytes(decode(&data_hex)?),
        ServiceResult::Cipher {
            data_hex,
            iv_hex,
            tag_hex,
            derivation_id,
        } => Output::Cipher {
            data: decode(&data_hex)?,
            iv: iv_hex.as_deref().map(decode_public).transpose()?,
            tag: tag_hex.as_deref().map(decode_public).transpose()?,
            derivation_id,
        },
        ServiceResult::Mac {
            tag_hex,
            iv_hex,
            derivation_id,
        } => Output::Mac {
            tag: decode(&tag_hex)?,
            iv: decode_public(&iv_hex)?,
            derivation_id,
        },
        ServiceResult::KeyPair {
            private_key_pem,
            public_key_pem,
            ffc_validation,
        } => Output::KeyPair {
            private_key_pem: secret_string(private_key_pem)?,
            public_key_pem,
            ffc_validation,
        },
        ServiceResult::PublicKey { public_key_pem } => Output::PublicKey { public_key_pem },
        ServiceResult::RawKeyPair {
            private_key_hex,
            public_key_hex,
        } => Output::RawKeyPair {
            private_key: decode(&private_key_hex)?,
            public_key: decode_public(&public_key_hex)?,
        },
        ServiceResult::RawPublicKey { public_key_hex } => Output::RawPublicKey {
            public_key: decode_public(&public_key_hex)?,
        },
        ServiceResult::Parameters {
            parameters_pem,
            ffc_validation,
        } => Output::Parameters {
            parameters_pem,
            ffc_validation,
        },
        ServiceResult::Verification { valid } => Output::Verification { valid },
        ServiceResult::KeyValidation { valid, key_bits } => {
            Output::KeyValidation { valid, key_bits }
        }
        ServiceResult::Encapsulation {
            ciphertext_hex,
            shared_secret_hex,
        } => Output::Encapsulation {
            ciphertext: decode_public(&ciphertext_hex)?,
            shared_secret: decode(&shared_secret_hex)?,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fips_self_test_passes() {
        let report = self_test().unwrap();
        assert_eq!(report.fips_provider_version, EXPECTED_PROVIDER_VERSION);
        assert_eq!(report.fips_certificate, FIPS_CERTIFICATE);
        assert_eq!(report.fips_module_sha256.len(), 64);
    }

    #[test]
    fn an_approved_only_library_hashes_signs_and_encapsulates() {
        let approved_only = Library::approved_only().unwrap();
        assert!(approved_only.is_approved_only());
        // FIPS 180-4 example `"abc"`.
        let hashed = approved_only
            .digest(&DigestRequest {
                algorithm: "SHA2-256",
                data: b"abc",
                output_bytes: None,
            })
            .unwrap();
        assert_eq!(
            hex::encode(&*hashed.expose()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let Output::KeyPair {
            private_key_pem,
            public_key_pem,
            ..
        } = approved_only
            .key(&KeyRequest {
                algorithm: "ML-DSA-65",
                ..KeyRequest::default()
            })
            .unwrap()
        else {
            panic!("a key pair");
        };
        let Output::Bytes(signed) = approved_only
            .signature(&SignatureRequest {
                algorithm: "ML-DSA-65",
                key_pem: &private_key_pem.expose(),
                data: b"message",
                ..SignatureRequest::default()
            })
            .unwrap()
        else {
            panic!("a signature");
        };
        let verify = |message: &[u8]| {
            let Output::Verification { valid } = approved_only
                .signature(&SignatureRequest {
                    algorithm: "ML-DSA-65",
                    action: SignatureAction::Verify,
                    key_pem: &public_key_pem,
                    data: message,
                    signature: Some(&signed.expose()),
                    ..SignatureRequest::default()
                })
                .unwrap()
            else {
                panic!("a verification");
            };
            valid
        };
        assert!(verify(b"message"));
        assert!(!verify(b"messagf"));

        let Output::KeyPair {
            private_key_pem,
            public_key_pem,
            ..
        } = approved_only
            .key(&KeyRequest {
                algorithm: "ML-KEM-768",
                ..KeyRequest::default()
            })
            .unwrap()
        else {
            panic!("a key pair");
        };
        let Output::Encapsulation {
            ciphertext,
            shared_secret,
        } = approved_only
            .kem(&KemRequest {
                algorithm: "ML-KEM-768",
                key_pem: Some(&public_key_pem),
                purpose: Some("key-establishment"),
                ..KemRequest::default()
            })
            .unwrap()
        else {
            panic!("an encapsulation");
        };
        let Output::Bytes(recovered) = approved_only
            .kem(&KemRequest {
                algorithm: "ML-KEM-768",
                action: KemAction::Decapsulate,
                key_pem: Some(&private_key_pem.expose()),
                ciphertext: Some(&ciphertext),
                purpose: Some("key-establishment"),
                ..KemRequest::default()
            })
            .unwrap()
        else {
            panic!("a shared secret");
        };
        assert_eq!(&*recovered.expose(), &*shared_secret.expose());
    }

    #[test]
    fn derived_agreed_and_decapsulated_secrets_and_secret_inputs_are_locked() {
        let approved_only = Library::approved_only().unwrap();
        let derived = approved_only
            .derive(&KdfRequest {
                algorithm: "KBKDF",
                output_bytes: 48,
                purpose: Some(KdfPurpose::KeyExpansion),
                mac: Some("HMAC"),
                digest: Some("SHA2-384"),
                mode: Some("COUNTER"),
                key: Some(&[3; 32]),
                salt: Some(b"label"),
                info: Some(b"context"),
                ..KdfRequest::default()
            })
            .unwrap();
        assert!(derived.is_locked());
        let pair = |approved_only: &Library| {
            let Output::KeyPair {
                private_key_pem,
                public_key_pem,
                ..
            } = approved_only
                .key(&KeyRequest {
                    algorithm: "EC",
                    group: Some("P-384"),
                    ..KeyRequest::default()
                })
                .unwrap()
            else {
                panic!("a key pair");
            };
            (private_key_pem, public_key_pem)
        };
        let (private, _) = pair(&approved_only);
        let (_, peer) = pair(&approved_only);
        let agreed = approved_only
            .agree(&AgreementRequest {
                algorithm: "ECDH",
                private_key_pem: &private.expose(),
                peer_public_key_pem: &peer,
                purpose: Some("ephemeral-key-establishment"),
                pad: None,
            })
            .unwrap();
        assert_eq!(agreed.len(), 48);
        assert!(agreed.is_locked());
        let Output::KeyPair {
            private_key_pem,
            public_key_pem,
            ..
        } = approved_only
            .key(&KeyRequest {
                algorithm: "ML-KEM-768",
                ..KeyRequest::default()
            })
            .unwrap()
        else {
            panic!("a key pair");
        };
        let Output::Encapsulation {
            ciphertext,
            shared_secret,
        } = approved_only
            .kem(&KemRequest {
                algorithm: "ML-KEM-768",
                key_pem: Some(&public_key_pem),
                purpose: Some("key-establishment"),
                ..KemRequest::default()
            })
            .unwrap()
        else {
            panic!("an encapsulation");
        };
        assert!(shared_secret.is_locked());
        let Output::Bytes(recovered) = approved_only
            .kem(&KemRequest {
                algorithm: "ML-KEM-768",
                action: KemAction::Decapsulate,
                key_pem: Some(&private_key_pem.expose()),
                ciphertext: Some(&ciphertext),
                purpose: Some("key-establishment"),
                ..KemRequest::default()
            })
            .unwrap()
        else {
            panic!("a shared secret");
        };
        assert!(recovered.is_locked());
        let staged = SecretHex::encode_secret(&[0xab, 0x01]).unwrap();
        assert_eq!(staged.0.as_str(), "ab01");
        assert!(matches!(&staged.0, HexText::Locked(bytes) if bytes.is_locked()));
    }

    #[test]
    fn aead_seals_and_opens_only_with_its_aad() {
        let approved_only = Library::approved_only().unwrap();
        let key = [7u8; Aead::KEY_BYTES];
        let sealed = approved_only
            .aead_seal(Aead::Aes256Gcm, &key, b"header", b"secret")
            .unwrap();
        let opened = approved_only
            .aead_open(Aead::Aes256Gcm, &key, b"header", &sealed)
            .unwrap();
        assert_eq!(&*opened.expose(), b"secret");
        assert!(
            approved_only
                .aead_open(Aead::Aes256Gcm, &key, b"Header", &sealed)
                .is_err()
        );
    }

    #[test]
    fn aead_message_key_returns_the_derived_key_of_one_sealed_message() {
        let approved_only = Library::approved_only().unwrap();
        let key = [7u8; Aead::KEY_BYTES];
        let first = approved_only
            .aead_seal(Aead::Aes256Gcm, &key, b"", b"secret")
            .unwrap();
        let second = approved_only
            .aead_seal(Aead::Aes256Gcm, &key, b"", b"secret")
            .unwrap();
        let first_key = approved_only
            .aead_message_key(Aead::Aes256Gcm, &key, &first)
            .unwrap();
        assert!(first_key.is_locked());
        assert_eq!(first_key.expose().len(), Aead::KEY_BYTES);
        assert_ne!(*first_key.expose(), key);
        assert_ne!(
            *first_key.expose(),
            *approved_only
                .aead_message_key(Aead::Aes256Gcm, &key, &second)
                .unwrap()
                .expose()
        );
        let limited = Library::approved_only().unwrap().require_min_key_bits(384);
        assert!(
            limited
                .aead_message_key(Aead::Aes256Gcm, &key, &first)
                .is_err()
        );
    }

    #[test]
    fn aead_opens_a_payload_larger_than_the_locked_memory_reserve() {
        let approved_only = Library::approved_only().unwrap();
        let key = [7u8; Aead::KEY_BYTES];
        let plaintext = vec![0x5a; 32 * 1024 * 1024];
        let sealed = approved_only
            .aead_seal(Aead::Aes256Gcm, &key, b"header", &plaintext)
            .unwrap();
        let opened = approved_only
            .aead_open(Aead::Aes256Gcm, &key, b"header", &sealed)
            .unwrap();
        assert!(!opened.is_locked());
        assert!(*opened.expose() == *plaintext);
    }

    const PASSPHRASE: &str = "a passphrase of twenty characters";

    fn assert_rejected<T>(result: Result<T, Error>, expected: &str) {
        match result {
            Ok(_) => panic!("expected a rejection that states: {expected}"),
            Err(error) => {
                let error = error.to_string();
                assert!(error.contains(expected), "{error}");
            }
        }
    }

    fn outside(name: &str) -> String {
        format!("Algorithm '{name}' is not in the allowed algorithms of this library.")
    }

    fn below(bits: u64, minimum: u32) -> String {
        format!("The key has {bits} bits, fewer than the minimum of {minimum} bits")
    }

    /// The private and public PEM of a key pair from an approved-only library
    /// without restrictions.
    fn key_pair(request: &KeyRequest<'_>) -> (String, String) {
        let Output::KeyPair {
            private_key_pem,
            public_key_pem,
            ..
        } = Library::approved_only().unwrap().key(request).unwrap()
        else {
            panic!("a key pair");
        };
        (String::from(&*private_key_pem.expose()), public_key_pem)
    }

    #[test]
    fn a_new_library_has_no_restrictions() {
        for (library, approved_only) in [
            (Library::approved_only().unwrap(), true),
            (Library::unrestricted().unwrap(), false),
        ] {
            assert_eq!(library.is_approved_only(), approved_only);
            assert!(library.context.restrictions.allowed_algorithms.is_none());
            assert!(library.context.restrictions.min_key_bits.is_none());
        }
    }

    #[test]
    fn an_approved_only_library_rejects_an_algorithm_outside_its_set() {
        let approved_only = Library::approved_only().unwrap().allow_only_algorithms([
            "SHA384",
            "hmac-sha512",
            "hkdf",
        ]);
        let digest = |algorithm: &'static str| {
            approved_only.digest(&DigestRequest {
                algorithm,
                data: b"abc",
                output_bytes: None,
            })
        };
        digest("SHA2-384").expect("sha384 is allowed");
        assert_rejected(digest("SHA2-256"), &outside("sha256"));
        let key = [9u8; 64];
        let hmac = |digest: &'static str| {
            approved_only.mac(&MacRequest {
                algorithm: "HMAC",
                key: Some(&key),
                data: b"data",
                digest: Some(digest),
                ..MacRequest::default()
            })
        };
        hmac("SHA2-512").map(drop).expect("hmac-sha512 is allowed");
        assert_rejected(hmac("SHA2-384"), &outside("hmac-sha384"));
        // A permitted KDF must still reject a digest outside the allowed set.
        let derived = approved_only.derive(&KdfRequest {
            algorithm: "HKDF",
            output_bytes: 32,
            digest: Some("SHA2-256"),
            key: Some(&key),
            ..KdfRequest::default()
        });
        assert_rejected(derived, &outside("sha256"));
        let cipher = approved_only.cipher(&CipherRequest {
            algorithm: "AES-256-GCM",
            data: b"data",
            ..CipherRequest::default()
        });
        assert_rejected(cipher, &outside("aes-256-gcm"));
        let sealed = approved_only.aead_seal(Aead::Aes256Gcm, &key[..32], b"", b"data");
        assert_rejected(sealed, &outside("aes-256-gcm"));
        let random = approved_only.random(&RandomRequest {
            algorithm: "HASH-DRBG",
            output_bytes: 32,
            strength_bits: 256,
            digest: Some("SHA2-512"),
            ..RandomRequest::default()
        });
        assert_rejected(random, &outside("hash-drbg"));
        let generated = approved_only.key(&KeyRequest {
            algorithm: "ML-DSA-65",
            ..KeyRequest::default()
        });
        assert_rejected(generated, &outside("ml-dsa-65"));
        let signed = approved_only.signature(&SignatureRequest {
            algorithm: "ML-DSA-65",
            data: b"data",
            ..SignatureRequest::default()
        });
        assert_rejected(signed, &outside("ml-dsa-65"));
        let encrypted = approved_only.asymmetric_cipher(&AsymmetricCipherRequest {
            algorithm: "RSA",
            data: b"data",
            padding: "oaep",
            ..AsymmetricCipherRequest::default()
        });
        assert_rejected(encrypted, &outside("rsa"));
        let agreed = approved_only.agree(&AgreementRequest {
            algorithm: "ECDH",
            ..AgreementRequest::default()
        });
        assert_rejected(agreed, &outside("ecdh"));
        let encapsulated = approved_only.kem(&KemRequest {
            algorithm: "ML-KEM-768",
            ..KemRequest::default()
        });
        assert_rejected(encapsulated, &outside("ml-kem-768"));
        assert_rejected(
            approved_only.encrypt_private_key("EC", "", PASSPHRASE),
            &outside("ec"),
        );
        let empty = Library::approved_only()
            .unwrap()
            .allow_only_algorithms(Vec::<&str>::new());
        let hashed = empty.digest(&DigestRequest {
            algorithm: "SHA2-384",
            data: b"abc",
            output_bytes: None,
        });
        assert_rejected(hashed, &outside("sha384"));
    }

    #[test]
    fn an_approved_only_library_rejects_a_key_below_its_minimum() {
        let approved_only = Library::approved_only().unwrap().require_min_key_bits(384);
        let hmac = |key: &[u8]| {
            approved_only
                .mac(&MacRequest {
                    algorithm: "HMAC",
                    key: Some(key),
                    data: b"data",
                    digest: Some("SHA2-384"),
                    ..MacRequest::default()
                })
                .map(|_| ())
        };
        hmac(&[1; 48]).expect("a 384-bit key is enough");
        assert_rejected(hmac(&[1; 32]), &below(256, 384));
        let sealed = approved_only.aead_seal(Aead::Aes256Gcm, &[7; Aead::KEY_BYTES], b"", b"data");
        assert_rejected(sealed, &below(256, 384));
        let cipher = approved_only.cipher(&CipherRequest {
            algorithm: "AES-128-CBC",
            key: Some(&[1; 16]),
            data: &[0; 16],
            iv: Some(&[0; 16]),
            padding: Some(false),
            allow_unauthenticated: true,
            ..CipherRequest::default()
        });
        assert_rejected(cipher, &below(128, 384));
        let derived = approved_only.derive(&KdfRequest {
            algorithm: "HKDF",
            output_bytes: 32,
            digest: Some("SHA2-384"),
            key: Some(&[1; 32]),
            ..KdfRequest::default()
        });
        assert_rejected(derived, &below(256, 384));

        let ec = |group| KeyRequest {
            algorithm: "EC",
            group: Some(group),
            ..KeyRequest::default()
        };
        approved_only
            .key(&ec("P-384"))
            .map(drop)
            .expect("a P-384 key is enough");
        assert_rejected(approved_only.key(&ec("P-256")), &below(256, 384));
        let (private_pem, public_pem) = key_pair(&ec("P-256"));
        let signed = approved_only.signature(&SignatureRequest {
            algorithm: "ECDSA",
            key_pem: &private_pem,
            data: b"data",
            digest: Some("SHA2-256"),
            ..SignatureRequest::default()
        });
        assert_rejected(signed, &below(256, 384));
        let verified = approved_only.signature(&SignatureRequest {
            algorithm: "ECDSA",
            action: SignatureAction::Verify,
            key_pem: &public_pem,
            data: b"data",
            signature: Some(&[0; 64]),
            digest: Some("SHA2-256"),
            ..SignatureRequest::default()
        });
        assert_rejected(verified, &below(256, 384));
        let agreed = approved_only.agree(&AgreementRequest {
            algorithm: "ECDH",
            private_key_pem: &private_pem,
            peer_public_key_pem: &public_pem,
            purpose: Some("ephemeral-key-establishment"),
            pad: None,
        });
        assert_rejected(agreed, &below(256, 384));
        let validated = approved_only.key(&KeyRequest {
            algorithm: "EC",
            action: KeyAction::ValidatePublic,
            key_pem: Some(&public_pem),
            ..KeyRequest::default()
        });
        assert_rejected(validated, &below(256, 384));
        let decoded = approved_only.decode_private_key(private_pem.as_bytes());
        assert_rejected(decoded, &below(256, 384));
        let encrypted = approved_only.encrypt_private_key("EC", &private_pem, PASSPHRASE);
        assert_rejected(encrypted, &below(256, 384));

        // Reject undersized RSA keys before generation starts.
        let rsa = Library::approved_only().unwrap().require_min_key_bits(3072);
        let rsa_request = KeyRequest {
            algorithm: "RSA",
            bits: Some(2048),
            ..KeyRequest::default()
        };
        assert_rejected(rsa.key(&rsa_request), &below(2048, 3072));
        let (rsa_private, rsa_public) = key_pair(&rsa_request);
        let encrypted = rsa.asymmetric_cipher(&AsymmetricCipherRequest {
            algorithm: "RSA",
            key_pem: &rsa_public,
            data: b"data",
            padding: "oaep",
            digest: Some("SHA2-256"),
            purpose: Some("key-transport"),
            ..AsymmetricCipherRequest::default()
        });
        assert_rejected(encrypted, &below(2048, 3072));
        let decapsulated = rsa.kem(&KemRequest {
            algorithm: "RSA-RSASVE",
            action: KemAction::Decapsulate,
            key_pem: Some(&rsa_private),
            ciphertext: Some(&[0; 256]),
            purpose: Some("key-establishment"),
            ..KemRequest::default()
        });
        assert_rejected(decapsulated, &below(2048, 3072));
    }

    #[test]
    fn an_approved_only_library_rejects_a_kem_key_below_its_minimum() {
        let huge = "fewer than the minimum of 1000000 bits";
        let approved_only = Library::approved_only()
            .unwrap()
            .require_min_key_bits(1_000_000);
        let (_, ml_kem_public) = key_pair(&KeyRequest {
            algorithm: "ML-KEM-768",
            ..KeyRequest::default()
        });
        let encapsulated = approved_only.kem(&KemRequest {
            algorithm: "ML-KEM-768",
            key_pem: Some(&ml_kem_public),
            purpose: Some("key-establishment"),
            ..KemRequest::default()
        });
        assert_rejected(encapsulated, huge);

        let hybrid = KeyRequest {
            algorithm: "SecP384r1MLKEM1024",
            ..KeyRequest::default()
        };
        assert_rejected(approved_only.key(&hybrid), huge);
        let Output::RawKeyPair {
            private_key,
            public_key,
        } = Library::approved_only().unwrap().key(&hybrid).unwrap()
        else {
            panic!("a raw key pair");
        };
        let validated = approved_only.key(&KeyRequest {
            action: KeyAction::ValidatePublic,
            key: Some(&public_key),
            ..hybrid
        });
        assert_rejected(validated, huge);
        let encapsulated = approved_only.kem(&KemRequest {
            algorithm: "SecP384r1MLKEM1024",
            key: Some(&public_key),
            purpose: Some("key-establishment"),
            ..KemRequest::default()
        });
        assert_rejected(encapsulated, huge);
        let decapsulated = approved_only.kem(&KemRequest {
            algorithm: "SecP384r1MLKEM1024",
            action: KemAction::Decapsulate,
            key: Some(&private_key.expose()),
            ciphertext: Some(&[0; 1665]),
            purpose: Some("key-establishment"),
            ..KemRequest::default()
        });
        assert_rejected(decapsulated, huge);
    }

    #[test]
    fn request_debug_text_hides_keys_passwords_and_private_keys() {
        let key: &[u8] = b"KEY-MARKER";
        let pem = "-----BEGIN PRIVATE KEY-----\nPEM-MARKER\n-----END PRIVATE KEY-----\n";
        let tls = TlsRecord {
            mac_key: key,
            aad: b"aad",
        };
        let texts = [
            format!(
                "{:?}",
                MacRequest {
                    key: Some(key),
                    ..MacRequest::default()
                }
            ),
            format!(
                "{:?}",
                KdfRequest {
                    key: Some(key),
                    secret: Some(key),
                    password: Some(key),
                    supplemental_private: Some(key),
                    ..KdfRequest::default()
                }
            ),
            format!("{tls:?}"),
            format!(
                "{:?}",
                CipherRequest {
                    algorithm: "AES-256-CBC-HMAC-SHA256",
                    key: Some(key),
                    tls: Some(tls),
                    ..CipherRequest::default()
                }
            ),
            format!(
                "{:?}",
                KeyRequest {
                    key_pem: Some(pem),
                    key: Some(key),
                    ..KeyRequest::default()
                }
            ),
            format!(
                "{:?}",
                SignatureRequest {
                    key_pem: pem,
                    ..SignatureRequest::default()
                }
            ),
            format!(
                "{:?}",
                AsymmetricCipherRequest {
                    key_pem: pem,
                    ..AsymmetricCipherRequest::default()
                }
            ),
            format!(
                "{:?}",
                AgreementRequest {
                    private_key_pem: pem,
                    ..AgreementRequest::default()
                }
            ),
            format!(
                "{:?}",
                KemRequest {
                    key_pem: Some(pem),
                    key: Some(key),
                    ..KemRequest::default()
                }
            ),
        ];
        let markers = [format!("{key:?}"), "KEY-MARKER".into(), "PEM-MARKER".into()];
        for text in &texts {
            assert!(text.contains("[REDACTED]"), "{text}");
            for marker in &markers {
                assert!(!text.contains(marker.as_str()), "{text}");
            }
        }
        assert!(texts[3].contains("AES-256-CBC-HMAC-SHA256"), "{}", texts[3]);
        assert!(texts[0].contains("data: <0 bytes>"), "{}", texts[0]);
    }

    #[test]
    fn request_debug_text_shows_only_the_length_of_data() {
        // A key to wrap or transport, a previous secret as a salt, or other
        // secret data a caller hashes or authenticates.
        let data: &[u8] = b"DATA-MARKER";
        let texts = [
            format!(
                "{:?}",
                CipherRequest {
                    algorithm: "AES-256-WRAP",
                    data,
                    purpose: Some(CipherPurpose::KeyWrap),
                    ..CipherRequest::default()
                }
            ),
            format!(
                "{:?}",
                AsymmetricCipherRequest {
                    data,
                    purpose: Some("key-transport"),
                    ..AsymmetricCipherRequest::default()
                }
            ),
            format!(
                "{:?}",
                KdfRequest {
                    salt: Some(data),
                    info: Some(data),
                    ..KdfRequest::default()
                }
            ),
            format!(
                "{:?}",
                MacRequest {
                    data,
                    ..MacRequest::default()
                }
            ),
            format!(
                "{:?}",
                SignatureRequest {
                    data,
                    ..SignatureRequest::default()
                }
            ),
            format!(
                "{:?}",
                DigestRequest {
                    data,
                    ..DigestRequest::default()
                }
            ),
            format!(
                "{:?}",
                RandomRequest {
                    personalization: Some(data),
                    additional_input: Some(data),
                    ..RandomRequest::default()
                }
            ),
        ];
        let listed = format!("{data:?}");
        let bytes = listed.trim_start_matches('[').trim_end_matches(']');
        for text in &texts {
            assert!(text.contains("<11 bytes>"), "{text}");
            assert!(!text.contains(bytes), "{text}");
        }
        assert!(texts[0].contains("AES-256-WRAP"), "{}", texts[0]);
    }

    #[test]
    fn a_decoded_private_key_follows_the_library_rules_and_is_validated() {
        use openssl::ec::{EcGroup, EcKey};
        let unrestricted = Library::unrestricted().unwrap();
        let (pem, _) = key_pair(&KeyRequest {
            algorithm: "EC",
            group: Some("P-384"),
            ..KeyRequest::default()
        });
        unrestricted
            .decode_private_key(pem.as_bytes())
            .expect("one valid key");
        let rsa_only = Library::unrestricted()
            .unwrap()
            .allow_only_algorithms(["rsa"]);
        assert_rejected(rsa_only.decode_private_key(pem.as_bytes()), &outside("ec"));
        for trailing in ["trailing text\n", pem.as_str()] {
            assert_rejected(
                unrestricted.decode_private_key(format!("{pem}{trailing}").as_bytes()),
                "exactly one",
            );
        }
        // An EC private scalar stored with another key's public point.
        let group = EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).unwrap();
        let mine = EcKey::generate(&group).unwrap();
        let other = EcKey::generate(&group).unwrap();
        let mixed =
            EcKey::from_private_components(&group, mine.private_key(), other.public_key()).unwrap();
        let mixed = openssl::pkey::PKey::from_ec_key(mixed)
            .unwrap()
            .private_key_to_pem_pkcs8()
            .unwrap();
        assert_rejected(
            unrestricted.decode_private_key(&mixed),
            "Private key validation failed",
        );
    }

    #[test]
    fn a_decoded_key_outlives_its_unrestricted_library() {
        use openssl::hash::MessageDigest;
        let (pem, _) = key_pair(&KeyRequest {
            algorithm: "EC",
            group: Some("P-384"),
            ..KeyRequest::default()
        });
        let key = {
            let unrestricted = Library::unrestricted().unwrap();
            unrestricted.decode_private_key(pem.as_bytes()).unwrap()
        };
        // Each call runs OpenSSL code in the context the key was decoded into.
        key.private_key_to_der()
            .expect("the key's context is still alive");
        key.public_key_to_der()
            .expect("the key's context is still alive");
        openssl::sign::Signer::new(MessageDigest::sha384(), &key)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(b"message"))
            .expect("the key still signs");
    }

    /// Verify the original tag and reject both modified and truncated tags.
    fn check_tag(library: &Library, request: &MacRequest<'_>, tag: &[u8]) {
        let verify = |expected: &[u8]| {
            library.mac(&MacRequest {
                expected: Some(expected),
                ..*request
            })
        };
        let name = request.algorithm;
        assert!(
            matches!(verify(tag), Ok(Output::Verification { valid: true })),
            "{name}"
        );
        let mut forged = tag.to_vec();
        *forged.last_mut().unwrap() ^= 0x80;
        // A caller that only checks for an error must not accept it.
        let accepted = |expected: &[u8]| verify(expected).map(drop);
        assert_rejected(accepted(&forged), "does not match");
        assert!(accepted(&tag[1..]).is_err(), "{name}: a shortened tag");
    }

    #[test]
    fn a_tag_that_does_not_verify_is_an_error() {
        let requests = [
            MacRequest {
                algorithm: "HMAC",
                key: Some(&[0x32; 32]),
                digest: Some("SHA2-256"),
                data: b"data",
                ..MacRequest::default()
            },
            MacRequest {
                algorithm: "CMAC",
                key: Some(&[0x31; 16]),
                cipher: Some("AES-128-CBC"),
                data: b"data",
                ..MacRequest::default()
            },
            MacRequest {
                algorithm: "KMAC-256",
                key: Some(&[0x32; 32]),
                output_bytes: Some(32),
                data: b"data",
                ..MacRequest::default()
            },
        ];
        let approved_only = Library::approved_only().unwrap();
        for library in [&Library::unrestricted().unwrap(), &approved_only] {
            for request in &requests {
                let Output::Bytes(tag) = library.mac(request).unwrap() else {
                    panic!("a tag");
                };
                check_tag(library, request, &tag.expose());
            }
        }
        let gmac = MacRequest {
            algorithm: "GMAC",
            key: Some(&[0x33; 32]),
            cipher: Some("AES-256-GCM"),
            data: b"data",
            ..MacRequest::default()
        };
        let Output::Mac {
            tag,
            iv,
            derivation_id,
        } = approved_only.mac(&gmac).unwrap()
        else {
            panic!("an approved-only GMAC tag");
        };
        let verification = MacRequest {
            iv: Some(&iv),
            derivation_id: Some(derivation_id.as_str()),
            ..gmac
        };
        check_tag(&approved_only, &verification, &tag.expose());
    }

    #[test]
    fn a_decoded_dsa_key_gets_the_domain_checks_of_every_dsa_key_input() {
        let unrestricted = Library::unrestricted().unwrap();
        let Output::KeyPair {
            private_key_pem, ..
        } = unrestricted
            .key(&KeyRequest {
                algorithm: "DSA",
                bits: Some(2048),
                subgroup_bits: Some(224),
                ..KeyRequest::default()
            })
            .unwrap()
        else {
            panic!("a key pair");
        };
        let pem = private_key_pem.expose();
        unrestricted
            .decode_private_key(pem.as_bytes())
            .expect("a valid domain");
        // PEM lacks the domain generation record that an approved-only DSA
        // import needs.
        assert_rejected(
            Library::approved_only()
                .unwrap()
                .decode_private_key(pem.as_bytes()),
            "requires ffc_validation",
        );
    }

    #[test]
    fn raw_private_keys_rsa_plaintext_and_random_output_are_locked() {
        let approved_only = Library::approved_only().unwrap();
        let Output::RawKeyPair { private_key, .. } = approved_only
            .key(&KeyRequest {
                algorithm: "SecP384r1MLKEM1024",
                ..KeyRequest::default()
            })
            .unwrap()
        else {
            panic!("a raw key pair");
        };
        assert!(private_key.is_locked());
        let random = approved_only
            .random(&RandomRequest {
                algorithm: "HASH-DRBG",
                output_bytes: 32,
                strength_bits: 256,
                digest: Some("SHA2-512"),
                ..RandomRequest::default()
            })
            .unwrap();
        assert!(random.is_locked());
        let (rsa_private, rsa_public) = key_pair(&KeyRequest {
            algorithm: "RSA",
            bits: Some(2048),
            ..KeyRequest::default()
        });
        let rsa = |action, key_pem, data: &[u8]| {
            approved_only
                .asymmetric_cipher(&AsymmetricCipherRequest {
                    algorithm: "RSA",
                    action,
                    key_pem,
                    data,
                    padding: "oaep",
                    digest: Some("SHA2-256"),
                    purpose: Some("key-transport"),
                    ..AsymmetricCipherRequest::default()
                })
                .unwrap()
        };
        let ciphertext = rsa(
            AsymmetricCipherAction::Encrypt,
            &rsa_public,
            b"transported key",
        );
        let plaintext = rsa(
            AsymmetricCipherAction::Decrypt,
            &rsa_private,
            &ciphertext.expose(),
        );
        assert_eq!(&*plaintext.expose(), b"transported key");
        assert!(plaintext.is_locked());
    }
}
