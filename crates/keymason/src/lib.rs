// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

#![doc = include_str!("../docs/getting-started.md")]
#![doc = include_str!("../docs/providers.md")]

mod error;
mod keys;
mod libcrypto_version;
mod library;
mod primitives;
mod provider;
mod storage {
    pub(crate) mod file_permissions;
    pub(crate) mod location;
}
mod util {
    pub(crate) mod limits;
    pub(crate) mod process_security;
    pub(crate) mod secret_memory;
}

pub use error::{Error, ErrorKind, Requirement};
pub use keys::{
    COMPOSITE_ML_DSA_CONTEXT, Digest, DigestAlgorithm, Hmac, KEY_ENCRYPTION_KEY_BYTES,
    MAX_P384_SIGNATURE_BYTES, MAX_PASSPHRASE_BYTES, MAX_RANDOM_KEY_BYTES, MIN_PASSPHRASE_CHARS,
    PASSPHRASE_ITERATIONS, PASSPHRASE_SALT_BYTES, SigningKey, SigningKeyKind, VerifyingKey,
    composite_message_representative, derive_key_encryption_key, generate_signing_key,
    random_bytes, random_key, sha256, unwrap_key, validate_new_passphrase, wrap_key,
};
pub use library::{
    Aead, AgreementRequest, AsymmetricCipherAction, AsymmetricCipherRequest, Capability,
    CipherAction, CipherPurpose, CipherRequest, DigestRequest, FfcValidation, KdfPurpose,
    KdfRequest, KemAction, KemRequest, KeyAction, KeyRequest, Library, MacRequest, Output,
    RandomRequest, SelfTestReport, SignatureAction, SignatureRequest, TlsRecord, self_test,
};
pub use provider::embed::{
    ProviderCompanion, install_provider_companion, provider_scratch_directory,
    set_provider_cache_directory,
};
pub use provider::init::{EntropySource, entropy_source, set_entropy_source};
pub use storage::file_permissions::{
    ScratchFile, UnsharedEntry, check_folder, check_immutable_file, check_search_folder,
    check_unshared_tree, create_new_file, create_private_directory, create_private_file_pair,
    create_restricted_file, ensure_private_directory, open_immutable_file, open_regular_file,
    open_restricted_file, open_restricted_read_write, replace_file, restricted_tempfile,
    walk_unshared_tree,
};
pub use storage::location::{StorageKind, classify};
pub use util::limits::ResourceLimits;
pub use util::process_security::{DumpProtectionStatus, harden_process};
#[cfg(target_os = "linux")]
pub use util::secret_memory::set_memfd_secret_required;
pub use util::secret_memory::{
    Exposed, ExposedMut, ExposedStr, SecretBytes, SecretString, set_secret_memory_locking,
};
