// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::sync::OnceLock;

use keymason::{Aead, KdfPurpose, KdfRequest, Library, SecretBytes};

use crate::Error;
use crate::format::{self, Header, Hex};

pub(crate) const ENVELOPE_LABEL: &str = "keymason-keystore/envelope-1";
/// Length in bytes shared by the master key, body key and wrapping keys.
pub(crate) const KEY_BYTES: usize = 32;
/// Message authentication codes (MACs), commitments and chain keys share this size.
pub(crate) const MAC_BYTES: usize = 48;

pub(crate) fn library() -> Result<&'static Library, Error> {
    static LIBRARY: OnceLock<Library> = OnceLock::new();
    if let Some(library) = LIBRARY.get() {
        return Ok(library);
    }
    let library = Library::approved_only()?;
    Ok(LIBRARY.get_or_init(|| library))
}

/// Derives a key with the counter-mode key derivation function (KDF) and
/// HMAC-SHA-384. See National Institute of Standards and Technology (NIST)
/// Special Publication (SP) 800-108.
pub(crate) fn kbkdf(
    key: &[u8],
    label: &str,
    context: &[u8],
    bytes: usize,
) -> Result<SecretBytes, Error> {
    Ok(library()?.derive(&KdfRequest {
        algorithm: "KBKDF",
        output_bytes: bytes,
        purpose: Some(KdfPurpose::KeyExpansion),
        digest: Some("SHA2-384"),
        mac: Some("HMAC"),
        mode: Some("COUNTER"),
        key: Some(key),
        salt: Some(label.as_bytes()),
        info: Some(context),
        ..KdfRequest::default()
    })?)
}

/// The two-step KDF of SP 800-56C: the HMAC-based KDF (HKDF) with SHA-384.
#[cfg(any(feature = "pkcs11", feature = "yubikey"))]
pub(crate) fn hkdf(
    secret: &[u8],
    salt: &[u8],
    fixed_info: &[u8],
    bytes: usize,
) -> Result<SecretBytes, Error> {
    Ok(library()?.derive(&KdfRequest {
        algorithm: "HKDF",
        mode: Some("EXTRACT_AND_EXPAND"),
        output_bytes: bytes,
        purpose: Some(KdfPurpose::KeyEstablishment),
        digest: Some("SHA2-384"),
        key: Some(secret),
        salt: Some(salt),
        info: Some(fixed_info),
        ..KdfRequest::default()
    })?)
}

/// HMAC-SHA-384 of `data` under `key`.
pub(crate) fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut mac = keymason::Hmac::new(keymason::DigestAlgorithm::Sha384, key)?;
    mac.update(data)?;
    Ok(mac.finish()?)
}

/// Compare equal-length tags with [`keymason::Hmac::verify`].
pub(crate) fn hmac_verify(key: &[u8], data: &[u8], expected: &[u8]) -> Result<bool, Error> {
    let mut mac = keymason::Hmac::new(keymason::DigestAlgorithm::Sha384, key)?;
    mac.update(data)?;
    Ok(mac.verify(expected)?)
}

/// The canonical JSON array of an envelope context.
pub(crate) fn context(parts: &[serde_json::Value]) -> Vec<u8> {
    let mut all = vec![serde_json::Value::from(ENVELOPE_LABEL)];
    all.extend_from_slice(parts);
    format::to_json(&all)
}

pub(crate) fn slot_context(store_id: &[u8], index: u32, kind: &str) -> Vec<u8> {
    context(&[
        "slot".into(),
        hex::encode(store_id).into(),
        index.into(),
        kind.into(),
    ])
}

pub(crate) fn key_context(
    store_id: &[u8],
    name: &str,
    version: u32,
    version_id: &[u8],
    kind: &str,
) -> Vec<u8> {
    context(&[
        "key".into(),
        hex::encode(store_id).into(),
        name.into(),
        version.into(),
        hex::encode(version_id).into(),
        kind.into(),
    ])
}

pub(crate) fn audit_key_context(store_id: &[u8], number: u32) -> Vec<u8> {
    context(&[
        "audit-key".into(),
        hex::encode(store_id).into(),
        number.into(),
    ])
}

pub(crate) fn fingerprint_key_context(store_id: &[u8]) -> Vec<u8> {
    context(&["fingerprint-key".into(), hex::encode(store_id).into()])
}

/// The commitment value of `master_key`.
pub(crate) fn commitment(master_key: &SecretBytes, store_id: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(kbkdf(
        &master_key.expose(),
        "keymason-keystore commitment",
        store_id,
        MAC_BYTES,
    )?
    .expose()
    .to_vec())
}

/// The body key of one generation.
pub(crate) fn body_key(
    master_key: &SecretBytes,
    store_id: &[u8],
    generation: u64,
) -> Result<SecretBytes, Error> {
    let mut context = store_id.to_vec();
    context.extend_from_slice(&generation.to_be_bytes());
    kbkdf(
        &master_key.expose(),
        "keymason-keystore body",
        &context,
        KEY_BYTES,
    )
}

fn body_aad(store_id: &[u8], generation: u64) -> Vec<u8> {
    context(&[
        "body".into(),
        hex::encode(store_id).into(),
        generation.into(),
    ])
}

fn mac_key(master_key: &SecretBytes, store_id: &[u8]) -> Result<SecretBytes, Error> {
    kbkdf(
        &master_key.expose(),
        "keymason-keystore header-mac",
        store_id,
        MAC_BYTES,
    )
}

/// Seals `body_json` for `header`'s generation.
pub(crate) fn seal_body(
    master_key: &SecretBytes,
    header: &Header,
    body_json: &[u8],
) -> Result<Vec<u8>, Error> {
    let key = body_key(master_key, &header.store_id.0, header.generation)?;
    let plain = format::pad_body(body_json)?;
    Ok(library()?.aead_seal(
        Aead::Aes256Gcm,
        &key.expose(),
        &body_aad(&header.store_id.0, header.generation),
        &plain,
    )?)
}

/// Opens the sealed body of `header` and returns the padded plaintext.
pub(crate) fn open_body(master_key: &SecretBytes, header: &Header) -> Result<SecretBytes, Error> {
    let key = body_key(master_key, &header.store_id.0, header.generation)?;
    library()?
        .aead_open(
            Aead::Aes256Gcm,
            &key.expose(),
            &body_aad(&header.store_id.0, header.generation),
            &header.body.0,
        )
        .map_err(|error| match error.kind() {
            // A failed tag check. Memory and provider failures keep their kind.
            keymason::ErrorKind::Other => Error::Altered,
            _ => error.into(),
        })
}

/// Line 1 without its `mac`, the data the MAC covers.
fn mac_input(header: &Header) -> Vec<u8> {
    let mut unsigned = header.clone();
    unsigned.mac = None;
    format::to_json(&unsigned)
}

/// Sets `header.mac`.
pub(crate) fn sign_header(master_key: &SecretBytes, header: &mut Header) -> Result<(), Error> {
    let key = mac_key(master_key, &header.store_id.0)?;
    header.mac = Some(Hex(hmac(&key.expose(), &mac_input(header))?));
    Ok(())
}

/// Reject a missing header tag separately from a mismatch.
pub(crate) fn check_header(master_key: &SecretBytes, header: &Header) -> Result<(), Error> {
    let key = mac_key(master_key, &header.store_id.0)?;
    let expected = header.mac.as_ref().ok_or(Error::Corrupted)?;
    if hmac_verify(&key.expose(), &mac_input(header), &expected.0)? {
        Ok(())
    } else {
        Err(Error::Altered)
    }
}

/// Recovers unauthenticated bytes from a damaged body for salvage only.
///
/// Start AES-256 in counter mode (AES-256-CTR) at `nonce` followed by
/// `00000002`. This reproduces the Galois/Counter Mode (GCM) keystream
/// from NIST SP 800-38D section 7.1.
pub(crate) fn salvage_body(
    master_key: &SecretBytes,
    header: &Header,
) -> Result<SecretBytes, Error> {
    let sealed = &header.body.0;
    let nonce_start = Aead::DERIVATION_ID_BYTES;
    let ciphertext_start = nonce_start + Aead::NONCE_BYTES;
    if sealed.len() < ciphertext_start + Aead::TAG_BYTES {
        return Err(Error::Corrupted);
    }
    let key = body_key(master_key, &header.store_id.0, header.generation)?;
    let message_key = library()?.aead_message_key(Aead::Aes256Gcm, &key.expose(), sealed)?;
    let mut counter = sealed[nonce_start..ciphertext_start].to_vec();
    counter.extend_from_slice(&[0, 0, 0, 2]);
    let ciphertext = &sealed[ciphertext_start..sealed.len() - Aead::TAG_BYTES];
    let output = library()?.cipher(&keymason::CipherRequest {
        algorithm: "AES-256-CTR",
        action: keymason::CipherAction::Decrypt,
        key: Some(&message_key.expose()),
        data: ciphertext,
        iv: Some(&counter),
        allow_unauthenticated: true,
        ..keymason::CipherRequest::default()
    })?;
    match output {
        keymason::Output::Cipher { data, .. } => Ok(data),
        _ => Err(Error::Corrupted),
    }
}

/// Reject different lengths up front. For equal lengths, accumulate all byte differences.
pub(crate) fn same(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use crate::format::Body;
    use crate::test_utils::{
        AES, REASON, as_format_1, header, imported_aes, key_object_files, line1, new_store, open,
        position_after, subfolder, test_folder, token_directory, write_both,
    };
    use crate::{Error, KeyAlgorithm, NewMaterial, OpenOptions, crypto, format};
    use keymason::SecretBytes;
    use std::path::Path;

    /// Flips one hex digit at `position` of line 1 and writes both copies with a
    /// new checksum.
    fn flip_hex(path: &Path, line: &[u8], position: usize) {
        let mut damaged = line.to_vec();
        damaged[position] = if damaged[position] == b'0' {
            b'1'
        } else {
            b'0'
        };
        write_both(path, &format::file_bytes(&damaged).expect("bytes"));
    }

    #[test]
    fn an_envelope_moved_to_another_entry_or_keystore_does_not_unwrap() {
        let store_id = [7u8; 16];
        let other = [8u8; 16];
        let key = [1u8; 32];
        let secret = [9u8; 32];
        let contexts = [
            crypto::slot_context(&store_id, 1, "recovery-key"),
            crypto::slot_context(&store_id, 2, "recovery-key"),
            crypto::slot_context(&other, 1, "recovery-key"),
            crypto::key_context(&store_id, "a", 1, &[0; 16], "x"),
            crypto::key_context(&store_id, "b", 1, &[0; 16], "x"),
            crypto::key_context(&store_id, "a", 2, &[0; 16], "x"),
            crypto::audit_key_context(&store_id, 1),
            crypto::audit_key_context(&other, 1),
        ];
        for (index, context) in contexts.iter().enumerate() {
            let wrapped = keymason::wrap_key(&key, context, &secret).expect("wrap");
            for (other_index, other_context) in contexts.iter().enumerate() {
                let opened = keymason::unwrap_key(&key, other_context, &wrapped);
                assert_eq!(
                    opened.is_ok(),
                    index == other_index,
                    "{index} under {other_index}"
                );
            }
        }
        // A whole slot copied into another keystore doesn't open it.
        let folder = test_folder();
        let (first_path, first, first_text) = new_store(&subfolder(folder.path(), "a"));
        // A process opens one keystore at a time.
        drop(first);
        let (second_path, second, _) = new_store(&subfolder(folder.path(), "b"));
        let mut stolen = header(&first_path).slots[0].clone();
        stolen.index = 2;
        second
            .forge(|header, body| {
                header.slots.push(stolen.clone());
                body.slot_info.push(format::SlotRecord {
                    alias: "stolen".into(),
                    created: "2026-01-01T00:00:00Z".into(),
                    index: 2,
                    verified_at: None,
                });
            })
            .expect("forge");
        assert!(matches!(
            open(&second_path, &first_text, &OpenOptions::default()),
            Err(Error::WrongCredential)
        ));
    }

    #[test]
    fn no_key_is_released_before_the_commitment_mac_and_tag_checks() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        crate::store::hooks::RELEASED.with(|released| released.set(0));
        let line = line1(&path);
        for marker in ["\"mac\":\"", "\"commitment\":\"", "\"body\":\""] {
            flip_hex(&path, &line, position_after(&line, marker) + 2);
            assert!(
                matches!(
                    open(&path, &text, &OpenOptions::default()),
                    Err(Error::Altered)
                ),
                "{marker}"
            );
        }
        assert_eq!(crate::store::hooks::RELEASED.with(std::cell::Cell::get), 0);
    }

    #[test]
    fn xaes_256_gcm_matches_the_c2sp_vectors() {
        let folder = test_folder();
        let (_, mut store, _) = new_store(folder.path());
        let nonce = b"ABCDEFGHIJKLMNOPQRSTUVWX";
        // Extended-nonce AES-GCM (XAES-256-GCM), with the two vectors of its
        // specification by the Community Cryptography Specification Project
        // (C2SP).
        for (byte, aad, expected) in [
            (
                0x01,
                &b""[..],
                "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
            ),
            (
                0x03,
                &b"c2sp.org/XAES-256-GCM"[..],
                "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
            ),
        ] {
            let name = format!("vector-{byte}");
            let material = SecretBytes::from_slice(&[byte; 32]).expect("material");
            store
                .create_key(&name, AES, NewMaterial::Import(&material), &REASON)
                .expect("key");
            let sealed = store.test_xaes(&name, nonce, b"XAES-256-GCM", aad);
            assert_eq!(hex::encode(sealed), expected, "{name}");
        }
    }

    #[test]
    fn a_changed_body_under_a_valid_header_mac_fails_the_tag_check() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        store
            .forge_header(|header| {
                let last = header.body.0.len() - 1;
                header.body.0[last] ^= 1;
            })
            .expect("forge");
        crate::store::hooks::RELEASED.with(|released| released.set(0));
        assert!(matches!(
            open(&path, &text, &OpenOptions::default()),
            Err(Error::Altered)
        ));
        assert_eq!(crate::store::hooks::RELEASED.with(std::cell::Cell::get), 0);
    }

    #[test]
    fn every_changed_byte_of_a_stored_key_gives_the_same_error() {
        let folder = test_folder();
        let (path, mut store, text) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let token = token_directory(&store.test_tokens_folder());
        as_format_1(&store);
        drop(store);
        // SoftHSM2 writes a byte-string attribute as its type, the marker 3 and
        // its length, each an 8-byte big-endian number. The key's CKA_VALUE
        // (0x11) is 64 bytes: the initialization vector (IV) and three blocks
        // of AES in cipher block chaining mode (AES-CBC).
        let mut prefix = [0_u8; 24];
        (prefix[7], prefix[15], prefix[23]) = (0x11, 3, 64);
        let mut found = Vec::new();
        for name in key_object_files(&token) {
            let file = token.join(name);
            let bytes = std::fs::read(&file).expect("object");
            let starts: Vec<usize> = bytes
                .windows(prefix.len())
                .enumerate()
                .filter(|(_, window)| *window == prefix)
                .map(|(at, _)| at + prefix.len())
                .collect();
            found.extend(starts.into_iter().map(|start| (file.clone(), start)));
        }
        let [(object, start)] = found.as_slice() else {
            panic!("{} stored key values", found.len());
        };
        let original = std::fs::read(object).expect("object");
        // The last byte of the second block decides the last byte of the
        // padding block, so its 256 values cover valid and invalid padding.
        let at = start + 47;
        for value in 0..=u8::MAX {
            let mut bytes = original.clone();
            bytes[at] = value;
            std::fs::write(object, &bytes).expect("changed object");
            let reopened = open(&path, &text, &OpenOptions::default()).expect("open");
            let result = reopened.encrypt("k", b"x", b"");
            if value == original[at] {
                result.expect("the unchanged key encrypts");
            } else {
                assert!(
                    matches!(result, Err(Error::Altered)),
                    "{value:#04x}: {:?}",
                    result.err()
                );
            }
        }
    }

    #[test]
    fn the_commitment_of_imported_material_is_keyed() {
        let folder = test_folder();
        let (path, mut store, _) = new_store(folder.path());
        let material = SecretBytes::from_slice(&[7; 32]).expect("material");
        let info = store
            .import_version("k", imported_aes(1, "old-1", &material, None), &REASON)
            .expect("import");
        let body: Body = format::parse_canonical(&store.body_json()).expect("body");
        let stored = body.keys[0].versions[0]
            .material_commitment
            .clone()
            .expect("commitment");
        let context = crypto::key_context(
            &header(&path).store_id.0,
            "k",
            1,
            &info.version_id,
            AES.as_str(),
        );
        let plain = format::sha384(&[context, material.expose().to_vec()].concat()).expect("hash");
        assert_ne!(
            stored.0, plain,
            "the body holds a plain hash of the material"
        );
        let again = store
            .import_version("k", imported_aes(1, "old-1", &material, None), &REASON)
            .expect("the same import again");
        assert_eq!(again.version_id, info.version_id);
    }

    #[test]
    fn an_hmac_key_check_value_is_no_tag_of_the_key() {
        let folder = test_folder();
        let (_, mut store, _) = new_store(folder.path());
        let info = store
            .create_key(
                "m",
                KeyAlgorithm::HmacSha384,
                NewMaterial::Generate,
                &REASON,
            )
            .expect("key");
        let objects: serde_json::Value =
            serde_json::from_slice(&store.objects_json("m", 1)).expect("objects");
        let check_value =
            hex::decode(objects[0]["check_value"].as_str().expect("check value")).expect("hex");
        assert_ne!(check_value.len(), crypto::MAC_BYTES, "a full tag's length");
        let tag = [&info.version_id[..], &check_value].concat();
        let (_, valid) = store
            .verify_mac("m", b"keymason-keystore check value 1", &tag)
            .expect("verify");
        assert!(!valid, "the check value is the tag of a fixed message");
    }

    #[test]
    fn a_ciphertext_relabeled_as_another_version_of_the_same_material_is_altered() {
        let folder = test_folder();
        let (_, mut store, _) = new_store(folder.path());
        let material = SecretBytes::from_slice(&[9; 32]).expect("material");
        let first = store
            .import_version("k", imported_aes(1, "old-1", &material, Some(2)), &REASON)
            .expect("version 1");
        let second = store
            .import_version("k", imported_aes(2, "old-2", &material, None), &REASON)
            .expect("version 2");
        let sealed = store.encrypt("k", b"data", b"").expect("encrypt");
        let at = sealed
            .windows(16)
            .position(|window| window == second.version_id)
            .expect("the version ID");
        let mut relabeled = sealed;
        relabeled[at..at + 16].copy_from_slice(&first.version_id);
        let result = store.decrypt("k", &relabeled, b"");
        assert!(
            matches!(result, Err(Error::Altered)),
            "{:?}",
            result.map(|(info, _)| info.version)
        );
    }

    #[test]
    fn each_ciphertext_carries_a_192_bit_random_value() {
        let folder = test_folder();
        let (_, mut store, _) = new_store(folder.path());
        store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let sealed = store.encrypt("k", b"data", b"").expect("encrypt");
        // A 4-byte marker, the 16-byte version ID, the 24-byte random value,
        // the ciphertext and the 16-byte tag.
        assert_eq!(sealed.len(), 4 + 16 + 24 + 4 + 16);
    }
}
