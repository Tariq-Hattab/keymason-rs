// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Verify that old slots survive rotation and replacement slots use the new
//! key version. Check recovery after the cloud key becomes unavailable.
//!
//! Run through `scripts/ci/test_cloud_cli.py` to use the installed cloud
//! commands with local test services.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::Duration;

use keymason_cloud::{ErrorKind, MacKey, Signer, WrappingKey};

use super::{
    Credential, Error, ExistingSlot, Keystore, MasterKeyPlan, NewSlot, OpenOptions, REASON, header,
    new_store, open, test_folder,
};
use crate::NewMaterial;
use crate::test_utils::{AES, usable};

/// Change provider state independently of the data path under test.
fn admin(action: &str) -> String {
    let port: u16 = std::env::var("KEYMASON_TEST_CLOUD_PORT")
        .expect("run scripts/ci/test_cloud_cli.py")
        .parse()
        .unwrap();
    let token = std::env::var("KEYMASON_TEST_CLOUD_CONTROL").unwrap();
    assert_eq!(token.len(), 32);
    assert!(token.bytes().all(|c| c.is_ascii_hexdigit()));
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    write!(stream, "GET /control/{action} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.take(4096).read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with("HTTP/1.0 200 "),
        "mock cloud action {action}"
    );
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[test]
fn cloud_key_lifecycle() {
    let uri = admin("create");
    let folder = test_folder();
    keymason::set_provider_cache_directory(Some(folder.path().join("cache"))).unwrap();
    let key = WrappingKey::parse(&uri).unwrap();
    let azure = uri.starts_with("azure-kv://");
    let google = uri.starts_with("gcp-kms://");
    let (path, mut store, recovery) = new_store(folder.path());
    let signer = Signer::parse(&admin("signer")).unwrap();
    let message = b"keymason release\x00\xff";
    let signature = signer.sign(message).expect("cloud signature");
    signer
        .verify(message, &signature)
        .expect("signature verifies");
    assert!(matches!(
        signer.verify(b"changed", &signature),
        Err(keymason_cloud::Error::SignatureInvalid { .. })
    ));
    if !azure {
        let mac = MacKey::parse(&admin("mac")).unwrap();
        let tag = mac.mac(message).expect("message authentication code");
        assert!(mac.mac(message).unwrap() == tag);
        assert!(mac.mac(b"changed").unwrap() != tag);
    }
    let options = OpenOptions::default();
    let credential = Credential::Cloud(&key);
    let reopen = || Keystore::open(&path, &credential, &options);
    let slot = |alias| NewSlot::Cloud { alias, key: &key };
    // The service returns a different key identifier or a bad checksum.
    // A failed enrollment must leave the recovery slot and both files intact.
    let secondary = crate::files::secondary_path(&path);
    let original = std::fs::read(&path).unwrap();
    let copy = std::fs::read(&secondary).unwrap();
    admin("corrupt");
    assert!(matches!(
        store.add_slot(&slot("cloud"), &REASON),
        Err(Error::Cloud { .. })
    ));
    assert!(std::fs::read(&path).unwrap() == original);
    assert!(std::fs::read(&secondary).unwrap() == copy);
    assert_eq!(store.slots().len(), 1);
    admin("normal");
    store.add_slot(&slot("cloud"), &REASON).expect("enroll");
    store
        .create_key("example", AES, NewMaterial::Generate, &REASON)
        .unwrap();
    drop(store);
    let stored = || {
        header(&path)
            .slots
            .into_iter()
            .find(|s| s.kind == "cloud")
            .unwrap()
    };
    let first = stored();
    let resolved = WrappingKey::parse(first.uri.as_deref().unwrap()).unwrap();
    assert!(key.matches(&resolved));
    assert_eq!(uri != resolved.uri(), azure);
    assert!(usable(&reopen().expect("initial open"), "example"));

    let mut blob = first.wrapped_entry_key.unwrap().0;
    let metadata = header(&path);
    let context = key.binds_context().then(|| {
        crate::slots::cloud_context(&metadata.store_id.0, first.context_index.unwrap()).unwrap()
    });
    if key.binds_context() {
        assert!(resolved.unwrap(&blob, None).is_err());
        let other = crate::slots::cloud_context(&metadata.store_id.0, first.index + 1).unwrap();
        assert!(resolved.unwrap(&blob, Some(&other)).is_err());
    }
    *blob.last_mut().unwrap() ^= 1;
    assert!(resolved.unwrap(&blob, context.as_ref()).is_err());

    let blocked = |expected| {
        let before = std::fs::read(&path).unwrap();
        let before_secondary = std::fs::read(&secondary).unwrap();
        match reopen() {
            Err(Error::Cloud { kind, .. }) => assert_eq!(kind, expected),
            _ => panic!("expected a cloud failure for {expected:?}"),
        }
        assert!(std::fs::read(&path).unwrap() == before);
        assert!(std::fs::read(&secondary).unwrap() == before_secondary);
    };
    admin("deny");
    blocked(ErrorKind::AccessDenied);
    admin("allow");
    admin("disable");
    blocked(ErrorKind::KeyDisabled);
    assert!(key.wrap_new_key(32, None).is_err());
    assert!(usable(
        &open(&path, &recovery, &options).unwrap(),
        "example"
    ));
    admin("enable");
    admin("rotate");
    admin("before-open");
    assert!(usable(
        &reopen().expect("rotation preserves the old entry"),
        "example"
    ));
    admin("opened-old");
    let mut rotated = open(&path, &recovery, &options).unwrap();
    // Replace the old slot to select the latest Azure key version. Keeping
    // an existing Azure slot deliberately retains its pinned version.
    rotated
        .reencrypt(
            &MasterKeyPlan {
                existing: &[
                    ExistingSlot::Keep {
                        index: 1,
                        credential: Some(&Credential::RecoveryKey(&recovery)),
                    },
                    ExistingSlot::Drop(2),
                ],
                new: &[slot("rotated")],
            },
            &REASON,
        )
        .expect("rewrap under the new key");
    drop(rotated);
    assert_eq!(stored().uri != first.uri, azure);
    admin("before-open");
    assert!(usable(&reopen().expect("reopen after rekey"), "example"));
    admin("opened-new");
    admin("delete");
    blocked(if azure {
        ErrorKind::Other
    } else if google {
        ErrorKind::KeyPendingDeletion
    } else {
        ErrorKind::KeyState
    });
    admin("restore");
    if !azure {
        blocked(ErrorKind::KeyDisabled);
        admin("enable");
    }
    admin("before-open");
    assert!(usable(&reopen().expect("restore"), "example"));
    admin("opened-new");
    admin("delete");
    admin("expire");
    blocked(if google {
        ErrorKind::KeyPendingDeletion
    } else {
        ErrorKind::Other
    });
    assert!(usable(
        &open(&path, &recovery, &options).unwrap(),
        "example"
    ));
}
