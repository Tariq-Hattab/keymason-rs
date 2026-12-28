// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A separate test executable prevents other tests from loading the FIPS
//! provider before the unrestricted library starts.

use keymason::{Aead, Library};

#[test]
fn an_unrestricted_library_alone_seals_and_opens_with_chacha20_poly1305() {
    let library = Library::unrestricted().unwrap();
    let key = [7u8; Aead::KEY_BYTES];
    let sealed = library
        .aead_seal(Aead::ChaCha20Poly1305, &key, b"header", b"dummy text")
        .unwrap();
    let opened = library
        .aead_open(Aead::ChaCha20Poly1305, &key, b"header", &sealed)
        .unwrap();
    assert_eq!(&opened.expose()[..], b"dummy text");
}
