// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Test ciphers, message authentication codes (MACs) and key derivation
//! functions (KDFs) against Wycheproof vectors.

use keymason::{
    CipherAction, CipherPurpose, CipherRequest, Error, KdfPurpose, KdfRequest, Library, MacRequest,
    Output, SecretBytes,
};

use crate::harness::{Case, Outcome, Rule, Suite, no_rule};

pub(crate) static SUITES: [Suite; 10] = [
    Suite {
        name: "AES-GCM",
        covers: |file| file.starts_with("aes_gcm_"),
        rule: gcm_rule,
        run: |library, case| authenticated(library, case, "GCM"),
    },
    Suite {
        name: "AES-CCM",
        covers: |file| file.starts_with("aes_ccm_"),
        rule: one_time_key_rule,
        run: |library, case| authenticated(library, case, "CCM"),
    },
    Suite {
        name: "AES-CBC",
        covers: |file| file.starts_with("aes_cbc_pkcs5_"),
        rule: no_rule,
        run: cbc,
    },
    Suite {
        name: "AES-XTS",
        covers: |file| file.starts_with("aes_xts_"),
        rule: no_rule,
        run: xts,
    },
    Suite {
        name: "AES key wrap",
        covers: |file| file.starts_with("aes_wrap_") || file.starts_with("aes_kwp_"),
        rule: no_rule,
        run: key_wrap,
    },
    Suite {
        name: "CMAC",
        covers: |file| file.starts_with("aes_cmac_"),
        rule: no_rule,
        run: cmac,
    },
    Suite {
        name: "HMAC",
        covers: |file| file.starts_with("hmac_"),
        rule: hmac_rule,
        run: hmac,
    },
    Suite {
        name: "KMAC",
        covers: |file| file.starts_with("kmac"),
        rule: kmac_rule,
        run: kmac,
    },
    Suite {
        name: "HKDF",
        covers: |file| file.starts_with("hkdf_"),
        rule: hkdf_rule,
        run: hkdf,
    },
    Suite {
        name: "PBKDF2",
        covers: |file| file.starts_with("pbkdf2_"),
        rule: pbkdf2_rule,
        run: pbkdf2,
    },
];

static ONE_TIME_KEY: Rule = Rule {
    text: "approved-only AES-GCM and AES-CCM derive the key of each message from the caller's \
           key and an identifier that the library draws, so a known key and IV never reach \
           the cipher",
    messages: &["Approved-only"],
};

static GCM_IV: Rule = Rule {
    text: "AES-GCM takes no IV above 128 bytes, the longest that OpenSSL takes",
    messages: &["GCM IV must be at most 128 bytes"],
};

static HMAC_KEY: Rule = Rule {
    text: "approved-only HMAC takes no key below 112 bits",
    messages: &["Approved-only HMAC requires a key of at least 112 bits"],
};

static KMAC_STRENGTH: Rule = Rule {
    text: "approved-only KMAC takes no key and gives no tag below its security strength",
    messages: &["Approved-only KMAC"],
};

static HKDF_KEY: Rule = Rule {
    text: "approved-only HKDF takes no input key below 112 bits",
    messages: &["Approved-only HKDF requires an input key of at least 112 bits"],
};

static PBKDF2_WORK: Rule = Rule {
    text: "the default resource limits cap PBKDF2 at 600000 iterations, and at 600000 for the \
           iterations times the HMAC output blocks",
    messages: &["exceed max_kdf_iterations", "exceed max_pbkdf2_prf_calls"],
};

static PBKDF2_BOUNDS: Rule = Rule {
    text: "approved-only PBKDF2 takes at least 1000 iterations, a salt of at least 16 bytes and \
           an output of at least 14 bytes",
    messages: &["Approved-only PBKDF2 requires"],
};

/// Read the digest name from the filename and map it to Keymason's spelling
/// and output length in bytes.
fn file_digest(file: &str) -> (&'static str, usize) {
    const DIGESTS: [(&str, &str, usize); 11] = [
        ("sha512_224", "SHA2-512/224", 28),
        ("sha512_256", "SHA2-512/256", 32),
        ("sha3_224", "SHA3-224", 28),
        ("sha3_256", "SHA3-256", 32),
        ("sha3_384", "SHA3-384", 48),
        ("sha3_512", "SHA3-512", 64),
        ("sha1", "SHA1", 20),
        ("sha224", "SHA2-224", 28),
        ("sha256", "SHA2-256", 32),
        ("sha384", "SHA2-384", 48),
        ("sha512", "SHA2-512", 64),
    ];
    DIGESTS
        .iter()
        .find(|(part, _, _)| file.contains(part))
        .map(|(_, name, bytes)| (*name, *bytes))
        .unwrap_or_else(|| panic!("{file}: no digest in the file name"))
}

/// The library treats missing and empty optional inputs identically.
fn nonempty(value: &[u8]) -> Option<&[u8]> {
    (!value.is_empty()).then_some(value)
}

fn approved_only(case: &Case<'_>, rule: &'static Rule) -> Option<&'static Rule> {
    case.mode.approved_only().then_some(rule)
}

fn one_time_key_rule(case: &Case<'_>) -> Option<&'static Rule> {
    approved_only(case, &ONE_TIME_KEY)
}

fn gcm_rule(case: &Case<'_>) -> Option<&'static Rule> {
    one_time_key_rule(case).or_else(|| (case.number("ivSize") > 1024).then_some(&GCM_IV))
}

fn hmac_rule(case: &Case<'_>) -> Option<&'static Rule> {
    approved_only(case, &HMAC_KEY).filter(|_| case.number("keySize") < 112)
}

fn kmac_rule(case: &Case<'_>) -> Option<&'static Rule> {
    let strength = kmac_strength(case);
    approved_only(case, &KMAC_STRENGTH)
        .filter(|_| case.number("keySize") < strength || case.number("tagSize") < strength)
}

fn hkdf_rule(case: &Case<'_>) -> Option<&'static Rule> {
    approved_only(case, &HKDF_KEY).filter(|_| case.number("keySize") < 112)
}

fn pbkdf2_rule(case: &Case<'_>) -> Option<&'static Rule> {
    let iterations = case.number("iterationCount");
    let output = case.number("dkLen");
    let blocks = output.div_ceil(file_digest(case.file).1);
    if iterations > 600_000 || blocks.saturating_mul(iterations) > 600_000 {
        return Some(&PBKDF2_WORK);
    }
    approved_only(case, &PBKDF2_BOUNDS)
        .filter(|_| iterations < 1000 || case.bytes("salt").len() < 16 || output < 14)
}

/// Compare encryption and decryption independently against the vector. For
/// authenticated ciphers, check the tag in both directions.
fn both_directions(
    library: &Library,
    request: &CipherRequest<'_>,
    plaintext: &[u8],
    ciphertext: &[u8],
    tag: Option<&[u8]>,
) -> Outcome {
    let decryption = CipherRequest {
        action: CipherAction::Decrypt,
        data: ciphertext,
        tag,
        tag_bytes: tag.map(<[u8]>::len),
        ..*request
    };
    match library.cipher(&decryption) {
        Ok(Output::Cipher { data, .. }) if *data.expose() == *plaintext => {}
        Ok(_) => return Outcome::wrong("decryption gives another plaintext"),
        Err(error) => return Outcome::rejected(&error),
    }
    let encryption = CipherRequest {
        action: CipherAction::Encrypt,
        data: plaintext,
        tag_bytes: tag.map(<[u8]>::len),
        ..*request
    };
    match library.cipher(&encryption) {
        Ok(Output::Cipher {
            data, tag: sealed, ..
        }) if *data.expose() == *ciphertext && sealed.as_deref() == tag => Outcome::Matched,
        Ok(_) => Outcome::wrong("encryption gives another ciphertext or tag"),
        Err(_) => Outcome::wrong("decryption gives the plaintext, but encryption fails"),
    }
}

/// AES in Galois/Counter Mode (GCM), or in counter with cipher block chaining
/// MAC mode (CCM).
fn authenticated(library: &Library, case: &Case<'_>, mode: &str) -> Outcome {
    let algorithm = format!("AES-{}-{mode}", case.number("keySize"));
    let (key, iv, aad) = (case.bytes("key"), case.bytes("iv"), case.bytes("aad"));
    let request = CipherRequest {
        algorithm: &algorithm,
        key: Some(&key),
        iv: Some(&iv),
        aad: nonempty(&aad),
        ..Default::default()
    };
    both_directions(
        library,
        &request,
        &case.bytes("msg"),
        &case.bytes("ct"),
        Some(&case.bytes("tag")),
    )
}

/// AES in cipher block chaining (CBC) mode, with the padding of the
/// Public-Key Cryptography Standards (PKCS) #7.
fn cbc(library: &Library, case: &Case<'_>) -> Outcome {
    let algorithm = format!("AES-{}-CBC", case.number("keySize"));
    let (key, iv) = (case.bytes("key"), case.bytes("iv"));
    let request = CipherRequest {
        algorithm: &algorithm,
        key: Some(&key),
        iv: Some(&iv),
        padding: Some(true),
        allow_unauthenticated: true,
        ..Default::default()
    };
    both_directions(
        library,
        &request,
        &case.bytes("msg"),
        &case.bytes("ct"),
        None,
    )
}

/// AES in the tweaked-codebook mode with ciphertext stealing (XTS).
/// The files give the first bytes of the 16-byte tweak, and the others are
/// zero.
fn xts(library: &Library, case: &Case<'_>) -> Outcome {
    let algorithm = format!("AES-{}-XTS", case.number("keySize") / 2);
    let key = case.bytes("key");
    let mut tweak = case.bytes("iv");
    tweak.resize(16, 0);
    let request = CipherRequest {
        algorithm: &algorithm,
        key: Some(&key),
        iv: Some(&tweak),
        purpose: Some(CipherPurpose::StorageDevice),
        allow_unauthenticated: true,
        ..Default::default()
    };
    both_directions(
        library,
        &request,
        &case.bytes("msg"),
        &case.bytes("ct"),
        None,
    )
}

/// AES key wrap for `aes_wrap_test.json`, and AES key wrap with padding (KWP)
/// for `aes_kwp_test.json`.
fn key_wrap(library: &Library, case: &Case<'_>) -> Outcome {
    let kind = if case.file.starts_with("aes_kwp_") {
        "WRAP-PAD"
    } else {
        "WRAP"
    };
    let algorithm = format!("AES-{}-{kind}", case.number("keySize"));
    let key = case.bytes("key");
    let request = CipherRequest {
        algorithm: &algorithm,
        key: Some(&key),
        purpose: Some(CipherPurpose::KeyWrap),
        ..Default::default()
    };
    both_directions(
        library,
        &request,
        &case.bytes("msg"),
        &case.bytes("ct"),
        None,
    )
}

/// Computes the tag of `request` and compares it with `tag`.
///
/// Keymason verifies full tags directly. For truncated vectors, compare the
/// published bytes with the matching prefix of the full tag.
fn mac(library: &Library, request: &MacRequest<'_>, tag: &[u8]) -> Outcome {
    let full = match library.mac(request) {
        Ok(Output::Bytes(full)) => full,
        Ok(_) => return Outcome::wrong("the output is not a tag"),
        Err(error) => return Outcome::rejected(&error),
    };
    let full = full.expose();
    if full.len() != tag.len() {
        return if full.starts_with(tag) && !tag.is_empty() {
            Outcome::Matched
        } else {
            Outcome::Rejected("the start of the full tag differs from the short tag".to_string())
        };
    }
    let verification = MacRequest {
        expected: Some(tag),
        ..*request
    };
    match library.mac(&verification) {
        Ok(Output::Verification { valid: true }) if *full == *tag => Outcome::Matched,
        Err(error) if *full != *tag => Outcome::rejected(&error),
        _ => Outcome::wrong("the tag comparison of the library disagrees with its own tag"),
    }
}

fn hmac(library: &Library, case: &Case<'_>) -> Outcome {
    let (key, data) = (case.bytes("key"), case.bytes("msg"));
    let request = MacRequest {
        algorithm: "HMAC",
        key: Some(&key),
        data: &data,
        digest: Some(file_digest(case.file).0),
        ..Default::default()
    };
    mac(library, &request, &case.bytes("tag"))
}

/// The cipher-based MAC (CMAC) with AES.
///
/// An invalid key length cannot select an AES variant. Require every variant
/// to reject the case.
fn cmac(library: &Library, case: &Case<'_>) -> Outcome {
    let (key, data, tag) = (case.bytes("key"), case.bytes("msg"), case.bytes("tag"));
    let ciphers: &[&str] = match key.len() {
        16 => &["AES-128-CBC"],
        24 => &["AES-192-CBC"],
        32 => &["AES-256-CBC"],
        _ => &["AES-128-CBC", "AES-192-CBC", "AES-256-CBC"],
    };
    let mut outcome = Outcome::wrong("no cipher runs");
    for &cipher in ciphers {
        let request = MacRequest {
            algorithm: "CMAC",
            key: Some(&key),
            data: &data,
            cipher: Some(cipher),
            ..Default::default()
        };
        outcome = mac(library, &request, &tag);
        if !matches!(outcome, Outcome::Rejected(_)) {
            break;
        }
    }
    outcome
}

/// Reads the Keccak-based MAC (KMAC) security strength in bits.
fn kmac_strength(case: &Case<'_>) -> usize {
    if case.file.starts_with("kmac128_") {
        128
    } else {
        256
    }
}

/// KMAC without a customization string.
fn kmac(library: &Library, case: &Case<'_>) -> Outcome {
    let algorithm = format!("KMAC-{}", kmac_strength(case));
    let (key, data, tag) = (case.bytes("key"), case.bytes("msg"), case.bytes("tag"));
    let request = MacRequest {
        algorithm: &algorithm,
        key: Some(&key),
        data: &data,
        output_bytes: Some(tag.len()),
        ..Default::default()
    };
    mac(library, &request, &tag)
}

/// Compares derived key material with the bytes that the file expects.
fn derived(result: Result<SecretBytes, Error>, expected: &[u8]) -> Outcome {
    match result {
        Ok(output) if *output.expose() == *expected => Outcome::Matched,
        Ok(_) => Outcome::wrong("the derived bytes differ"),
        Err(error) => Outcome::rejected(&error),
    }
}

/// The HMAC-based KDF (HKDF), with its extract step and its expand step.
fn hkdf(library: &Library, case: &Case<'_>) -> Outcome {
    let (key, salt, info) = (case.bytes("ikm"), case.bytes("salt"), case.bytes("info"));
    let request = KdfRequest {
        algorithm: "HKDF",
        output_bytes: case.number("size"),
        purpose: case
            .mode
            .approved_only()
            .then_some(KdfPurpose::KeyEstablishment),
        digest: Some(file_digest(case.file).0),
        mode: Some("EXTRACT_AND_EXPAND"),
        key: Some(&key),
        salt: nonempty(&salt),
        info: nonempty(&info),
        ..Default::default()
    };
    derived(library.derive(&request), &case.bytes("okm"))
}

/// The Password-Based KDF 2 (PBKDF2) with the HMAC of the digest in the
/// file name.
fn pbkdf2(library: &Library, case: &Case<'_>) -> Outcome {
    let (password, salt) = (case.bytes("password"), case.bytes("salt"));
    let request = KdfRequest {
        algorithm: "PBKDF2",
        output_bytes: case.number("dkLen"),
        purpose: case
            .mode
            .approved_only()
            .then_some(KdfPurpose::StorageDirectKey),
        digest: Some(file_digest(case.file).0),
        password: Some(&password),
        salt: Some(&salt),
        iterations: u32::try_from(case.number("iterationCount")).ok(),
        ..Default::default()
    };
    derived(library.derive(&request), &case.bytes("dk"))
}
