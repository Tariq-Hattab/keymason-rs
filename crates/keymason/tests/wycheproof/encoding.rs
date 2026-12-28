// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wrap the raw and binary keys from the test vectors in PEM without
//! decoding them first. The library must see malformed keys unchanged.

/// The object identifier of an elliptic curve (EC) public key, `ecPublicKey`.
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// Map elliptic curve Diffie-Hellman (ECDH) test vector names to encoded
/// object identifiers and field widths in bytes.
const CURVES: [(&str, &[u8], usize); 16] = [
    ("secp224r1", &[0x2b, 0x81, 0x04, 0x00, 0x21], 28),
    (
        "secp256r1",
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        32,
    ),
    ("secp256k1", &[0x2b, 0x81, 0x04, 0x00, 0x0a], 32),
    ("secp384r1", &[0x2b, 0x81, 0x04, 0x00, 0x22], 48),
    ("secp521r1", &[0x2b, 0x81, 0x04, 0x00, 0x23], 66),
    (
        "brainpoolP224r1",
        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x05],
        28,
    ),
    (
        "brainpoolP256r1",
        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
        32,
    ),
    (
        "brainpoolP320r1",
        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x09],
        40,
    ),
    (
        "brainpoolP384r1",
        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b],
        48,
    ),
    (
        "brainpoolP512r1",
        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d],
        64,
    ),
    ("sect283k1", &[0x2b, 0x81, 0x04, 0x00, 0x10], 36),
    ("sect283r1", &[0x2b, 0x81, 0x04, 0x00, 0x11], 36),
    ("sect409k1", &[0x2b, 0x81, 0x04, 0x00, 0x24], 52),
    ("sect409r1", &[0x2b, 0x81, 0x04, 0x00, 0x25], 52),
    ("sect571k1", &[0x2b, 0x81, 0x04, 0x00, 0x26], 72),
    ("sect571r1", &[0x2b, 0x81, 0x04, 0x00, 0x27], 72),
];

/// Encodes the object identifier for a parameter set such as `ML-KEM-768`
/// or `ML-DSA-65` without the tag and length.
pub(crate) fn parameter_set_identifier(name: &str) -> [u8; 9] {
    let last = match name {
        "ML-KEM-512" => [0x04, 0x01],
        "ML-KEM-768" => [0x04, 0x02],
        "ML-KEM-1024" => [0x04, 0x03],
        "ML-DSA-44" => [0x03, 0x11],
        "ML-DSA-65" => [0x03, 0x12],
        "ML-DSA-87" => [0x03, 0x13],
        other => panic!("no object identifier for parameter set {other}"),
    };
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, last[0], last[1]]
}

/// One DER element: the tag, the length and the content.
fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    if content.len() < 0x80 {
        encoded.push(content.len() as u8);
    } else {
        let length = content.len().to_be_bytes();
        let length = &length[length.iter().take_while(|byte| **byte == 0).count()..];
        encoded.push(0x80 | length.len() as u8);
        encoded.extend_from_slice(length);
    }
    encoded.extend_from_slice(content);
    encoded
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    element(0x30, &parts.concat())
}

/// Use version 0 of `PrivateKeyInfo` for Public-Key Cryptography Standards
/// (PKCS) #8.
fn private_key_info(algorithm: &[u8], private_key: &[u8]) -> Vec<u8> {
    sequence(&[&[0x02, 0x01, 0x00], algorithm, &element(0x04, private_key)])
}

/// Strip leading zero bytes from the ECDH scalar and left-pad it to the
/// curve's field width. Oversized scalars reach the decoder without truncation.
pub(crate) fn ec_private_key(curve: &str, scalar: &[u8]) -> Vec<u8> {
    let (_, identifier, field_bytes) = CURVES
        .iter()
        .find(|(name, _, _)| *name == curve)
        .unwrap_or_else(|| panic!("no object identifier for curve {curve}"));
    let digits = &scalar[scalar.iter().take_while(|byte| **byte == 0).count()..];
    let mut padded = vec![0; field_bytes.saturating_sub(digits.len())];
    padded.extend_from_slice(digits);
    let algorithm = sequence(&[&element(0x06, EC_PUBLIC_KEY), &element(0x06, identifier)]);
    let key = sequence(&[&[0x02, 0x01, 0x01], &element(0x04, &padded)]);
    private_key_info(&algorithm, &key)
}

/// Encode only the seed in `PrivateKeyInfo`.
pub(crate) fn seed_private_key(parameter_set: &str, seed: &[u8]) -> Vec<u8> {
    let algorithm = sequence(&[&element(0x06, &parameter_set_identifier(parameter_set))]);
    private_key_info(&algorithm, &element(0x80, seed))
}

/// Encode the expanded key without its seed.
pub(crate) fn expanded_private_key(parameter_set: &str, key: &[u8]) -> Vec<u8> {
    let algorithm = sequence(&[&element(0x06, &parameter_set_identifier(parameter_set))]);
    private_key_info(&algorithm, &element(0x04, key))
}

/// Wrap the raw public key in `SubjectPublicKeyInfo`.
pub(crate) fn raw_public_key(parameter_set: &str, key: &[u8]) -> Vec<u8> {
    let algorithm = sequence(&[&element(0x06, &parameter_set_identifier(parameter_set))]);
    let mut bits = vec![0];
    bits.extend_from_slice(key);
    sequence(&[&algorithm, &element(0x03, &bits)])
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let indexes = [
            group[0] >> 2,
            ((group[0] & 0x03) << 4) | (group[1] >> 4),
            ((group[1] & 0x0f) << 2) | (group[2] >> 6),
            group[2] & 0x3f,
        ];
        for (position, index) in indexes.into_iter().enumerate() {
            text.push(if position <= chunk.len() {
                char::from(ALPHABET[usize::from(index)])
            } else {
                '='
            });
        }
    }
    text
}

/// One PEM object with the label `label`, in lines of 64 characters.
fn pem(label: &str, der: &[u8]) -> String {
    let body = base64(der);
    let mut text = format!("-----BEGIN {label}-----\n");
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        text.push_str(line);
        text.push('\n');
        rest = tail;
    }
    text.push_str(&format!("-----END {label}-----\n"));
    text
}

/// The PEM form of a `SubjectPublicKeyInfo`.
pub(crate) fn public_pem(der: &[u8]) -> String {
    pem("PUBLIC KEY", der)
}

/// The PEM form of a `PrivateKeyInfo`.
pub(crate) fn private_pem(der: &[u8]) -> String {
    pem("PRIVATE KEY", der)
}

/// Ignore whitespace when comparing PEM text.
pub(crate) fn same_pem(left: &str, right: &str) -> bool {
    let visible = |text: &str| -> String { text.split_whitespace().collect() };
    visible(left) == visible(right)
}
