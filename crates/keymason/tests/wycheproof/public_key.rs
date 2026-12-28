// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use keymason::{
    AgreementRequest, AsymmetricCipherAction, AsymmetricCipherRequest, KemAction, KemRequest,
    KeyAction, KeyRequest, Library, Output, SignatureAction, SignatureRequest,
};
use openssl::bn::{BigNum, BigNumContext};

use crate::encoding::{
    ec_private_key, expanded_private_key, private_pem, public_pem, raw_public_key, same_pem,
    seed_private_key,
};
use crate::harness::{Case, Outcome, Rule, Suite, no_rule};

pub(crate) static SUITES: [Suite; 11] = [
    Suite {
        name: "ECDSA",
        covers: |file| file.starts_with("ecdsa_"),
        rule: ecdsa_rule,
        run: ecdsa,
    },
    Suite {
        name: "EdDSA",
        covers: |file| file.starts_with("ed25519_") || file.starts_with("ed448_"),
        rule: no_rule,
        run: eddsa,
    },
    Suite {
        name: "RSA PKCS #1 v1.5 verification",
        covers: |file| file.starts_with("rsa_signature_"),
        rule: rsa_verification_rule,
        run: rsa_pkcs1_verification,
    },
    Suite {
        name: "RSA PKCS #1 v1.5 signing",
        covers: |file| file.starts_with("rsa_pkcs1_") && file.ends_with("_sig_gen_test.json"),
        rule: rsa_signing_rule,
        run: rsa_pkcs1_signing,
    },
    Suite {
        name: "RSA-PSS",
        covers: |file| file.starts_with("rsa_pss_"),
        rule: rsa_verification_rule,
        run: rsa_pss_verification,
    },
    Suite {
        name: "RSA-OAEP",
        covers: |file| file.starts_with("rsa_oaep_") || file.starts_with("rsa_three_primes_oaep_"),
        rule: rsa_oaep_rule,
        run: rsa_oaep,
    },
    Suite {
        name: "ECDH",
        covers: |file| file.starts_with("ecdh_"),
        rule: ecdh_rule,
        run: ecdh,
    },
    Suite {
        name: "X25519 and X448",
        covers: |file| file.starts_with("x25519_") || file.starts_with("x448_"),
        rule: montgomery_rule,
        run: montgomery,
    },
    Suite {
        name: "ML-KEM",
        covers: |file| file.starts_with("mlkem_"),
        rule: no_rule,
        run: ml_kem,
    },
    Suite {
        name: "ML-DSA verification",
        covers: |file| file.starts_with("mldsa_") && file.contains("_verify_"),
        rule: no_rule,
        run: ml_dsa_verification,
    },
    Suite {
        name: "ML-DSA signing",
        covers: |file| file.starts_with("mldsa_") && file.contains("_sign_"),
        rule: no_rule,
        run: ml_dsa_signing,
    },
];

static CURVE: Rule = Rule {
    text: "approved-only mode has no service for this curve",
    messages: &[
        "EC group is outside the approved service scope",
        "could not decode exactly one key",
    ],
};

/// OpenSSL reports a decode failure both for invalid curve parameters
/// and for an unrecognized curve under the approved-only policy.
/// Both failures occur before Keymason checks the parameter encoding.
static NAMED_CURVE: Rule = Rule {
    text: "an elliptic curve key names its curve (RFC 5480 section 2.1.1), so no mode takes \
           a key with explicit curve parameters",
    messages: &["must name its curve", "could not decode exactly one key"],
};

static MONTGOMERY: Rule = Rule {
    text: "approved-only mode has no X25519 and no X448",
    messages: &[
        "outside certificate #5586's approved scope",
        "could not decode exactly one key",
    ],
};

static RSA_SIGNATURE_SIZE: Rule = Rule {
    text: "approved-only RSA signatures take a modulus of 2048, 3072 or 4096 bits, and one of \
           1024 bits to verify",
    messages: &["outside certificate #5586's listed service sizes"],
};

static RSA_SMALL_MODULUS: Rule = Rule {
    text: "approved-only mode takes no RSA private key below 2048 bits",
    messages: &["requires a modulus of at least 2048 bits"],
};

static RSA_SMALL_EXPONENT: Rule = Rule {
    text: "approved-only mode takes no RSA key with a public exponent below 65537",
    messages: &[
        "Public key validation failed",
        "Private key validation failed",
    ],
};

static RSA_PRIMES: Rule = Rule {
    text: "approved-only mode takes no RSA key with more than two primes",
    messages: &["Private key validation failed"],
};

static RSA_PRIVATE_EXPONENT: Rule = Rule {
    text: "approved-only mode takes no RSA private exponent that reaches the least common \
           multiple of p - 1 and q - 1 (NIST SP 800-56B Rev. 2)",
    messages: &["Private key validation failed"],
};

static RSA_SHA1_SIGNING: Rule = Rule {
    text: "approved-only mode makes no SHA-1 signature",
    messages: &["does not generate SHA-1 signatures"],
};

static RSA_PSS_SALT: Rule = Rule {
    text: "approved-only RSA-PSS takes no salt longer than the digest",
    messages: &["requires a salt no longer than the digest"],
};

static RSA_TRANSPORT_SIZE: Rule = Rule {
    text: "Keymason allows 2048, 3072, 4096 or 6144 bits for approved-only RSA key transport",
    messages: &[
        "-bit keys for RSA key transport. Supported key sizes are 2048, 3072, 4096, 6144 bits.",
    ],
};

/// Map the vector's digest name to the spelling Keymason accepts and the
/// output length in bytes.
fn digest(name: &str) -> (&'static str, usize) {
    match name {
        "SHA-1" => ("SHA1", 20),
        "SHA-224" => ("SHA2-224", 28),
        "SHA-256" => ("SHA2-256", 32),
        "SHA-384" => ("SHA2-384", 48),
        "SHA-512" => ("SHA2-512", 64),
        "SHA-512/224" => ("SHA2-512/224", 28),
        "SHA-512/256" => ("SHA2-512/256", 32),
        "SHA3-224" => ("SHA3-224", 28),
        "SHA3-256" => ("SHA3-256", 32),
        "SHA3-384" => ("SHA3-384", 48),
        "SHA3-512" => ("SHA3-512", 64),
        other => panic!("no library name for the digest {other}"),
    }
}

/// The parameter set in the name of a post-quantum vector file, such as
/// `ML-KEM-768` for `mlkem_768_test.json`.
fn parameter_set(file: &str) -> String {
    let mut parts = file.split('_');
    let family = match parts.next() {
        Some("mlkem") => "ML-KEM",
        Some("mldsa") => "ML-DSA",
        _ => panic!("{file}: not a post-quantum file"),
    };
    format!("{family}-{}", parts.next().unwrap_or_default())
}

fn approved_only(case: &Case<'_>, rule: &'static Rule) -> Option<&'static Rule> {
    case.mode.approved_only().then_some(rule)
}

fn ecdsa_rule(case: &Case<'_>) -> Option<&'static Rule> {
    let curve = case.group["publicKey"]["curve"]
        .as_str()
        .unwrap_or_default();
    let approved = [
        "secp192r1",
        "secp224r1",
        "secp256r1",
        "secp384r1",
        "secp521r1",
    ]
    .contains(&curve);
    approved_only(case, &CURVE).filter(|_| !approved)
}

fn ecdh_rule(case: &Case<'_>) -> Option<&'static Rule> {
    let curve = case.text("curve");
    let approved = curve.starts_with("sect") || (curve.starts_with("secp") && curve != "secp256k1");
    // Keymason checks the private key first. A disallowed curve can therefore
    // mask a problem with the peer key.
    approved_only(case, &CURVE)
        .filter(|_| !approved)
        .or_else(|| {
            case.flags()
                .contains(&"UnnamedCurve")
                .then_some(&NAMED_CURVE)
        })
}

fn montgomery_rule(case: &Case<'_>) -> Option<&'static Rule> {
    approved_only(case, &MONTGOMERY)
}

/// Whether the RSA key of the group has a public exponent below 65537.
fn small_exponent(case: &Case<'_>) -> bool {
    ["publicKey", "privateKey"]
        .iter()
        .filter_map(|key| case.group[*key]["publicExponent"].as_str())
        .any(|exponent| u64::from_str_radix(exponent, 16).is_ok_and(|value| value < 65_537))
}

thread_local! {
    /// Reuse the decoder across RSA groups on this thread.
    static DECODER: Library = Library::unrestricted()
        .unwrap_or_else(|error| panic!("cannot open the unrestricted library: {error}"));
}

/// Whether the private exponent `d` of the RSA key of the group reaches the
/// least common multiple of `p - 1` and `q - 1`, for the primes `p` and `q`.
///
/// That holds when `d` times the greatest common divisor of `p - 1` and
/// `q - 1` is at least their product.
fn private_exponent_reaches_bound(case: &Case<'_>) -> bool {
    let pem = private_pem(&case.bytes("privateKeyPkcs8"));
    let reaches = || {
        let key = DECODER
            .with(|library| library.decode_private_key(pem.as_bytes()))
            .ok()?
            .rsa()
            .ok()?;
        let mut context = BigNumContext::new().ok()?;
        let (mut p, mut q) = (key.p()?.to_owned().ok()?, key.q()?.to_owned().ok()?);
        p.sub_word(1).ok()?;
        q.sub_word(1).ok()?;
        let mut divisor = BigNum::new().ok()?;
        divisor.gcd(&p, &q, &mut context).ok()?;
        let mut product = BigNum::new().ok()?;
        product.checked_mul(&p, &q, &mut context).ok()?;
        let mut scaled = BigNum::new().ok()?;
        scaled.checked_mul(key.d(), &divisor, &mut context).ok()?;
        Some(scaled >= product)
    };
    reaches().unwrap_or_else(|| panic!("{}: cannot read the RSA key of a group", case.file))
}

fn rsa_verification_rule(case: &Case<'_>) -> Option<&'static Rule> {
    if small_exponent(case) {
        return approved_only(case, &RSA_SMALL_EXPONENT);
    }
    if ![1024, 2048, 3072, 4096].contains(&case.number("keySize")) {
        return approved_only(case, &RSA_SIGNATURE_SIZE);
    }
    approved_only(case, &RSA_PSS_SALT)
        .filter(|_| case.has("sLen") && case.number("sLen") > digest(case.text("sha")).1)
}

fn rsa_signing_rule(case: &Case<'_>) -> Option<&'static Rule> {
    if case.number("keySize") < 2048 {
        return approved_only(case, &RSA_SMALL_MODULUS);
    }
    if small_exponent(case) {
        return approved_only(case, &RSA_SMALL_EXPONENT);
    }
    if case.text("sha") == "SHA-1" {
        return approved_only(case, &RSA_SHA1_SIGNING);
    }
    approved_only(case, &RSA_PRIVATE_EXPONENT).filter(|_| private_exponent_reaches_bound(case))
}

fn rsa_oaep_rule(case: &Case<'_>) -> Option<&'static Rule> {
    match case.number("keySize") {
        2048 | 3072 | 4096 | 6144 => {}
        bits if bits < 2048 => return approved_only(case, &RSA_SMALL_MODULUS),
        _ => return approved_only(case, &RSA_TRANSPORT_SIZE),
    }
    if case.group["privateKey"]["otherPrimeInfos"].is_array() {
        return approved_only(case, &RSA_PRIMES);
    }
    approved_only(case, &RSA_PRIVATE_EXPONENT).filter(|_| private_exponent_reaches_bound(case))
}

/// Runs a signature verification. A signature that does not verify counts as
/// rejected, like an error.
fn verification(library: &Library, request: &SignatureRequest<'_>) -> Outcome {
    match library.signature(request) {
        Ok(Output::Verification { valid: true }) => Outcome::Matched,
        Ok(Output::Verification { valid: false }) => {
            Outcome::Rejected("the signature does not verify".to_string())
        }
        Ok(_) => Outcome::wrong("the output is not a verification result"),
        Err(error) => Outcome::rejected(&error),
    }
}

/// Read the group's public key using Distinguished Encoding Rules (DER). The
/// case supplies the signature and `request` selects the verification
/// parameters.
fn group_key_verification(
    library: &Library,
    case: &Case<'_>,
    request: &SignatureRequest<'_>,
) -> Outcome {
    let key = public_pem(&case.bytes("publicKeyDer"));
    let (message, signature) = (case.bytes("msg"), case.bytes("sig"));
    let request = SignatureRequest {
        action: SignatureAction::Verify,
        key_pem: &key,
        data: &message,
        signature: Some(&signature),
        ..*request
    };
    verification(library, &request)
}

/// The Elliptic Curve Digital Signature Algorithm (ECDSA), with signatures
/// in DER.
fn ecdsa(library: &Library, case: &Case<'_>) -> Outcome {
    let request = SignatureRequest {
        algorithm: "ECDSA",
        digest: Some(digest(case.text("sha")).0),
        ..Default::default()
    };
    group_key_verification(library, case, &request)
}

/// The Edwards-curve Digital Signature Algorithm (EdDSA): Ed25519 and Ed448.
fn eddsa(library: &Library, case: &Case<'_>) -> Outcome {
    let request = SignatureRequest {
        algorithm: if case.file.starts_with("ed25519_") {
            "ED25519"
        } else {
            "ED448"
        },
        ..Default::default()
    };
    group_key_verification(library, case, &request)
}

/// Verify RSA signatures with Public-Key Cryptography Standards (PKCS) #1 v1.5
/// padding.
fn rsa_pkcs1_verification(library: &Library, case: &Case<'_>) -> Outcome {
    let request = SignatureRequest {
        algorithm: "RSA",
        digest: Some(digest(case.text("sha")).0),
        padding: Some("pkcs1"),
        ..Default::default()
    };
    group_key_verification(library, case, &request)
}

/// PKCS #1 v1.5 signing is deterministic. Compare each signature directly with
/// the published bytes.
fn rsa_pkcs1_signing(library: &Library, case: &Case<'_>) -> Outcome {
    let key = private_pem(&case.bytes("privateKeyPkcs8"));
    let message = case.bytes("msg");
    let request = SignatureRequest {
        algorithm: "RSA",
        action: SignatureAction::Sign,
        key_pem: &key,
        data: &message,
        digest: Some(digest(case.text("sha")).0),
        padding: Some("pkcs1"),
        ..Default::default()
    };
    match library.signature(&request) {
        Ok(Output::Bytes(signature)) if *signature.expose() == *case.bytes("sig") => {
            Outcome::Matched
        }
        Ok(_) => Outcome::wrong("the signature differs"),
        Err(error) => Outcome::rejected(&error),
    }
}

/// Verifies a signature of the RSA Probabilistic Signature Scheme (PSS).
///
/// Only the `params` files use `RSA-PSS` keys with embedded parameters. The
/// other files supply plain RSA keys.
fn rsa_pss_verification(library: &Library, case: &Case<'_>) -> Outcome {
    let request = SignatureRequest {
        algorithm: if case.text("type") == "RsassaPssWithParametersVerify" {
            "RSA-PSS"
        } else {
            "RSA"
        },
        digest: Some(digest(case.text("sha")).0),
        padding: Some("pss"),
        salt_bytes: u32::try_from(case.number("sLen")).ok(),
        ..Default::default()
    };
    group_key_verification(library, case, &request)
}

/// Decrypts with RSA and Optimal Asymmetric Encryption Padding (OAEP).
fn rsa_oaep(library: &Library, case: &Case<'_>) -> Outcome {
    let key = private_pem(&case.bytes("privateKeyPkcs8"));
    let (ciphertext, label) = (case.bytes("ct"), case.optional("label"));
    let request = AsymmetricCipherRequest {
        algorithm: "RSA",
        action: AsymmetricCipherAction::Decrypt,
        key_pem: &key,
        data: &ciphertext,
        padding: "oaep",
        digest: Some(digest(case.text("sha")).0),
        label: label.as_deref(),
        purpose: case.mode.approved_only().then_some("key-transport"),
    };
    match library.asymmetric_cipher(&request) {
        Ok(plaintext) if *plaintext.expose() == *case.bytes("msg") => Outcome::Matched,
        Ok(_) => Outcome::wrong("decryption gives another plaintext"),
        Err(error) => Outcome::rejected(&error),
    }
}

/// Runs a key agreement with the peer key of the case, and compares the
/// shared secret with the file.
fn agreement(library: &Library, case: &Case<'_>, algorithm: &str, private: &str) -> Outcome {
    let peer = public_pem(&case.bytes("public"));
    let request = AgreementRequest {
        algorithm,
        private_key_pem: private,
        peer_public_key_pem: &peer,
        purpose: case
            .mode
            .approved_only()
            .then_some("ephemeral-key-establishment"),
        pad: None,
    };
    match library.agree(&request) {
        Ok(shared) if *shared.expose() == *case.bytes("shared") => Outcome::Matched,
        Ok(_) => Outcome::wrong("the shared secret differs"),
        Err(error) => Outcome::rejected(&error),
    }
}

/// Elliptic curve Diffie-Hellman (ECDH) vectors provide only the private
/// scalar. Use the group's curve to construct the PKCS #8 key.
fn ecdh(library: &Library, case: &Case<'_>) -> Outcome {
    let private = private_pem(&ec_private_key(case.text("curve"), &case.bytes("private")));
    agreement(library, case, "ECDH", &private)
}

/// X25519 and X448, the key agreements on the Montgomery curves.
fn montgomery(library: &Library, case: &Case<'_>) -> Outcome {
    let algorithm = if case.file.starts_with("x25519_") {
        "X25519"
    } else {
        "X448"
    };
    let private = private_pem(&case.bytes("private"));
    agreement(library, case, algorithm, &private)
}

/// Imports a post-quantum private key and returns its public key as PEM.
///
/// Require the imported private key to reproduce the vector's raw public key
/// in `field`.
fn public_key_of(
    library: &Library,
    case: &Case<'_>,
    set: &str,
    private: &str,
    field: &str,
) -> Result<String, Outcome> {
    let request = KeyRequest {
        algorithm: set,
        action: KeyAction::ExportPublic,
        key_pem: Some(private),
        ..Default::default()
    };
    let public = match library.key(&request) {
        Ok(Output::PublicKey { public_key_pem }) => public_key_pem,
        Ok(_) => return Err(Outcome::wrong("the output is not a public key")),
        Err(error) => return Err(Outcome::rejected(&error)),
    };
    match case.optional(field) {
        Some(raw) if !same_pem(&public, &public_pem(&raw_public_key(set, &raw))) => {
            Err(Outcome::wrong("the public key of the private key differs"))
        }
        _ => Ok(public),
    }
}

/// The Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).
///
/// Wrap both seed and expanded private keys in PKCS #8. Raw public keys need a
/// `SubjectPublicKeyInfo` wrapper.
fn ml_kem(library: &Library, case: &Case<'_>) -> Outcome {
    let set = parameter_set(case.file);
    let purpose = case.mode.approved_only().then_some("key-establishment");
    if case.file.contains("_encaps_") {
        // Only the invalid cases run. Each one gives an encapsulation key
        // that the library must reject.
        let key = public_pem(&raw_public_key(&set, &case.bytes("ek")));
        let request = KemRequest {
            algorithm: &set,
            action: KemAction::Encapsulate,
            key_pem: Some(&key),
            purpose,
            ..Default::default()
        };
        return match library.kem(&request) {
            Ok(_) => Outcome::wrong("the library encapsulates to the key"),
            Err(error) => Outcome::rejected(&error),
        };
    }
    let private = if case.has("seed") {
        private_pem(&seed_private_key(&set, &case.bytes("seed")))
    } else {
        private_pem(&expanded_private_key(&set, &case.bytes("dk")))
    };
    if let Err(outcome) = public_key_of(library, case, &set, &private, "ek") {
        return outcome;
    }
    if case.file.contains("_keygen_seed_") {
        // OpenSSL exposes the expanded decapsulation key even when the input
        // contains only a seed.
        let expanded = library
            .decode_private_key(private.as_bytes())
            .map_err(|error| error.message().to_string())
            .and_then(|key| key.raw_private_key().map_err(|error| error.to_string()));
        return match expanded {
            Ok(expanded) if expanded == case.bytes("dk") => Outcome::Matched,
            Ok(_) => Outcome::wrong("the expanded decapsulation key differs"),
            Err(message) => Outcome::Rejected(message),
        };
    }
    let ciphertext = case.bytes("c");
    let request = KemRequest {
        algorithm: &set,
        action: KemAction::Decapsulate,
        key_pem: Some(&private),
        ciphertext: Some(&ciphertext),
        purpose,
        ..Default::default()
    };
    match (library.kem(&request), case.optional("K")) {
        (Ok(Output::Bytes(shared)), Some(expected)) if *shared.expose() == *expected => {
            Outcome::Matched
        }
        (Ok(_), _) => Outcome::wrong("the shared secret differs"),
        (Err(error), _) => Outcome::rejected(&error),
    }
}

/// Verifies a signature of the Module-Lattice-Based Digital Signature
/// Algorithm (ML-DSA) with the raw public key of the group.
fn ml_dsa_verification(library: &Library, case: &Case<'_>) -> Outcome {
    let set = parameter_set(case.file);
    let key = public_pem(&raw_public_key(&set, &case.bytes("publicKey")));
    let (message, context) = (case.bytes("msg"), case.optional("ctx"));
    let signature = case.bytes("sig");
    let request = SignatureRequest {
        algorithm: &set,
        action: SignatureAction::Verify,
        key_pem: &key,
        data: &message,
        signature: Some(&signature),
        context: context.as_deref(),
        ..Default::default()
    };
    verification(library, &request)
}

/// Exercise both seed and expanded ML-DSA private keys.
///
/// Signing the same message twice can yield different signatures. Check
/// the public key derived from the imported private key and verify both
/// the Wycheproof signature and the new signature.
fn ml_dsa_signing(library: &Library, case: &Case<'_>) -> Outcome {
    let set = parameter_set(case.file);
    let private = if case.has("privateSeed") {
        private_pem(&seed_private_key(&set, &case.bytes("privateSeed")))
    } else {
        private_pem(&expanded_private_key(&set, &case.bytes("privateKey")))
    };
    let public = match public_key_of(library, case, &set, &private, "publicKey") {
        Ok(public) => public,
        Err(outcome) => return outcome,
    };
    let (message, context) = (case.bytes("msg"), case.optional("ctx"));
    let request = SignatureRequest {
        algorithm: &set,
        data: &message,
        context: context.as_deref(),
        ..Default::default()
    };
    let signing = SignatureRequest {
        action: SignatureAction::Sign,
        key_pem: &private,
        ..request
    };
    let signature = match library.signature(&signing) {
        Ok(Output::Bytes(signature)) => signature,
        Ok(_) => return Outcome::wrong("the output is not a signature"),
        Err(error) => return Outcome::rejected(&error),
    };
    let Some(published) = case.optional("sig") else {
        return Outcome::wrong("the library signs a case that gives no signature");
    };
    for (signature, wrong) in [
        (&*signature.expose(), "the new signature does not verify"),
        (&*published, "the signature of the file does not verify"),
    ] {
        let verifying = SignatureRequest {
            action: SignatureAction::Verify,
            key_pem: &public,
            signature: Some(signature),
            ..request
        };
        if !matches!(verification(library, &verifying), Outcome::Matched) {
            return Outcome::wrong(wrong);
        }
    }
    Outcome::Matched
}
