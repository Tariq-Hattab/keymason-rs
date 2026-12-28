// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reject unknown fields in `provider --run` requests so a misspelled option
//! cannot silently select a default. Version 1 encodes byte fields as hex
//! and gives them the suffix `_hex`.

use keymason::{
    AgreementRequest, AsymmetricCipherAction, AsymmetricCipherRequest, CipherAction, CipherPurpose,
    CipherRequest, DigestRequest, FfcValidation, KdfPurpose, KdfRequest, KemAction, KemRequest,
    KeyAction, KeyRequest, Library, MacRequest, Output, RandomRequest, SignatureAction,
    SignatureRequest, TlsRecord,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::Failure;
use crate::input::{self, Hex};
use crate::output::Record;

const VERSION: u32 = 1;

fn bytes(value: &Option<Hex>) -> Option<&[u8]> {
    value.as_ref().map(|hex| &hex.0[..])
}

fn pem(value: &Option<Zeroizing<String>>) -> Option<&str> {
    value.as_deref().map(String::as_str)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Digest {
    version: u32,
    algorithm: String,
    #[serde(default)]
    data_hex: Hex,
    output_bytes: Option<usize>,
}

/// Supply `expected_hex` to verify a message authentication code (MAC).
/// Omit it to generate a MAC.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mac {
    version: u32,
    algorithm: String,
    key_hex: Option<Hex>,
    derivation_id: Option<String>,
    #[serde(default)]
    data_hex: Hex,
    digest: Option<String>,
    cipher: Option<String>,
    iv_hex: Option<Hex>,
    output_bytes: Option<usize>,
    customization_hex: Option<Hex>,
    xof: Option<bool>,
    expected_hex: Option<Hex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    version: u32,
    algorithm: String,
    output_bytes: usize,
    purpose: Option<KdfPurpose>,
    digest: Option<String>,
    mac: Option<String>,
    cipher: Option<String>,
    mode: Option<String>,
    key_hex: Option<Hex>,
    secret_hex: Option<Hex>,
    password_hex: Option<Hex>,
    salt_hex: Option<Hex>,
    info_hex: Option<Hex>,
    seed_hex: Option<Hex>,
    prefix_hex: Option<Hex>,
    label_hex: Option<Hex>,
    data_hex: Option<Hex>,
    exchange_hash_hex: Option<Hex>,
    session_id_hex: Option<Hex>,
    ssh_type: Option<String>,
    iterations: Option<u32>,
    mac_output_bytes: Option<usize>,
    counter_bits: Option<i32>,
    use_length: Option<bool>,
    use_separator: Option<bool>,
    content_encryption_algorithm: Option<String>,
    party_u_hex: Option<Hex>,
    party_v_hex: Option<Hex>,
    supplemental_public_hex: Option<Hex>,
    supplemental_private_hex: Option<Hex>,
    use_key_bits: Option<bool>,
}

/// TLS record ciphers require a separate MAC key and the original header.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tls {
    mac_key_hex: Hex,
    #[serde(default)]
    aad_hex: Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cipher {
    version: u32,
    algorithm: String,
    #[serde(default)]
    action: CipherAction,
    key_hex: Option<Hex>,
    derivation_id: Option<String>,
    #[serde(default)]
    data_hex: Hex,
    iv_hex: Option<Hex>,
    aad_hex: Option<Hex>,
    tag_hex: Option<Hex>,
    tag_bytes: Option<usize>,
    padding: Option<bool>,
    cts_mode: Option<String>,
    purpose: Option<CipherPurpose>,
    #[serde(default)]
    allow_unauthenticated: bool,
    tls: Option<Tls>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Random {
    version: u32,
    algorithm: String,
    output_bytes: usize,
    strength_bits: u32,
    digest: Option<String>,
    cipher: Option<String>,
    personalization_hex: Option<Hex>,
    additional_input_hex: Option<Hex>,
    #[serde(default)]
    prediction_resistance: bool,
    #[serde(default)]
    reseed: bool,
    reseed_additional_input_hex: Option<Hex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyManagement {
    version: u32,
    algorithm: String,
    #[serde(default)]
    action: KeyAction,
    key_pem: Option<Zeroizing<String>>,
    key_hex: Option<Hex>,
    bits: Option<u32>,
    subgroup_bits: Option<u32>,
    group: Option<String>,
    ffc_validation: Option<FfcValidation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    version: u32,
    algorithm: String,
    #[serde(default)]
    action: SignatureAction,
    key_pem: Zeroizing<String>,
    #[serde(default)]
    data_hex: Hex,
    signature_hex: Option<Hex>,
    digest: Option<String>,
    padding: Option<String>,
    salt_bytes: Option<u32>,
    #[serde(default)]
    prehashed: bool,
    ffc_validation: Option<FfcValidation>,
    context_hex: Option<Hex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AsymmetricCipher {
    version: u32,
    algorithm: String,
    #[serde(default)]
    action: AsymmetricCipherAction,
    key_pem: Zeroizing<String>,
    #[serde(default)]
    data_hex: Hex,
    padding: String,
    digest: Option<String>,
    label_hex: Option<Hex>,
    purpose: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyAgreement {
    version: u32,
    algorithm: String,
    private_key_pem: Zeroizing<String>,
    peer_public_key_pem: String,
    purpose: Option<String>,
    pad: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Kem {
    version: u32,
    algorithm: String,
    #[serde(default)]
    action: KemAction,
    key_pem: Option<Zeroizing<String>>,
    key_hex: Option<Hex>,
    ciphertext_hex: Option<Hex>,
    purpose: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case")]
enum Request {
    Digest(Digest),
    Mac(Mac),
    Kdf(Box<Kdf>),
    Cipher(Cipher),
    Random(Random),
    KeyManagement(KeyManagement),
    Signature(Signature),
    AsymmetricCipher(AsymmetricCipher),
    KeyAgreement(KeyAgreement),
    Kem(Kem),
}

struct Ran<'a> {
    service: &'static str,
    algorithm: &'a str,
    output: Output,
}

fn ran<'a>(service: &'static str, algorithm: &'a str, output: Output) -> Ran<'a> {
    Ran {
        service,
        algorithm,
        output,
    }
}

impl Request {
    fn version(&self) -> u32 {
        match self {
            Self::Digest(request) => request.version,
            Self::Mac(request) => request.version,
            Self::Kdf(request) => request.version,
            Self::Cipher(request) => request.version,
            Self::Random(request) => request.version,
            Self::KeyManagement(request) => request.version,
            Self::Signature(request) => request.version,
            Self::AsymmetricCipher(request) => request.version,
            Self::KeyAgreement(request) => request.version,
            Self::Kem(request) => request.version,
        }
    }

    fn run(&self, library: &Library) -> Result<Ran<'_>, Failure> {
        Ok(match self {
            Self::Digest(request) => ran(
                "digest",
                &request.algorithm,
                Output::Bytes(library.digest(&DigestRequest {
                    algorithm: &request.algorithm,
                    data: &request.data_hex.0,
                    output_bytes: request.output_bytes,
                })?),
            ),
            Self::Mac(request) => ran(
                "mac",
                &request.algorithm,
                library.mac(&MacRequest {
                    algorithm: &request.algorithm,
                    key: bytes(&request.key_hex),
                    derivation_id: request.derivation_id.as_deref(),
                    data: &request.data_hex.0,
                    digest: request.digest.as_deref(),
                    cipher: request.cipher.as_deref(),
                    iv: bytes(&request.iv_hex),
                    output_bytes: request.output_bytes,
                    customization: bytes(&request.customization_hex),
                    xof: request.xof,
                    expected: bytes(&request.expected_hex),
                })?,
            ),
            Self::Kdf(request) => ran(
                "kdf",
                &request.algorithm,
                Output::Bytes(library.derive(&KdfRequest {
                    algorithm: &request.algorithm,
                    output_bytes: request.output_bytes,
                    purpose: request.purpose,
                    digest: request.digest.as_deref(),
                    mac: request.mac.as_deref(),
                    cipher: request.cipher.as_deref(),
                    mode: request.mode.as_deref(),
                    key: bytes(&request.key_hex),
                    secret: bytes(&request.secret_hex),
                    password: bytes(&request.password_hex),
                    salt: bytes(&request.salt_hex),
                    info: bytes(&request.info_hex),
                    seed: bytes(&request.seed_hex),
                    prefix: bytes(&request.prefix_hex),
                    label: bytes(&request.label_hex),
                    data: bytes(&request.data_hex),
                    exchange_hash: bytes(&request.exchange_hash_hex),
                    session_id: bytes(&request.session_id_hex),
                    ssh_type: request.ssh_type.as_deref(),
                    iterations: request.iterations,
                    mac_output_bytes: request.mac_output_bytes,
                    counter_bits: request.counter_bits,
                    use_length: request.use_length,
                    use_separator: request.use_separator,
                    content_encryption_algorithm: request.content_encryption_algorithm.as_deref(),
                    party_u: bytes(&request.party_u_hex),
                    party_v: bytes(&request.party_v_hex),
                    supplemental_public: bytes(&request.supplemental_public_hex),
                    supplemental_private: bytes(&request.supplemental_private_hex),
                    use_key_bits: request.use_key_bits,
                })?),
            ),
            Self::Cipher(request) => ran(
                "cipher",
                &request.algorithm,
                library.cipher(&CipherRequest {
                    algorithm: &request.algorithm,
                    action: request.action,
                    key: bytes(&request.key_hex),
                    derivation_id: request.derivation_id.as_deref(),
                    data: &request.data_hex.0,
                    iv: bytes(&request.iv_hex),
                    aad: bytes(&request.aad_hex),
                    tag: bytes(&request.tag_hex),
                    tag_bytes: request.tag_bytes,
                    padding: request.padding,
                    cts_mode: request.cts_mode.as_deref(),
                    purpose: request.purpose,
                    allow_unauthenticated: request.allow_unauthenticated,
                    tls: request.tls.as_ref().map(|tls| TlsRecord {
                        mac_key: &tls.mac_key_hex.0,
                        aad: &tls.aad_hex.0,
                    }),
                })?,
            ),
            Self::Random(request) => ran(
                "random",
                &request.algorithm,
                Output::Bytes(library.random(&RandomRequest {
                    algorithm: &request.algorithm,
                    output_bytes: request.output_bytes,
                    strength_bits: request.strength_bits,
                    digest: request.digest.as_deref(),
                    cipher: request.cipher.as_deref(),
                    personalization: bytes(&request.personalization_hex),
                    additional_input: bytes(&request.additional_input_hex),
                    prediction_resistance: request.prediction_resistance,
                    reseed: request.reseed,
                    reseed_additional_input: bytes(&request.reseed_additional_input_hex),
                })?),
            ),
            Self::KeyManagement(request) => ran(
                "key-management",
                &request.algorithm,
                library.key(&KeyRequest {
                    algorithm: &request.algorithm,
                    action: request.action,
                    key_pem: pem(&request.key_pem),
                    key: bytes(&request.key_hex),
                    bits: request.bits,
                    subgroup_bits: request.subgroup_bits,
                    group: request.group.as_deref(),
                    ffc_validation: request.ffc_validation.as_ref(),
                })?,
            ),
            Self::Signature(request) => ran(
                "signature",
                &request.algorithm,
                library.signature(&SignatureRequest {
                    algorithm: &request.algorithm,
                    action: request.action,
                    key_pem: &request.key_pem,
                    data: &request.data_hex.0,
                    signature: bytes(&request.signature_hex),
                    digest: request.digest.as_deref(),
                    padding: request.padding.as_deref(),
                    salt_bytes: request.salt_bytes,
                    prehashed: request.prehashed,
                    ffc_validation: request.ffc_validation.as_ref(),
                    context: bytes(&request.context_hex),
                })?,
            ),
            Self::AsymmetricCipher(request) => ran(
                "asymmetric-cipher",
                &request.algorithm,
                Output::Bytes(library.asymmetric_cipher(&AsymmetricCipherRequest {
                    algorithm: &request.algorithm,
                    action: request.action,
                    key_pem: &request.key_pem,
                    data: &request.data_hex.0,
                    padding: &request.padding,
                    digest: request.digest.as_deref(),
                    label: bytes(&request.label_hex),
                    purpose: request.purpose.as_deref(),
                })?),
            ),
            Self::KeyAgreement(request) => ran(
                "key-agreement",
                &request.algorithm,
                Output::Bytes(library.agree(&AgreementRequest {
                    algorithm: &request.algorithm,
                    private_key_pem: &request.private_key_pem,
                    peer_public_key_pem: &request.peer_public_key_pem,
                    purpose: request.purpose.as_deref(),
                    pad: request.pad,
                })?),
            ),
            Self::Kem(request) => ran(
                "kem",
                &request.algorithm,
                library.kem(&KemRequest {
                    algorithm: &request.algorithm,
                    action: request.action,
                    key_pem: pem(&request.key_pem),
                    key: bytes(&request.key_hex),
                    ciphertext: bytes(&request.ciphertext_hex),
                    purpose: request.purpose.as_deref(),
                })?,
            ),
        })
    }
}

fn result(output: &Output) -> Result<Record, Failure> {
    let kind = |name| Record::new().text("kind", name);
    Ok(match output {
        Output::Bytes(data) => kind("bytes").hex("data_hex", &data.expose()),
        Output::Cipher {
            data,
            iv,
            tag,
            derivation_id,
        } => kind("cipher")
            .hex("data_hex", &data.expose())
            .hex_if("iv_hex", iv.as_deref())
            .hex_if("tag_hex", tag.as_deref())
            .text_if("derivation_id", derivation_id.as_deref()),
        Output::Mac {
            tag,
            iv,
            derivation_id,
        } => kind("mac")
            .hex("tag_hex", &tag.expose())
            .hex("iv_hex", iv)
            .text("derivation_id", derivation_id),
        Output::KeyPair {
            private_key_pem,
            public_key_pem,
            ffc_validation,
        } => {
            let record = kind("key-pair")
                .text("private_key_pem", &private_key_pem.expose())
                .text("public_key_pem", public_key_pem);
            match ffc_validation {
                Some(validation) => record.value("ffc_validation", validation)?,
                None => record,
            }
        }
        Output::PublicKey { public_key_pem } => {
            kind("public-key").text("public_key_pem", public_key_pem)
        }
        Output::RawKeyPair {
            private_key,
            public_key,
        } => kind("raw-key-pair")
            .hex("private_key_hex", &private_key.expose())
            .hex("public_key_hex", public_key),
        Output::RawPublicKey { public_key } => {
            kind("raw-public-key").hex("public_key_hex", public_key)
        }
        Output::Parameters {
            parameters_pem,
            ffc_validation,
        } => {
            let record = kind("parameters").text("parameters_pem", parameters_pem);
            match ffc_validation {
                Some(validation) => record.value("ffc_validation", validation)?,
                None => record,
            }
        }
        Output::Verification { valid } => kind("verification").flag("valid", *valid),
        Output::KeyValidation { valid, key_bits } => kind("key-validation")
            .flag("valid", *valid)
            .number("key_bits", u64::from(*key_bits)),
        Output::Encapsulation {
            ciphertext,
            shared_secret,
        } => kind("encapsulation")
            .hex("ciphertext_hex", ciphertext)
            .hex("shared_secret_hex", &shared_secret.expose()),
    })
}

/// Runs a version 1 JSON request and prints its result.
///
/// # Errors
/// Malformed requests and unsupported versions return a usage error.
/// A library rejection fails the operation. A signature mismatch prints
/// `"valid":false` and returns a failure status.
pub(crate) fn run(library: &Library, text: &[u8]) -> Result<(), Failure> {
    let request: Request =
        serde_json::from_slice(text).map_err(|error| input::json_failure("The request", &error))?;
    if request.version() != VERSION {
        return Err(Failure::usage(format!(
            "The request has version {}. This program runs version {VERSION}.",
            request.version()
        )));
    }
    let ran = request.run(library)?;
    let valid = !matches!(ran.output, Output::Verification { valid: false });
    Record::new()
        .text("status", if valid { "ok" } else { "error" })
        .text("operation", "provider-run")
        .number("request_version", u64::from(VERSION))
        .text("service", ran.service)
        .text("algorithm", ran.algorithm)
        .record("result", result(&ran.output)?)
        .emit()?;
    if valid {
        Ok(())
    } else {
        Err(Failure::reported())
    }
}
