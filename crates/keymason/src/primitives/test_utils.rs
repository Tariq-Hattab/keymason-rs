// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fmt;

use openssl::pkey::{PKey, Private};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::primitives::parameters::Parameters;
use crate::primitives::public_key::key;
use crate::primitives::{Context, ServiceResult, maximum_input};

pub(crate) fn request<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).unwrap()
}

pub(crate) fn context(approved_only: bool) -> Context {
    if approved_only {
        crate::provider::init::ensure_test_fips_initialized();
    }
    Context::new(approved_only).unwrap()
}

pub(crate) fn bytes(result: ServiceResult) -> crate::util::secret_memory::SecretBytes {
    match result {
        ServiceResult::Bytes { data_hex } => data_hex.decode(maximum_input().unwrap()).unwrap(),
        _ => panic!("Expected a byte result"),
    }
}

pub(crate) fn key_pair(
    context: &Context,
    algorithm: &str,
    group: Option<&str>,
    bits: Option<u32>,
) -> (Zeroizing<String>, String) {
    let result = key::execute(
        &key::Request {
            algorithm: algorithm.into(),
            action: key::Action::Generate,
            key_pem: None,
            key_hex: None,
            bits,
            subgroup_bits: if algorithm == "DSA" { Some(256) } else { None },
            group: group.map(str::to_string),
            ffc_validation: None,
        },
        context,
    )
    .unwrap();
    match result {
        ServiceResult::KeyPair {
            private_key_pem,
            public_key_pem,
            ..
        } => (private_key_pem, public_key_pem),
        _ => panic!("Expected generated key pair"),
    }
}

#[derive(Deserialize)]
pub(crate) struct Source {
    pub(crate) id: String,
    pub(crate) url: String,
    pub(crate) sha256: String,
}

/// Modulus or domain size, read from the PEM for test expectations only.
pub(crate) fn key_bits(pem: &str) -> u32 {
    if pem.contains("PRIVATE") {
        openssl::pkey::PKey::private_key_from_pem(pem.as_bytes())
            .unwrap()
            .bits()
    } else {
        openssl::pkey::PKey::public_key_from_pem(pem.as_bytes())
            .unwrap()
            .bits()
    }
}

#[derive(Deserialize)]
pub(crate) struct PostQuantumVectors {
    pub(crate) sources: Vec<Source>,
    pub(crate) ml_kem_decapsulation: Vec<Value>,
    pub(crate) slh_dsa_signatures: Vec<Value>,
    pub(crate) hash_eddsa: Vec<Value>,
    pub(crate) context_signatures: Vec<Value>,
}

pub(crate) fn post_quantum_vectors() -> PostQuantumVectors {
    let vectors: PostQuantumVectors = serde_json::from_str(include_str!(
        "../../tests/vectors/published-post-quantum-services.json"
    ))
    .expect("published post-quantum vectors");
    let sources: Vec<(&str, &str)> = vectors
        .sources
        .iter()
        .map(|source| (source.id.as_str(), source.sha256.as_str()))
        .collect();
    assert_eq!(
        sources,
        [
            (
                "evppkey_ml_kem_encap_decap.txt",
                "fb68a732b1d93322c3d7ec9c3673961fc01b360adbb843ad7ff77dce39b81576"
            ),
            (
                "evppkey_slh_dsa_siggen.txt",
                "b2679fc0baf9323add19f5f58d6027d77aed28595823ace5a3ec39e0a92f6579"
            ),
            (
                "evppkey_ecx_sigalg.txt",
                "7b8520b70bd7a8550789e95d5f2d775efbbbdce55e7bd98b4a4a728d5807d662"
            ),
            (
                "rfc8032.txt",
                "ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3"
            ),
            (
                "evppkey_ml_dsa_siggen.txt",
                "92e77d3c3d4cb3b7967e265d3a1b5859ddf1d63b30957ef8a2a2140237225efe"
            ),
        ]
    );
    for source in &vectors.sources {
        assert!(source.url.starts_with("https://"), "{}", source.id);
    }
    assert_eq!(
        (
            vectors.ml_kem_decapsulation.len(),
            vectors.slh_dsa_signatures.len(),
            vectors.hash_eddsa.len(),
            vectors.context_signatures.len()
        ),
        (6, 12, 2, 5)
    );
    vectors
}

pub(crate) fn text<'a>(case: &'a Value, field: &str) -> &'a str {
    case[field].as_str().unwrap_or_else(|| panic!("{field}"))
}

/// A PEM in the form of Public-Key Cryptography Standards (PKCS) #8, for raw
/// published private key material, imported through the context's own
/// provider.
pub(crate) fn raw_private_pem(provider: &Context, algorithm: &str, private_hex: &str) -> String {
    let mut parameters = Parameters::default();
    parameters
        .bytes(c"priv", &hex::decode(private_hex).unwrap())
        .unwrap();
    let key: PKey<Private> = key::from_data(
        provider,
        algorithm,
        openssl_sys::EVP_PKEY_KEYPAIR,
        &mut parameters,
    )
    .unwrap();
    String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap()
}

pub(crate) fn encapsulation(result: Result<ServiceResult, crate::Error>) -> (String, String) {
    match result.unwrap() {
        ServiceResult::Encapsulation {
            ciphertext_hex,
            shared_secret_hex,
        } => (ciphertext_hex, shared_secret_hex.0.to_string()),
        _ => panic!("Expected an encapsulation"),
    }
}

/// One change to a seed input: a shorter prefix, one flipped bit or one extra
/// byte.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Mutation {
    Prefix { length: usize },
    Bit { byte: usize, bit: u8 },
    Suffix { value: u8 },
}

impl fmt::Display for Mutation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prefix { length } => write!(formatter, "prefix:{length}"),
            Self::Bit { byte, bit } => write!(formatter, "bit:{byte}:{bit}"),
            Self::Suffix { value } => write!(formatter, "suffix:{value}"),
        }
    }
}

/// Calls `inspect` with every mutation of `seed` and returns how many there
/// were.
pub(crate) fn for_each_mutation(seed: &[u8], mut inspect: impl FnMut(Mutation, &[u8])) -> usize {
    assert!(!seed.is_empty(), "mutation seeds must be nonempty");
    let mut cases = 0usize;

    for length in 0..seed.len() {
        inspect(Mutation::Prefix { length }, &seed[..length]);
        cases += 1;
    }
    for byte in 0..seed.len() {
        for bit in 0..8 {
            let mut mutated = seed.to_vec();
            mutated[byte] ^= 1 << bit;
            inspect(Mutation::Bit { byte, bit }, &mutated);
            cases += 1;
        }
    }
    for value in [0, 0x7f, 0xff] {
        let mut mutated = seed.to_vec();
        mutated.push(value);
        inspect(Mutation::Suffix { value }, &mutated);
        cases += 1;
    }
    cases
}

pub(crate) fn mutation_count(seed_length: usize) -> usize {
    seed_length * 9 + 3
}

#[test]
fn the_mutation_budget_is_exact_and_reproducible() {
    let seed = b"published-input";
    let mut observed = Vec::new();
    let count = for_each_mutation(seed, |case, _| observed.push(case.to_string()));
    assert_eq!(count, mutation_count(seed.len()));
    assert_eq!(observed.len(), count);
    assert_eq!(observed.first().unwrap(), "prefix:0");
    assert_eq!(observed.last().unwrap(), "suffix:255");
}
