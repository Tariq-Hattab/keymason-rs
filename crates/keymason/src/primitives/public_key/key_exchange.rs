// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Approved-only elliptic curve Diffie-Hellman (ECDH) multiplies by the
//! curve's cofactor. Unrestricted ECDH skips that step. The shared secrets
//! can differ only on curves with a cofactor greater than one.

use foreign_types::ForeignTypeRef;
use openssl::pkey::{HasPublic, PKeyRef, Private};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::key;
use crate::primitives::parameters::Parameters;
use crate::primitives::{Context, SecretHex, ServiceResult, maximum_input};
use crate::util::secret_memory::SecretBytes;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) algorithm: String,
    pub(crate) private_key_pem: Zeroizing<String>,
    pub(crate) peer_public_key_pem: String,
    /// Certificate #5586 covers the ephemeral schemes listed in its policy.
    pub(crate) purpose: Option<String>,
    /// Pad the Diffie-Hellman (DH) shared secret with leading zeros to
    /// match the modulus width.
    pub(crate) pad: Option<bool>,
}

pub(crate) fn execute(request: &Request, context: &Context) -> Result<ServiceResult, crate::Error> {
    let algorithm = request.algorithm.to_ascii_uppercase();
    if !["ECDH", "DH", "DHX", "X25519", "X448"].contains(&algorithm.as_str()) {
        return Err("Unsupported key agreement algorithm.".into());
    }
    if context.approved_only && request.purpose.as_deref() != Some("ephemeral-key-establishment") {
        return Err("Approved-only key agreement requires purpose ephemeral-key-establishment (certificate #5586 security policy). The caller handles the key's lifetime and the protocol.".into());
    }
    let key_type = if algorithm == "ECDH" {
        "EC"
    } else {
        &algorithm
    };
    let local = key::private(context, &request.private_key_pem, key_type)?;
    let peer = key::public(context, &request.peer_public_key_pem, key_type, false)?;
    if context.approved_only && matches!(algorithm.as_str(), "DH" | "DHX") {
        let group = key::group(&local)?;
        if ![
            "ffdhe2048",
            "ffdhe3072",
            "ffdhe4096",
            "ffdhe6144",
            "ffdhe8192",
            "modp_2048",
            "modp_3072",
            "modp_4096",
            "modp_6144",
            "modp_8192",
        ]
        .contains(&group.as_str())
        {
            return Err(
                "Approved-only DH agreement requires a named safe-prime group (NIST SP 800-56A Rev. 3)."
                    .into(),
            );
        }
    }
    if request.pad.is_some() && !matches!(algorithm.as_str(), "DH" | "DHX") {
        return Err("Only DH accepts the pad parameter.".into());
    }
    let output = derive(context, &local, &peer, key_type, request.pad)?;
    Ok(ServiceResult::Bytes {
        data_hex: SecretHex::encode_secret(&output.expose())?,
    })
}

/// Derives the shared secret of a validated local key and peer key into
/// locked memory.
pub(super) fn derive<T: HasPublic>(
    context: &Context,
    local: &PKeyRef<Private>,
    peer: &PKeyRef<T>,
    key_type: &str,
    pad: Option<bool>,
) -> Result<SecretBytes, crate::Error> {
    // CVE-2026-42770 is an entry of the Common Vulnerabilities and Exposures
    // (CVE) list. OpenSSL's guidance for it: compare domain parameters before
    // the peer can affect the derivation context.
    if matches!(key_type, "DH" | "DHX" | "EC")
        && unsafe { openssl_sys::EVP_PKEY_parameters_eq(local.as_ptr(), peer.as_ptr()) } != 1
    {
        return Err("Local and peer key-agreement parameters differ.".into());
    }
    let mut operation = key::operation(context, local)?;
    operation.derive_init().map_err(|error| error.to_string())?;
    key::check_operation(context, &operation)?;
    if let Some(pad) = pad {
        let mut parameters = Parameters::default();
        parameters.unsigned(c"pad", u32::from(pad));
        key::set_parameters(&mut operation, &mut parameters)?;
    }
    // Approved-only ECDH is the cofactor Diffie-Hellman primitive of section
    // 5.7.1.2 of Special Publication (SP) 800-56A Rev. 3 of the National
    // Institute of Standards and Technology (NIST). The FIPS provider rejects
    // plain ECDH on a curve whose cofactor is above 1. On a curve whose
    // cofactor is 1, both give the same secret.
    if context.approved_only && key_type == "EC" {
        let mut parameters = Parameters::default();
        parameters.integer(c"ecdh-cofactor-mode", 1);
        key::set_parameters(&mut operation, &mut parameters)?;
    }
    operation
        .derive_set_peer(peer)
        .map_err(|_| "Peer key validation failed.")?;
    let length = operation.derive(None).map_err(|error| error.to_string())?;
    if length == 0 || length > maximum_input()? {
        return Err("Invalid shared secret size.".into());
    }
    let mut output = SecretBytes::staging_zeroed(length)?;
    let written = operation
        .derive(Some(&mut output.expose_mut()))
        .map_err(|_| "Key agreement failed.")?;
    if written == 0 || written > length {
        return Err("Invalid shared secret result length.".into());
    }
    if written == length {
        return Ok(output);
    }
    // Unpadded DH can return fewer bytes than its maximum.
    let mut exact = SecretBytes::staging_zeroed(written)?;
    exact
        .expose_mut()
        .copy_from_slice(&output.expose()[..written]);
    Ok(exact)
}

#[cfg(test)]
mod tests {
    use crate::primitives::public_key;
    use crate::primitives::public_key::key_exchange;
    use crate::primitives::test_utils::{Source, bytes, context, key_pair, request};
    use serde::Deserialize;
    use serde_json::{Value, json};

    #[test]
    fn ecdh_and_dh_agreement_match_and_reject_mismatched_groups() {
        for approved_only in [false, true] {
            let context = context(approved_only);
            for (key_type, algorithm, group, other_group) in [
                ("EC", "ECDH", "prime256v1", "secp384r1"),
                ("DH", "DH", "ffdhe2048", "ffdhe3072"),
            ] {
                let (alice_private, alice_public) = key_pair(&context, key_type, Some(group), None);
                let (bob_private, bob_public) = key_pair(&context, key_type, Some(group), None);
                let mut alice = public_key::key_exchange::Request {
                    algorithm: algorithm.into(),
                    private_key_pem: alice_private,
                    peer_public_key_pem: bob_public,
                    purpose: Some("ephemeral-key-establishment".into()),
                    pad: None,
                };
                let bob = public_key::key_exchange::Request {
                    algorithm: algorithm.into(),
                    private_key_pem: bob_private,
                    peer_public_key_pem: alice_public,
                    purpose: Some("ephemeral-key-establishment".into()),
                    pad: None,
                };
                assert_eq!(
                    &*bytes(public_key::key_exchange::execute(&alice, &context).unwrap()).expose(),
                    &*bytes(public_key::key_exchange::execute(&bob, &context).unwrap()).expose()
                );
                let (_, other_public) = key_pair(&context, key_type, Some(other_group), None);
                alice.peer_public_key_pem = other_public;
                assert!(
                    public_key::key_exchange::execute(&alice, &context)
                        .err()
                        .expect("operation must fail")
                        .message()
                        .contains("parameters differ")
                );
            }
        }
    }

    /// The curves of approved-only ECDH whose cofactor is above 1.
    const BINARY_CURVES: [&str; 8] = [
        "sect233k1",
        "sect233r1",
        "sect283k1",
        "sect283r1",
        "sect409k1",
        "sect409r1",
        "sect571k1",
        "sect571r1",
    ];

    #[test]
    fn ecdh_on_a_binary_curve_agrees_in_both_modes() {
        for approved_only in [false, true] {
            let context = context(approved_only);
            for curve in BINARY_CURVES {
                let (alice_private, alice_public) = key_pair(&context, "EC", Some(curve), None);
                let (bob_private, bob_public) = key_pair(&context, "EC", Some(curve), None);
                let agree = |private: &str, peer: &str| {
                    let agreement = request::<key_exchange::Request>(json!({
                        "algorithm":"ECDH","private_key_pem":private,"peer_public_key_pem":peer,
                        "purpose":"ephemeral-key-establishment"}));
                    key_exchange::execute(&agreement, &context)
                        .map(|secret| bytes(secret).expose().to_vec())
                        .unwrap_or_else(|error| {
                            panic!("approved_only={approved_only}: {curve}: {error}")
                        })
                };
                let secret = agree(&alice_private, &bob_public);
                assert_eq!(
                    secret,
                    agree(&bob_private, &alice_public),
                    "approved_only={approved_only}: {curve}"
                );
                assert!(secret.iter().any(|byte| *byte != 0), "{curve}");
            }
        }
    }

    #[derive(Deserialize)]
    struct Vector {
        source_id: String,
        source_line: u32,
        curve: String,
        cofactor_mode: bool,
        request: Value,
        expected_hex: Option<String>,
        upstream_result: Option<String>,
    }

    #[derive(Deserialize)]
    struct Vectors {
        sources: Vec<Source>,
        vectors: Vec<Vector>,
    }

    /// Curves with cofactor 1 cannot distinguish plain ECDH from cofactor
    /// ECDH. Use a binary curve to check that unrestricted mode selects the
    /// former and approved-only mode selects the latter.
    #[test]
    fn openssl_ecdh_known_answers_hold_with_the_cofactor_rule_of_each_mode() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../tests/vectors/openssl-key-agreement-services.json"
        ))
        .expect("OpenSSL key agreement vectors");
        let sources: Vec<(&str, &str)> = vectors
            .sources
            .iter()
            .map(|source| (source.id.as_str(), source.sha256.as_str()))
            .collect();
        assert_eq!(
            sources,
            [(
                "evppkey_ecc.txt",
                "c2474dd5ac42c5a9b14df161555b3c6f05c7b95015e59bcfbff307c27edae5b8"
            )]
        );
        assert!(vectors.sources[0].url.starts_with("https://"));
        assert_eq!(vectors.vectors.len(), 52, "the vector file changed");
        let mut cofactor_answers = 0;
        for vector in &vectors.vectors {
            let name = format!("{}:{}", vector.source_id, vector.source_line);
            let binary = BINARY_CURVES.contains(&vector.curve.as_str());
            assert!(binary || !vector.cofactor_mode, "{name}");
            for approved_only in [false, true] {
                let context = context(approved_only);
                let mut value = vector.request.clone();
                value["purpose"] = json!("ephemeral-key-establishment");
                let outcome = key_exchange::execute(&request(value), &context)
                    .map(|secret| hex::encode(&*bytes(secret).expose()));
                let name = format!("{name} approved_only={approved_only}");
                let Some(expected) = vector.expected_hex.as_deref() else {
                    assert_eq!(vector.upstream_result.as_deref(), Some("DERIVE_ERROR"));
                    assert!(outcome.is_err(), "{name}: a peer key of low order agrees");
                    continue;
                };
                let secret = outcome.unwrap_or_else(|error| panic!("{name}: {error}"));
                if binary && vector.cofactor_mode != approved_only {
                    assert_ne!(secret, expected, "{name}");
                } else {
                    assert_eq!(secret, expected, "{name}");
                    cofactor_answers += usize::from(vector.cofactor_mode);
                }
            }
        }
        assert_eq!(cofactor_answers, 16, "cofactor ECDH known answers");
    }

    #[test]
    fn dh_rejects_degenerate_peer_values_and_pads_on_request() {
        use openssl::bn::BigNum;
        for approved_only in [false, true] {
            let provider = context(approved_only);
            let (private, public) = key_pair(&provider, "DH", Some("ffdhe2048"), None);
            // Peer public values 1 and p - 1 lie in the order-2 subgroup.
            let peer = openssl::pkey::PKey::public_key_from_pem(public.as_bytes())
                .unwrap()
                .dh()
                .unwrap();
            let prime = peer.prime_p().to_owned().unwrap();
            let generator = peer.generator().to_owned().unwrap();
            let mut minus_one = BigNum::new().unwrap();
            minus_one
                .checked_sub(&prime, &BigNum::from_u32(1).unwrap())
                .unwrap();
            for value in [BigNum::from_u32(1).unwrap(), minus_one] {
                let dh = openssl::dh::Dh::from_pqg(
                    prime.to_owned().unwrap(),
                    None,
                    generator.to_owned().unwrap(),
                )
                .unwrap()
                .set_public_key(value)
                .unwrap();
                let pem = String::from_utf8(
                    openssl::pkey::PKey::from_dh(dh)
                        .unwrap()
                        .public_key_to_pem()
                        .unwrap(),
                )
                .unwrap();
                let agreement = request::<key_exchange::Request>(json!({
                    "algorithm":"DH","private_key_pem":&*private,"peer_public_key_pem":pem,
                    "purpose":"ephemeral-key-establishment"}));
                assert!(key_exchange::execute(&agreement, &provider).is_err());
            }
            let padded = request::<key_exchange::Request>(json!({
                "algorithm":"DH","private_key_pem":&*private,"peer_public_key_pem":public,
                "purpose":"ephemeral-key-establishment","pad":true}));
            assert_eq!(
                bytes(key_exchange::execute(&padded, &provider).unwrap()).len(),
                256
            );
            let (ec_private, _) = key_pair(&provider, "EC", Some("prime256v1"), None);
            let (_, ec_public) = key_pair(&provider, "EC", Some("prime256v1"), None);
            let ecdh = request::<key_exchange::Request>(json!({
                "algorithm":"ECDH","private_key_pem":&*ec_private,"peer_public_key_pem":ec_public,
                "purpose":"ephemeral-key-establishment"}));
            assert_eq!(
                bytes(key_exchange::execute(&ecdh, &provider).unwrap()).len(),
                32
            );
            let (_, another_public) = key_pair(&provider, "EC", Some("prime256v1"), None);
            let padded_ecdh = request::<key_exchange::Request>(json!({
                "algorithm":"ECDH","private_key_pem":&*ec_private,"peer_public_key_pem":another_public,
                "purpose":"ephemeral-key-establishment","pad":true}));
            assert!(
                key_exchange::execute(&padded_ecdh, &provider)
                    .err()
                    .unwrap()
                    .message()
                    .contains("Only DH")
            );
        }
    }
}
