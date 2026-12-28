// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Define the expected result for each kind of `acceptable` vector and
//! record why the API cannot run certain cases.

use crate::harness::Case;

#[derive(Clone, Copy)]
pub(crate) enum Expect {
    /// It gives the output of the file.
    Accepts,
    Rejects,
    /// Allow rejection or the vector's exact output. Any other output fails.
    Either,
}

impl Expect {
    /// The expectation in the words of the report.
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Accepts => "accepted with the output of the file",
            Self::Rejects => "rejected",
            Self::Either => "accepted with the output of the file, or rejected",
        }
    }
}

/// The decision for the `acceptable` cases of one suite that carry one flag.
struct FlagDecision {
    suite: &'static str,
    flag: &'static str,
    unrestricted: Expect,
    /// `None` when approved-only mode rejects every such case by rule, so
    /// that the question does not arise.
    approved_only: Option<Expect>,
    statement: &'static str,
}

/// Several flags can apply to the same `acceptable` case. The first matching
/// row takes precedence.
const ACCEPTABLE: [FlagDecision; 15] = [
    FlagDecision {
        suite: "AES key wrap",
        flag: "ShortKey",
        unrestricted: Expect::Rejects,
        approved_only: Some(Expect::Rejects),
        statement: "AES key wrap takes key data of at least 16 bytes, so it wraps no 8-byte key.",
    },
    FlagDecision {
        suite: "EdDSA",
        flag: "SmallOrderPublicKey",
        unrestricted: Expect::Accepts,
        approved_only: Some(Expect::Accepts),
        statement: "Ed25519 verifies these signatures. The library has no rule against a public \
                    key of small order.",
    },
    FlagDecision {
        suite: "EdDSA",
        flag: "MixedOrderPublicKey",
        unrestricted: Expect::Accepts,
        approved_only: Some(Expect::Accepts),
        statement: "Ed25519 verifies these signatures. The library has no rule against a public \
                    key outside the prime-order subgroup.",
    },
    FlagDecision {
        suite: "RSA PKCS #1 v1.5 verification",
        flag: "MissingNull",
        unrestricted: Expect::Rejects,
        approved_only: Some(Expect::Rejects),
        statement: "The library rejects a signature whose digest algorithm identifier lacks the \
                    NULL parameter.",
    },
    FlagDecision {
        suite: "RSA PKCS #1 v1.5 signing",
        flag: "SmallModulus",
        unrestricted: Expect::Accepts,
        approved_only: None,
        statement: "Unrestricted mode signs with a modulus of 1024 or 1536 bits. Approved-only \
                    mode rejects these keys by rule.",
    },
    FlagDecision {
        suite: "RSA PKCS #1 v1.5 signing",
        flag: "WeakHash",
        unrestricted: Expect::Accepts,
        approved_only: None,
        statement: "Unrestricted mode signs with SHA-1. Approved-only mode rejects SHA-1 signing \
                    by rule.",
    },
    FlagDecision {
        suite: "RSA PKCS #1 v1.5 signing",
        flag: "SmallPublicKey",
        unrestricted: Expect::Accepts,
        approved_only: None,
        statement: "Unrestricted mode signs with a key whose public exponent is 3. Approved-only \
                    mode rejects these keys by rule.",
    },
    FlagDecision {
        suite: "RSA-OAEP",
        flag: "SmallIntegerCiphertext",
        unrestricted: Expect::Accepts,
        approved_only: None,
        statement: "Unrestricted mode decrypts a ciphertext with the value 0 or 1. The moduli of \
                    these cases have 2688, 3104 and 4032 bits, which approved-only mode rejects \
                    by rule.",
    },
    FlagDecision {
        suite: "ECDH",
        flag: "LowOrderPublic",
        unrestricted: Expect::Rejects,
        approved_only: Some(Expect::Rejects),
        statement: "The library validates every peer key in full, so it rejects a point of low \
                    order.",
    },
    FlagDecision {
        suite: "ECDH",
        flag: "CompressedPoint",
        unrestricted: Expect::Accepts,
        approved_only: Some(Expect::Accepts),
        statement: "The library takes a peer key whose point is compressed.",
    },
    FlagDecision {
        suite: "ECDH",
        flag: "InvalidAsn",
        unrestricted: Expect::Either,
        approved_only: Some(Expect::Either),
        statement: "OpenSSL decodes some of these encodings, which break the Distinguished \
                    Encoding Rules, and rejects the others. A key that decodes gives the shared \
                    secret of the file.",
    },
    FlagDecision {
        suite: "X25519 and X448",
        flag: "ZeroSharedSecret",
        unrestricted: Expect::Rejects,
        approved_only: None,
        statement: "The library rejects a peer key that gives a shared secret of all zeros.",
    },
    FlagDecision {
        suite: "X25519 and X448",
        flag: "Twist",
        unrestricted: Expect::Accepts,
        approved_only: None,
        statement: "The library takes a peer key that is a point on the twist of the curve.",
    },
    FlagDecision {
        suite: "X25519 and X448",
        flag: "NonCanonicalPublic",
        unrestricted: Expect::Accepts,
        approved_only: None,
        statement: "The library takes a peer key in a form that is not canonical, and reads it as \
                    RFC 7748 says.",
    },
    FlagDecision {
        suite: "X25519 and X448",
        flag: "LowOrderPublic",
        unrestricted: Expect::Accepts,
        approved_only: None,
        statement: "The library takes a peer key of low order when the shared secret is not all \
                    zeros.",
    },
];

/// Return `None` when no flag on the `acceptable` case has a matching rule.
pub(crate) fn acceptable(suite: &str, case: &Case<'_>) -> Option<(Expect, &'static str)> {
    let flags = case.flags();
    ACCEPTABLE
        .iter()
        .find(|row| row.suite == suite && flags.contains(&row.flag))
        .and_then(|row| {
            let expect = if case.mode.approved_only() {
                row.approved_only
            } else {
                Some(row.unrestricted)
            };
            expect.map(|expect| (expect, row.statement))
        })
}

/// Cases that the test leaves out, with the reason.
struct LeftOut {
    applies: fn(&Case<'_>) -> bool,
    reason: &'static str,
}

/// Every case that the test leaves out. No other case is skipped.
const LEFT_OUT: [LeftOut; 5] = [
    LeftOut {
        applies: |case| {
            case.file.starts_with("rsa_")
                && case.has("mgfSha")
                && case.text("mgfSha") != case.text("sha")
        },
        reason: "RSA-PSS and RSA-OAEP groups whose MGF1 digest differs from the message digest: \
                 the API always uses the message digest for MGF1",
    },
    LeftOut {
        applies: |case| case.file.contains("_encaps_") && case.result() == "valid",
        reason: "valid ML-KEM encapsulation cases: the API draws the encapsulation randomness \
                 itself, so it cannot reproduce the ciphertext and shared secret of the file",
    },
    LeftOut {
        applies: |case| case.file.contains("_sign_") && !case.has("msg"),
        reason: "ML-DSA signing cases that give only the message representative mu: the API \
                 takes the message itself",
    },
    LeftOut {
        applies: |case| case.file.starts_with("aes_xts_") && case.number("keySize") == 384,
        reason: "AES-XTS cases with two 192-bit keys: the library has AES-128-XTS and \
                 AES-256-XTS only",
    },
    LeftOut {
        applies: |case| {
            case.mode.approved_only()
                && case.file.starts_with("ecdh_sect")
                && case.result() != "invalid"
        },
        reason: "approved-only ECDH cases on the binary curves that are not invalid: \
                 approved-only mode runs cofactor ECDH (NIST SP 800-56A Rev. 3 section \
                 5.7.1.2), and the files give the shared secret of plain ECDH, which differs \
                 on a curve whose cofactor is above 1",
    },
];

/// The reason why the test leaves `case` out, if it does.
pub(crate) fn left_out(case: &Case<'_>) -> Option<&'static str> {
    LEFT_OUT
        .iter()
        .find(|row| (row.applies)(case))
        .map(|row| row.reason)
}
