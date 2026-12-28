// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::algorithm::Mode;
use crate::util::secret_memory::SecretBytes;

/// Use the caller's tag length. Decryption defaults to 16 bytes.
/// Inferring the length from the received tag would accept truncation.
/// See Special Publication (SP) 800-38D, section 5.2.1.2.
pub(super) fn tag_length(
    mode: Mode,
    approved_only: bool,
    encrypt: bool,
    tag_bytes: Option<usize>,
    tag: Option<&SecretBytes>,
) -> Result<usize, crate::Error> {
    let length = if encrypt {
        tag_bytes.ok_or("Authenticated encryption requires tag_bytes.")?
    } else {
        let expected = tag_bytes.unwrap_or(16);
        let length = tag
            .ok_or("Authenticated decryption requires tag_hex.")?
            .len();
        if length != expected {
            return Err(format!(
                "The tag has {length} bytes, but tag_bytes expects {expected}. Give tag_bytes for a tag shorter than 16 bytes."
            )
            .into());
        }
        expected
    };
    if !(4..=16).contains(&length) || !mode.allows_tag_length(length) {
        return Err("Invalid authentication tag length for this cipher.".into());
    }
    if approved_only && length != 16 {
        return Err(
            "Approved-only mode requires a full 128-bit authentication tag (a Keymason rule)."
                .into(),
        );
    }
    Ok(length)
}

#[cfg(test)]
mod tests {
    use super::super::service::tests::run;
    use crate::primitives::test_utils::context;
    use serde_json::json;

    /// Default to a 16-byte tag unless the caller chooses a shorter length.
    /// SP 800-38D section 5.2.1.2 limits tags shorter than 96 bits to special uses.
    #[test]
    fn unrestricted_decryption_takes_the_tag_length_from_tag_bytes() {
        let key = "11".repeat(16);
        let iv = "22".repeat(12);
        let unrestricted = context(false);
        for algorithm in ["AES-128-GCM", "AES-128-CCM"] {
            let encrypt = |tag_bytes: usize| {
                let (data, tag) = run(
                    json!({"algorithm":algorithm,"action":"encrypt","key_hex":key,"iv_hex":iv,"data_hex":"33","tag_bytes":tag_bytes}),
                    &unrestricted,
                )
                .expect("encrypt");
                (data, tag.expect("a tag"))
            };
            let decrypt = |data: &str, tag: &str, tag_bytes: Option<usize>| {
                let mut value = json!({"algorithm":algorithm,"action":"decrypt","key_hex":key,"iv_hex":iv,"data_hex":data,"tag_hex":tag});
                if let Some(size) = tag_bytes {
                    value["tag_bytes"] = json!(size);
                }
                run(value, &unrestricted)
            };
            let (data, tag) = encrypt(16);
            assert_eq!(decrypt(&data, &tag, None).expect("a full tag").0, "33");
            for short in [4, 8] {
                let truncated = &tag[..short * 2];
                for tag_bytes in [None, Some(16)] {
                    let error = decrypt(&data, truncated, tag_bytes).expect_err("a truncated tag");
                    assert!(
                        error.message().contains("tag_bytes"),
                        "{algorithm} {short} {tag_bytes:?}: {error}"
                    );
                }
            }
            let (data, tag) = encrypt(4);
            assert_eq!(
                decrypt(&data, &tag, Some(4)).expect("an asked-for tag").0,
                "33"
            );
            let error = decrypt(&data, &tag, None).expect_err("a short tag needs tag_bytes");
            assert!(
                error.message().contains("tag_bytes"),
                "{algorithm}: {error}"
            );
        }
    }
}
