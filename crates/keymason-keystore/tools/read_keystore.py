"""
###########################################################################
Verify format 1 and 2 keystores without using the Rust reader.

To catch disagreements between readers, unlock the keystore with a
password or recovery key and verify the checksum, master key commitment,
header message authentication code (MAC) and audit chain.

Print the active version's token records as canonical JSON. Each record
includes a part name and a hash of its security attributes. Secret keys
also have a check value. The key material stays in SoftHSM2.

Optional checks for imported AES and HMAC keys use hex inputs:

    KEYMASON_KEYSTORE_MATERIAL   Recompute the check value and PKCS #11
                                  fingerprint from the imported key.
    KEYMASON_KEYSTORE_DATA       Plaintext or data to authenticate.
    KEYMASON_KEYSTORE_SEALED     Rust ciphertext or MAC for that data.

With all three inputs the reader verifies the Rust result and prints its
own ciphertext or tag on a second line for Rust to verify. Encryption uses
empty associated data and either AES-256-GCM (format 1) or XAES-256-GCM
(format 2).

To reproduce the audit MAC, serialize each OpenTelemetry Protocol (OTLP)
log record in the same field order and omit record_mac from the chain
group. Compute HMAC-SHA-384 over those bytes with the chain key.
See docs/GLOSSARY.md for the keystore and audit terms.

Requires the cryptography package. Run without arguments for usage.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import hashlib
import hmac
import json
import os
import sys
import unicodedata
from typing import Any, NoReturn

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.kbkdf import (
    KBKDFHMAC,
    CounterLocation,
    Mode,
)
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap_with_padding,
)

ENVELOPE_LABEL = "keymason-keystore/envelope-1"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
# Accept lookalike letters when transcribing a recovery key.
CONFUSABLE = {"I": "1", "L": "1", "O": "0"}
PASSWORD_ITERATIONS = 600000
LOG_RECORD_FIELDS = [
    "attributes",
    "eventName",
    "severityNumber",
    "severityText",
    "timeUnixNano",
]
# PKCS #11 3.2 attribute types, object classes and key types.
CKA_CLASS, CKA_TOKEN, CKA_PRIVATE, CKA_LABEL = 0x0, 0x1, 0x2, 0x3
CKA_CHECK_VALUE, CKA_KEY_TYPE, CKA_ID = 0x90, 0x100, 0x102
CKA_SENSITIVE, CKA_ENCRYPT, CKA_DECRYPT, CKA_WRAP, CKA_UNWRAP = (
    0x103,
    0x104,
    0x105,
    0x106,
    0x107,
)
CKA_SIGN, CKA_VERIFY, CKA_DERIVE = 0x108, 0x10A, 0x10C
CKA_VALUE_LEN, CKA_EXTRACTABLE, CKA_NEVER_EXTRACTABLE, CKA_ALWAYS_SENSITIVE = (
    0x161,
    0x162,
    0x164,
    0x165,
)
CKA_MODIFIABLE, CKA_COPYABLE = 0x170, 0x171
CKO_SECRET_KEY, CKK_GENERIC_SECRET, CKK_AES = 0x4, 0x10, 0x1F
# Each entry gives the object ID suffix, key type and encryption flag.
SECRET_PARTS = {
    "aes-256": (1, CKK_AES, True),
    "hmac-sha-384": (2, CKK_GENERIC_SECRET, False),
}
AES_CHECK_BLOCK = b"keymason-check-1"
# Format 1 authenticates a fixed message to check an HMAC key.
HMAC_CHECK_MESSAGE_1 = b"keymason-keystore check value 1"
# Format 2 derives a 32-byte check value with an empty context so the
# result cannot be mistaken for a full HMAC-SHA-384 tag.
HMAC_CHECK_LABEL = "keymason-keystore check value 2"
NONCE_BYTES = 12
XAES_NONCE_BYTES = 24
CIPHERTEXT_MARKER = b"KMX\x01"
USAGE = (
    "Usage: KEYMASON_KEYSTORE_SECRET=<password or recovery key> "
    "python read_keystore.py <file> <password|recovery-key> <key name>"
)


def fail(message: str) -> NoReturn:
    sys.stderr.write(message + "\n")
    sys.exit(1)


def canonical(value: object) -> bytes:
    """Match RFC 8785 for the ASCII strings and integers in keystore records."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def kbkdf(key: bytes, label: str, context: bytes, length: int) -> bytes:
    """Match OpenSSL's SP 800-108 counter mode with HMAC-SHA-384.

    The input starts with a 32-bit counter followed by the label, a zero
    byte, the context and a 32-bit output length in bits.
    """
    return KBKDFHMAC(
        algorithm=hashes.SHA384(),
        mode=Mode.CounterMode,
        length=length,
        rlen=4,
        llen=4,
        location=CounterLocation.BeforeFixed,
        label=label.encode(),
        context=context,
        fixed=None,
    ).derive(key)


def aead_open(key: bytes, aad: bytes, sealed: bytes) -> bytes:
    """Recreate the message key from the first 16 bytes before decrypting."""
    derivation_id, rest = sealed[:16], sealed[16:]
    message_key = KBKDFHMAC(
        algorithm=hashes.SHA256(),
        mode=Mode.CounterMode,
        length=32,
        rlen=4,
        llen=4,
        location=CounterLocation.BeforeFixed,
        label=b"",
        context=b"keymason/aead-derived/v1\0AES-256-GCM\0" + derivation_id,
        fixed=None,
    ).derive(key)
    return AESGCM(message_key).decrypt(rest[:12], rest[12:], aad)


def unwrap(key: bytes, context: bytes, wrapped: bytes) -> bytes | None:
    """Return the secret only if the wrapped context matches the expected one."""
    try:
        envelope = json.loads(aes_key_unwrap_with_padding(key, wrapped))
    except (InvalidUnwrap, ValueError):
        return None
    if envelope.get("version") != 1 or envelope.get("context_hex") != context.hex():
        return None
    return bytes.fromhex(envelope["secret_hex"])


def slot_context(store_id: bytes, index: int, kind: str) -> bytes:
    return canonical([ENVELOPE_LABEL, "slot", store_id.hex(), index, kind])


def attributes(values: Any) -> dict[str, Any]:
    """Reject duplicate OTLP keys before a dictionary can hide them."""
    found: dict[str, Any] = {}
    for pair in values:
        if (
            sorted(pair) != ["key", "value"]
            or pair["key"] in found
            or len(pair["value"]) != 1
        ):
            fail("An audit row has a malformed attribute: the file was changed.")
        found[pair["key"]] = pair["value"]
    return found


def group(values: dict[str, Any], key: str) -> dict[str, Any]:
    """Require the named OTLP group even when it has no entries."""
    value = values.get(key)
    if value is None or "kvlistValue" not in value:
        fail(f"An audit row has no {key} group: the file was changed.")
    return attributes(value["kvlistValue"]["values"])


def verify_audit(body: Any, master_key: bytes, store_id: bytes) -> int:
    """Verify the audit chain and return the number of entries."""
    chain_keys: dict[int, bytes] = {}
    for record in [*body["retired_audit_keys"], body["audit_key"]]:
        number = record["number"]
        audit_key = unwrap(
            master_key,
            canonical([ENVELOPE_LABEL, "audit-key", store_id.hex(), number]),
            bytes.fromhex(record["wrapped"]),
        )
        if audit_key is None:
            fail("An audit key envelope does not open: the file was changed.")
        chain_keys[number] = kbkdf(
            audit_key,
            "keymason-keystore audit-chain",
            store_id + number.to_bytes(4, "big"),
            48,
        )
    archives = body["archives"]
    previous = archives[-1]["last_record_mac"] if archives else ""
    sequence = sum(archive["rows"] for archive in archives)
    for row in body["audit"]:
        if sorted(row) != LOG_RECORD_FIELDS:
            fail("An audit row is not an OTLP LogRecord: the file was changed.")
        keystore = group(attributes(row["attributes"]), "keystore")
        chain = group(keystore, "chain")
        record_mac = chain.get("record_mac", {}).get("stringValue", "")
        key = chain_keys.get(int(chain["key_number"]["intValue"]))
        unsigned = json.loads(canonical(row))
        for top in unsigned["attributes"]:
            if top["key"] != "keystore":
                continue
            for pair in top["value"]["kvlistValue"]["values"]:
                if pair["key"] == "chain":
                    values = pair["value"]["kvlistValue"]["values"]
                    values[:] = [
                        field for field in values if field["key"] != "record_mac"
                    ]
        if (
            key is None
            or chain["previous_mac"]["stringValue"] != previous
            or int(chain["sequence"]["intValue"]) != sequence
            or not hmac.compare_digest(
                hmac.new(key, canonical(unsigned), hashlib.sha384).hexdigest(),
                record_mac,
            )
        ):
            fail("The audit chain does not verify: the file was changed.")
        if sequence == 0 and (
            row["eventName"] != "created"
            or group(keystore, "store")["id"]["stringValue"] != store_id.hex()
        ):
            fail(
                "The first audit row does not name this keystore: the file was changed."
            )
        previous = record_mac
        sequence += 1
    return len(body["audit"])


def aes_ecb(key: bytes, block: bytes) -> bytes:
    """Key checks and XAES derivation need a single AES block."""
    if len(block) != 16:
        raise ValueError("An AES block must contain exactly 16 bytes.")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def check_objects(records: Any, name: str, version_id: bytes, material: bytes) -> None:
    """Recompute the check value and fingerprint from the imported key.

    Each attribute contributes its type, length and value to SHA-384.
    Encode types and lengths as 8-byte big-endian integers and flags as
    single bytes. SoftHSM2 takes the first three bytes of an encrypted
    zero block for AES or a SHA-1 digest for a generic secret.
    """
    if len(records) != 1 or records[0]["part"] not in SECRET_PARTS:
        fail("The material check covers AES and HMAC keys only.")
    record = records[0]
    number, key_type, encrypts = SECRET_PARTS[record["part"]]
    if len(material) != (32 if encrypts else 48):
        fail("The material is not as long as the key.")
    if encrypts:
        check = aes_ecb(material, AES_CHECK_BLOCK)
        token_check = aes_ecb(material, bytes(16))[:3]
    elif len(record.get("check_value", "")) == 96:
        check = hmac.new(material, HMAC_CHECK_MESSAGE_1, hashlib.sha384).digest()
        token_check = hashlib.sha1(material).digest()[:3]
    else:
        check = kbkdf(material, HMAC_CHECK_LABEL, b"", 32)
        token_check = hashlib.sha1(material).digest()[:3]

    def wide(value: int) -> bytes:
        return value.to_bytes(8, "big")

    def flag(value: bool) -> bytes:
        return bytes([int(value)])

    template = [
        (CKA_CLASS, wide(CKO_SECRET_KEY)),
        (CKA_KEY_TYPE, wide(key_type)),
        (CKA_ID, version_id + bytes([number])),
        (CKA_LABEL, name.encode()),
        (CKA_TOKEN, flag(True)),
        (CKA_PRIVATE, flag(True)),
        (CKA_MODIFIABLE, flag(False)),
        (CKA_COPYABLE, flag(False)),
        (CKA_SENSITIVE, flag(True)),
        # PKCS #11: both are false for a key made with C_CreateObject.
        (CKA_ALWAYS_SENSITIVE, flag(False)),
        (CKA_EXTRACTABLE, flag(False)),
        (CKA_NEVER_EXTRACTABLE, flag(False)),
        (CKA_ENCRYPT, flag(encrypts)),
        (CKA_DECRYPT, flag(encrypts)),
        (CKA_SIGN, flag(not encrypts)),
        (CKA_VERIFY, flag(not encrypts)),
        (CKA_WRAP, flag(False)),
        (CKA_UNWRAP, flag(False)),
        (CKA_DERIVE, flag(False)),
        (CKA_VALUE_LEN, wide(len(material))),
        (CKA_CHECK_VALUE, token_check),
    ]
    data = b"".join(wide(kind) + wide(len(value)) + value for kind, value in template)
    if record.get("check_value") != check.hex():
        fail("The check value is not the one the material gives.")
    if record["fingerprint"] != hashlib.sha384(data).hexdigest():
        fail("The fingerprint is not the one the material's attributes give.")
    sys.stderr.write("The check value and the fingerprint match the material.\n")


def xaes(key: bytes, nonce: bytes) -> tuple[AESGCM, bytes]:
    """Derive the AES-GCM key and nonce from the 24-byte XAES nonce."""
    zero = int.from_bytes(aes_ecb(key, bytes(16)), "big")
    doubled = ((zero << 1) & ((1 << 128) - 1)) ^ (0x87 if zero >> 127 else 0)
    subkey = doubled.to_bytes(16, "big")

    def block(counter: int) -> bytes:
        message = bytes([0, counter, ord("X"), 0]) + nonce[:12]
        return aes_ecb(key, bytes(a ^ b for a, b in zip(message, subkey)))

    return AESGCM(block(1) + block(2)), nonce[12:]


def check_sealed(
    part: str,
    material: bytes,
    version: dict[str, Any],
    format_version: int,
    data: bytes,
    sealed: bytes,
) -> str:
    """Verify Rust output and return a fresh result for Rust to verify.

    Both readers use empty associated data. Format 2 also authenticates
    the marker, version number, version ID and 24-byte nonce. Accept a
    format 1 ciphertext only when the file or key version allows it.
    """
    version_id = bytes.fromhex(version["version_id"])
    number = version["version"].to_bytes(4, "big")
    if part == "aes-256":
        marked = sealed[:4] == CIPHERTEXT_MARKER and sealed[4:20] == version_id
        try:
            if marked:
                nonce, rest = sealed[20:44], sealed[44:]
                cipher, inner = xaes(material, nonce)
                aad = CIPHERTEXT_MARKER + number + version_id + nonce
                plain = cipher.decrypt(inner, rest, aad)
            elif sealed[:16] == version_id and (
                format_version == 1 or version.get("legacy_ciphertexts")
            ):
                rest = sealed[16:]
                plain = AESGCM(material).decrypt(
                    rest[:NONCE_BYTES], rest[NONCE_BYTES:], b""
                )
            else:
                fail("The ciphertext does not start as this version's do.")
        except InvalidTag:
            fail("The ciphertext does not open under the material.")
        if plain != data:
            fail("The ciphertext opens to other data.")
        sys.stderr.write("The ciphertext opens to the data.\n")
        if format_version == 1:
            nonce = os.urandom(NONCE_BYTES)
            return (
                version_id + nonce + AESGCM(material).encrypt(nonce, data, b"")
            ).hex()
        nonce = os.urandom(XAES_NONCE_BYTES)
        cipher, inner = xaes(material, nonce)
        aad = CIPHERTEXT_MARKER + number + version_id + nonce
        return (
            CIPHERTEXT_MARKER + version_id + nonce + cipher.encrypt(inner, data, aad)
        ).hex()
    if sealed[:16] != version_id:
        fail("The tag does not start with the version ID.")
    rest = sealed[16:]
    tag = hmac.new(material, data, hashlib.sha384).digest()
    if not hmac.compare_digest(rest, tag):
        fail("The tag is not the HMAC-SHA-384 of the data under the material.")
    sys.stderr.write("The tag verifies.\n")
    return (version_id + tag).hex()


def prepare_password(password: str) -> bytes:
    """Map non-ASCII spaces to U+0020 before NFC normalization (RFC 8265)."""
    mapped = "".join(
        " " if ord(c) > 0x7F and unicodedata.category(c) == "Zs" else c
        for c in password
    )
    return unicodedata.normalize("NFC", mapped).encode()


def decode_recovery_key(text: str) -> bytes:
    values = []
    for character in text.upper():
        if character in "- ":
            continue
        character = CONFUSABLE.get(character, character)
        if character not in ALPHABET:
            fail("The recovery key holds a character outside its alphabet.")
        values.append(ALPHABET.index(character))
    if len(values) != 56:
        fail("A recovery key is 56 characters.")
    bits = 0
    for value in values[:52]:
        bits = (bits << 5) | value
    if bits & 0xF:
        fail("The recovery key has a typing error.")
    key = (bits >> 4).to_bytes(32, "big")
    checksum = 0
    for value in values[52:]:
        checksum = (checksum << 5) | value
    digest = hashlib.sha384(key).digest()
    if checksum != int.from_bytes(digest[:3], "big") >> 4:
        fail("The recovery key has a typing error.")
    return key


def main() -> None:
    if len(sys.argv) != 4:
        fail(USAGE)
    path, kind, name = sys.argv[1:]
    secret = os.environ.get("KEYMASON_KEYSTORE_SECRET")
    if secret is None:
        fail("Set KEYMASON_KEYSTORE_SECRET to the password or the recovery key.")
    with open(path, "rb") as handle:
        lines = handle.read().split(b"\n")
    if len(lines) != 3 or lines[2] != b"":
        fail("The file is not two lines.")
    line1, line2 = lines[0], lines[1]
    if json.loads(line2)["sha384"] != hashlib.sha384(line1).hexdigest():
        fail("The checksum does not match: the file is damaged.")
    header = json.loads(line1)
    if (
        header["format"] != "keymason-keystore"
        or header["version"] not in (1, 2)
        or header["requires"]
    ):
        fail("This reader supports format versions 1 and 2 only.")
    store_id = bytes.fromhex(header["store_id"])

    if kind not in ("password", "recovery-key"):
        fail(USAGE)
    master_key = None
    for slot in header["slots"]:
        if slot["kind"] != kind:
            continue
        if kind == "password":
            if (
                slot["prf"] != "hmac-sha512"
                or slot["iterations"] != PASSWORD_ITERATIONS
            ):
                fail("The password slot has parameters the format does not allow.")
            kek = hashlib.pbkdf2_hmac(
                "sha512",
                prepare_password(secret),
                bytes.fromhex(slot["salt"]),
                PASSWORD_ITERATIONS,
                32,
            )
        else:
            kek = kbkdf(
                decode_recovery_key(secret),
                "keymason-keystore recovery-slot",
                store_id + slot["index"].to_bytes(4, "big"),
                32,
            )
        master_key = unwrap(
            kek,
            slot_context(store_id, slot["index"], kind),
            bytes.fromhex(slot["wrapped_master"]),
        )
        if master_key is not None:
            break
    if master_key is None:
        fail("The secret opens no slot of this kind.")

    commitment = kbkdf(master_key, "keymason-keystore commitment", store_id, 48)
    if not hmac.compare_digest(commitment, bytes.fromhex(header["commitment"])):
        fail("The commitment does not match: the file was changed.")
    mac_key = kbkdf(master_key, "keymason-keystore header-mac", store_id, 48)
    unsigned = {field: value for field, value in header.items() if field != "mac"}
    mac = hmac.new(mac_key, canonical(unsigned), hashlib.sha384).digest()
    if not hmac.compare_digest(mac, bytes.fromhex(header["mac"])):
        fail("The header MAC does not match: the file was changed.")

    generation = header["generation"]
    body_key = kbkdf(
        master_key,
        "keymason-keystore body",
        store_id + generation.to_bytes(8, "big"),
        32,
    )
    sealed = bytes.fromhex(header["body"])
    aad = canonical([ENVELOPE_LABEL, "body", store_id.hex(), generation])
    plain = aead_open(body_key, aad, sealed)
    length = int.from_bytes(plain[:4], "big")
    body = json.loads(plain[4 : 4 + length])
    rows = verify_audit(body, master_key, store_id)
    sys.stderr.write(f"The audit chain verifies: {rows} rows.\n")

    for key in body["keys"]:
        if key["name"] != name:
            continue
        for version in key["versions"]:
            if version["state"] != "active":
                continue
            context = canonical(
                [
                    ENVELOPE_LABEL,
                    "key",
                    store_id.hex(),
                    name,
                    version["version"],
                    version["version_id"],
                    key["kind"],
                ]
            )
            material = unwrap(master_key, context, bytes.fromhex(version["wrapped"]))
            if material is None:
                fail("The key envelope does not open: the file was changed.")
            print(material.decode("ascii"))
            imported = os.environ.get("KEYMASON_KEYSTORE_MATERIAL")
            if imported is not None:
                version_id = bytes.fromhex(version["version_id"])
                records = json.loads(material)
                check_objects(records, name, version_id, bytes.fromhex(imported))
                data = os.environ.get("KEYMASON_KEYSTORE_DATA")
                if data is not None:
                    print(
                        check_sealed(
                            records[0]["part"],
                            bytes.fromhex(imported),
                            version,
                            header["version"],
                            bytes.fromhex(data),
                            bytes.fromhex(
                                os.environ.get("KEYMASON_KEYSTORE_SEALED", "")
                            ),
                        )
                    )
            return
    fail("The keystore has no active version of that key.")


if __name__ == "__main__":
    main()
