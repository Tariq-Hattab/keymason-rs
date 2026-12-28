"""
###########################################################################
Model AWS KMS key rotation, deletion and recovery. Tests control the
clock to check access immediately before and after the deletion deadline.

The mock keeps keys in memory and uses its own ciphertext format.
It checks the test account and region. It does not verify signatures or
enforce cloud access policies.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import base64
import binascii
from dataclasses import dataclass, field
import json
import os
import re
import time
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


REGION = "us-east-1"
PREFIX = f"arn:aws:kms:{REGION}:111122223333:key/"
# AWS KMS limits on-demand rotations per key.
MAX_ROTATIONS = 25


class Rejected(Exception):
    """Return the service error code without echoing request data."""


def material():
    return AESGCM(AESGCM.generate_key(bit_length=256))


@dataclass
class Key:
    versions: list = field(default_factory=lambda: [material()])
    state: str = "Enabled"
    deletion: float | None = None

    def require_enabled(self):
        if self.state == "Disabled":
            raise Rejected("DisabledException")
        if self.state != "Enabled":
            raise Rejected("KMSInvalidStateException")

    def change(self, operation, args, arn, now):
        if operation == "CancelKeyDeletion":
            if self.state != "PendingDeletion":
                raise Rejected("KMSInvalidStateException")
            self.state, self.deletion = "Disabled", None
            return {"KeyId": arn}
        if self.state == "PendingDeletion":
            raise Rejected("KMSInvalidStateException")
        if operation == "ScheduleKeyDeletion":
            days = args.get("PendingWindowInDays", 30)
            if type(days) is not int or not 7 <= days <= 30:
                raise Rejected("ValidationException")
            self.state, self.deletion = "PendingDeletion", now + days * 86400
            return {
                "KeyId": arn,
                "KeyState": self.state,
                "DeletionDate": self.deletion,
                "PendingWindowInDays": days,
            }
        if operation in ("EnableKey", "DisableKey"):
            self.state = "Enabled" if operation == "EnableKey" else "Disabled"
            return {}
        if operation == "RotateKeyOnDemand":
            self.require_enabled()
            if len(self.versions) - 1 >= MAX_ROTATIONS:
                raise Rejected("LimitExceededException")
            self.versions.append(material())
            return {"KeyId": arn}
        raise Rejected("UnsupportedOperationException")

    def data_key(self, operation, args, arn):
        self.require_enabled()
        context = args.get("EncryptionContext", {})
        if not isinstance(context, dict) or not all(
            isinstance(v, str) for v in context.values()
        ):
            raise Rejected("ValidationException")
        aad = json.dumps([arn, context], sort_keys=True).encode()
        if operation == "GenerateDataKey":
            size = args.get("NumberOfBytes")
            if type(size) is not int or not 1 <= size <= 1024:
                raise Rejected("ValidationException")
            plain = os.urandom(size)
            version = bytes([len(self.versions) - 1])
            nonce = os.urandom(12)
            blob = (
                version + nonce + self.versions[-1].encrypt(nonce, plain, version + aad)
            )
            return {
                "KeyId": arn,
                "Plaintext": base64.b64encode(plain).decode(),
                "CiphertextBlob": base64.b64encode(blob).decode(),
            }
        try:
            blob = base64.b64decode(args["CiphertextBlob"], validate=True)
            if len(blob) < 1 + 12 + 1 + 16:
                raise Rejected("InvalidCiphertextException")
            cipher = self.versions[blob[0]]
            plain = cipher.decrypt(blob[1:13], blob[13:], blob[:1] + aad)
        except (InvalidTag, IndexError, binascii.Error, ValueError) as error:
            raise Rejected("InvalidCiphertextException") from error
        return {
            "KeyId": arn,
            "Plaintext": base64.b64encode(plain).decode(),
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        }


class Kms:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.keys = {}
        self.completed = set()

    def call(self, operation, args):
        now = self.clock()
        for key_id, key in list(self.keys.items()):
            if key.deletion is not None and now >= key.deletion:
                del self.keys[key_id]
        if operation == "CreateKey":
            if args:
                raise Rejected("UnsupportedOperationException")
            # Bound memory use even if another local process keeps creating keys.
            if len(self.keys) >= 64:
                raise Rejected("LimitExceededException")
            key_id = str(uuid.uuid4())
            self.keys[key_id] = Key()
        else:
            name = args["KeyId"]
            if not isinstance(name, str):
                raise Rejected("ValidationException")
            key_id = name.removeprefix(PREFIX)
        if key_id not in self.keys:
            raise Rejected("NotFoundException")
        key = self.keys[key_id]
        arn = PREFIX + key_id
        if operation in ("CreateKey", "DescribeKey"):
            return {
                "KeyMetadata": {
                    "KeyId": key_id,
                    "Arn": arn,
                    "KeyState": key.state,
                    "Enabled": key.state == "Enabled",
                    "KeySpec": "SYMMETRIC_DEFAULT",
                    "KeyUsage": "ENCRYPT_DECRYPT",
                }
            }
        if operation in ("GenerateDataKey", "Decrypt"):
            return key.data_key(operation, args, arn)
        return key.change(operation, args, arn, now)


def has_test_credentials(headers, session=None):
    """Check the test credential scope and session token only."""
    scope = rf"AWS4-HMAC-SHA256 Credential=emulator/\d{{8}}/{REGION}/kms/aws4_request,"
    return (
        re.match(scope, headers.get("Authorization", "")) is not None
        and headers.get("X-Amz-Security-Token") == session
    )
