"""
###########################################################################
Verify that existing slots still work after AWS key rotation. Disabling
a key or scheduling its deletion must block access through that slot.

The Rust tests run in a separate process because Keymason's emulator
setting applies to the entire process.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import base64
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import unittest

from mock_aws import MAX_ROTATIONS, REGION, Kms, Rejected, has_test_credentials
from mock_cloud import serving


PORT = "KEYMASON_TEST_KMS_EMULATOR_PORT"
TEST_AUTH = f"AWS4-HMAC-SHA256 Credential=emulator/20260101/{REGION}/kms/aws4_request,"
REQUIRED = {
    "CreateKey",
    "GenerateDataKey",
    "Decrypt",
    "DisableKey",
    "EnableKey",
    "ScheduleKeyDeletion",
    "CancelKeyDeletion",
    "RotateKeyOnDemand",
}


class KmsServer(HTTPServer):
    def __init__(self):
        self.kms = Kms()
        super().__init__(("127.0.0.1", 0), Handler)


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def __init__(self, request, client_address, server: KmsServer):
        self.kms = server.kms
        self.host = f"127.0.0.1:{server.server_port}"
        super().__init__(request, client_address, server)

    def log_message(self, format, *args):
        # Never log requests, authorization headers or plaintext responses.
        pass

    def do_POST(self):
        try:
            size = int(self.headers["Content-Length"])
            if "Transfer-Encoding" in self.headers or not 0 < size <= 65536:
                raise Rejected("ValidationException")
            # Windows may reset a connection closed with unread request data.
            # Read the body now and parse it after the header checks.
            payload = self.rfile.read(size)
            if len(payload) != size:
                raise Rejected("ValidationException")
            if not has_test_credentials(self.headers):
                raise Rejected("AccessDeniedException")
            if self.path != "/" or self.headers["Host"] != self.host:
                raise Rejected("ValidationException")
            target = self.headers.get("X-Amz-Target", "")
            if not target.startswith("TrentService."):
                raise Rejected("UnknownOperationException")
            args = json.loads(payload)
            if not isinstance(args, dict):
                raise Rejected("ValidationException")
            operation = target.removeprefix("TrentService.")
            response = self.kms.call(operation, args)
            self.kms.completed.add(operation)
            status = 200
        except (TypeError, KeyError, ValueError, RecursionError, Rejected) as error:
            code = str(error) if isinstance(error, Rejected) else "ValidationException"
            response = {"__type": code, "message": "Mock KMS rejected the request."}
            status = 400
        body = json.dumps(response).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/x-amz-json-1.1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def local_service():
    with KmsServer() as server, serving(server):
        yield server


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.kms = Kms(lambda: self.now)
        self.arn = self.kms.call("CreateKey", {})["KeyMetadata"]["Arn"]

    def call(self, operation, **args):
        return self.kms.call(operation, {"KeyId": self.arn, **args})

    def test_unexpected_credentials_region_or_host_cannot_create_keys(self):
        auth = TEST_AUTH
        session = {"Authorization": auth, "X-Amz-Security-Token": "ci-session"}
        self.assertTrue(has_test_credentials(session, "ci-session"))
        self.assertFalse(has_test_credentials(session, "other"))
        self.assertFalse(has_test_credentials({"Authorization": auth}, "ci-session"))
        self.assertFalse(
            has_test_credentials(
                {**session, "Authorization": auth.replace(REGION, "us-west-2")},
                "ci-session",
            )
        )
        with local_service() as server:
            for change, expected in (
                ({"Authorization": ""}, "AccessDeniedException"),
                (
                    {"Authorization": auth.replace("emulator", "other")},
                    "AccessDeniedException",
                ),
                (
                    {"Authorization": auth.replace(REGION, "us-west-2")},
                    "AccessDeniedException",
                ),
                ({"X-Amz-Security-Token": "test"}, "AccessDeniedException"),
                ({"Host": "kms.example.invalid"}, "ValidationException"),
            ):
                headers = {
                    "Authorization": auth,
                    "X-Amz-Target": "TrentService.CreateKey",
                    **change,
                }
                with closing(
                    HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                ) as client:
                    client.request("POST", "/", b"{}", headers)
                    response = client.getresponse()
                    self.assertEqual(response.status, 400)
                    self.assertEqual(json.load(response)["__type"], expected)
            self.assertFalse(server.kms.keys)
            self.assertFalse(server.kms.completed)

    def test_incomplete_request_cannot_create_a_key(self):
        headers = {
            "Authorization": TEST_AUTH,
            "X-Amz-Target": "TrentService.CreateKey",
            "Content-Length": "3",
        }
        with local_service() as server:
            with closing(
                HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            ) as client:
                client.request("POST", "/", b"{}", headers)
                client.sock.shutdown(socket.SHUT_WR)
                response = client.getresponse()
                self.assertEqual(response.status, 400)
                self.assertEqual(json.load(response)["__type"], "ValidationException")
            self.assertFalse(server.kms.keys)
            self.assertFalse(server.kms.completed)

    def ciphertext(self, response):
        blob = response["CiphertextBlob"]
        if not isinstance(blob, str):
            self.fail("GenerateDataKey must return a base64 string")
        return blob

    def test_rotation_retains_old_material_and_changes_the_active_version(self):
        old = self.call("GenerateDataKey", NumberOfBytes=32)
        self.call("RotateKeyOnDemand")
        new = self.call("GenerateDataKey", NumberOfBytes=32)
        for version, entry in enumerate((old, new)):
            blob = self.ciphertext(entry)
            self.assertEqual(base64.b64decode(blob)[0], version)
            opened = self.call("Decrypt", CiphertextBlob=blob)
            self.assertEqual(opened["Plaintext"], entry["Plaintext"])
        for _ in range(MAX_ROTATIONS - 1):
            self.call("RotateKeyOnDemand")
        with self.assertRaisesRegex(Rejected, "LimitExceededException"):
            self.call("RotateKeyOnDemand")

    def test_pending_keys_expire_only_after_the_waiting_period(self):
        for days in (6, 31):
            with self.assertRaisesRegex(Rejected, "ValidationException"):
                self.call("ScheduleKeyDeletion", PendingWindowInDays=days)
        self.call("ScheduleKeyDeletion", PendingWindowInDays=7)
        self.now = 7 * 86400 - 1
        for action in ("EnableKey", "RotateKeyOnDemand", "GenerateDataKey"):
            with self.assertRaisesRegex(Rejected, "KMSInvalidStateException"):
                self.call(action, NumberOfBytes=32)
        self.now += 1
        with self.assertRaisesRegex(Rejected, "NotFoundException"):
            self.call("CancelKeyDeletion")
        self.assertFalse(self.kms.keys)

    def test_cancel_does_not_restore_access_or_leave_a_deletion_timer(self):
        self.call("ScheduleKeyDeletion")
        self.call("CancelKeyDeletion")
        with self.assertRaisesRegex(Rejected, "DisabledException"):
            self.call("GenerateDataKey", NumberOfBytes=32)
        self.call("EnableKey")
        self.now += 31 * 86400
        self.call("GenerateDataKey", NumberOfBytes=32)

    def test_context_matches_by_exact_pairs_and_version_is_authenticated(self):
        context = {"owner": "project", "slot": "2"}
        data = self.call("GenerateDataKey", NumberOfBytes=32, EncryptionContext=context)
        self.call("RotateKeyOnDemand")
        blob = self.ciphertext(data)
        self.call(
            "Decrypt",
            CiphertextBlob=blob,
            EncryptionContext={"slot": "2", "owner": "project"},
        )
        with self.assertRaisesRegex(Rejected, "InvalidCiphertextException"):
            self.call(
                "Decrypt",
                CiphertextBlob=blob,
                EncryptionContext={**context, "owner": "Project"},
            )
        replaced = base64.b64encode(b"\x01" + base64.b64decode(blob)[1:]).decode()
        with self.assertRaisesRegex(Rejected, "InvalidCiphertextException"):
            self.call("Decrypt", CiphertextBlob=replaced, EncryptionContext=context)


def main():
    checks = unittest.defaultTestLoader.loadTestsFromTestCase(LifecycleTests)
    if not unittest.TextTestRunner().run(checks).wasSuccessful():
        return 1
    with local_service() as server:
        result = subprocess.run(
            [
                "cargo",
                "test",
                "--locked",
                "--release",
                "-p",
                "keymason-keystore",
                "--features",
                "cloud",
                "--lib",
                "--",
                "slots::tests::cloud::",
            ],
            cwd=Path(__file__).resolve().parents[2],
            env={**os.environ, PORT: str(server.server_port)},
        )
        if result.returncode:
            return result.returncode
        # Cargo exits successfully even when its filter matches zero tests.
        missing = REQUIRED - server.kms.completed
        if missing:
            raise SystemExit(f"Missing KMS operations: {sorted(missing)}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
