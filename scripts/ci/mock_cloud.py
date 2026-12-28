"""
###########################################################################
Test that existing slots still unlock the keystore after key rotation.
After rewrapping a slot, check that it uses the new key version.

The vendor CLIs talk to local mocks of AWS KMS, Google Cloud KMS and
Azure Key Vault.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import base64
import binascii
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import hmac
import json
import secrets
import ssl
import threading
import time
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mock_aws import PREFIX, Kms, Rejected, has_test_credentials


TENANT = "11111111-1111-4111-8111-111111111111"
ACCOUNT = "22222222-2222-4222-8222-222222222222"
VAULT = "keymason-ci.vault.azure.net"
ARM = "management.azure.com"
GOOGLE = "cloudkms.googleapis.com"
AWS = "kms.us-east-1.amazonaws.com"
RESOURCE = "projects/keymason-ci/locations/global/keyRings/test/cryptoKeys/store"
SIGNER = RESOURCE.removesuffix("store") + "signer/cryptoKeyVersions/1"
MAC = RESOURCE.removesuffix("store") + "mac/cryptoKeyVersions/1"
AWS_SIGNER = PREFIX + "00000000-0000-4000-8000-000000000001"
AWS_MAC = PREFIX + "00000000-0000-4000-8000-000000000002"
GOOGLE_TOKEN = "keymason-ci-only"
IDENTITY_HEADER = "keymason-ci-managed-identity"


def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def azure_token(resource):
    # Azure CLI reads these claims to select the managed identity.
    payload = {
        "tid": TENANT,
        "oid": ACCOUNT,
        "sub": ACCOUNT,
        "aud": resource,
        "appid": ACCOUNT,
        "exp": int(time.time()) + 3600,
    }
    return "eyJhbGciOiJub25lIn0." + b64url(json.dumps(payload).encode()) + ".test"


def tls(root):
    # Trust the test certificate only in child processes launched for this run.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Keymason CI")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(host) for host in (VAULT, ARM, GOOGLE, AWS)]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with (root / "cloud.pem").open("xb") as out:
        out.write(cert.public_bytes(serialization.Encoding.PEM))
    with (root / "tls.key").open("xb") as out:
        try:
            out.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            out.flush()
            context.load_cert_chain(root / "cloud.pem", out.name)
        finally:
            out.seek(0)
            out.truncate()
    return context


def crc32c(data):
    crc = 0xFFFFFFFF
    for value in data:
        crc ^= value
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return str(crc ^ 0xFFFFFFFF)


class Cloud:
    """Check that old slots survive rotation and new wraps use the new key."""

    def __init__(self, provider):
        self.provider = provider
        self.control = secrets.token_hex(16)
        self.seen = set()
        self.denied = False
        self.corrupt = False
        self.state = "enabled"
        self.versions = []
        self.last_decrypt: int | None = None
        self.signer = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        self.mac_key = secrets.token_bytes(32)
        if provider == "aws":
            self.now = 0
            self.kms = Kms(lambda: self.now)
            self.arn = self.kms.call("CreateKey", {})["KeyMetadata"]["Arn"]
            self.uri = "aws-kms://" + self.arn
        elif provider == "gcloud":
            self.uri = "gcp-kms://" + RESOURCE
            self.versions.append(AESGCM(AESGCM.generate_key(bit_length=256)))
        elif provider == "az":
            self.uri = f"azure-kv://{VAULT}/keys/store"
            self.versions.append(
                rsa.generate_private_key(public_exponent=65537, key_size=2048)
            )
        else:
            raise ValueError(provider)

    def sign(self, digest):
        signature = self.signer.sign(
            digest,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            utils.Prehashed(hashes.SHA256()),
        )
        self.seen.add("sign")
        return signature

    def mac(self, data):
        self.seen.add("mac")
        return hmac.digest(self.mac_key, data, "sha256")

    def change(self, action):
        # Counting the trial decryption during wrapping would let a broken
        # slot pass. Count only the unlock after the keystore is saved.
        if action == "before-open":
            self.last_decrypt = None
            return action
        if action in ("opened-old", "opened-new"):
            expected = 1 if action == "opened-old" else 2
            if self.last_decrypt != expected or "rotate" not in self.seen:
                raise ValueError("Keystore did not reopen with the expected version")
            self.seen.add(action)
            self.last_decrypt = None
            return action
        if action == "signer":
            return {
                "aws": "aws-kms://" + AWS_SIGNER,
                "gcloud": "gcp-kms://" + SIGNER,
                "az": f"azure-kv://{VAULT}/keys/signer/{1:032x}",
            }[self.provider]
        if action == "mac":
            return {"aws": "aws-kms://" + AWS_MAC, "gcloud": "gcp-kms://" + MAC}[
                self.provider
            ]
        if action == "create":
            return self.uri
        if action in ("deny", "allow"):
            self.denied = action == "deny"
            return action
        if action in ("corrupt", "normal"):
            self.corrupt = action == "corrupt"
            return action
        if action == "rotate":
            if self.state != "enabled" or "rotate" in self.seen:
                raise ValueError(action)
            if self.provider == "az":
                self.versions.append(
                    rsa.generate_private_key(public_exponent=65537, key_size=2048)
                )
            elif self.provider == "gcloud":
                self.versions.append(AESGCM(AESGCM.generate_key(bit_length=256)))
            else:
                self.kms.call("RotateKeyOnDemand", {"KeyId": self.arn})
        else:
            before, after, api = {
                "disable": ("enabled", "disabled", "DisableKey"),
                "enable": ("disabled", "enabled", "EnableKey"),
                "delete": ("enabled", "pending", "ScheduleKeyDeletion"),
                "restore": (
                    "pending",
                    "enabled" if self.provider == "az" else "disabled",
                    "CancelKeyDeletion",
                ),
                "expire": ("pending", "gone", None),
            }[action]
            if self.state != before:
                raise ValueError(action)
            if self.provider == "aws":
                if api:
                    self.kms.call(api, {"KeyId": self.arn})
                else:
                    self.now += 31 * 86400
            elif after == "gone":
                # Azure purges a name. Google destroys individual versions.
                self.versions.clear()
            self.state = after
        self.seen.add(action)
        return action


class CloudServer(HTTPServer):
    def __init__(self, root, provider):
        self.context = tls(root)
        self.tokens: dict[str, str] = {}
        self.cloud = Cloud(provider)
        super().__init__(("127.0.0.1", 0), Handler)


class Handler(BaseHTTPRequestHandler):
    """Accept only the hosts the selected CLI needs. Keep key material out of logs."""

    timeout = 10
    host = None

    def __init__(self, request, client_address, server: CloudServer):
        self.cloud = server.cloud
        self.context = server.context
        self.tokens = server.tokens
        super().__init__(request, client_address, server)

    def log_message(self, format, *args):
        pass

    def do_CONNECT(self):
        host, _, port = self.path.partition(":")
        allowed = {"az": (VAULT, ARM), "gcloud": (GOOGLE,), "aws": (AWS,)}
        if self.host or host not in allowed[self.cloud.provider] or port != "443":
            self.send_error(403)
            return
        self.send_response_only(200, "Connection Established")
        self.end_headers()
        with self.context.wrap_socket(self.connection, server_side=True) as channel:
            self.host = host
            self.request = channel
            self.setup()
            self.handle_one_request()
            self.close_connection = True

    def reply(self, status, value, **headers):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for name, item in headers.items():
            self.send_header(name, item)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if not self.host and url.path.startswith("/control/"):
            if self.headers.get("Authorization") != "Bearer " + self.cloud.control:
                return self.send_error(403)
            try:
                return self.reply(
                    200, self.cloud.change(url.path.removeprefix("/control/"))
                )
            except (KeyError, ValueError, Rejected):
                return self.send_error(400)
        if not self.host and url.path == "/identity" and self.cloud.provider == "az":
            resource = parse_qs(url.query).get("resource", [""])[0].rstrip("/")
            if self.headers.get(
                "X-IDENTITY-HEADER"
            ) != IDENTITY_HEADER or resource not in (
                "https://management.azure.com",
                "https://management.core.windows.net",
                "https://vault.azure.net",
            ):
                return self.send_error(403)
            token = azure_token(resource)
            self.tokens[resource] = token
            self.cloud.seen.add("identity")
            return self.reply(
                200,
                {
                    "access_token": token,
                    "resource": resource,
                    "expires_on": str(int(time.time()) + 3600),
                    "expires_in": "3600",
                    "token_type": "Bearer",
                    "client_id": ACCOUNT,
                },
            )
        if not self.host or self.headers.get("Host") != self.host:
            return self.send_error(403)
        try:
            size = int(self.headers.get("Content-Length", 0))
            if "Transfer-Encoding" in self.headers or not 0 <= size <= 65536:
                return self.send_error(400)
            self.body = json.loads(self.rfile.read(size)) if size else {}
            if not isinstance(self.body, dict):
                return self.send_error(400)
            if self.host == GOOGLE:
                return self.google(url.path)
            if self.host == AWS:
                return self.aws(url.path)
            if self.host == VAULT:
                return self.azure(url.path)
        except (KeyError, TypeError, ValueError, RecursionError, binascii.Error):
            return self.send_error(400)
        if self.host == ARM and url.path == "/subscriptions" and self.authorized():
            self.cloud.seen.add("login")
            return self.reply(
                200,
                {
                    "value": [
                        {
                            "subscriptionId": ACCOUNT,
                            "tenantId": TENANT,
                            "displayName": "Keymason CI",
                            "state": "Enabled",
                            "id": f"/subscriptions/{ACCOUNT}",
                        }
                    ]
                },
            )
        return self.send_error(404)

    do_POST = do_GET

    def authorized(self):
        resources = (
            ["https://vault.azure.net"]
            if self.host == VAULT
            else ["https://management.azure.com", "https://management.core.windows.net"]
        )
        return any(
            self.headers.get("Authorization") == "Bearer " + self.tokens[resource]
            for resource in resources
            if resource in self.tokens
        )

    def aws(self, path):
        target = self.headers.get("X-Amz-Target", "")
        if (
            path != "/"
            or self.command != "POST"
            or not target.startswith("TrentService.")
            or not has_test_credentials(self.headers, "ci-session")
        ):
            return self.send_error(403)
        operation = target.removeprefix("TrentService.")
        try:
            if self.cloud.denied:
                raise Rejected("ExpiredTokenException")
            key = self.body.get("KeyId")
            if operation == "GetPublicKey" and key == AWS_SIGNER:
                public = self.cloud.signer.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                return self.reply(
                    200,
                    {
                        "KeyId": key,
                        "PublicKey": base64.b64encode(public).decode(),
                        "KeySpec": "RSA_3072",
                        "KeyUsage": "SIGN_VERIFY",
                        "SigningAlgorithms": ["RSASSA_PSS_SHA_256"],
                    },
                )
            if (
                operation == "Sign"
                and key == AWS_SIGNER
                and self.body["MessageType"] == "DIGEST"
                and self.body["SigningAlgorithm"] == "RSASSA_PSS_SHA_256"
            ):
                signature = self.cloud.sign(
                    base64.b64decode(self.body["Message"], validate=True)
                )
                return self.reply(
                    200,
                    {
                        "KeyId": key,
                        "Signature": base64.b64encode(signature).decode(),
                        "SigningAlgorithm": "RSASSA_PSS_SHA_256",
                    },
                )
            if (
                operation == "GenerateMac"
                and key == AWS_MAC
                and self.body["MacAlgorithm"] == "HMAC_SHA_256"
            ):
                value = self.cloud.mac(
                    base64.b64decode(self.body["Message"], validate=True)
                )
                return self.reply(
                    200,
                    {
                        "KeyId": key,
                        "Mac": base64.b64encode(value).decode(),
                        "MacAlgorithm": "HMAC_SHA_256",
                    },
                )
            if operation not in ("GenerateDataKey", "Decrypt") or key != self.cloud.arn:
                raise Rejected("InvalidKeyUsageException")
            result = self.cloud.kms.call(operation, self.body)
            if operation == "GenerateDataKey" and self.cloud.corrupt:
                result = {**result, "KeyId": AWS_SIGNER}
                self.cloud.seen.add("wrong-response")
            if operation == "Decrypt":
                self.cloud.last_decrypt = (
                    base64.b64decode(self.body["CiphertextBlob"])[0] + 1
                )
        except Rejected as error:
            self.cloud.seen.add(str(error))
            return self.reply(
                400, {"__type": str(error), "message": "Test request rejected"}
            )
        self.cloud.seen.add(operation)
        return self.reply(200, result)

    def google(self, path):
        def error(code, status, message):
            self.cloud.seen.add(status)
            return self.reply(
                code, {"error": {"code": code, "status": status, "message": message}}
            )

        resource, _, action = path.partition(":")
        if (
            self.cloud.denied
            or self.headers.get("Authorization") != "Bearer " + GOOGLE_TOKEN
        ):
            return error(403, "PERMISSION_DENIED", "Test account denied")
        algorithm = "RSA_SIGN_PSS_3072_SHA256"
        if self.command == "GET" and path == "/v1/" + SIGNER:
            return self.reply(
                200, {"name": SIGNER, "algorithm": algorithm, "state": "ENABLED"}
            )
        if self.command == "GET" and path == f"/v1/{SIGNER}/publicKey":
            pem = self.cloud.signer.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            return self.reply(
                200,
                {
                    "name": SIGNER,
                    "pem": pem.decode(),
                    "algorithm": algorithm,
                    "pemCrc32c": crc32c(pem),
                },
            )
        if self.command == "POST" and path == f"/v1/{SIGNER}:asymmetricSign":
            digest = base64.b64decode(
                self.body["digest"]["sha256"], altchars=b"-_", validate=True
            )
            if crc32c(digest) != str(self.body.get("digestCrc32c")):
                return error(400, "INVALID_ARGUMENT", "Invalid digest checksum")
            signed = self.cloud.sign(digest)
            return self.reply(
                200,
                {
                    "name": SIGNER,
                    "signature": base64.b64encode(signed).decode(),
                    "signatureCrc32c": crc32c(signed),
                    "verifiedDigestCrc32c": True,
                },
            )
        if self.command == "POST" and path == f"/v1/{MAC}:macSign":
            data = base64.b64decode(self.body["data"], altchars=b"-_", validate=True)
            if crc32c(data) != str(self.body.get("dataCrc32c")):
                return error(400, "INVALID_ARGUMENT", "Invalid message checksum")
            value = self.cloud.mac(data)
            return self.reply(
                200,
                {
                    "name": MAC,
                    "mac": base64.b64encode(value).decode(),
                    "macCrc32c": crc32c(value),
                    "verifiedDataCrc32c": True,
                },
            )
        if (
            resource != "/v1/" + RESOURCE
            or action not in ("encrypt", "decrypt")
            or self.command != "POST"
        ):
            return self.send_error(404)
        state = {
            "pending": "DESTROY_SCHEDULED",
            "disabled": "DISABLED",
            "gone": "DESTROYED",
        }
        if self.cloud.state in state:
            return error(
                400,
                "FAILED_PRECONDITION",
                f"Key version is not enabled, current state is: {state[self.cloud.state]}.",
            )
        encrypt = action == "encrypt"
        field = "plaintext" if encrypt else "ciphertext"
        # gcloud uses the URL-safe alphabet for protobuf byte fields.
        data = base64.b64decode(self.body[field], altchars=b"-_", validate=True)
        aad = base64.b64decode(
            self.body.get("additionalAuthenticatedData", ""),
            altchars=b"-_",
            validate=True,
        )
        for name, value in ((field, data), ("additionalAuthenticatedData", aad)):
            if str(self.body.get(name + "Crc32c")) != crc32c(value):
                return error(400, "INVALID_ARGUMENT", "Missing or wrong checksum")
        keys = self.cloud.versions
        if encrypt:
            version = bytes([len(keys)])
            nonce = secrets.token_bytes(12)
            blob = version + nonce + keys[-1].encrypt(nonce, data, version + aad)
            result = {
                "ciphertext": base64.b64encode(blob).decode(),
                "ciphertextCrc32c": crc32c(blob),
                "name": f"{RESOURCE}/cryptoKeyVersions/{len(keys)}",
                "verifiedPlaintextCrc32c": True,
                "verifiedAdditionalAuthenticatedDataCrc32c": True,
            }
            if self.cloud.corrupt:
                result["ciphertextCrc32c"] = str(int(crc32c(blob)) ^ 1)
                self.cloud.seen.add("wrong-response")
        else:
            try:
                if len(data) < 29 or not 1 <= data[0] <= len(keys):
                    raise InvalidTag
                plain = keys[data[0] - 1].decrypt(data[1:13], data[13:], data[:1] + aad)
            except InvalidTag:
                return error(400, "INVALID_ARGUMENT", "Invalid ciphertext")
            self.cloud.last_decrypt = data[0]
            result = {
                "plaintext": base64.b64encode(plain).decode(),
                "plaintextCrc32c": crc32c(plain),
            }
        self.cloud.seen.add(action)
        return self.reply(200, result)

    def azure(self, path):
        if not self.authorized():
            return self.reply(
                401,
                {"error": {"code": "Unauthorized", "message": "Login required"}},
                **{
                    "WWW-Authenticate": f'Bearer authorization="https://login.microsoftonline.com/{TENANT}", resource="https://vault.azure.net"'
                },
            )

        def error(code, status, inner=None):
            body = {"code": status, "message": "Test request rejected"}
            if inner:
                body["innererror"] = {"code": inner}
            self.cloud.seen.add(inner or status)
            return self.reply(code, {"error": body})

        if self.cloud.denied:
            return error(403, "Forbidden")
        if self.cloud.state in ("pending", "gone"):
            return error(404, "KeyNotFound")
        parts = path.strip("/").split("/")
        signing = parts[:2] == ["keys", "signer"]
        if not signing and parts[:2] != ["keys", "store"]:
            return error(404, "KeyNotFound")
        keys = [self.cloud.signer] if signing else self.cloud.versions
        versions = {f"{i:032x}": key for i, key in enumerate(keys, 1)}
        version = parts[2] if len(parts) > 2 else next(reversed(versions))
        if version not in versions:
            return error(404, "KeyNotFound")
        kid = f"https://{VAULT}/keys/{parts[1]}/{version}"
        key = versions[version]
        if self.command == "GET" and len(parts) in (2, 3):
            public = key.public_key().public_numbers()
            if self.cloud.corrupt:
                kid = kid.replace("/store/", "/different/")
                self.cloud.seen.add("wrong-response")
            self.cloud.seen.add("show")
            return self.reply(
                200,
                {
                    "key": {
                        "kid": kid,
                        "kty": "RSA",
                        "key_ops": ["sign"] if signing else ["decrypt"],
                        "e": b64url(public.e.to_bytes(3, "big")),
                        "n": b64url(public.n.to_bytes(key.key_size // 8, "big")),
                    },
                    "attributes": {"enabled": self.cloud.state == "enabled"},
                },
            )
        if signing:
            if (
                self.command != "POST"
                or parts[3:] != ["sign"]
                or self.body.get("alg") != "PS256"
            ):
                return error(400, "BadParameter")
            signature = self.cloud.sign(
                base64.urlsafe_b64decode(self.body["value"] + "===")
            )
            return self.reply(200, {"kid": kid, "value": b64url(signature)})
        if (
            self.command != "POST"
            or parts[3:] != ["decrypt"]
            or self.body.get("alg") != "RSA-OAEP-256"
        ):
            return error(400, "BadParameter")
        if self.cloud.state == "disabled":
            return error(403, "Forbidden", "KeyDisabled")
        try:
            blob = base64.urlsafe_b64decode(self.body["value"] + "===")
            plain = key.decrypt(
                blob,
                padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except ValueError:
            return error(400, "BadParameter")
        self.cloud.seen.add("decrypt")
        self.cloud.last_decrypt = int(version, 16)
        return self.reply(200, {"kid": kid, "value": b64url(plain)})


@contextmanager
def serving(server):
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        yield
    finally:
        server.shutdown()
        worker.join()


@contextmanager
def service(root, provider):
    with CloudServer(root, provider) as server, serving(server):
        yield server


def settings(root, port):
    base = f"http://127.0.0.1:{port}"
    return {
        "HOME": str(root),
        "USERPROFILE": str(root),
        "AZURE_CONFIG_DIR": str(root / "azure"),
        "AZURE_CORE_COLLECT_TELEMETRY": "no",
        "AZURE_CORE_ENABLE_LOG_FILE": "no",
        "AZURE_LOGGING_ENABLE_LOG_FILE": "no",
        "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no",
        "AZURE_CORE_NO_COLOR": "yes",
        "AZURE_AUTO_UPGRADE_ENABLE": "no",
        "IDENTITY_ENDPOINT": base + "/identity",
        "IDENTITY_HEADER": IDENTITY_HEADER,
        "HTTPS_PROXY": base,
        "HTTP_PROXY": base,
        "NO_PROXY": "127.0.0.1,localhost",
        "REQUESTS_CA_BUNDLE": str(root / "cloud.pem"),
        "CLOUDSDK_CONFIG": str(root / "google"),
        "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "true",
        "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK": "true",
        "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE": str(root / "cloud.pem"),
        "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE": str(root / "token"),
    }
