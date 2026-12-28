"""
###########################################################################
Check the arguments and input Keymason passes to gcloud, aws and az.
This script replaces the commands so tests can inspect requests and
simulate failures. For tests with the installed CLIs, see
scripts/ci/test_cloud_cli.py.

The first argument selects the command. calls.jsonl records each call's
arguments and the contents of any additional authenticated data file.

Keys:
    AWS and Google wrapping use AES-GCM with a private test fixture per
    installation. The provider, key and context are authenticated. The
    wire format is local to these tests.

    Azure Key Vault calls use a test RSA key. An Azure key named
    "ec-key" is an elliptic curve key.

    The signing fixture contains these keys:
        "signer", "other-signer"        RSA-3072
        "pq-signer", "other-pq-signer"  ML-DSA-65
        "ec-signer", "other-ec-signer"  P-384 (p384.json)
    A Google key named "pss-sha512-signer" is the "signer" key, reported as
    RSA_SIGN_PSS_4096_SHA512. A Google key named "pure-pq-signer" is the
    "pq-signer" key, reported as PQ_SIGN_ML_DSA_65.

    A message authentication code call uses a secret chosen by the key's
    name.

gcloud:
    "gcloud auth print-access-token" prints ACCESS_TOKEN.
    "gcloud kms asymmetric-sign --digest-algorithm external-mu" signs the
    external mu of the input file with an empty context.

aws:
    FAKE_AWS_CLI_BINARY_FORMAT models the AWS CLI v2 cli_binary_format
    setting. Blobs default to base64. The raw-in-base64-out setting reads
    them as raw text unless --cli-binary-format overrides it.
    "aws configure get cli_history" prints FAKE_AWS_CLI_HISTORY.
    It exits with status 1 if the variable is unset.
    FAKE_AWS_DECRYPT "null" makes "aws kms decrypt" return a null Plaintext.
    FAKE_AWS_DECRYPT "other-key" makes it return another KeyId.

Variables for every tool:
    FAKE_KMS_SLEEP      Each call waits this many seconds.
    FAKE_KMS_FAIL       Each call prints this text on stderr and exits with
                        the code in FAKE_KMS_EXIT.
    FAKE_KMS_ENV_FILE   Each call writes a report to this file: the names of
                        its environment variables in upper case, one per
                        line, then a cwd= line with the current folder.
    FAKE_KMS_ENV_VALUE  A comma-separated list of variable names. The report
                        gets a NAME=value line for each, or
                        NAME:certificates=COUNT when the value is the path
                        of a PEM file.

For direct Cloud KMS requests, "mock_kms.py cloudkms" handles signing
behind the Rust test helper's TLS server.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL, ARGS = sys.argv[1], sys.argv[2:]
CALL = [TOOL] + ARGS
# Capture the context before Keymason removes the temporary file.
if "--additional-authenticated-data-file" in ARGS:
    AAD_INDEX = ARGS.index("--additional-authenticated-data-file") + 1
    with open(ARGS[AAD_INDEX], encoding="utf-8") as aad_file:
        CALL.append(aad_file.read())
if TOOL != "cloudkms":
    with open(os.path.join(HERE, "calls.jsonl"), "a", encoding="utf-8") as log:
        log.write(json.dumps(CALL) + "\n")
# Both the token command and the mock signing service use this credential.
ACCESS_TOKEN = "ya29.keymason-fake-access-token"
OUT = sys.stdout.buffer
if os.environ.get("FAKE_KMS_ENV_FILE"):
    with open(os.environ["FAKE_KMS_ENV_FILE"], "w", encoding="utf-8") as names:
        names.write("".join(name.upper() + "\n" for name in sorted(os.environ)))
        names.write(f"cwd={os.getcwd()}\n")
        for shown in os.environ.get("FAKE_KMS_ENV_VALUE", "").split(","):
            if shown not in os.environ:
                continue
            certificates = None
            if os.path.isfile(os.environ[shown]):
                with open(os.environ[shown], "rb") as file:
                    content = file.read()
                if content.startswith(b"-----BEGIN CERTIFICATE-----"):
                    certificates = content.count(b"-----BEGIN CERTIFICATE-----")
            if certificates is None:
                names.write(f"{shown}={os.environ[shown]}\n")
            else:
                names.write(f"{shown}:certificates={certificates}\n")
time.sleep(float(os.environ.get("FAKE_KMS_SLEEP", "0")))
if os.environ.get("FAKE_KMS_FAIL"):
    sys.stderr.write(os.environ["FAKE_KMS_FAIL"] + "\n")
    sys.exit(int(os.environ.get("FAKE_KMS_EXIT", "1")))


def option(name):
    if name not in ARGS:
        sys.exit(2)
    return ARGS[ARGS.index(name) + 1]


def unpadded(number):
    return number.to_bytes((number.bit_length() + 7) // 8, "big")


def base64url(number):
    return base64.urlsafe_b64encode(unpadded(number)).rstrip(b"=").decode()


def mgf1(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def oaep_sha256_decrypt(ciphertext, n, d):
    size = (n.bit_length() + 7) // 8
    message = pow(int.from_bytes(ciphertext, "big"), d, n).to_bytes(size, "big")
    hash_size = 32
    masked_seed, masked_db = message[1 : 1 + hash_size], message[1 + hash_size :]
    seed = bytes(a ^ b for a, b in zip(masked_seed, mgf1(masked_db, hash_size)))
    db = bytes(a ^ b for a, b in zip(masked_db, mgf1(seed, size - hash_size - 1)))
    rest = db[hash_size:].lstrip(b"\0")
    if (
        message[0] != 0
        or db[:hash_size] != hashlib.sha256(b"").digest()
        or rest[:1] != b"\1"
    ):
        sys.exit(1)
    return rest[1:]


def aws_blob(name):
    """Decode a binary argument using the AWS CLI's selected format."""
    if "--cli-binary-format" in ARGS:
        binary_format = option("--cli-binary-format")
    else:
        binary_format = os.environ.get("FAKE_AWS_CLI_BINARY_FORMAT", "base64")
    if binary_format == "base64":
        return base64.b64decode(option(name))
    return option(name).encode()


def fixture_path(kind):
    with open(os.path.join(HERE, "key_files.json"), encoding="utf-8") as index:
        return os.path.join(HERE, json.load(index)[kind])


def signing_key(name):
    """Reuse the same key when testing different algorithm names."""
    if name == "pss-sha512-signer":
        name = "signer"
    if name == "pure-pq-signer":
        name = "pq-signer"
    with open(fixture_path("signing"), encoding="utf-8") as file:
        return json.load(file).get(name)


def pss_sha256_sign(digest, key):
    """Match the provider's PSS parameters with MGF1-SHA256 and a 32-byte salt."""
    n, d = int(key["n"], 16), int(key["d"], 16)
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    salt = os.urandom(32)
    h = hashlib.sha256(b"\0" * 8 + digest + salt).digest()
    db = b"\0" * (em_len - 32 - 32 - 2) + b"\1" + salt
    masked = bytes(a ^ b for a, b in zip(db, mgf1(h, em_len - 33)))
    masked = bytes([masked[0] & (0xFF >> (8 * em_len - em_bits))]) + masked[1:]
    em = int.from_bytes(masked + h + b"\xbc", "big")
    return pow(em, d, n).to_bytes((n.bit_length() + 7) // 8, "big")


# Both providers accept a precomputed digest. FIPS 204 Algorithm 7 signs
# it directly so the mock can detect an extra hash in the client.
Q = 8380417
D = 13
K_ROWS, L_COLUMNS = 6, 5
ETA = 4
TAU = 49
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
BETA = TAU * ETA
OMEGA = 55
CHALLENGE_BYTES = 48
ZETAS = [pow(1753, int(f"{k:08b}"[::-1], 2), Q) for k in range(256)]


def ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            zeta = ZETAS[m]
            for j in range(start, start + length):
                t = zeta * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def ntt_inverse(w):
    w = list(w)
    m, length = 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            zeta = -ZETAS[m] % Q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = zeta * (t - w[j + length]) % Q
        length *= 2
    return [8347681 * value % Q for value in w]


def multiply(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def centered(value, modulus=Q):
    value %= modulus
    return value - modulus if value > modulus // 2 else value


def bit_unpack(data, a, b):
    width = (a + b).bit_length()
    number = int.from_bytes(data, "little")
    return [b - ((number >> (width * i)) & ((1 << width) - 1)) for i in range(256)]


def bit_pack(w, a, b):
    width = (a + b).bit_length()
    number = sum((b - value) << (width * i) for i, value in enumerate(w))
    return number.to_bytes(32 * width, "little")


def simple_bit_pack(w, b):
    width = b.bit_length()
    return sum(value << (width * i) for i, value in enumerate(w)).to_bytes(
        32 * width, "little"
    )


def squeezed(function, seed, length):
    """Extend the same output stream until the sampler has enough bytes."""
    size = 1024
    while True:
        stream = function(seed).digest(size)
        result = length(stream)
        if result is not None:
            return result
        size *= 2


def rejection_ntt_polynomial(seed):
    def take(stream):
        out, i = [], 0
        while len(out) < 256:
            if i + 3 > len(stream):
                return None
            value = stream[i] | stream[i + 1] << 8 | (stream[i + 2] & 0x7F) << 16
            i += 3
            if value < Q:
                out.append(value)
        return out

    return squeezed(hashlib.shake_128, seed, take)


def sample_in_ball(seed):
    def take(stream):
        signs = int.from_bytes(stream[:8], "little")
        c, i = [0] * 256, 8
        for position in range(256 - TAU, 256):
            while True:
                if i >= len(stream):
                    return None
                j = stream[i]
                i += 1
                if j <= position:
                    break
            c[position] = c[j]
            c[j] = Q - 1 if (signs >> (position + TAU - 256)) & 1 else 1
        return c

    return squeezed(hashlib.shake_256, seed, take)


def decompose(r):
    r %= Q
    low = centered(r, 2 * GAMMA2)
    if r - low == Q - 1:
        return 0, low - 1
    return (r - low) // (2 * GAMMA2), low


def ml_dsa_65_sign_mu(private, mu):
    """Sign the supplied 64-byte digest with the fixture key."""
    rho, key, offset = private[:32], private[32:64], 128
    vectors = []
    for count, size, a, b in (
        (L_COLUMNS, 128, ETA, ETA),
        (K_ROWS, 128, ETA, ETA),
        (K_ROWS, 416, (1 << (D - 1)) - 1, 1 << (D - 1)),
    ):
        vector = []
        for _ in range(count):
            vector.append(
                [
                    value % Q
                    for value in bit_unpack(private[offset : offset + size], a, b)
                ]
            )
            offset += size
        vectors.append(vector)
    s1, s2, t0 = ([ntt(p) for p in vector] for vector in vectors)
    matrix = [
        [rejection_ntt_polynomial(rho + bytes([s, r])) for s in range(L_COLUMNS)]
        for r in range(K_ROWS)
    ]
    rho_mask = hashlib.shake_256(key + os.urandom(32) + mu).digest(64)
    counter = 0
    while True:
        y = [
            bit_unpack(
                hashlib.shake_256(
                    rho_mask + (counter + r).to_bytes(2, "little")
                ).digest(640),
                GAMMA1 - 1,
                GAMMA1,
            )
            for r in range(L_COLUMNS)
        ]
        counter += L_COLUMNS
        y_ntt = [ntt([value % Q for value in p]) for p in y]
        w = [
            ntt_inverse(
                [
                    sum(row[s][i] * y_ntt[s][i] for s in range(L_COLUMNS)) % Q
                    for i in range(256)
                ]
            )
            for row in matrix
        ]
        w1 = [[decompose(value)[0] for value in p] for p in w]
        challenge = hashlib.shake_256(
            mu + b"".join(simple_bit_pack(p, 15) for p in w1)
        ).digest(CHALLENGE_BYTES)
        c = ntt(sample_in_ball(challenge))
        cs1 = [ntt_inverse(multiply(c, p)) for p in s1]
        cs2 = [ntt_inverse(multiply(c, p)) for p in s2]
        z = [[centered(a + b) for a, b in zip(p, q)] for p, q in zip(y, cs1)]
        r = [[(a - b) % Q for a, b in zip(p, q)] for p, q in zip(w, cs2)]
        if (
            max(abs(v) for p in z for v in p) >= GAMMA1 - BETA
            or max(abs(decompose(v)[1]) for p in r for v in p) >= GAMMA2 - BETA
        ):
            continue
        ct0 = [ntt_inverse(multiply(c, p)) for p in t0]
        if max(abs(centered(v)) for p in ct0 for v in p) >= GAMMA2:
            continue
        # MakeHint(-ct0, r + ct0): whether adding ct0 changes the high bits.
        hints = [
            [int(decompose(a + b)[0] != decompose(a)[0]) for a, b in zip(p, q)]
            for p, q in zip(r, ct0)
        ]
        if sum(map(sum, hints)) > OMEGA:
            continue
        packed, index = bytearray(OMEGA + K_ROWS), 0
        for row, hint in enumerate(hints):
            for position, bit in enumerate(hint):
                if bit:
                    packed[index] = position
                    index += 1
            packed[OMEGA + row] = index
        return (
            challenge
            + b"".join(bit_pack(p, GAMMA1 - 1, GAMMA1) for p in z)
            + bytes(packed)
        )


def ecdsa_p384_sign(digest, key):
    """Return the P-384 signature in the DER format expected by the client."""
    with open(os.path.join(HERE, "p384.json"), encoding="utf-8") as file:
        curve = {name: int(value, 16) for name, value in json.load(file).items()}
    p, a, n = curve["p"], curve["a"], curve["n"]

    def add(first, second):
        if first is None:
            return second
        if second is None:
            return first
        if first[0] == second[0] and (first[1] + second[1]) % p == 0:
            return None
        if first == second:
            slope = (3 * first[0] * first[0] + a) * pow(2 * first[1], -1, p) % p
        else:
            slope = (second[1] - first[1]) * pow(second[0] - first[0], -1, p) % p
        x = (slope * slope - first[0] - second[0]) % p
        return x, (slope * (first[0] - x) - first[1]) % p

    def multiply_point(scalar, point):
        result = None
        while scalar:
            if scalar & 1:
                result = add(result, point)
            point = add(point, point)
            scalar >>= 1
        return result

    def der_integer(value):
        body = value.to_bytes(value.bit_length() // 8 + 1, "big")
        return b"\x02" + bytes([len(body)]) + body

    e, d = int.from_bytes(digest, "big"), int(key["ec_private"], 16)
    while True:
        k = int.from_bytes(os.urandom(64), "big") % n
        if k == 0:
            continue
        point = multiply_point(k, (curve["gx"], curve["gy"]))
        if point is None:
            continue
        r = point[0] % n
        s = pow(k, -1, n) * (e + r * d) % n
        if r and s:
            body = der_integer(r) + der_integer(s)
            return b"\x30" + bytes([len(body)]) + body


def aws_signer_name(arn):
    """Use the final digit of the AWS key ID to select a fixture."""
    names = {
        "1": "signer",
        "2": "other-signer",
        "3": "pq-signer",
        "4": "other-pq-signer",
        "5": "ec-signer",
        "6": "other-ec-signer",
    }
    return (
        names.get(arn[-1:])
        if arn.startswith("arn:aws:kms:us-east-1:111122223333:key/5161676e-")
        else None
    )


def hmac_sha256(key_name, data):
    """Derive a distinct test secret for each key name."""
    return hmac.new(
        hashlib.sha256(b"fake-hmac:" + key_name.encode()).digest(), data, hashlib.sha256
    ).digest()


def external_mu(public, context, message):
    """Compute the expected ML-DSA digest independently of Keymason."""
    prefix = hashlib.shake_256(public).digest(64) + bytes([0, len(context)]) + context
    return hashlib.shake_256(prefix + message).digest(64)


def crc32c(data):
    """Cloud KMS uses the Castagnoli polynomial for its CRC32C fields (RFC 3720)."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def cloud_kms_response(request_line, headers, body):
    """Read cloudkms-mode.txt on every request so tests can change the response.

    Tests can deny access, corrupt a checksum or return a different key version.
    """

    def error(code, status):
        return f"{code} {status}", {
            "error": {"code": code, "status": status, "message": "stand-in"}
        }

    parts = request_line.split(" ")
    prefix, suffix = (
        "/v1/projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/",
        "/cryptoKeyVersions/1:asymmetricSign",
    )
    if (
        len(parts) != 3
        or parts[0] != "POST"
        or parts[2] != "HTTP/1.1"
        or not parts[1].startswith(prefix)
        or not parts[1].endswith(suffix)
    ):
        return error(404, "NOT_FOUND")
    if (
        headers.get("host") != "cloudkms.googleapis.com"
        or headers.get("content-type") != "application/json"
    ):
        return error(400, "INVALID_ARGUMENT")
    if headers.get("authorization") != "Bearer " + ACCESS_TOKEN:
        return error(401, "UNAUTHENTICATED")
    key_name = parts[1][len(prefix) : -len(suffix)]
    key = signing_key(key_name)
    request = json.loads(body)
    mu = base64.b64decode(request["digest"]["externalMu"], validate=True)
    if (
        key is None
        or "ml_dsa_private" not in key
        or len(mu) != 64
        or set(request) != {"digest", "digestCrc32c"}
    ):
        return error(400, "INVALID_ARGUMENT")
    if request["digestCrc32c"] != str(crc32c(mu)):
        return error(400, "INVALID_ARGUMENT")
    mode = ""
    if os.path.exists(os.path.join(HERE, "cloudkms-mode.txt")):
        with open(os.path.join(HERE, "cloudkms-mode.txt"), encoding="utf-8") as file:
            mode = file.read().strip()
    if mode == "forbidden":
        return error(403, "PERMISSION_DENIED")
    signature = ml_dsa_65_sign_mu(bytes.fromhex(key["ml_dsa_private"]), mu)
    name = parts[1][len("/v1/") : -len(":asymmetricSign")]
    reply = {
        "signature": base64.b64encode(signature).decode(),
        "verifiedDigestCrc32c": True,
        "name": name.replace("/cryptoKeyVersions/1", "/cryptoKeyVersions/2")
        if mode == "other-name"
        else name,
        "signatureCrc32c": str(
            crc32c(signature) ^ (1 if mode == "signature-crc32c" else 0)
        ),
        "protectionLevel": "HSM",
    }
    if mode == "unverified":
        # Google can omit false fields in JSON responses.
        del reply["verifiedDigestCrc32c"]
    return "200 OK", reply


def serve_cloud_kms():
    """Handle Cloud KMS asymmetricSign requests behind the Rust TLS server.

    The Rust helper reads the port from cloudkms-port.txt. Each request
    adds a row to cloudkms.jsonl with the CRC32C of the external mu.
    Chunked responses exercise the client's HTTP reader.
    """
    import socket

    listener = socket.create_server(("127.0.0.1", 0))
    with open(os.path.join(HERE, "cloudkms-port.tmp"), "w", encoding="utf-8") as file:
        file.write(str(listener.getsockname()[1]))
    os.replace(
        os.path.join(HERE, "cloudkms-port.tmp"), os.path.join(HERE, "cloudkms-port.txt")
    )

    def record(entry):
        with open(os.path.join(HERE, "cloudkms.jsonl"), "a", encoding="utf-8") as log:
            log.write(json.dumps(entry) + "\n")

    while True:
        connection, _ = listener.accept()
        with connection:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            headers = {}
            for line in lines[1:]:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
            while len(body) < int(headers.get("content-length", "0")):
                chunk = connection.recv(65536)
                if not chunk:
                    break
                body += chunk
            entry = {
                "request_line": lines[0],
                "headers": headers,
                "body": body.decode("utf-8"),
            }
            try:
                entry["external_mu_crc32c"] = str(
                    crc32c(base64.b64decode(json.loads(body)["digest"]["externalMu"]))
                )
            except (ValueError, KeyError, TypeError):
                pass
            record(entry)
            status, reply = cloud_kms_response(lines[0], headers, body)
            payload = json.dumps(reply).encode()
            response = f"HTTP/1.1 {status}\r\nContent-Type: application/json; charset=UTF-8\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
            for part in (payload[:16], payload[16:]):
                response += f"{len(part):x}\r\n".encode() + part + b"\r\n"
            connection.sendall(response + b"0\r\n\r\n")


def read_input(path):
    """Read from stdin when gcloud receives "-" as the input path."""
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as file:
        return file.read()


def wrap_bytes(action, key, context, data):
    """Prevent one mock provider or key from unwrapping another's ciphertext."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    with open(fixture_path("wrapping"), "rb") as fixture:
        cipher = AESGCM(fixture.read())
    aad = json.dumps([TOOL, key, context], sort_keys=True).encode()
    if action == "encrypt":
        nonce = os.urandom(12)
        return nonce + cipher.encrypt(nonce, data, aad)
    if action != "decrypt" or len(data) < 12 + 16:
        sys.exit(1)
    try:
        return cipher.decrypt(data[:12], data[12:], aad)
    except InvalidTag:
        sys.exit(1)


if TOOL == "cloudkms":
    serve_cloud_kms()
elif TOOL == "gcloud" and ARGS[:2] == ["auth", "print-access-token"]:
    if ARGS[2:] != ["--format", "value(token)"]:
        sys.exit(2)
    OUT.write(ACCESS_TOKEN.encode() + b"\r\n")
elif TOOL == "aws" and ARGS[:2] == ["configure", "get"]:
    if ARGS[2:] != ["cli_history"] or not os.environ.get("FAKE_AWS_CLI_HISTORY"):
        sys.exit(1)
    OUT.write(os.environ["FAKE_AWS_CLI_HISTORY"].encode() + b"\r\n")
elif TOOL == "gcloud" and ARGS[:2] == ["kms", "mac-sign"]:
    if option("--version") != "1" or option("--signature-file") != "-":
        sys.exit(1)
    key = "/".join(
        option(name) for name in ("--project", "--location", "--keyring", "--key")
    )
    OUT.write(hmac_sha256(key, read_input(option("--input-file"))))
elif TOOL == "aws" and ARGS[:2] == ["kms", "generate-mac"]:
    arn = option("--key-id")
    if option("--mac-algorithm") != "HMAC_SHA_256":
        sys.exit(1)
    mac = hmac_sha256(arn, aws_blob("--message"))
    OUT.write(
        json.dumps(
            {
                "KeyId": arn,
                "Mac": base64.b64encode(mac).decode(),
                "MacAlgorithm": "HMAC_SHA_256",
            }
        ).encode()
    )
elif TOOL == "gcloud" and ARGS[:2] == ["kms", "asymmetric-sign"]:
    key = signing_key(option("--key"))
    if key is None or option("--version") != "1" or option("--signature-file") != "-":
        sys.exit(1)
    with open(option("--input-file"), "rb") as file:
        data = file.read()
    if "ml_dsa_private" in key:
        if option("--digest-algorithm") != "external-mu":
            sys.exit(1)
        # gcloud computes the external mu over the file with an empty context.
        OUT.write(
            ml_dsa_65_sign_mu(
                bytes.fromhex(key["ml_dsa_private"]),
                external_mu(bytes.fromhex(key["ml_dsa_public"]), b"", data),
            )
        )
    elif "ec_private" in key:
        if option("--digest-algorithm") != "sha384":
            sys.exit(1)
        OUT.write(ecdsa_p384_sign(hashlib.sha384(data).digest(), key))
    elif option("--digest-algorithm") == "sha256":
        OUT.write(pss_sha256_sign(hashlib.sha256(data).digest(), key))
    else:
        sys.exit(1)
elif TOOL == "gcloud" and ARGS[:4] == ["kms", "keys", "versions", "describe"]:
    key = signing_key(option("--key"))
    if key is None or ARGS[4:5] != ["1"] or option("--format") != "json":
        sys.exit(1)
    name = (
        "projects/{}/locations/{}/keyRings/{}/cryptoKeys/{}/cryptoKeyVersions/1".format(
            *(
                option(flag)
                for flag in ("--project", "--location", "--keyring", "--key")
            )
        )
    )
    if option("--key") == "pure-pq-signer":
        algorithm = "PQ_SIGN_ML_DSA_65"
    elif "ml_dsa_private" in key:
        algorithm = "PQ_SIGN_ML_DSA_65_EXTERNAL_MU"
    elif "ec_private" in key:
        algorithm = "EC_SIGN_P384_SHA384"
    elif option("--key") == "pss-sha512-signer":
        algorithm = "RSA_SIGN_PSS_4096_SHA512"
    else:
        algorithm = "RSA_SIGN_PSS_3072_SHA256"
    OUT.write(
        json.dumps({"name": name, "algorithm": algorithm, "state": "ENABLED"}).encode()
    )
elif TOOL == "gcloud" and ARGS[:4] == ["kms", "keys", "versions", "get-public-key"]:
    key = signing_key(option("--key"))
    if key is None or ARGS[4:5] != ["1"]:
        sys.exit(1)
    # Cloud KMS returns post-quantum keys only in the nist-pqc format.
    nist_pqc = (
        "--public-key-format" in ARGS and option("--public-key-format") == "nist-pqc"
    )
    if nist_pqc != ("ml_dsa_public" in key):
        sys.exit(1)
    OUT.write(bytes.fromhex(key["ml_dsa_public"]) if nist_pqc else key["pem"].encode())
elif TOOL == "aws" and ARGS[:2] == ["kms", "sign"]:
    arn = option("--key-id")
    key = signing_key(aws_signer_name(arn))
    if key is None:
        sys.exit(1)
    message = aws_blob("--message")
    if "ml_dsa_private" in key:
        algorithm = "ML_DSA_SHAKE_256"
        if (
            option("--message-type") != "EXTERNAL_MU"
            or option("--signing-algorithm") != algorithm
            or len(message) != 64
        ):
            sys.exit(1)
        signature = ml_dsa_65_sign_mu(bytes.fromhex(key["ml_dsa_private"]), message)
    elif "ec_private" in key:
        algorithm = "ECDSA_SHA_384"
        if (
            option("--message-type") != "DIGEST"
            or option("--signing-algorithm") != algorithm
            or len(message) != 48
        ):
            sys.exit(1)
        signature = ecdsa_p384_sign(message, key)
    else:
        algorithm = "RSASSA_PSS_SHA_256"
        if (
            option("--message-type") != "DIGEST"
            or option("--signing-algorithm") != algorithm
        ):
            sys.exit(1)
        signature = pss_sha256_sign(message, key)
    OUT.write(
        json.dumps(
            {
                "KeyId": arn,
                "Signature": base64.b64encode(signature).decode(),
                "SigningAlgorithm": algorithm,
            }
        ).encode()
    )
elif TOOL == "aws" and ARGS[:2] == ["kms", "get-public-key"]:
    arn = option("--key-id")
    key = signing_key(aws_signer_name(arn))
    if key is None:
        sys.exit(1)
    if "ml_dsa_public" in key:
        spec, algorithms = "ML_DSA_65", ["ML_DSA_SHAKE_256"]
    elif "ec_private" in key:
        spec, algorithms = "ECC_NIST_P384", ["ECDSA_SHA_384"]
    else:
        spec, algorithms = "RSA_3072", ["RSASSA_PSS_SHA_256"]
    OUT.write(
        json.dumps(
            {
                "KeyId": arn,
                "PublicKey": key["der"],
                "KeySpec": spec,
                "KeyUsage": "SIGN_VERIFY",
                "SigningAlgorithms": algorithms,
            }
        ).encode()
    )
elif TOOL == "gcloud" and ARGS[:1] == ["kms"]:
    if option("--plaintext-file") != "-" or option("--ciphertext-file") != "-":
        sys.exit(2)
    key = "/".join(
        option(name) for name in ("--project", "--location", "--keyring", "--key")
    )
    aad = None
    if "--additional-authenticated-data-file" in ARGS:
        with open(option("--additional-authenticated-data-file"), "rb") as file:
            aad = base64.b64encode(file.read()).decode()
    data = sys.stdin.buffer.read()
    result = wrap_bytes(ARGS[1], key, aad, data)
    if ARGS[1] == "decrypt":
        if os.environ.get("MOCK_KMS_OVERSIZE"):
            result = b"a" * 70000
        elif key.endswith("/short"):
            result = result[:-1]
    OUT.write(result)
elif TOOL == "aws" and ARGS[:1] == ["kms"]:
    arn = option("--key-id")
    context = {}
    if "--encryption-context" in ARGS:
        for pair in option("--encryption-context").split(","):
            name, separator, value = pair.partition("=")
            if not separator or name in context:
                sys.exit(2)
            context[name] = value
    if ARGS[1] == "generate-data-key":
        plain = os.urandom(int(option("--number-of-bytes")))
        OUT.write(
            json.dumps(
                {
                    "CiphertextBlob": base64.b64encode(
                        wrap_bytes("encrypt", arn, context, plain)
                    ).decode(),
                    "Plaintext": base64.b64encode(plain).decode(),
                    "KeyId": arn,
                }
            ).encode()
        )
    elif ARGS[1] == "decrypt":
        blob = aws_blob("--ciphertext-blob")
        unwrapped = wrap_bytes("decrypt", arn, context, blob)
        mode = os.environ.get("FAKE_AWS_DECRYPT", "")
        plain = None if mode == "null" else base64.b64encode(unwrapped).decode()
        key_id = (
            arn[:-1] + ("0" if arn[-1] != "0" else "1") if mode == "other-key" else arn
        )
        if option("--output") != "json":
            sys.exit(1)
        OUT.write(
            json.dumps(
                {
                    "KeyId": key_id,
                    "Plaintext": plain,
                    "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
                }
            ).encode()
        )
    else:
        sys.exit(1)
elif TOOL == "az" and ARGS[:2] == ["keyvault", "key"]:
    with open(fixture_path("azure"), encoding="utf-8") as file:
        rsa = json.load(file)
    n, e, d = (int(rsa[name], 16) for name in ("n", "e", "d"))
    parts = option("--id").split("/")
    if len(parts) == 6 and parts[5] != rsa["version"]:
        sys.exit(1)
    kid = "/".join(parts[:5] + [rsa["version"]])
    signer = signing_key(parts[4]) if len(parts) > 4 else None
    if signer is not None:
        n, e = int(signer["n"], 16), int(signer["e"], 16)
    if ARGS[2] == "show" and len(parts) > 4 and parts[4] == "ec-key":
        OUT.write(
            json.dumps(
                {
                    "key": {
                        "kid": kid,
                        "kty": "EC-HSM",
                        "crv": "P-384",
                        "x": base64url(n % 2**384),
                        "y": base64url(e),
                    }
                }
            ).encode()
        )
    elif ARGS[2] == "show":
        OUT.write(
            json.dumps(
                {
                    "key": {
                        "kid": kid,
                        "kty": "RSA",
                        "n": base64url(n),
                        "e": base64url(e),
                    }
                }
            ).encode()
        )
    elif ARGS[2] == "sign":
        if signer is None or option("--algorithm") != "PS256":
            sys.exit(1)
        signature = pss_sha256_sign(base64.b64decode(option("--digest")), signer)
        OUT.write(
            json.dumps(
                {
                    "algorithm": "PS256",
                    "keyId": kid,
                    "signature": base64.b64encode(signature).decode(),
                }
            ).encode()
        )
    elif ARGS[2] == "decrypt":
        if option("--algorithm") != "RSA-OAEP-256" or option("--data-type") != "base64":
            sys.exit(2)
        plain = oaep_sha256_decrypt(base64.b64decode(option("--value")), n, d)
        if option("--output") != "json":
            sys.exit(2)
        OUT.write(
            json.dumps(
                {
                    "kid": kid,
                    "algorithm": "RSA-OAEP-256",
                    "result": base64.b64encode(plain).decode(),
                }
            ).encode()
        )
    else:
        sys.exit(1)
else:
    sys.exit(2)
