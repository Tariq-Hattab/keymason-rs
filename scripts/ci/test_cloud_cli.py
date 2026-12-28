"""
###########################################################################
Test key rotation, deletion and recovery through the installed AWS,
Google Cloud and Azure CLIs.

Check the service logs so a skipped provider operation fails the run.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from mock_cloud import Cloud, GOOGLE_TOKEN, service, settings

TEST = "slots::tests::vendor_cli::cloud_key_lifecycle"
EXPECTED = {
    "aws": {
        "sign",
        "mac",
        "GenerateDataKey",
        "Decrypt",
        "ExpiredTokenException",
        "InvalidCiphertextException",
        "DisabledException",
        "KMSInvalidStateException",
        "NotFoundException",
    },
    "gcloud": {
        "sign",
        "mac",
        "encrypt",
        "decrypt",
        "INVALID_ARGUMENT",
        "FAILED_PRECONDITION",
        "PERMISSION_DENIED",
    },
    "az": {
        "identity",
        "login",
        "sign",
        "show",
        "decrypt",
        "KeyDisabled",
        "KeyNotFound",
        "Forbidden",
        "BadParameter",
    },
}


class VersionChecks(unittest.TestCase):
    def test_gcloud_keeps_its_python_after_path_is_restricted(self):
        root = Path.cwd()
        python = str(root / "external python" / "python.exe")
        for override in ("", python):
            with (
                patch.dict(os.environ, CLOUDSDK_PYTHON=override),
                patch("subprocess.check_output", return_value=python + "\n") as info,
            ):
                config = {"HOME": str(root)}
                select_python("gcloud", root, {"PATH": "original"}, config)
                probe = info.call_args.kwargs["env"]
                self.assertEqual(probe["PATH"], "original")
                self.assertEqual(probe.get("CLOUDSDK_PYTHON", ""), override)
                self.assertEqual(config["CLOUDSDK_PYTHON"], python)
                self.assertNotIn("PATH", config)

    def test_round_trip_during_wrap_cannot_prove_a_later_open(self):
        cloud = Cloud("gcloud")
        cloud.change("rotate")
        cloud.last_decrypt = 2
        cloud.change("before-open")
        with self.assertRaises(ValueError):
            cloud.change("opened-new")
        cloud.last_decrypt = 1
        with self.assertRaises(ValueError):
            cloud.change("opened-new")
        self.assertNotIn("opened-new", cloud.seen)
        cloud.last_decrypt = 2
        cloud.change("opened-new")
        self.assertIn("opened-new", cloud.seen)


def build():
    output = subprocess.check_output(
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
            "--no-run",
            "--message-format=json-render-diagnostics",
        ],
        cwd=Path(__file__).resolve().parents[2],
        text=True,
    )
    programs = [
        msg["executable"]
        for msg in map(json.loads, output.splitlines())
        if msg["reason"] == "compiler-artifact"
        and msg.get("executable")
        and msg["target"]["name"] == "keymason_keystore"
        and msg["profile"]["test"]
    ]
    (program,) = programs
    return program


def launcher(root, provider, program, variables):
    # Rewriting arguments or streams here could mask a Keymason bug.
    # Configure the test account, certificates and routing through the environment.
    windows = os.name == "nt"
    path = root / (provider + (".cmd" if windows else ""))
    with path.open("x", encoding="utf-8") as script:
        if windows:
            if any(
                any(c in value for c in '\r\n"%%!')
                for value in [program, *variables.values()]
            ):
                raise ValueError("Unsafe path in Windows test launcher")
            script.write("@echo off\nsetlocal DisableDelayedExpansion\n")
            for name, value in variables.items():
                script.write(f'set "{name}={value}"\n')
            script.write(f'"{program}" %*\n')
        else:
            script.write("#!/bin/sh\n")
            for name, value in variables.items():
                script.write(f"export {name}={shlex.quote(value)}\n")
            script.write(f'exec {shlex.quote(program)} "$@"\n')
            os.fchmod(script.fileno(), 0o700)


def select_python(program, root, env, config):
    # Ask gcloud before restricting PATH. It may use a bundled interpreter
    # or find an external one through the Windows launcher.
    probe = {**env, **config}
    if python := os.environ.get("CLOUDSDK_PYTHON"):
        probe["CLOUDSDK_PYTHON"] = python
    selected = subprocess.check_output(
        [program, "info", "--format=value(basic.python_location)"],
        cwd=root,
        env=probe,
        stdin=subprocess.DEVNULL,
        text=True,
        timeout=90,
    ).strip()
    if not Path(selected).is_absolute():
        raise RuntimeError("gcloud did not report an absolute Python path")
    config["CLOUDSDK_PYTHON"] = selected


def exercise(provider, binary):
    program = shutil.which(provider)
    if not program:
        raise RuntimeError(f"Install {provider} on PATH before running this test")
    directory = os.environ.get("KEYMASON_TEST_DIRECTORY", str(Path(binary).parent))
    root = Path(tempfile.mkdtemp(prefix=f"cloud-{provider}-", dir=directory)).absolute()
    print(f"Testing {provider} with an isolated profile in {root}", flush=True)
    with service(root, provider) as server:
        config = settings(root, server.server_port)
        # Inherited credentials or proxies could route requests outside the mock.
        env = {
            name: os.environ[name]
            for name in (
                "PATH",
                "SystemRoot",
                "WINDIR",
                "COMSPEC",
                "PATHEXT",
                "TEMP",
                "TMP",
                "TMPDIR",
                "LANG",
                "LC_ALL",
                "KEYMASON_TEST_DIRECTORY",
                "OPENSSL_DIR",
            )
            if name in os.environ
        }
        if provider == "aws":
            config.update(
                AWS_ACCESS_KEY_ID="emulator",
                AWS_SECRET_ACCESS_KEY="emulator",
                AWS_SESSION_TOKEN="ci-session",
                AWS_EC2_METADATA_DISABLED="true",
                AWS_CONFIG_FILE=os.devnull,
                AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                AWS_CA_BUNDLE=str(root / "cloud.pem"),
                AWS_PAGER="",
            )
        elif provider == "gcloud":
            with (root / "token").open("x") as token:
                token.write(GOOGLE_TOKEN)
            select_python(program, root, env, config)
        else:
            subprocess.run(
                [
                    program,
                    "login",
                    "--identity",
                    "--allow-no-subscriptions",
                    "--output",
                    "none",
                ],
                cwd=root,
                env={**env, **config},
                check=True,
                timeout=90,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
            )
        # Keep the CLI from picking up another installation on PATH.
        config["PATH"] = (
            str(Path(env["SystemRoot"]) / "System32") if os.name == "nt" else os.defpath
        )
        launcher(root, provider, str(Path(program).absolute()), config)
        env.update(
            PATH=str(root),
            HOME=str(root),
            USERPROFILE=str(root),
            LOCALAPPDATA=str(root),
            APPDATA=str(root),
            KEYMASON_TEST_CLOUD_PORT=str(server.server_port),
            KEYMASON_TEST_CLOUD_CONTROL=server.cloud.control,
        )
        try:
            subprocess.run(
                [binary, "--exact", TEST],
                cwd=root.parent,
                env=env,
                check=True,
                timeout=600,
            )
        finally:
            print(f"{provider} operations: {sorted(server.cloud.seen)}", flush=True)
        required = {
            "wrong-response",
            "rotate",
            "opened-old",
            "opened-new",
            "restore",
            "expire",
        }
        missing = (EXPECTED[provider] | required) - server.cloud.seen
        if missing or server.cloud.state != "gone":
            raise RuntimeError(
                f"Missing {provider} lifecycle operations: {sorted(missing)}"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Test keystore recovery and rotation with the installed cloud CLIs."
    )
    parser.add_argument("providers", nargs="*", help="aws, gcloud or az (default all)")
    args = parser.parse_args()
    checks = unittest.defaultTestLoader.loadTestsFromTestCase(VersionChecks)
    if not unittest.TextTestRunner().run(checks).wasSuccessful():
        raise SystemExit(1)
    binary = build()
    for provider in args.providers or EXPECTED:
        if provider not in EXPECTED:
            parser.error("choose aws, gcloud or az")
        exercise(provider, binary)
