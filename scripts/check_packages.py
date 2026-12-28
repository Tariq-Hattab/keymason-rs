"""
###########################################################################
Build each unpacked crate against its packaged dependencies so workspace
paths cannot hide missing files or incorrect version pins.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tomllib
import uuid


ROOT = Path(__file__).resolve().parents[1]


def check_contents(directory: Path, name: str, dependencies: dict[str, str]) -> None:
    if (directory / "README.md").read_bytes() != (
        ROOT / "crates" / name / "README.md"
    ).read_bytes():
        raise ValueError(f"{name} shipped a different README")
    licenses = ["LICENSES/Apache-2.0.txt", "LICENSES/MIT.txt"]
    if name == "keymason":
        licenses.extend(
            [
                "LICENSES/BSD-3-Clause.txt",
                "LICENSES/LicenseRef-NIST-Data.txt",
                "LICENSES/LicenseRef-RFC3394.txt",
            ]
        )
    for license_name in licenses:
        if (directory / license_name).read_bytes() != (
            ROOT / license_name
        ).read_bytes():
            raise ValueError(f"{name} shipped a different {license_name}")
    manifest = tomllib.loads((directory / "Cargo.toml").read_text(encoding="utf-8"))
    if manifest["package"]["version"] != dependencies[name]:
        raise ValueError(f"{name} shipped an unexpected version")
    for table in [manifest, *manifest.get("target", {}).values()]:
        for section in ("dependencies", "build-dependencies", "dev-dependencies"):
            for alias, spec in table.get(section, {}).items():
                dep = spec.get("package", alias)
                if (
                    dep in dependencies
                    and spec.get("version") != "=" + dependencies[dep]
                ):
                    raise ValueError(
                        f"{name} must pin {dep} to the matching workspace release"
                    )
    if name == "keymason-sys":
        for component in ("openssl", "jitterentropy", "softhsm2"):
            notice = Path("NOTICES", f"{component}.txt")
            if (directory / notice).read_bytes() != (
                ROOT / "crates" / name / notice
            ).read_bytes():
                raise ValueError(f"{name} shipped a different {notice}")
        sources = json.loads((directory / "openssl-sources.json").read_bytes())
        for component in sources.values():
            for patch in component.get("patches", []):
                relative = patch["path"]
                if (
                    hashlib.sha256((directory / relative).read_bytes()).hexdigest()
                    != patch["sha256"]
                ):
                    raise ValueError(f"Hash mismatch in packaged {relative}")


def patch(name: str, path: Path) -> list[str]:
    location = json.dumps(path.as_posix(), ensure_ascii=False)
    return ["--config", f"patch.crates-io.{name}.path={location}"]


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify the contents and build of each Cargo package."
    )
    parser.add_argument(
        "--allow-dirty", action="store_true", help="check uncommitted work"
    )
    parser.add_argument(
        "--offline", action="store_true", help="use cached dependencies"
    )
    args = parser.parse_args()
    flags = ["--locked"] + (["--offline"] if args.offline else [])
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version=1", "--no-deps", *flags], cwd=ROOT
        )
    )
    packages = {p["name"]: p for p in metadata["packages"]}
    versions = {name: p["version"] for name, p in packages.items()}
    target = Path(metadata["target_directory"])
    target.mkdir(parents=True, exist_ok=True)
    # Files left by an earlier extraction could hide omissions in this archive.
    output = target / f"packages-{uuid.uuid4().hex}"
    output.mkdir()
    print(f"Retaining package verification output in {output}", flush=True)
    checksums = []
    workspace_patches = []
    archive_patches = []
    while packages:
        ready = [
            p
            for p in packages.values()
            if not any(d["name"] in packages for d in p["dependencies"])
        ]
        if not ready:
            raise ValueError(f"Dependency cycle among {sorted(packages)}")
        for package in ready:
            name = package["name"]
            command = [
                "cargo",
                "package",
                "-p",
                name,
                "--target-dir",
                str(output),
                *flags,
                *workspace_patches,
            ]
            if args.allow_dirty:
                command.append("--allow-dirty")
            subprocess.run(command, cwd=ROOT, check=True)
            unpacked = output / "package" / f"{name}-{versions[name]}"
            check_contents(unpacked, name, versions)
            archive = unpacked.with_name(unpacked.name + ".crate")
            with archive.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            checksums.append(f"{digest}  {archive.name}\n")
            # Packaging resolves the workspace lock first, so its patches must
            # refer to the original paths. Check the unpacked crate separately
            # with only its previously packaged dependencies available.
            subprocess.run(
                [
                    "cargo",
                    "check",
                    "--all-features",
                    "--target-dir",
                    str(output),
                    *flags,
                    *archive_patches,
                ],
                cwd=unpacked,
                check=True,
            )
            workspace_patches.extend(patch(name, Path(package["manifest_path"]).parent))
            archive_patches.extend(patch(name, unpacked))
            del packages[name]
    # A partial run must never leave a checksum manifest that looks complete.
    with (output / "package" / "SHA256SUMS").open(
        "x", encoding="utf-8", newline="\n"
    ) as file:
        file.writelines(sorted(checksums))
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            print(f"directory={output / 'package'}", file=stream)
    print(
        f"Verified {len(versions)} local packages. Registry resolution remains untested."
    )


if __name__ == "__main__":
    main()
