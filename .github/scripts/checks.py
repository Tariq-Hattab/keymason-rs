"""
###########################################################################
Share formatting and lint checks between CI and the pre-commit hook.
Select tools by the files in the commit or pull request.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys


FUZZ = "crates/keymason-keystore/fuzz"
PYTHON = ("scripts", "crates", ".github/scripts")
PROSE = (
    "README.md",
    "CHANGELOG.md",
    "AGENTS.md",
    ".github/CONTRIBUTING.md",
    "docs",
    "crates",
)
CHECKS = ".github/scripts/checks.py"


def run(*args, env=None):
    print("+", *args, flush=True)
    try:
        subprocess.run(args, check=True, env=env)
    except FileNotFoundError as error:
        sys.exit(f"Cannot start {args[0]}. Check PATH. {error}")


def changed(*options):
    paths = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", *options]
    )
    return {os.fsdecode(path) for path in paths.split(b"\0") if path}


def tools_for(paths=None):
    suffixes = {
        "rust": (".rs", "Cargo.toml", "rustfmt.toml"),
        "python": (".py", "ruff.toml", "pyproject.toml", "linux-lint-requirements.txt"),
        "shell": (
            ".sh",
            ".github/hooks/pre-commit",
            ".github/hooks/commit-msg",
            ".editorconfig",
        ),
        "actions": (".yml", ".yaml"),
    }
    if paths is None or CHECKS in paths:
        return list(suffixes)
    return [
        name
        for name, endings in suffixes.items()
        if any(path.endswith(endings) for path in paths)
    ]


def quality(tools):
    if "rust" in tools:
        fmt = ("rustup", "run", "stable", "cargo", "fmt")
        run(*fmt, "--all", "--", "--check")
        run(*fmt, "--manifest-path", f"{FUZZ}/Cargo.toml", "--", "--check")
    if "python" in tools:
        run("ruff", "check", *PYTHON)
        run("ruff", "format", "--check", *PYTHON)
    if "shell" in tools:
        scripts = sorted(Path("scripts/ci").glob("*.sh"))
        scripts.extend(
            Path(".github/hooks") / name for name in ("pre-commit", "commit-msg")
        )
        run("shfmt", "-d", "-i", "2", *scripts)
        run("shellcheck", *scripts)
    if "actions" in tools:
        run("actionlint")


def clippy(*selection):
    run(
        "cargo",
        "clippy",
        "--locked",
        "--release",
        *selection,
        "--all-targets",
        "--",
        "-D",
        "warnings",
        env={**os.environ, "CLIPPY_CONF_DIR": str(Path(".github/config").resolve())},
    )


def staged():
    paths = changed("--cached")
    if not paths:
        return

    # Typos scans the entire checkout. An unstaged module or configuration
    # file can also change what Cargo builds from a staged crate.
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"]
    )
    unstaged = changed() | {os.fsdecode(p) for p in untracked.split(b"\0") if p}
    if unstaged:
        sys.exit("Unstaged inputs to pre-commit checks: " + ", ".join(sorted(unstaged)))

    run("reuse", "lint")
    quality(tools_for(paths))
    run("typos", "--config", ".github/config/typos.toml")
    if any(
        path.endswith((".rs", ".md", "vale.ini")) or path.startswith(".github/vale/")
        for path in paths
    ):
        run("vale", "--config", ".github/config/vale.ini", *PROSE)

    if any(
        path.endswith((".rs", "Cargo.toml", "Cargo.lock", "clippy.toml"))
        or path == CHECKS
        or path.startswith("crates/keymason-sys/")
        for path in paths
    ):
        clippy("--workspace", "--all-features")
    if any(path.startswith(f"{FUZZ}/") for path in paths):
        clippy("--manifest-path", f"{FUZZ}/Cargo.toml")
    for lockfile in ("Cargo.lock", f"{FUZZ}/Cargo.lock"):
        if lockfile in paths:
            run("cargo", "audit", "--file", lockfile)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("task", choices=("quality", "clippy", "staged"))
    parser.add_argument("selection", nargs="*")
    args = parser.parse_args()
    task = args.task
    try:
        if task == "staged":
            staged()
        elif task == "clippy":
            packages = [arg for name in args.selection for arg in ("-p", name)]
            clippy(*(packages or ["--workspace"]), "--all-features")
        else:
            quality(args.selection or tools_for())
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
