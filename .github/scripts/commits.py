# SPDX-FileCopyrightText: 2026 Tariq Hattab
# SPDX-FileContributor: Tariq Hattab
# SPDX-License-Identifier: Apache-2.0 OR MIT

"""Check Conventional Commit headers locally and in pull requests."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys


HEADER = re.compile(r"[a-z][a-z0-9-]*(?:\([^()\s]+\))?!?: \S.*")


def check(message):
    lines = message.splitlines()
    if not lines or not HEADER.fullmatch(lines[0]):
        return "Expected a header such as 'fix(tls): reject an unexpected server name'."
    if len(lines) > 1 and lines[1].strip():
        return "Leave a blank line between the subject and body."
    if lines[0].partition(": ")[0].endswith("!") and not any(
        line.startswith(("BREAKING CHANGE: ", "BREAKING-CHANGE: "))
        and line.partition(": ")[2].strip()
        for line in lines[2:]
    ):
        return "Describe the migration in a BREAKING CHANGE footer."
    return None


def messages(base):
    revision = f"{base}..HEAD" if base else "HEAD"
    log = subprocess.check_output(
        ["git", "log", "--no-merges", "-z", "--format=%h%n%B", revision]
    )
    for record in log.decode("utf-8", errors="replace").split("\0"):
        if record:
            commit, _, message = record.partition("\n")
            yield commit, message


def cleanup(message, mode, edited):
    if mode == "verbatim":
        return message
    if mode == "scissors" and edited:
        marker = subprocess.check_output(
            ["git", "stripspace", "--comment-lines"],
            input="------------------------ >8 ------------------------\n",
            encoding="utf-8",
        )
        message = ("\n" + message + "\n").partition("\n" + marker)[0]
    command = ["git", "stripspace"]
    if mode == "strip" or (mode == "default" and edited):
        command.append("--strip-comments")
    return subprocess.check_output(command, input=message, encoding="utf-8")


def local_message(path):
    message = path.read_text(encoding="utf-8")
    if (
        message.startswith("Merge ")
        and Path(
            subprocess.check_output(
                ["git", "rev-parse", "--git-path", "MERGE_HEAD"], text=True
            ).strip()
        ).exists()
    ):
        return
    mode = subprocess.check_output(
        ["git", "config", "--default", "default", "--get", "commit.cleanup"], text=True
    ).strip()
    yield "commit", cleanup(message, mode, os.environ.get("GIT_EDITOR") != ":")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--file", type=Path)
    mode.add_argument("--since")
    args = parser.parse_args()
    entries = local_message(args.file) if args.file else messages(args.since)
    for label, text in entries:
        if error := check(text):
            sys.exit(f"{label}: {error}")
