# SPDX-FileCopyrightText: 2026 Tariq Hattab
# SPDX-FileContributor: Tariq Hattab
# SPDX-License-Identifier: Apache-2.0 OR MIT

"""Select the workspace release and verify its Cargo archives."""

from datetime import date
import hashlib
from pathlib import Path
import re
import sys
import tomllib


def version():
    manifest = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))
    return manifest["workspace"]["package"]["version"]


def entry(text, number):
    heading = f"## {number} - "
    lines = text.splitlines()
    if sum(line.startswith(heading) for line in lines) > 1:
        raise ValueError(f"Duplicate changelog entry for {number}")
    for index, line in enumerate(lines):
        if line.startswith(heading):
            date.fromisoformat(line.removeprefix(heading))
            notes = []
            for item in lines[index + 1 :]:
                if item.startswith("## "):
                    break
                notes.append(item)
            if not any(item.startswith("- ") and item[2:].strip() for item in notes):
                raise ValueError(f"Missing release notes for {number}")
            return "\n".join(notes).strip()
    return None


def candidate(current, previous, number):
    if entry(current, number) and not entry(previous, number):
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", number):
            raise ValueError("Expected a three-part workspace version.")
        return number
    return ""


def release_notes(notes, number):
    root = f"https://github.com/Tariq-Hattab/keymason-rs/blob/v{number}/"
    for path in ("crates/", "docs/", "README.md"):
        notes = notes.replace(f"]({path}", f"]({root}{path}")
    return notes


def verify(folder, number):
    manifest = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))
    expected = []
    for member in manifest["workspace"]["members"]:
        crate = tomllib.loads(Path(member, "Cargo.toml").read_text(encoding="utf-8"))
        filename = f"{crate['package']['name']}-{number}.crate"
        with (folder / filename).open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        expected.append(f"{digest}  {filename}")
    actual = (folder / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    count = len(list(folder.iterdir()))
    if sorted(actual) != sorted(expected) or count != len(expected) + 1:
        raise ValueError("Unexpected package files or checksums.")


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    number = version()
    if number != sys.argv[2]:
        sys.exit("Release version differs from the workspace version.")
    notes = entry(Path("CHANGELOG.md").read_text(encoding="utf-8"), number)
    if not notes:
        sys.exit("Missing changelog entry.")
    verify(folder, number)
    print(release_notes(notes, number))
