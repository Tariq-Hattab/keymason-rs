"""
###########################################################################
Select CI jobs for changed files and crates that depend on them.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import json
from pathlib import Path
import subprocess
import sys
import tomllib

from checks import FUZZ, changed, tools_for
from release import candidate, version


SYS = "keymason-sys"
STORE = "keymason-keystore"
DRIVERS = {
    "scripts/ci/test_kms.py",
    "scripts/ci/test_cloud_cli.py",
    "scripts/ci/mock_cloud.py",
    "scripts/ci/mock_aws.py",
}


def workspace():
    root = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))
    graph = {}
    names = {}
    for member in root["workspace"]["members"]:
        manifest = Path(member, "Cargo.toml")
        crate = tomllib.loads(manifest.read_text(encoding="utf-8"))
        name = crate["package"]["name"]
        names[member] = name
        dependencies = set()
        for table in (crate, *crate.get("target", {}).values()):
            for kind in ("dependencies", "build-dependencies", "dev-dependencies"):
                for alias, spec in table.get(kind, {}).items():
                    if isinstance(spec, dict) and spec.get("workspace"):
                        spec = root["workspace"]["dependencies"][alias]
                    if isinstance(spec, dict):
                        dependencies.add(spec.get("package", alias))
                    else:
                        dependencies.add(alias)
        graph[name] = dependencies
    return names, graph


def affected(graph, selected):
    result = set(selected)
    while True:
        more = {name for name, deps in graph.items() if deps & result} - result
        if not more:
            return result
        result.update(more)


def version_only(path, before, after, members):
    def other_inputs(text):
        data = tomllib.loads(text)
        if path == "Cargo.toml":
            workspace = data["workspace"]
            workspace["package"].pop("version")
            for name, spec in workspace["dependencies"].items():
                if name in members and isinstance(spec, dict) and "path" in spec:
                    spec.pop("version", None)
        else:
            for package in data["package"]:
                if package["name"] in members and "source" not in package:
                    package.pop("version")
        return data

    return other_inputs(before) == other_inputs(after)


def original(base, path):
    if not base or not subprocess.check_output(["git", "ls-tree", base, "--", path]):
        return ""
    return subprocess.check_output(["git", "show", f"{base}:{path}"], encoding="utf-8")


def plan(paths, release="", metadata=()):
    names, graph = workspace()
    full = paths is None
    sources = set()
    tests = set()
    windows = set()
    macos = set()
    linux = set()
    packages = bool(release or metadata)
    fuzz = mocks = cloud = kms = False
    vale = spellcheck = audit = False

    for path in paths or ():
        if path in metadata:
            continue
        vale |= path.endswith((".md", ".rs", "vale.ini")) or path.startswith(
            ".github/vale/"
        )
        spellcheck |= path.endswith((".rs", "Cargo.toml", "spellcheck.toml", ".dic"))
        spellcheck |= path.startswith("crates/") and path.endswith(".md")
        audit |= path.endswith(("Cargo.lock", "Cargo.toml", "advisories.yml"))
        if path.startswith(f"{FUZZ}/") or path == "scripts/ci/fuzz.sh":
            fuzz = True
        elif path.startswith("crates/"):
            member = "/".join(path.split("/")[:2])
            if member not in names:
                full = True
                continue
            relative = path.removeprefix(f"{member}/")
            packages = True
            if relative.startswith(("LICENSES/", "NOTICES/")):
                continue
            if relative == "README.md" or relative.startswith("docs/"):
                if path in {
                    "crates/keymason/docs/getting-started.md",
                    "crates/keymason/docs/providers.md",
                }:
                    tests.add("keymason")
            elif relative.startswith(("tests/", "examples/", "benches/", "tools/")):
                tests.add(names[member])
            else:
                sources.add(names[member])
        elif path.startswith("LICENSES/") or path in {
            "scripts/check_packages.py",
            ".github/scripts/release.py",
            ".github/workflows/release.yml",
        }:
            packages = True
        elif path in DRIVERS:
            mocks = True
            kms |= not path.endswith("test_cloud_cli.py")
            cloud |= not path.endswith("test_kms.py")
        elif path == "scripts/ci/windows-test-requirements.txt":
            mocks = True
            windows.update({STORE, "keymason-cloud"})
        elif path == "scripts/ci/macos-test-requirements.txt":
            macos.update({STORE, "keymason-cloud"})
        elif path in {
            ".github/workflows/macos.yml",
            ".github/actions/macos/action.yml",
        }:
            macos.update(graph)
        elif path in {
            ".github/workflows/windows.yml",
            ".github/actions/windows/action.yml",
        }:
            mocks = True
            windows.update(graph)
        elif path == ".github/workflows/linux.yml":
            linux.update(graph)
            packages = cloud = kms = True
        elif path == ".github/workflows/prose.yml":
            vale = spellcheck = True
        elif path == ".github/workflows/fuzz.yml":
            fuzz = True
        elif path.startswith(("docs/", ".github/vale/")) or path.endswith(".md"):
            continue
        elif path in {
            ".github/scripts/test_changes.py",
            ".github/scripts/test_commits.py",
            ".github/scripts/commits.py",
            ".github/scripts/test_release.py",
            ".github/workflows/advisories.yml",
            ".github/config/vale.ini",
            ".github/config/gitleaks.toml",
            ".github/config/typos.toml",
            ".github/config/keymason.dic",
            ".github/config/spellcheck.toml",
            ".github/config/linux-lint-requirements.txt",
            ".github/hooks/pre-commit",
            ".github/hooks/commit-msg",
            ".gitignore",
            ".editorconfig",
            "COPYRIGHT",
            "REUSE.toml",
        }:
            continue
        else:
            # New build inputs need coverage until we can narrow their scope.
            full = True

    crates = set(graph) if full else affected(graph, sources)
    windows.update(crates | tests)
    macos.update(crates | tests)
    selected = crates | tests | linux
    jobs = []
    if selected:
        for rust in ("1.95.0", "stable"):
            jobs.append({"task": "check", "rust": rust})
            if selected - {SYS} or rust == "stable":
                jobs.append({"task": "test", "rust": rust})
    if packages or full:
        jobs.append({"task": "packages", "rust": "stable"})
    if STORE in crates or cloud or kms:
        jobs.append({"task": "cloud", "rust": "stable"})

    fuzz |= STORE in crates
    tools = tools_for(None if full else paths.difference(metadata))
    return {
        "release": release,
        "tools": tools,
        "lint": ["typos", "reuse", *tools],
        "windows_jobs": ["clippy", "test"] if windows - {SYS} else ["clippy"],
        "vale": full or vale,
        "spellcheck": full or spellcheck,
        "audit": full or audit,
        "mocks": full or mocks,
        "hosted": bool(crates - {"keymason-cli"}),
        "fuzz": fuzz,
        "windows": sorted(windows),
        "macos": sorted(macos),
        "warm_openssl": len(jobs) + int(fuzz) > 1,
        "cloud": cloud or STORE in crates,
        "kms": kms or STORE in crates,
        "sys": SYS in selected,
        "store": STORE in selected,
        "crates": sorted(selected),
        "has_linux": bool(jobs),
        "linux": jobs,
    }


if __name__ == "__main__":
    base = sys.argv[1]
    # Include both ends of renames. Moving a file can break its old crate too.
    files = changed(base, "HEAD") if base else None
    release = ""
    metadata = set()
    if files and "CHANGELOG.md" in files:
        release = candidate(
            Path("CHANGELOG.md").read_text(encoding="utf-8"),
            original(base, "CHANGELOG.md"),
            version(),
        )
    if files:
        members = workspace()[1]
        for path in files & {"Cargo.toml", "Cargo.lock", f"{FUZZ}/Cargo.lock"}:
            before = original(base, path)
            if not Path(path).is_file():
                continue
            after = Path(path).read_text(encoding="utf-8")
            if before and version_only(path, before, after, members):
                metadata.add(path)
    jobs = plan(files, release, metadata)
    print(json.dumps(jobs, separators=(",", ":")))
