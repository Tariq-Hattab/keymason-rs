"""
###########################################################################
Check which jobs run for changes that share build or test dependencies.

License:
    SPDX-FileCopyrightText: 2026 Tariq Hattab
    SPDX-FileContributor: Tariq Hattab
    SPDX-License-Identifier: Apache-2.0 OR MIT
###########################################################################
"""

import unittest
from unittest.mock import patch

from changes import FUZZ, STORE, SYS, plan, version_only, workspace
from checks import run, staged


class Selection(unittest.TestCase):
    def test_missing_tool_reports_command_without_a_filename(self):
        error = FileNotFoundError(2, "File not found")
        with (
            patch("checks.subprocess.run", side_effect=error),
            self.assertRaisesRegex(SystemExit, "rustup.*PATH.*File not found"),
        ):
            run("rustup", "run", "stable", "cargo", "fmt")

    def test_unstaged_dependencies_cannot_change_the_staged_build(self):
        source = {"crates/keymason-cli/src/main.rs"}
        dependency = "crates/keymason/src/lib.rs"
        for modified, untracked in [({dependency}, b""), (set(), b"new.rs\0")]:
            with (
                patch("checks.changed", side_effect=[source, modified]),
                patch("checks.subprocess.check_output", return_value=untracked),
                patch("checks.quality") as quality,
                self.assertRaisesRegex(SystemExit, "Unstaged inputs"),
            ):
                staged()
            quality.assert_not_called()

    def test_missing_base_and_unknown_inputs_run_everything(self):
        full = plan(None)
        self.assertEqual(full, plan({"new-build-input"}))
        self.assertEqual(full["crates"], sorted(workspace()[1]))
        self.assertTrue(full["fuzz"] and full["audit"] and full["mocks"])

    def test_documentation_skips_library_builds(self):
        jobs = plan({"README.md", ".github/CONTRIBUTING.md"})
        self.assertTrue(jobs["vale"])
        self.assertFalse(jobs["linux"] or jobs["crates"] or jobs["fuzz"])
        self.assertFalse(jobs["tools"] or jobs["spellcheck"])

    def test_gitleaks_config_keeps_commit_checks_without_builds(self):
        jobs = plan({".github/config/gitleaks.toml"})
        self.assertEqual(jobs["lint"], ["typos", "reuse"])
        self.assertFalse(jobs["linux"] or jobs["macos"] or jobs["windows"])
        self.assertFalse(jobs["fuzz"] or jobs["hosted"] or jobs["audit"])

    def test_license_metadata_and_packaged_notices(self):
        jobs = plan({"COPYRIGHT", "REUSE.toml"})
        self.assertEqual(jobs["lint"], ["typos", "reuse"])
        self.assertFalse(jobs["linux"] or jobs["macos"] or jobs["windows"])
        for path in (
            "crates/keymason-sys/NOTICES/openssl.txt",
            "crates/keymason/LICENSES/BSD-3-Clause.txt",
        ):
            jobs = plan({path})
            self.assertEqual(jobs["linux"], [{"task": "packages", "rust": "stable"}])
            self.assertFalse(jobs["crates"] or jobs["fuzz"] or jobs["cloud"])

    def test_only_included_guides_trigger_core_doctests(self):
        jobs = plan({"crates/keymason/README.md"})
        self.assertFalse(jobs["crates"])
        self.assertTrue(jobs["spellcheck"])
        for guide in ("getting-started", "providers"):
            jobs = plan({f"crates/keymason/docs/{guide}.md"})
            self.assertEqual(jobs["crates"], ["keymason"])
            self.assertFalse(jobs["fuzz"] or jobs["cloud"])

    def test_release_adds_packages_without_forcing_unrelated_jobs(self):
        metadata = {"Cargo.toml", "Cargo.lock", f"{FUZZ}/Cargo.lock"}
        paths = metadata | {"CHANGELOG.md"}
        jobs = plan(paths, "0.12.0", metadata)
        self.assertTrue(jobs["vale"])
        self.assertEqual(jobs["linux"], [{"task": "packages", "rust": "stable"}])
        for field in ("windows", "macos", "hosted", "fuzz", "cloud", "mocks", "audit"):
            self.assertFalse(jobs[field], field)
        paths.add("crates/keymason-cli/src/main.rs")
        jobs = plan(paths, "0.12.0", metadata)
        self.assertEqual(jobs["windows"], ["keymason-cli"])
        self.assertEqual(jobs["macos"], ["keymason-cli"])
        self.assertEqual(jobs["crates"], ["keymason-cli"])
        self.assertIn({"task": "check", "rust": "stable"}, jobs["linux"])
        self.assertFalse(jobs["hosted"])
        self.assertFalse(jobs["fuzz"] or jobs["cloud"])

    def test_metadata_excludes_external_dependencies_and_feature_changes(self):
        members = {"keymason"}
        old = """[workspace.package]
version = "0.11.0"
[workspace.dependencies]
keymason = { path = "crates/keymason", version = "=0.11.0" }
serde = "1"
"""
        new = old.replace("0.11.0", "0.12.0")
        self.assertTrue(version_only("Cargo.toml", old, new, members))
        for change in ('features = ["cloud"]', 'serde_json = "1"'):
            self.assertFalse(version_only("Cargo.toml", old, new + change, members))
        lock = '[[package]]\nname = "keymason"\nversion = "0.11.0"\n'
        updated = lock.replace("0.11.0", "0.12.0")
        self.assertTrue(version_only("Cargo.lock", lock, updated, members))
        source = 'source = "registry+https://example.org"'
        self.assertFalse(
            version_only("Cargo.lock", lock + source, updated + source, members)
        )

    def test_workspace_dependencies_can_inherit_a_version_string(self):
        _, dependencies = workspace()
        self.assertIn("serde_json", dependencies["keymason"])
        self.assertNotIn("serde_json", plan({"Cargo.toml"})["crates"])

    def test_optional_and_build_dependencies(self):
        jobs = plan({"crates/keymason-tls/src/lib.rs"})
        self.assertEqual(
            set(jobs["crates"]),
            {"keymason-tls", "keymason-cloud", STORE, "keymason-cli"},
        )
        self.assertTrue(jobs["cloud"] and jobs["fuzz"])
        self.assertTrue(jobs["hosted"])
        jobs = plan({f"crates/{SYS}/openssl-sources.json"})
        self.assertEqual(jobs["crates"], sorted(workspace()[1]))

    def test_cli_does_not_trigger_keystore_tests(self):
        jobs = plan({"crates/keymason-cli/src/main.rs"})
        self.assertEqual(jobs["crates"], ["keymason-cli"])
        self.assertFalse(jobs["hosted"])
        self.assertFalse(jobs["fuzz"] or jobs["cloud"] or jobs["kms"])

    def test_rename_keeps_both_test_suites(self):
        jobs = plan({"crates/keymason/tests/a.rs", "crates/keymason-cli/tests/a.rs"})
        self.assertEqual(jobs["crates"], ["keymason", "keymason-cli"])

    def test_cloud_drivers_share_both_services(self):
        for name in ("mock_aws", "mock_cloud"):
            jobs = plan({f"scripts/ci/{name}.py"})
            self.assertTrue(jobs["cloud"] and jobs["kms"] and jobs["mocks"])
            self.assertEqual(jobs["linux"], [{"task": "cloud", "rust": "stable"}])
            self.assertFalse(jobs["crates"])
        self.assertFalse(plan({"scripts/ci/test_kms.py"})["cloud"])
        self.assertFalse(plan({"scripts/ci/test_cloud_cli.py"})["kms"])

    def test_macos_uses_the_dependency_graph(self):
        jobs = plan({"crates/keymason-tls/src/lib.rs"})
        self.assertEqual(jobs["macos"], jobs["crates"])
        for path in (
            "docs/building.md",
            "scripts/ci/mock_cloud.py",
            "scripts/ci/fuzz.sh",
        ):
            self.assertFalse(plan({path})["macos"])

    def test_macos_only_changes_skip_other_platforms(self):
        jobs = plan({"scripts/ci/macos-test-requirements.txt"})
        self.assertEqual(set(jobs["macos"]), {STORE, "keymason-cloud"})
        self.assertFalse(jobs["linux"] or jobs["windows"] or jobs["fuzz"])
        for path in (
            ".github/workflows/macos.yml",
            ".github/actions/macos/action.yml",
            ".github/actions/macos/requirements.txt",
        ):
            jobs = plan({path})
            self.assertEqual(jobs["macos"], sorted(workspace()[1]))
            self.assertFalse(jobs["linux"] or jobs["windows"] or jobs["fuzz"])

    def test_windows_only_changes_skip_linux(self):
        jobs = plan({"scripts/ci/windows-test-requirements.txt"})
        self.assertEqual(set(jobs["windows"]), {STORE, "keymason-cloud"})
        self.assertTrue(jobs["mocks"])
        self.assertFalse(jobs["linux"] or jobs["fuzz"] or jobs["warm_openssl"])
        jobs = plan({".github/workflows/windows.yml"})
        self.assertEqual(jobs["windows"], sorted(workspace()[1]))
        self.assertFalse(jobs["macos"])
        self.assertFalse(jobs["linux"])

    def test_share_openssl_build_only_between_multiple_consumers(self):
        jobs = plan({"scripts/check_packages.py"})
        self.assertFalse(jobs["warm_openssl"])
        jobs = plan({"scripts/check_packages.py", "scripts/ci/fuzz.sh"})
        self.assertTrue(jobs["warm_openssl"])
        self.assertTrue(plan(None)["warm_openssl"])

    def test_fuzz_lockfile_has_its_own_workspace(self):
        jobs = plan({f"crates/{STORE}/fuzz/Cargo.lock"})
        self.assertTrue(jobs["audit"] and jobs["fuzz"])
        self.assertFalse(jobs["linux"] or jobs["crates"])
