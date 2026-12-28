# SPDX-FileCopyrightText: 2026 Tariq Hattab
# SPDX-FileContributor: Tariq Hattab
# SPDX-License-Identifier: Apache-2.0 OR MIT

import unittest

from release import candidate, entry, release_notes


class Release(unittest.TestCase):
    version = "0.12.0"
    heading = "## 0.12.0 - 2026-12-27\n"
    notes = "### Added\n\n- Added cloud keys."

    def test_only_a_new_dated_entry_drafts_a_release(self):
        previous = "## Unreleased\n" + self.notes
        current = "## Unreleased\n" + self.heading + self.notes
        self.assertEqual(candidate(current, previous, self.version), self.version)
        self.assertEqual(candidate(current, current, self.version), "")
        self.assertEqual(candidate(current, previous, "0.13.0"), "")
        older = "\n## 0.11.1 - 2026-12-03\n- Older change."
        self.assertEqual(entry(current + older, self.version), self.notes)

    def test_release_links_point_to_the_tagged_docs(self):
        root = f"https://github.com/Tariq-Hattab/keymason-rs/blob/v{self.version}/"
        link = "[slots](docs/GLOSSARY.md#keys-and-access)"
        external = "[site](https://example.org/docs/)"
        self.assertEqual(
            release_notes(f"{link} {external}", self.version),
            f"[slots]({root}docs/GLOSSARY.md#keys-and-access) {external}",
        )

    def test_rejects_empty_duplicate_or_invalid_entries(self):
        for text in (
            self.heading,
            self.heading + "### Added\n\n- \n-  \t\n",
            self.heading * 2 + self.notes,
            self.heading.replace("12-27", "02-30") + self.notes,
        ):
            with self.assertRaises(ValueError):
                candidate(text, "", self.version)
