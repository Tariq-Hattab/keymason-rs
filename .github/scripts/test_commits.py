# SPDX-FileCopyrightText: 2026 Tariq Hattab
# SPDX-FileContributor: Tariq Hattab
# SPDX-License-Identifier: Apache-2.0 OR MIT

import os
import unittest
from unittest.mock import Mock, patch

from commits import check, cleanup, local_message


@patch.dict(
    os.environ,
    GIT_CONFIG_COUNT="1",
    GIT_CONFIG_KEY_0="core.commentChar",
    GIT_CONFIG_VALUE_0="#",
)
class CommitMessage(unittest.TestCase):
    def test_local_message_uses_git_editor_and_cleanup_settings(self):
        path = Mock()
        subject = "docs: describe the \u03bc parameter\n"
        message = subject + "# missing blank line\n"
        path.read_text.return_value = message
        with patch.dict(
            os.environ,
            GIT_EDITOR=":",
            GIT_CONFIG_COUNT="2",
            GIT_CONFIG_KEY_1="commit.cleanup",
            GIT_CONFIG_VALUE_1="default",
        ):
            self.assertEqual(list(local_message(path)), [("commit", message)])
            os.environ["GIT_CONFIG_VALUE_1"] = "strip"
            self.assertEqual(list(local_message(path)), [("commit", subject)])

    def test_comment_lines_survive_without_an_editor(self):
        text = "fix: keep the original message\n# missing blank line\n"
        self.assertIsNotNone(check(cleanup(text, "default", edited=False)))
        self.assertIsNone(check(cleanup(text, "default", edited=True)))
        self.assertIsNone(check(cleanup(text, "strip", edited=False)))
        self.assertIsNotNone(check(cleanup(text, "whitespace", edited=True)))
        self.assertEqual(cleanup(text, "verbatim", edited=True), text)

    def test_scissors_cannot_supply_a_migration_footer_after_the_cut(self):
        text = (
            "feat!: change input\n\n# ------------------------ >8 ------------------------\n"
            "BREAKING CHANGE: pass JSON on stdin."
        )
        self.assertIsNotNone(check(cleanup(text, "scissors", edited=True)))
        self.assertIsNone(check(cleanup(text, "scissors", edited=False)))

    def test_workspace_and_single_crate(self):
        self.assertIsNone(check("ci: cache OpenSSL"))
        self.assertIsNone(check("fix(tls): reject expired certificates"))
        self.assertIsNotNone(check("fix(tls): "))

    def test_migration_footer(self):
        subject = "feat(cli)!: change the input format"
        self.assertIsNotNone(check(subject))
        self.assertIsNotNone(check(subject + "\n\nBREAKING CHANGE: "))
        self.assertIsNone(check(subject + "\n\nBREAKING CHANGE: pass JSON on stdin."))
