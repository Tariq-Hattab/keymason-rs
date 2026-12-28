# SPDX-FileCopyrightText: 2026 Tariq Hattab
# SPDX-FileContributor: Tariq Hattab
# SPDX-License-Identifier: Apache-2.0 OR MIT

import os
import unittest

from read_keystore import aes_ecb


class AesBlockTests(unittest.TestCase):
    def test_requires_exactly_one_block(self):
        key = os.urandom(32)
        self.assertEqual(len(aes_ecb(key, bytes(16))), 16)
        for size in (0, 15, 17, 32):
            with (
                self.subTest(size=size),
                self.assertRaisesRegex(ValueError, "exactly 16 bytes"),
            ):
                aes_ecb(key, bytes(size))


if __name__ == "__main__":
    unittest.main()
