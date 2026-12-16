# Copyright (c) 2026 HolyRoses
# SPDX-License-Identifier: MIT
"""Run the portable fixture checks without SDK, game or Rust dependencies."""
from pathlib import Path
import subprocess
import sys
import unittest

PACK = Path(__file__).resolve().parent / "data" / "bcpack_synthetic_v1"


class SyntheticFixturePack(unittest.TestCase):
    def run_check(self, arguments):
        result = subprocess.run([sys.executable, *arguments], cwd=PACK,
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_all_fixtures_and_inventory(self):
        self.run_check(["verify.py"])

    def test_corruption_and_reference_addressing_controls(self):
        self.run_check(["-m", "unittest", "discover", "-s", "tools",
                        "-p", "test_*.py", "-v"])


if __name__ == "__main__":
    unittest.main()
