# Copyright (c) 2026 HolyRoses
# SPDX-License-Identifier: MIT
"""Negative controls for the delivered fixture verifier and coverage convention."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import verify
from tools.build_pack import coverage


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((ROOT/"manifest.json").read_text())["cases"]

    def test_complete_pack_inventory_and_all_cases(self):
        verify.check_sums(ROOT)
        for case in self.cases:
            with self.subTest(id=case["id"]):
                verify.validate_case(ROOT,case)

    def test_altered_input_output_and_symbols_are_rejected(self):
        case = self.cases[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"fixtures").mkdir()
            for key in ("input","output","symbols"):
                (root/case[key]).write_bytes((ROOT/case[key]).read_bytes())
            for key in ("input","output","symbols"):
                target = root/case[key]
                original = target.read_bytes()
                target.write_bytes(bytes([original[0]^1])+original[1:])
                with self.subTest(key=key), self.assertRaisesRegex(ValueError,"hash mismatch"):
                    verify.validate_case(root,case)
                target.write_bytes(original)

    def test_bad_codec_size_and_coverage_are_rejected(self):
        for changes in ({"codec":2},{"output_size":1},{"rds5_codec_bits":0},{"coverage":{}},{"block_count":True},{"validation":{}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                verify.validate_case(ROOT,{**self.cases[0],**changes})

    def test_paths_cannot_escape_pack(self):
        for path in ("../secret","/tmp/secret","fixtures/../../secret","fixtures\\secret",""):
            with self.subTest(path=path), self.assertRaises(ValueError):
                verify.read_member(ROOT,path)

    def test_dictionary_zero_based_and_bc1_ring_slot_conventions(self):
        # Block 0: endpoint distance 1 / index 255; block 1: both distance 255.
        # Signed lane-0 delta wraps 255 + 2 to endpoint distance 1.
        case = {"codec":1,"block_count":2}
        rows = [[0,0] for _ in range(12)]
        rows[0]=[4,0]
        rows[1]=[255,255]
        got = coverage(case,rows)
        self.assertEqual(got["dictionary_references"]["endpoint"],[
            {"block":0,"distance":1,"initial_history_slot":1,"dictionary_index":0,"bc1_ring_slot":255},
            {"block":1,"distance":255,"initial_history_slot":254,"dictionary_index":253,"bc1_ring_slot":2}])
        self.assertEqual(got["dictionary_entries"]["index"],[253,254])

    def test_negative_delta_and_previous_block_are_not_presets(self):
        case = {"codec":4,"block_count":3}
        rows = [[0,0,0] for _ in range(12)]
        rows[0]=[1,1,1]  # -1 added to index distance 1 -> neutral endpoint.
        rows[1]=[1,1,1]
        got = coverage(case,rows)
        self.assertEqual(got["dictionary_entries"],{"endpoint":[],"index":[0]})
        self.assertEqual(got["reference_source_counts"]["endpoint"],{"neutral":3})
        self.assertEqual(got["reference_source_counts"]["index"],{"dictionary":1,"previous_block":2})


if __name__ == "__main__":
    unittest.main()
