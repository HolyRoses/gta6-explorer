# Copyright (c) 2026 HolyRoses
# SPDX-License-Identifier: MIT
"""Authored radio-rule inspection regressions; no game data or research helpers."""
import struct
import unittest

from gta6x import audio_config, radio_bank_selection as banks
from gta6x import radio_rule_evidence as evidence, radio_rules as rules

ROOT, TABLE, CATEGORY, EXPR, PREDICATE, CONSTANT = (
    0x13243546, 0x24354657, 0x35465768, 0x46576879, 0x68798a9b, 0x5768798a,
)
OWNER_KEYS = (
    0x83e676b5, 0xa9c580a5, 0xb90d8504, 0xbe28a96b, 0xd74f5bb8,
    0xdf102503, 0xe78cfc33, 0xed092f33, 0xfd79e36e, 0x00d9f0a2,
    0x41d8a917, 0x4f39f397, 0x588e8640, 0x6acdaabe, 0x711fd128,
)


def fixture(kind=37, *, category=CATEGORY, category_flags=0, absent_branch=False,
            predicate_word=0, predicate_reference=False, expression=None):
    """Build indexed records and explicitly listed relocations from authored words."""
    references, records, relocations = [], [], {}

    def reference(key):
        row = (key, 4)
        if row not in references:
            references.append(row)
        return references.index(row)

    def add(key, payload, fields=()):
        records.append((key, payload))
        relocations[key] = fields

    add(ROOT, struct.pack('<6I', 0xaaaaaa1e, 0xaa, reference(TABLE), 1,
                          reference(category), reference(TABLE)), (8, 16, 20))
    add(TABLE, struct.pack('<5I', 0xaaaaaa1f, 0x1aa, reference(category),
                           1, reference(EXPR)), (8, 16))
    descriptor = bytearray(struct.pack('<3I', 0xaaaaaa1c, 0xaa, category) + bytes(20))
    struct.pack_into('<I', descriptor, 24, category_flags)
    add(category, descriptor)
    if kind == 5:
        add(EXPR, struct.pack('<5I', 0xaaaaaa05, 0xaa, reference(PREDICATE),
                              reference(CONSTANT),
                              0xffffffff if absent_branch else reference(CONSTANT)),
            (8, 12) if absent_branch else (8, 12, 16))
        add(PREDICATE, struct.pack('<3I', 0xaaaaaac4, 0xaa,
                                   reference(CONSTANT) if predicate_reference else predicate_word),
            (8,) if predicate_reference else ())
        add(CONSTANT, struct.pack('<IIf', 0xaaaaa821, 0xaa, 0.5))
    elif expression is not None:
        add(EXPR, expression)
    elif kind == 33:
        add(EXPR, struct.pack('<IIf', 0xaaaaa921, 0xaa, 0.0))
    else:
        add(EXPR, struct.pack('<IIff', 0xaaaaa800 | kind, 0xaa, 0.25, 0.75))

    body, index, offsets = bytearray(struct.pack('<I', 0x1234abcd)), bytearray(), {}
    for key, payload in records:
        offsets[key] = 8 + len(body)
        index += struct.pack('<II', key, len(body))
        body += payload
    data = struct.pack('<II', 86, len(body)) + body + audio_config.FOOTER
    data += struct.pack('<I', len(records)) + index
    data += struct.pack('<4I', 0, 0, 0, len(references))
    data += b''.join(struct.pack('<II', *row) for row in references)
    locations = sorted(offsets[key] + field
                       for key, fields in relocations.items() for field in fields)
    data += struct.pack('<I', len(locations))
    data += b''.join(struct.pack('<I', value) for value in locations)
    return bytes(data), offsets


def graph(data):
    return rules.parse(data, [f'0x{ROOT:08x}'])


def node(report, key=EXPR):
    return next(row for row in report['records'] if row['record_id'] == f'0x{key:08x}')


def inspect(data):
    view = audio_config.parse_index(data)
    return evidence.inspect(data, view, banks._Directory(data, view, 1000000), graph(data))


class RadioRuleInspection(unittest.TestCase):
    def test_constant_header_variants_preserve_value_and_type(self):
        for header in (0xaaaaa821, 0xaaaaa921, 0xaaaaaa21):
            with self.subTest(header=hex(header)):
                data, _ = fixture(33, expression=struct.pack('<IIf', header, 0xaa, 0.0))
                row = node(graph(data))
                self.assertEqual((row['layout'], row['value'], row['raw_type_u32']),
                                 ('float32_constant', 0.0, f'0x{header:08x}'))

    def test_context_values_have_explicit_order_without_runtime_selection(self):
        data, _ = fixture(37)
        report = graph(data)
        row = node(report)
        self.assertEqual(row['layout'], 'context_flag_two_values')
        self.assertEqual(row['values'], [0.25, 0.75])
        self.assertEqual(row['value_order'], ['predicate_true', 'predicate_false'])
        self.assertEqual(row['predicate_control'], 'any_context_flags_low2_equal_3')
        self.assertEqual(row['context_meaning'], 'unknown')
        self.assertNotIn('selected_value', row)
        self.assertFalse(report['scheduler_implemented'])

    def test_context_values_preserve_subnormal_float_bits(self):
        data, _ = fixture(37, expression=struct.pack('<IIfI', 0xaaaaa825, 0xaa, 1.25, 4))
        self.assertEqual(node(graph(data))['values'],
                         [1.25, struct.unpack('<f', struct.pack('<I', 4))[0]])

    def test_owner_values_preserve_identity_order_without_selecting(self):
        data, _ = fixture(38)
        row = node(graph(data))
        self.assertEqual(row['layout'], 'owner_identity_two_values')
        self.assertEqual(row['values'], [0.25, 0.75])
        self.assertEqual(row['value_order'], ['same_owner', 'different_owner'])
        self.assertEqual(row['owner_meaning'], 'unknown')
        self.assertIsNone(row['selected_value'])

    def test_pair_layouts_refuse_unproved_headers_and_wrong_extents(self):
        for kind in (37, 38):
            for expression in (struct.pack('<IIff', 0xaaaaa900 | kind, 0xaa, 0.25, 0.75),
                               struct.pack('<IIf', 0xaaaaa800 | kind, 0xaa, 0.25)):
                with self.subTest(kind=kind, expression=expression.hex()):
                    data, _ = fixture(kind, expression=expression)
                    self.assertEqual(node(graph(data))['status'], 'unsupported_expression_profile')

    def test_nonfinite_constants_and_pair_values_refuse(self):
        for kind in (33, 37, 38):
            for payload_offset, bits in ((8, 0x7fc00000), (8, 0x7f800000),
                                         (8, 0xff800000), (12, 0x7f800000)):
                if kind == 33 and payload_offset == 12:
                    continue
                data, offsets = fixture(kind)
                raw = bytearray(data)
                struct.pack_into('<I', raw, offsets[EXPR] + payload_offset, bits)
                with self.subTest(kind=kind, bits=bits, offset=payload_offset), self.assertRaises(ValueError):
                    graph(bytes(raw))

    def test_empty_context_predicate_is_described_without_evaluation(self):
        data, _ = fixture(5)
        row = node(graph(data), PREDICATE)
        self.assertEqual(row['status'], 'opaque_runtime_predicate')
        self.assertEqual(row['layout'], 'empty_context_flag_predicate')
        self.assertEqual(row['predicate_control'], 'any_context_flags_low2_equal_3')
        self.assertIn('unknown', row['context_meaning'])
        self.assertNotIn('result', row)

    def test_nonempty_predicates_are_not_misidentified_as_empty(self):
        for options in ({'predicate_word': 123}, {'predicate_reference': True}):
            with self.subTest(options=options):
                data, _ = fixture(5, **options)
                row = node(graph(data), PREDICATE)
                self.assertEqual(row['status'], 'opaque_runtime_predicate')
                self.assertNotIn('layout', row)

    def test_conditional_order_does_not_invent_a_missing_branch(self):
        data, _ = fixture(5, absent_branch=True)
        row = node(graph(data))
        self.assertEqual(row['branch_semantics'],
                         'a on predicate true; b on false; failed resolution is not unity')
        self.assertIsNone(row['selected_branch'])
        self.assertIsNone(row['branch_b'])
        self.assertEqual(row['branch_a'], f'0x{CONSTANT:08x}')


class RadioCategoryEvidence(unittest.TestCase):
    def test_owner_flag_uses_full_keys_not_low_bits(self):
        for key in OWNER_KEYS:
            with self.subTest(key=hex(key)):
                self.assertEqual(evidence.owner_poll_control_flag(key), 1)
                self.assertEqual(evidence.owner_poll_control_flag(key ^ 0x20000000), 0)
        for key in (None, 0, 0xffffffff):
            with self.subTest(key=key):
                self.assertEqual(evidence.owner_poll_control_flag(key), 0)

    def test_owner_flag_rejects_implicit_or_out_of_range_keys(self):
        for key in (True, False, -1, 2**32, 1.0, '0x83e676b5'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                evidence.owner_poll_control_flag(key)

    def test_category_report_exposes_key_evidence_not_playback_state(self):
        for key, expected in ((OWNER_KEYS[0], 1), (OWNER_KEYS[0] ^ 0x20000000, 0)):
            with self.subTest(key=hex(key)):
                data, _ = fixture(category=key)
                report = inspect(data)
                row, = report['category_descriptors']
                self.assertEqual(row['owner_setup_control_flag_from_key'], expected)
                self.assertNotIn('playback_completed', row)
                self.assertNotIn('runtime_owner_flag', row)
                self.assertFalse(report['evaluation_implemented'])

    def test_global_exclusion_mode_uses_only_bit_three(self):
        for flags in (0, 2, 8, 10, 0xffffffff):
            with self.subTest(flags=flags):
                data, _ = fixture(category_flags=flags)
                row, = inspect(data)['category_descriptors']
                self.assertEqual(row['global_entry_exclusion_mode'], (flags >> 3) & 1)
                self.assertNotIn('runtime_exclusion_mask', row)

    def test_fallback_owner_is_identified_without_claiming_runtime_values(self):
        data, _ = fixture()
        state = inspect(data)['context_state_storage']
        self.assertEqual(state['scope'],
                         'context-local bucket values; global fallback map belongs to the published radio context')
        self.assertFalse(state['runtime_values_extracted'])
        self.assertEqual(state['clock_units'], 'unknown')
        self.assertEqual(state['count_resets'], 'unresolved')


if __name__ == '__main__':
    unittest.main()
