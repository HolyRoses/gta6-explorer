"""Read a supported, caller-supplied compact BCPack table container.

This is an independently written data-format adapter for the existing native
rebuilder, not a port or import of an external decoder. No table payload is
bundled. The recognized blob agrees with the validated SDK profile after
normalization, but its original extraction history remains undocumented.
"""
from __future__ import annotations

from functools import lru_cache
import hashlib
from pathlib import Path
import struct
from types import MappingProxyType

from .bc7_layout import SUBSETS, all_controls
from .ms_tables import Tables, control_from_word
from .tables import FREQ_TABLE

FILE_NAME = 'bcpack-tables.bin'
FILE_SIZE = 77982
SUPPORTED_SHA256 = '1f1d4760419202bb5672f0c428ce51e456b5d08fbaec8f371d043fd94e01c36b'

# Serialized container fields, not SDK memory addresses or table values.
_DICTIONARIES = {1: (4032, 22), 3: (9642, 40), 4: (19842, 18),
                 5: (24432, 36), 6: (33612, 58), 7: (48402, 116)}
_COLOUR_WIDTHS = (5, 6, 5, 5, 6, 5)
_LINE_CODES = {2: (0, 2, 3, 1), 3: (0, 2, 3, 4, 5, 6, 7, 1)}


def load(path: str | Path) -> Tables:
    """Load only the recognized blob; never accept arbitrary rehashed data."""
    try:
        with Path(path).open('rb') as handle:
            raw = handle.read(FILE_SIZE + 1)
    except (OSError, TypeError, ValueError) as exc:
        raise ValueError(f'compact BCPack tables unavailable: {exc}') from exc
    if len(raw) != FILE_SIZE:
        raise ValueError('compact BCPack tables have the wrong byte length')
    if hashlib.sha256(raw).hexdigest() != SUPPORTED_SHA256:
        raise ValueError('unrecognized compact BCPack tables (checksum mismatch)')
    return _parse(raw)


def _cells(codec, ranks):
    """Place position-domain ranks into the rebuilder's BCn code fields."""
    result = []
    if codec in (1, 3):
        book = ranks[0 if codec == 1 else 2]
        shift = 32 if codec == 1 else 96
        for quadrant in range(4):
            x, y = 2 * (quadrant % 2), 2 * (quadrant // 2)
            pixels = (4 * y + x, 4 * y + x + 1, 4 * y + x + 4, 4 * y + x + 5)
            values = tuple(sum(_LINE_CODES[2][(rank >> (2 * k)) & 3]
                               << (shift + 2 * p) for k, p in enumerate(pixels))
                           for rank in book)
            lane, parity = ((8 + quadrant, 0) if codec == 1
                            else (10 + quadrant // 2, quadrant % 2))
            result.append((lane, parity, values))
    if codec != 1:
        book = ranks[{3: 1, 4: 3, 5: 4}[codec]]
        for pair in range(16 if codec == 5 else 8):
            channel, position = divmod(pair, 8)
            shift = 16 + 64 * channel + 6 * position
            values = tuple((_LINE_CODES[3][rank & 7] << shift)
                           | (_LINE_CODES[3][(rank >> 4) & 7] << (shift + 3))
                           for rank in book)
            lane, parity = ((4 + pair, 0) if codec == 4 else
                            ((3 if codec == 3 else 4) + pair // 2, pair % 2))
            result.append((lane, parity, values))
    return tuple(sorted(result))


@lru_cache(maxsize=2)
def _parse(raw: bytes) -> Tables:
    """Normalize serialized fields. Public loading authenticates first."""
    if len(raw) != FILE_SIZE:
        raise ValueError('compact BCPack tables have the wrong byte length')
    frequencies = struct.unpack_from('<1152H', raw)
    for alphabet in range(8):
        for model in range(16):
            at = 9 * (16 * alphabet + model)
            if frequencies[at:at + 9] != tuple(FREQ_TABLE[alphabet][model][:9]):
                raise ValueError('compact tables use unsupported entropy models')

    ranks = tuple(raw[start:start + size] for start, size in
                  ((2304, 256), (2560, 64), (2624, 256), (2880, 64), (2944, 64)))
    for i, book in enumerate(ranks):
        normalized = tuple(v if i in (0, 2) else v & 0x77 for v in book)
        if len(set(normalized)) != len(book):
            raise ValueError('compact table rank codebook is not bijective')

    controls = {}
    for code, word in enumerate(struct.unpack_from('<512H', raw, 3008)):
        if word:
            controls[code] = control_from_word(word)
    if len(controls) != 285 or set(controls.values()) != set(all_controls()):
        raise ValueError('compact table BC7 controls are incomplete')

    # Slot zero means no reference. These are format-defined neutral states,
    # not replacements for missing observations.
    endpoints = {1: [(0,) * 6], 3: [(128, 128) + (0,) * 6],
                 4: [(128,) * 2], 5: [(128,) * 4],
                 6: [((0,) * 4,) * 3], 7: [((0,) * 8,)]}
    indices = {c: [(0,) * (32 if c in (3, 5, 7) else 16)] for c in endpoints}

    for codec, count in ((1, 6), (3, 8), (4, 2), (5, 4)):
        start, stride = _DICTIONARIES[codec]
        for slot in range(255):
            at = start + stride * slot
            values = tuple(raw[at:at + count])
            if codec in (1, 3):
                if any(v >= 1 << width for v, width in zip(values, _COLOUR_WIDTHS)):
                    raise ValueError('compact colour endpoint is out of range')
                if codec == 3:
                    values = tuple((v + 128) & 255 for v in values[6:]) + values[:6]
            else:
                values = tuple((v + 128) & 255 for v in values)
            endpoints[codec].append(values)
            samples = raw[at + count:at + stride]
            indices[codec].append(tuple(v & (3 if codec == 1 or codec == 3 and p >= 16 else 7)
                                        for p, v in enumerate(samples)))

    start, stride = _DICTIONARIES[6]
    for slot in range(255):
        at = start + stride * slot
        values = struct.unpack_from('<12H', raw, at + 1)
        endpoints[6].append(tuple(tuple(values[3 * e + c] for e in range(4))
                                  for c in range(3)))
        mode = raw[at + 25]
        if not 1 <= mode <= 14:
            raise ValueError('compact BC6H index precision is invalid')
        shift = 0 if mode >= 11 else 1
        samples = tuple(v << shift for v in struct.unpack_from('<16h', raw, at + 26))
        if any(not -8 <= v <= 7 for v in samples):
            raise ValueError('compact BC6H index sample is out of range')
        indices[6].append(samples)

    start, stride = _DICTIONARIES[7]
    for slot in range(255):
        at = start + stride * slot
        mode = struct.unpack_from('<H', raw, at)[0]
        if not 0 <= mode < 8:
            raise ValueError('compact BC7 endpoint header is unsupported')
        values = struct.unpack_from('<24H', raw, at + 2)
        endpoints[7].append(tuple(tuple(v >> 8 for v in values[8 * row:8 * row + 8])
                                  for row in range(SUBSETS[mode])))
        precision = raw[at + 50:at + 52]
        if any(v not in (0, 2, 3, 4) for v in precision):
            raise ValueError('compact BC7 index precision is invalid')
        # The payload contains 32 samples, including the first pixel and the
        # final sample of the second plane. Zero-width plane storage is inert.
        values = struct.unpack_from('<32h', raw, at + 52)
        samples = tuple(v << (4 - precision[p // 16]) if precision[p // 16] else 0
                        for p, v in enumerate(values))
        if any(not -8 <= v <= 7 for v in samples):
            raise ValueError('compact BC7 index sample is out of range')
        indices[7].append(samples)

    return Tables(
        endpoints=MappingProxyType({c: tuple(v) for c, v in endpoints.items()}),
        indices=MappingProxyType({c: tuple(v) for c, v in indices.items()}),
        index_cells=MappingProxyType({c: _cells(c, ranks) for c in (1, 3, 4, 5)}),
        bc7_controls=MappingProxyType(controls),
        source_sha256=hashlib.sha256(raw).hexdigest(),
        source_kind='compact',
    )
