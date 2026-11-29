"""Load local SDK profiles and select authenticated BCPack table sources.

No SDK constants are bundled. Decoding uses only the standard library.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import struct
from types import MappingProxyType

from .bc7_layout import Control, SUBSETS, all_controls

FORMAT = "gta6x-bcpack-ms-tables-v1"
DLL_SHA256 = "82cde7f6b280e48f897b32c752c466f61bd3c048d196075dd666342b4aa36219"
DATA_RVA, DATA_LENGTH = 0x74000, 0x22A20
# Identities of the independently regenerated profile, not table contents.
DATA_SHA256 = "b6b95fb792d23ce25cf8b184f973d6d68e51b53f19ed63f549054e5cf6d9ee53"
INDEX_SHA256 = "4afbd67da4192afceb8e75a3b5f0f63c6e6cfdf949cae0eb1d0fad6ed52cf070"


def control_from_word(word: int) -> Control:
    if type(word) is not int or not 0 < word <= 65535:
        raise ValueError("invalid BC7 control word")
    mode, k, subsets, partition = word & 7, (word >> 3) & 7, (word >> 6) & 3, word >> 8
    rotation = k & 3 if mode == 4 else k if mode == 5 else 0
    selection = k >> 2 if mode == 4 else 0
    result = Control(mode, partition, rotation, selection)
    expected = mode | (SUBSETS[mode] << 6) | (partition << 8)
    expected |= ((rotation + selection * 4) if mode == 4 else rotation) << 3
    if subsets != SUBSETS[mode] or word != expected:
        raise ValueError("invalid BC7 control word")
    return result


@dataclass(frozen=True)
class Tables:
    endpoints: object
    indices: object
    index_cells: object
    bc7_controls: object
    source_sha256: str = DLL_SHA256
    source_kind: str = 'sdk'


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate table metadata key")
            result[key] = value
        return result

    try:
        return json.loads(raw, object_pairs_hook=pairs)
    except (UnicodeError, json.JSONDecodeError) as e:
        raise ValueError("invalid local BCPack table metadata") from e


def load(root: str | Path) -> Tables:
    try:
        root = Path(root)

        def read(name, limit):
            with (root / name).open("rb") as handle:
                value = handle.read(limit + 1)
            if len(value) > limit:
                raise ValueError("local BCPack table file exceeds its size limit")
            return value

        manifest_raw = read("ms_tables.json", 16384)
        blob = read("ms_tables.bin", DATA_LENGTH)
        index_raw = read("ms_indices.json", 1024 * 1024)
    except (OSError, TypeError) as e:
        raise ValueError("local BCPack tables unavailable: " + str(e)) from e
    return _load(manifest_raw, blob, index_raw)


@lru_cache(maxsize=2)
def _load(manifest_raw, blob, index_raw):
    manifest = _json(manifest_raw)
    if (
        not isinstance(manifest, dict)
        or manifest.get("format") != FORMAT
        or manifest.get("dll_sha256") != DLL_SHA256
        or manifest.get("data_rva") != DATA_RVA
        or manifest.get("data_length") != DATA_LENGTH
        or manifest.get("initialization_completed") is not True
        or manifest.get("index_probe_count") != 4096
        or len(blob) != DATA_LENGTH
        or manifest.get("data_sha256") != DATA_SHA256
        or manifest.get("index_sha256") != INDEX_SHA256
        or hashlib.sha256(blob).hexdigest() != manifest.get("data_sha256")
        or hashlib.sha256(index_raw).hexdigest() != manifest.get("index_sha256")
        or "reference_scores" in manifest
        or "tables" in manifest
    ):
        raise ValueError(
            "unverified or corrupt local BCPack table profile; regenerate from the SDK alone"
        )

    def rows(rva, count, stride, fmt):
        size = struct.calcsize("<" + fmt)
        start = rva - DATA_RVA
        if start < 0 or start + (count - 1) * stride + size > len(blob):
            raise ValueError("table extent outside snapshot")
        return tuple(
            struct.unpack_from("<" + fmt, blob, start + i * stride)
            for i in range(count)
        )

    endpoints = {}
    endpoints[1] = tuple(
        (v[0] >> 11, v[1] >> 10, v[2] >> 11, v[4] >> 11, v[5] >> 10, v[6] >> 11)
        for v in rows(0x80AE0, 256, 16, "8H")
    )
    endpoints[3] = tuple(
        (
            ((v[3] >> 8) + 128) & 255,
            ((v[7] >> 8) + 128) & 255,
            v[0] >> 11,
            v[1] >> 10,
            v[2] >> 11,
            v[4] >> 11,
            v[5] >> 10,
            v[6] >> 11,
        )
        for v in rows(0x85AE0, 256, 16, "8H")
    )
    for codec, rva, n in ((4, 0x74000, 2), (5, 0x74200, 4)):
        endpoints[codec] = ((128,) * n,) + tuple(
            tuple((x + 128) & 255 for x in row)
            for row in rows(rva, 255, n, str(n) + "B")
        )
    endpoints[6] = tuple(
        tuple(
            tuple(v[i] for i in indices)
            for indices in ((0, 4, 5, 6), (1, 8, 9, 10), (2, 12, 13, 14))
        )
        for v in rows(0x74620, 256, 64, "16H")
    )
    headers7 = rows(0x92400, 256, 64, "B")
    if any(h[0] > 7 for h in headers7):
        raise ValueError("invalid BC7 endpoint history mode")
    endpoints[7] = tuple(
        tuple(
            tuple(x >> 8 for x in row[8 * i : 8 * i + 8]) for i in range(SUBSETS[h[0]])
        )
        for h, row in zip(headers7, rows(0x92410, 256, 64, "24H"))
    )
    # Index histories store signed position-domain values. They are not BCn codes.
    indices = {1: rows(0x81AE0, 256, 16, "16b"), 3: rows(0x86AE0, 256, 32, "32b")}
    indices[4] = rows(0x88AF0, 256, 16, "16b")
    indices[5] = rows(0x89B00, 256, 32, "32b")
    hdr = rows(0x78600, 255, 64, "B")
    ix = rows(0x78620, 255, 64, "16h")
    if any(not 1 <= h[0] <= 14 for h in hdr):
        raise ValueError("invalid BC6H history precision")
    indices[6] = ((0,) * 16,) + tuple(
        tuple(v << (0 if h[0] >= 11 else 1) for v in row) for h, row in zip(hdr, ix)
    )
    headers7 = rows(0x8C400, 256, 96, "4B")
    if any(h[2] not in (0, 2, 3, 4) for h in headers7):
        raise ValueError("invalid BC7 index history precision")
    indices[7] = tuple(
        tuple(v << (4 - h[2]) for v in row[:16])
        + tuple(v << (4 - h[3]) if h[3] else 0 for v in row[16:])
        for h, row in zip(headers7, rows(0x8C420, 256, 96, "32h"))
    )
    if any(any(not -8 <= v <= 7 for v in row) for row in indices[6]):
        raise ValueError("invalid BC6H index history")
    if any(any(not -8 <= v <= 7 for v in row) for row in indices[7]):
        raise ValueError("invalid BC7 index history")
    controls = {
        i: control_from_word(v[0])
        for i, v in enumerate(rows(0x8BF70, 512, 2, "H"))
        if v[0]
    }
    if len(controls) != 285 or set(controls.values()) != set(all_controls()):
        raise ValueError("incomplete BC7 controls")
    cells = _json(index_raw)
    if not isinstance(cells, dict) or set(cells) != {"1", "3", "4", "5"}:
        raise ValueError("invalid index codebooks")
    from .spec import ENTROPY_CODECS

    parsed = {}
    for codec in (1, 3, 4, 5):
        expected = (
            [(l, 0) for l in range(8, 12)]
            if codec == 1
            else [(l, 0) for l in range(4, 12)]
            if codec == 4
            else [
                (l, p)
                for l in (list(range(3, 7)) + [10, 11] if codec == 3 else range(4, 12))
                for p in (0, 1)
            ]
        )
        records = cells[str(codec)]
        seen = 0
        out = []
        if not isinstance(records, list) or len(records) != len(expected):
            raise ValueError("invalid index codebooks")
        allowed = {
            1: ((1 << 32) - 1) << 32,
            3: (((1 << 48) - 1) << 16) | (((1 << 32) - 1) << 96),
            4: ((1 << 48) - 1) << 16,
            5: (((1 << 48) - 1) << 16) | (((1 << 48) - 1) << 80),
        }[codec]
        for item, (lane, parity) in zip(records, expected):
            if (
                not isinstance(item, dict)
                or item.get("lane") != lane
                or item.get("parity") != parity
            ):
                raise ValueError("invalid index codebook cell")
            mask = item.get("mask")
            values = item.get("values")
            bits = 8 if codec == 1 or codec == 3 and lane >= 10 else 6
            count = 1 << ENTROPY_CODECS[codec]["default_widths"][lane]
            if (
                type(mask) is not int
                or mask <= 0
                or mask & ~allowed
                or mask & seen
                or mask.bit_count() != bits
                or not isinstance(values, list)
                or len(values) != count
                or any(type(v) is not int or v < 0 or v & ~mask for v in values)
                or len(set(values)) != count
            ):
                raise ValueError("invalid index codebook values")
            seen |= mask
            out.append((lane, parity, tuple(values)))
        if seen != allowed:
            raise ValueError("incomplete index codebooks")
        parsed[codec] = tuple(out)
    return Tables(
        *(MappingProxyType(v) for v in (endpoints, indices, parsed, controls))
    )


def configured(root=None, *, table_file=None):
    """Select a preferred SDK profile, or an explicitly supplied compact file.

    A directory containing both formats prefers the SDK profile. An invalid
    selected SDK profile is an error, never a silent downgrade to other data.
    No search of unrelated project directories or user downloads is performed.
    """
    from . import compact_tables

    selected = root if root is not None else os.environ.get('GTA6X_BCPACK_TABLES')
    if selected is not None and selected != '':
        try:
            path = Path(selected)
            if path.is_file() or (not path.is_dir() and path.suffix.lower() == '.bin'):
                return compact_tables.load(path)
            sdk_members = ('ms_tables.json', 'ms_tables.bin', 'ms_indices.json')
            if any((path / name).exists() or (path / name).is_symlink() for name in sdk_members):
                return load(path)
            alternate = path / compact_tables.FILE_NAME
            return compact_tables.load(alternate) if alternate.is_file() else load(path)
        except (TypeError, OSError) as exc:
            raise ValueError(f'BCPack table path unavailable: {exc}') from exc
    if root == '':
        raise ValueError('BCPack table path must not be empty')
    if table_file is not None:
        return compact_tables.load(table_file)
    alternate = os.environ.get('GTA6X_BCPACK_TABLE_FILE')
    return compact_tables.load(alternate) if alternate else None
