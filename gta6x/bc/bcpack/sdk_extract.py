#!/usr/bin/env python3
"""Extract a private table profile from the supported BCPack.dll.

The codec runs only inside Unicorn. No external decoder/table blob is accepted.
The profile includes initialized data and independently queried index codebooks.
SDK constants remain outside the published package; runtime needs only stdlib.
"""

from __future__ import annotations
import argparse
from collections import deque
import hashlib, json, tempfile
from pathlib import Path

from .decoder import decode_lanes, L
from .spec import ENTROPY_CODECS
from .ms_tables import DLL_SHA256


def fragment(values, width):
    state = L
    tail = []
    unit = 65536 >> width
    for value in reversed(values):
        freq = unit - (value == 0)
        cf = value * unit if value else 1
        while state >= freq << 16:
            tail.append(state & 255)
            state >>= 8
        state = ((state // freq) << 16) + state % freq + cf
    data = state.to_bytes(4, "big") + bytes(reversed(tail))
    if len(data) > 256:
        raise ValueError("probe fragment too large")
    return bytes((16, len(data) - 1)) + data


def encode(symbols, codec):
    widths = ENTROPY_CODECS[codec]["default_widths"]
    queues = [deque(fragment(row, w)) for row, w in zip(symbols, widths)]
    out = bytearray()

    def source(i):
        value = queues[i].popleft()
        out.append(value)
        return value

    decode_lanes(
        b"",
        tuple(w - 1 for w in widths),
        [len(s) for s in symbols],
        source=source,
        strict=True,
    )
    if any(queues):
        raise ValueError("probe entropy did not consume all input")
    return bytes(out)


def index_cells(codec):
    if codec == 1:
        return [(lane, 0) for lane in range(8, 12)]
    if codec == 4:
        return [(lane, 0) for lane in range(4, 12)]
    return [
        (lane, parity)
        for lane in (list(range(3, 7)) + [10, 11] if codec == 3 else range(4, 12))
        for parity in (0, 1)
    ]


def extract(dll, out, *, output_format="profile"):
    """Write a validated three-file profile or single compact file into out."""
    if output_format not in ("profile", "compact"):
        raise ValueError("output format must be profile or compact")
    if hashlib.sha256(Path(dll).read_bytes()).hexdigest() != DLL_SHA256:
        raise ValueError("Unsupported BCPack.dll version (checksum mismatch)")
    from .sdk_runtime import Machine, DLL_SHA

    machine = Machine(dll)
    blob = machine.data
    lookups = {}
    probe_count = 0
    for codec in (1, 3, 4, 5):
        info = ENTROPY_CODECS[codec]
        cells = []
        for lane, parity in index_cells(codec):
            values = []
            for rank in range(1 << info["default_widths"][lane]):
                symbols = [
                    [0] * (2 * info["elements_per_block"]) for _ in range(info["lanes"])
                ]
                symbols[lane][parity] = rank
                values.append(
                    int.from_bytes(
                        machine.decode(
                            encode(symbols, codec), codec, 2 * info["block_bytes"]
                        )[: info["block_bytes"]],
                        "little",
                    )
                )
                probe_count += 1
            mask = 0
            for value in values:
                mask |= value ^ values[0]
            expected = 8 if codec == 1 or codec == 3 and lane >= 10 else 6
            if mask.bit_count() != expected:
                raise ValueError(
                    f"index codebook probe has unexpected coverage: codec={codec} lane={lane}/{parity} bits={mask.bit_count()} mask={mask:#x}"
                )
            if any(mask & c["mask"] for c in cells):
                raise ValueError("overlapping index probe fields")
            cells.append(
                dict(
                    lane=lane,
                    parity=parity,
                    mask=mask,
                    values=[v & mask for v in values],
                )
            )
        expected_bits = {1: 32, 3: 80, 4: 48, 5: 96}[codec]
        if sum(c["mask"].bit_count() for c in cells) != expected_bits:
            raise ValueError("incomplete index coverage")
        lookups[str(codec)] = cells
        print("Index codebooks", codec, "validated", flush=True)
    out = Path(out)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = json.dumps(lookups, sort_keys=True, separators=(",", ":")).encode()
    manifest = dict(
        format="gta6x-bcpack-ms-tables-v1",
        dll_sha256=DLL_SHA,
        data_rva=0x74000,
        data_length=len(blob),
        data_sha256=hashlib.sha256(blob).hexdigest(),
        index_sha256=hashlib.sha256(payload).hexdigest(),
        initialization_completed=True,
        index_probe_count=probe_count,
        source="user-supplied Microsoft GDK; constants are not redistributed",
    )
    from .ms_tables import load

    # Stage and authenticate all files before replacing any existing profile.
    with tempfile.TemporaryDirectory(prefix=".bcpack-", dir=out) as directory:
        stage = Path(directory)
        (stage / "ms_tables.bin").write_bytes(blob)
        (stage / "ms_indices.json").write_bytes(payload)
        (stage / "ms_tables.json").write_text(json.dumps(manifest, indent=2) + "\n")
        load(stage)
        names = ("ms_tables.bin", "ms_indices.json", "ms_tables.json")
        if output_format == "compact":
            from . import compact_tables
            from .sdk_compact import serialize

            compact = serialize(machine)
            target = stage / compact_tables.FILE_NAME
            target.write_bytes(compact)
            # Authenticate size and exact identity before replacing any output.
            compact_tables.load(target)
            manifest.update(compact_sha256=hashlib.sha256(compact).hexdigest(),
                            compact_length=len(compact))
            names = (compact_tables.FILE_NAME,)
        for name in names:
            (stage / name).chmod(0o600)
            (stage / name).replace(out / name)
    return manifest


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dll", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--format", choices=("profile", "compact"), default="profile",
                   help="output format in --out (default: three-file profile)")
    a = p.parse_args(argv)
    try:
        manifest = extract(a.dll, a.out, output_format=a.format)
    except (OSError, ValueError, ImportError) as e:
        p.exit(1, f"extraction failed: {e}\n")
    print(
        f"Wrote local {a.format} tables;",
        manifest["index_probe_count"],
        "authored probes",
    )
    if a.format == "compact":
        print("SHA256:", manifest["compact_sha256"])


if __name__ == "__main__":
    main()
