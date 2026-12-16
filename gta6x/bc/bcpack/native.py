"""BCPack reconstruction using authenticated user-local table profiles.

The algorithms operate on entropy symbols and public BCn field layouts. SDK
code is not loaded or imported; absent constants never become zero predictors.
"""

from __future__ import annotations

from .spec import ENTROPY_CODECS, validate_entropy_request
from .blocks import unzigzag, reference_symbol, residuals
from .bc7 import rebuild, control_code
from .bc7_layout import State, pack as pack_bc7
from ..tables.bc6h import ACTUAL_BITS, MODE_READS, PARTITIONS

_CODES = {2: (0, 2, 3, 1), 3: (0, 2, 3, 4, 5, 6, 7, 1)}
_POSITIONS = {
    bits: tuple(codes.index(i) for i in range(1 << bits))
    for bits, codes in _CODES.items()
}


def _reference(symbols, codec, block, lane):
    return (
        symbols[lane][block]
        if codec == 1
        else reference_symbol(symbols, codec, block, lane)
    )


def _predict(table, ring, distance, block):
    if distance and distance <= block:
        return ring[(block - distance) & 255]
    return table[distance - block if distance else 0]


def _indices(word, shift, bits, predictor):
    codes, positions = _CODES[bits], _POSITIONS[bits]
    mask = (1 << bits) - 1
    values = tuple(
        (positions[(word >> (shift + bits * p)) & mask] + predictor[p]) & mask
        for p in range(16)
    )
    encoded = sum(codes[v] << (bits * p) for p, v in enumerate(values))
    return values, encoded << shift


def _bc345(symbols, codec, blocks, tables):
    eps = [None] * 256
    ixs = [None] * 256
    out = bytearray()
    mods = {
        1: (32, 64, 32, 32, 64, 32),
        3: (256, 256, 32, 64, 32, 32, 64, 32),
        4: (256, 256),
        5: (256,) * 4,
    }[codec]
    for block in range(blocks):
        ix = _reference(symbols, codec, block, 1)
        ep = (ix + unzigzag(_reference(symbols, codec, block, 0))) & 255
        prior = _predict(tables.endpoints[codec], eps, ep, block)
        delta = (
            tuple(unzigzag(symbols[l][block]) for l in range(2, 8))
            if codec == 1
            else residuals(symbols, codec, block)
        )
        endpoint = tuple((p + d) % m for p, d, m in zip(prior, delta, mods))
        eps[block & 255] = endpoint
        predictor = _predict(tables.indices[codec], ixs, ix, block)
        word = 0
        for lane, parity, lut in tables.index_cells[codec]:
            word |= lut[symbols[lane][block if codec in (1, 4) else 2 * block + parity]]
        channels = (
            [(32, 2)]
            if codec == 1
            else [(16, 3), (96, 2)]
            if codec == 3
            else [(16, 3), (80, 3)]
            if codec == 5
            else [(16, 3)]
        )
        positions = []
        packed = 0
        for channel, (shift, bits) in enumerate(channels):
            row, encoded = _indices(
                word, shift, bits, predictor[channel * 16 : channel * 16 + 16]
            )
            positions.extend(row)
            packed |= encoded
        ixs[block & 255] = tuple(positions)
        if codec == 1:
            a, b = endpoint[:3], endpoint[3:]
            packed |= (a[0] << 11 | a[1] << 5 | a[2]) | (
                (b[0] << 11 | b[1] << 5 | b[2]) << 16
            )
        else:
            packed |= endpoint[0] | endpoint[1] << 8
            if codec == 5:
                packed |= endpoint[2] << 64 | endpoint[3] << 72
            if codec == 3:
                packed |= (endpoint[2] << 11 | endpoint[3] << 5 | endpoint[4]) << 64
                packed |= (endpoint[5] << 11 | endpoint[6] << 5 | endpoint[7]) << 80
        out += packed.to_bytes(ENTROPY_CODECS[codec]["block_bytes"], "little")
    return bytes(out)


def _bc7(symbols, blocks, tables):
    eps = [None] * 256
    ixs = [None] * 256
    out = bytearray()
    for block in range(blocks):
        code = control_code(symbols, block)
        control = tables.bc7_controls.get(code)
        if control is None:
            raise ValueError(f"BC7 undefined control {code} at block {block}")
        ix = _reference(symbols, 7, block, 1)
        ep = (ix + unzigzag(_reference(symbols, 7, block, 0))) & 255
        endpoint = _predict(tables.endpoints[7], eps, ep, block)
        index = _predict(tables.indices[7], ixs, ix, block)
        state = rebuild(
            control,
            symbols,
            block,
            State(endpoint, ((0,) * 16,) * 2),
            State(
                ((0,) * 8,),
                tuple(tuple(v & 15 for v in index[p : p + 16]) for p in (0, 16)),
            ),
        )
        out += pack_bc7(control, state, omit_anchor_msb=True)
        # Keep full predictor precision, including anchor bits omitted by BC7.
        eps[block & 255] = state.endpoints
        ixs[block & 255] = state.indices[0] + state.indices[1]
    return bytes(out)


def _merge(a, b):
    return sum(
        ((a >> i) & 1) << (2 * i) | ((b >> i) & 1) << (2 * i + 1) for i in range(8)
    )


def _bc6_pack(mode, partition, endpoint, indices):
    prefix, operations = next(
        (prefix, ops) for prefix, (index, ops) in MODE_READS.items() if index == mode
    )
    cursor = 2 if prefix < 2 else 5
    word = prefix
    fields = tuple(
        tuple(
            (v ^ 0x8000) >> (16 - ACTUAL_BITS[0 if i == 0 else ch + 1][mode])
            for i, v in enumerate(row)
        )
        for ch, row in enumerate(endpoint)
    )
    for op in operations:
        if op[0] == "p":
            count = op[1]
            value = partition
        else:
            channel, index, kind, count, shift = op
            # BCPack predicts the emitted field domain, including the high
            # base-field segments that ordinary BC6H calls reverse-order bits.
            value = fields["rgb".index(channel)][index] >> shift
        word |= (value & ((1 << count) - 1)) << cursor
        cursor += count
    width = 4 if mode >= 10 else 3
    for pixel, value in enumerate(indices):
        anchor = pixel == 0 if mode >= 10 else bool(PARTITIONS[partition][pixel] & 128)
        count = width - int(anchor)
        code = ((value >> (4 - width)) + (1 << (width - 1))) & ((1 << width) - 1)
        word |= (code & ((1 << count) - 1)) << cursor
        cursor += count
    if cursor != 128:
        raise ValueError("BC6H block bit count mismatch")
    return word.to_bytes(16, "little")


def _bc6(symbols, blocks, tables):
    eps = [None] * 256
    ixs = [None] * 256
    out = bytearray()
    for block in range(blocks):
        code = symbols[15][2 * block] | symbols[15][2 * block + 1] << 5
        mode, partition = code & 31, code >> 5
        if mode >= 14 or partition >= 32 or mode >= 10 and partition:
            raise ValueError(f"BC6H undefined control {code} at block {block}")
        ix = _reference(symbols, 6, block, 1)
        ep = (ix + unzigzag(_reference(symbols, 6, block, 0))) & 255
        pred = _predict(tables.endpoints[6], eps, ep, block)
        endpoints = []
        for channel in range(3):
            base_shift = 16 - ACTUAL_BITS[0][mode]
            delta_shift = 16 - ACTUAL_BITS[channel + 1][mode]
            base = unzigzag(_merge(*symbols[2 + channel][2 * block : 2 * block + 2]))
            second = unzigzag(_merge(*symbols[5 + channel][2 * block : 2 * block + 2]))
            deltas = (
                base,
                second,
                unzigzag(symbols[8 + channel][2 * block]),
                unzigzag(symbols[8 + channel][2 * block + 1]),
            )
            row = tuple(
                ((p + (d << shift)) & 65535) & (65535 << shift)
                for p, d, shift in zip(
                    pred[channel],
                    deltas,
                    (base_shift, delta_shift, delta_shift, delta_shift),
                )
            )
            if mode >= 10:
                signed = row[0] - 65536 if row[0] & 32768 else row[0]
                row = row[:2] + (
                    ((signed >> base_shift) << delta_shift) & 65535,
                    row[1],
                )
            endpoints.append(row)
        endpoint = tuple(endpoints)
        eps[block & 255] = endpoint
        prior = _predict(tables.indices[6], ixs, ix, block)
        indices = [0] * 16
        width = 4 if mode >= 10 else 3
        for y in range(4):
            for half in (0, 1):
                value = symbols[11 + y][2 * block + half]
                parts = [
                    sum(((value >> (2 * b + p)) & 1) << b for b in range(4))
                    for p in (0, 1)
                ]
                if y < 3:
                    parts.reverse()
                for within, v in enumerate(parts):
                    pixel = 4 * y + 2 * half + within
                    v = (prior[pixel] >> (4 - width)) + unzigzag(v)
                    v = ((v + (1 << (width - 1))) & ((1 << width) - 1)) - (
                        1 << (width - 1)
                    )
                    indices[pixel] = v << (4 - width)
        ixs[block & 255] = tuple(indices)
        out += _bc6_pack(mode, partition, endpoint, indices)
    return bytes(out)


def assemble(symbols, codec, out_size, tables):
    blocks = validate_entropy_request(codec, out_size)
    info = ENTROPY_CODECS[codec]
    count = blocks * info["elements_per_block"]
    if len(symbols) != info["lanes"] or any(len(row) != count for row in symbols):
        raise ValueError("BCPack lane element count mismatch")
    for row, width in zip(symbols, info["default_widths"]):
        if any(type(v) is not int or not 0 <= v < 1 << width for v in row):
            raise ValueError("BCPack symbol outside alphabet")
    out = (
        _bc7(symbols, blocks, tables)
        if codec == 7
        else _bc6(symbols, blocks, tables)
        if codec == 6
        else _bc345(symbols, codec, blocks, tables)
    )
    if len(out) != out_size:
        raise ValueError("BCPack output size mismatch")
    return out
