"""Serialize compact tables from the authenticated, initialized GDK image.

Only layouts and addresses live here. Every table byte comes from the supplied
DLL or its initialized snapshot, including fields unused by the native reader.
"""
from __future__ import annotations

import struct

from .ms_tables import DATA_RVA, DATA_LENGTH


def serialize(machine) -> bytes:
    """Preserve the compact wire representation, not just normalized tables."""
    if len(machine.data) != DATA_LENGTH:
        raise ValueError("incomplete initialized SDK snapshot")

    def data(rva, size):
        start = rva - DATA_RVA
        if start < 0 or start + size > len(machine.data):
            raise ValueError("compact table extent outside SDK snapshot")
        return machine.data[start:start + size]

    def words(rva, count):
        return struct.unpack('<' + str(count) + 'H', data(rva, 2 * count))

    def static(rva, size):
        start = machine.pe.off(rva)
        return machine.pe.read(start, size)

    # Entropy models, five rank permutations, then initialized BC7 controls.
    out = bytearray(static(0x706B0, 2304))
    for rva, size in ((0x664A0, 256), (0x68AC0, 64), (0x689C0, 256),
                      (0x68F70, 64), (0x6AFA0, 64)):
        out.extend(static(rva, size))
    out.extend(data(0x8BF70, 1024))

    # Omit neutral slot zero. Colour endpoints retain their quantized fields;
    # alpha endpoints retain signed bytes. Index histories use low code bits.
    for codec, endpoint, index, count in (
        (1, 0x80AE0, 0x81AE0, 16), (3, 0x85AE0, 0x86AE0, 32),
        (4, 0x74000, 0x88AF0, 16), (5, 0x74200, 0x89B00, 32),
    ):
        for slot in range(255):
            if codec in (1, 3):
                v = words(endpoint + 16 * (slot + 1), 8)
                out.extend(v[i] >> shift for i, shift in
                           ((0, 11), (1, 10), (2, 11), (4, 11), (5, 10), (6, 11)))
                if codec == 3:
                    out.extend((v[3] >> 8, v[7] >> 8))
            else:
                width = 2 if codec == 4 else 4
                out.extend(data(endpoint + width * slot, width))
            out.extend(v & (3 if codec == 1 or codec == 3 and p >= 16 else 7)
                       for p, v in enumerate(data(index + count * (slot + 1), count)))

    for slot in range(255):
        v = words(0x74620 + 64 * (slot + 1), 16)
        # The endpoint mode precedes its endpoint record by 32 bytes.
        out.extend(data(0x74640 + 64 * slot, 1))
        out.extend(struct.pack('<12H', *(v[i] for i in
                                        (0, 1, 2, 4, 8, 12, 5, 9, 13, 6, 10, 14))))
        out.extend(data(0x78600 + 64 * slot, 1))
        out.extend(data(0x78620 + 64 * slot, 32))

    for slot in range(1, 256):
        # Keep all three endpoint rows and both index planes, including inert
        # storage and low endpoint bits discarded by normalized runtime tables.
        out.extend(data(0x92400 + 64 * slot, 2))
        out.extend(data(0x92410 + 64 * slot, 48))
        out.extend(data(0x8C402 + 96 * slot, 2))
        out.extend(data(0x8C420 + 96 * slot, 64))
    return bytes(out)
