"""RPF9 block cipher, adapted from forge9 under the MIT license.

Copyright (c) 2026 nineforge0.
Source: nineforge0/forge9, commit 4381033b41de3bcddb2ef2c267ceaa14a5ccf5e6,
src/rpf9/crypto.rs. See LICENSES/forge9-MIT.txt and THIRD_PARTY_NOTICES.md.

Only the algorithm is distributed here. Tables, key schedules and IVs must be
provided at runtime; this module contains no game-derived cipher material.
"""

from __future__ import annotations

import hashlib
import os
import stat as filesystem_stat
import struct
from typing import BinaryIO
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

TABLE_BYTES = 0x5000
KEY_BYTES = 0x10F4
BLOCK_BYTES = 16
# Fixed offsets published in forge9 docs/key_families.md at the cited commit.
KEY_FILE_OFFSET = 0x066E4940
KEY_COUNT = 22
KEY_STRIDE = 0x1100
# Discovery-only schema/oracle selection, recorded before reserved evaluation.
# This fingerprint identifies data; it does not distribute cipher tables.
TABLE_FILE_OFFSET = 100883760
TABLE_FINGERPRINT = "39dff6172873bac1b93b0aa26d2e31146404f3f40c2261492c9c45b313f1e38e"

# Fingerprints of forge9's public TAG_IV, as stated and with each uint64's byte
# order reversed. The bytes themselves are loaded from the supplied image.
IV_FINGERPRINTS = {
    "6158bcbbbbc35b66f7f8298735ab7d49e5595286c11dd180c52c6ff2cffe91a3": "mit-order",
    "70ad3893679946abe55fa553f19856c1f81401bee02380885084a418c64ff2e3": "uint64-reversed",
}

# Algorithm permutation, not cipher material. (table, input word, byte shift)
ROUND_TAPS = (
    ((10, 2, 8), (13, 3, 16), (0, 0, 24), (7, 1, 0)),
    ((1, 0, 16), (14, 3, 8), (4, 1, 24), (11, 2, 0)),
    ((5, 1, 16), (2, 0, 8), (8, 2, 24), (15, 3, 0)),
    ((9, 2, 16), (6, 1, 8), (12, 3, 24), (3, 0, 0)),
)


class RPF9CryptoError(ValueError):
    """Missing, malformed, unsupported or ambiguous cipher material."""


def _permutations(data: bytes, label: str) -> None:
    for index in range(16):
        if len(set(data[index * 256:(index + 1) * 256])) != 256:
            raise RPF9CryptoError(f"{label}: S-box {index} is not a byte permutation")


@dataclass(frozen=True, repr=False)
class KeySchedule:
    """One validated runtime key schedule and its shared lookup tables."""

    _input: bytes
    _tables: tuple[tuple[int, ...], ...]
    _round_keys: tuple[int, ...]
    _output: bytes

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_BYTES:
            raise RPF9CryptoError("cipher block must contain exactly 16 bytes")
        substituted = bytes(self._input[i * 256 + value] for i, value in enumerate(block))
        state = [word ^ self._round_keys[i]
                 for i, word in enumerate(struct.unpack(">4I", substituted))]
        for round_index in range(13):
            out = []
            for word, taps in enumerate(ROUND_TAPS):
                value = self._round_keys[4 + round_index * 4 + word]
                for table, source, shift in taps:
                    value ^= self._tables[table][(state[source] >> shift) & 255]
                out.append(value)
            state = out
        # Per-key output substitution also undoes the final row permutation.
        return bytes(
            self._output[i * 256 + ((state[((i // 4) - (i % 4)) % 4]
                                    >> (24 - 8 * (i % 4))) & 255)]
            for i in range(BLOCK_BYTES)
        )

    def decrypt_cbc(self, ciphertext: bytes, iv: bytes) -> bytes:
        """Decrypt whole blocks without padding removal or silent truncation."""
        if len(iv) != BLOCK_BYTES:
            raise RPF9CryptoError("CBC IV must contain exactly 16 bytes")
        if len(ciphertext) % BLOCK_BYTES:
            raise RPF9CryptoError("CBC ciphertext length must be a multiple of 16")
        previous = iv
        plain = bytearray(len(ciphertext))
        for offset in range(0, len(ciphertext), BLOCK_BYTES):
            block = ciphertext[offset:offset + BLOCK_BYTES]
            decoded = self.decrypt_block(block)
            plain[offset:offset + BLOCK_BYTES] = bytes(a ^ b for a, b in zip(decoded, previous))
            previous = block
        return bytes(plain)


class CipherMaterial:
    """Cipher tables and schedules loaded from caller-owned bytes."""

    def __init__(self, tables: bytes, keys: bytes):
        tables, keys = bytes(tables), bytes(keys)
        if len(tables) != TABLE_BYTES:
            raise RPF9CryptoError(f"cipher tables must contain exactly {TABLE_BYTES} bytes")
        if not keys or len(keys) % KEY_BYTES:
            raise RPF9CryptoError(f"key material must be a nonempty multiple of {KEY_BYTES} bytes")
        _permutations(tables[:0x1000], "input tables")
        self._input = tables[:0x1000]
        self._tables = tuple(struct.unpack_from("<256I", tables, 0x1000 + i * 0x400)
                             for i in range(16))
        self._keys = keys
        for index in range(self.key_count):
            at = index * KEY_BYTES
            _permutations(keys[at + 0xF4:at + KEY_BYTES], f"key {index} output tables")

    @property
    def key_count(self) -> int:
        return len(self._keys) // KEY_BYTES

    def schedule(self, index: int) -> KeySchedule:
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < self.key_count:
            raise RPF9CryptoError(f"key index outside 0..{self.key_count - 1}")
        at = index * KEY_BYTES
        return KeySchedule(self._input, self._tables,
                           struct.unpack_from("<60I", self._keys, at + 4),
                           self._keys[at + 0xF4:at + KEY_BYTES])

    @classmethod
    def from_files(cls, tables: str | Path, keys: str | Path) -> CipherMaterial:
        """Load explicit caller-supplied material; never writes or caches it."""
        return cls(Path(tables).read_bytes(), Path(keys).read_bytes())


def _rank(values: tuple[int, ...] | list[int]) -> int:
    pivots: dict[int, int] = {}
    for value in values:
        while value:
            bit = value.bit_length() - 1
            if bit in pivots:
                value ^= pivots[bit]
            else:
                pivots[bit] = value
                break
    return len(pivots)


def validate_tables(tables: bytes) -> bool:
    """Check the complete public artifact schema without known table bytes.

    Each input S-box must be a permutation. Each T-table's differences must
    form an eight-dimensional affine subspace, and the four tables feeding
    each word must together span 32 bits. No material fingerprint is used.
    """
    if len(tables) != TABLE_BYTES:
        return False
    try:
        _permutations(tables[:0x1000], "input tables")
    except RPF9CryptoError:
        return False
    differences = []
    for index in range(16):
        values = struct.unpack_from("<256I", tables, 0x1000 + index * 0x400)
        if len(set(values)) != 256:
            return False
        delta = tuple(value ^ values[0] for value in values)
        if _rank(delta) != 8:
            return False
        differences.append(delta)
    return all(_rank([value for table, _, _ in taps for value in differences[table]]) == 32
               for taps in ROUND_TAPS)


def find_table_offsets(data: bytes) -> tuple[int, ...]:
    """Locate complete contiguous artifacts using the public schema only.

    The search has no alignment assumption and never reads beyond ``data``.
    All candidates are returned so the caller can reject ambiguity. This is a
    declarative schema locator, not a published executable-offset claim.
    """
    if len(data) < TABLE_BYTES:
        return ()
    counts = [0] * 256
    for value in data[:256]:
        counts[value] += 1
    duplicates = sum(max(0, count - 1) for count in counts)
    found = []
    for offset in range(len(data) - TABLE_BYTES + 1):
        if duplicates == 0 and validate_tables(data[offset:offset + TABLE_BYTES]):
            found.append(offset)
        old, new = data[offset], data[offset + 256]
        if counts[old] > 1:
            duplicates -= 1
        counts[old] -= 1
        if counts[new]:
            duplicates += 1
        counts[new] += 1
    return tuple(found)


def find_fingerprint_offsets(data: bytes, fingerprints: dict[str, str],
                             width: int = BLOCK_BYTES) -> tuple[tuple[int, str], ...]:
    """Locate exact public metadata fingerprints without shipping their bytes."""
    if width <= 0:
        raise RPF9CryptoError("fingerprint width must be positive")
    found = []
    for offset in range(len(data) - width + 1):
        label = fingerprints.get(hashlib.sha256(data[offset:offset + width]).hexdigest())
        if label is not None:
            found.append((offset, label))
    return tuple(found)


def read_key_blobs(stream: BinaryIO, *, start: int = KEY_FILE_OFFSET,
                   count: int = KEY_COUNT, stride: int = KEY_STRIDE,
                   first_extra: int = 32) -> bytes:
    """Read the fixed public key-table layout without inspecting other bytes."""
    if start < 0 or count <= 0 or stride < KEY_BYTES or first_extra < 0:
        raise RPF9CryptoError("invalid key-table layout")
    blobs = []
    for index in range(count):
        offset = start + index * stride + (first_extra if index else 0)
        stream.seek(offset)
        blob = stream.read(KEY_BYTES)
        if len(blob) != KEY_BYTES:
            raise RPF9CryptoError("executable is truncated at the public key-table location")
        _permutations(blob[0xF4:], f"key {index} output tables")
        blobs.append(blob)
    return b"".join(blobs)


def _initialized_data_sections(stream: BinaryIO, file_size: int) -> tuple[tuple[int, int], ...]:
    """Read PE metadata and bound data sections; never reads executable code."""
    stream.seek(0)
    dos = stream.read(64)
    if len(dos) != 64 or dos[:2] != b"MZ":
        raise RPF9CryptoError("cipher provider requires a compatible PE executable")
    pe_at = struct.unpack_from("<I", dos, 60)[0]
    if pe_at > file_size - 24:
        raise RPF9CryptoError("PE header lies outside executable")
    stream.seek(pe_at)
    coff = stream.read(24)
    if len(coff) != 24 or coff[:4] != b"PE\0\0":
        raise RPF9CryptoError("invalid PE signature")
    machine, count = struct.unpack_from("<HH", coff, 4)
    optional_size = struct.unpack_from("<H", coff, 20)[0]
    if machine != 0x8664 or not 1 <= count <= 96:
        raise RPF9CryptoError("unsupported PE machine or section count")
    section_at = pe_at + 24 + optional_size
    if section_at + count * 40 > file_size:
        raise RPF9CryptoError("PE section table lies outside executable")
    stream.seek(section_at)
    headers = stream.read(count * 40)
    sections = []
    for index in range(count):
        section = headers[index * 40:(index + 1) * 40]
        name = section[:8].rstrip(b"\0")
        size, offset = struct.unpack_from("<II", section, 16)
        flags = struct.unpack_from("<I", section, 36)[0]
        if name not in (b".rdata", b".data"):
            continue
        if flags & 0x20000000 or not flags & 0x40 or size > 64 * 1024 * 1024:
            raise RPF9CryptoError("unsupported initialized data section")
        if offset > file_size or size > file_size - offset:
            raise RPF9CryptoError("initialized data section lies outside executable")
        sections.append((offset, size))
    if not sections:
        raise RPF9CryptoError("PE executable has no supported initialized data sections")
    return tuple(sections)


@lru_cache(maxsize=2)
def _from_executable_cached(path: str, identity: tuple[int, ...]) -> tuple[CipherMaterial, bytes]:
    # Nonblocking open also prevents a replacement FIFO from blocking before
    # the regular-file and descriptor identity checks can reject it.
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not filesystem_stat.S_ISREG(opened.st_mode) or _source_identity(opened) != identity:
            raise RPF9CryptoError("executable source changed while opening")
        size = identity[2]
        sections = _initialized_data_sections(stream, size)
        if not any(start <= TABLE_FILE_OFFSET and TABLE_FILE_OFFSET + TABLE_BYTES <= start + length
                   for start, length in sections):
            raise RPF9CryptoError("compatible cipher tables are outside initialized data")
        stream.seek(TABLE_FILE_OFFSET)
        tables = stream.read(TABLE_BYTES)
        if hashlib.sha256(tables).hexdigest() != TABLE_FINGERPRINT:
            raise RPF9CryptoError("executable does not match the supported cipher-table profile")
        keys = read_key_blobs(stream, start=KEY_FILE_OFFSET)
        matches = []
        for offset, length in sections:
            stream.seek(offset)
            data = stream.read(length)
            matches.extend(data[at:at + BLOCK_BYTES]
                           for at, _ in find_fingerprint_offsets(data, IV_FINGERPRINTS))
        if len(matches) != 1:
            raise RPF9CryptoError(f"executable has {len(matches)} matching cipher IV locations; expected one")
        if _source_identity(os.fstat(stream.fileno())) != identity:
            raise RPF9CryptoError("executable source changed while loading cipher material")
    return CipherMaterial(tables, keys), matches[0]


def _source_identity(source: os.stat_result) -> tuple[int, ...]:
    return (source.st_dev, source.st_ino, source.st_size,
            source.st_mtime_ns, source.st_ctime_ns)


def from_executable(executable: str | Path) -> tuple[CipherMaterial, bytes]:
    """Load material read-only from the supported caller-owned executable.

    Key locations are the pinned MIT document's fixed build profile. The table
    location/fingerprint was selected using discovery data and an ordinary
    transform oracle; IV fingerprints are from the pinned MIT source. Nothing
    is extracted to disk, and unsupported images fail closed.
    """
    path = Path(executable).resolve()
    source = path.stat()
    if not filesystem_stat.S_ISREG(source.st_mode):
        raise RPF9CryptoError("cipher executable source must be a regular file")
    identity = _source_identity(source)
    material = _from_executable_cached(str(path), identity)
    if _source_identity(path.stat()) != identity:
        raise RPF9CryptoError("executable source changed while obtaining cipher material")
    return material
