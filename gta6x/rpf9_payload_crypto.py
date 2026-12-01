"""Bounded native RPF9 member encryption and context records.

The scalar round construction adapts forge9 under the MIT license, Copyright
(c) 2026 nineforge0, commit 4381033b41de3bcddb2ef2c267ceaa14a5ccf5e6.
See LICENSES/forge9-MIT.txt and THIRD_PARTY_NOTICES.md. The member permutation,
counter convention and exact runtime profile were derived from authorized
static discovery and validated against ordinary transform/member outputs.

Tables, schedules and IVs are never bundled. The explicit ID-to-slot metadata
below was individually validated; unsupported identifiers are refused.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import stat
import struct

from . import rpf9_crypto

_PROFILE_OFFSET = 100924720
_PROFILE_BYTES = 0x5000
_PROFILE_FINGERPRINT = '2ea06f878701cc3d9364f9820da31c1030faaa82805aa258910a69dfac870eb1'
_SECONDARY_FAMILY = 0x2718CE5D
# Empirical identifiers and slot indices, not key bytes or an extrapolated rule.
_KEY_SLOTS = {
    0x10000029: 10, 0x1000002A: 11, 0x1000002B: 12, 0x1000002C: 13,
    0x1000002D: 14, 0x1000002E: 15, 0x1000002F: 16, 0x10000030: 17,
}
# Algorithm permutation only: (table, input word, byte shift).
_ROUND_TAPS = (
    ((5, 1, 16), (10, 2, 8), (0, 0, 24), (15, 3, 0)),
    ((14, 3, 8), (9, 2, 16), (4, 1, 24), (3, 0, 0)),
    ((13, 3, 16), (2, 0, 8), (8, 2, 24), (7, 1, 0)),
    ((6, 1, 8), (1, 0, 16), (12, 3, 24), (11, 2, 0)),
)


class RPF9PayloadCryptoError(ValueError):
    """A member cipher context cannot be decoded or supported safely."""

    def __init__(self, message, *, code='crypto_unsupported', **details):
        super().__init__(message)
        self.code = code
        self.details = details


@dataclass(frozen=True)
class EntryCryptoContext:
    """One runtime member context; unused record bytes remain uninterpreted."""

    id: int
    type: int
    iv: bytes = field(repr=False)
    lead: int
    block: int
    step: int
    tail: int


def parse_context_record(record: bytes) -> EntryCryptoContext:
    """Parse one exact 64-byte record from column 0x286030a358a789fb.

    Column selection, row indexing and archive bounds belong to the caller.
    Bytes 22..23 and 56..63 are opaque and impose no acceptance conditions.
    """
    if (not isinstance(record, (bytes, bytearray, memoryview)) or
            (record.nbytes if isinstance(record, memoryview) else len(record)) != 64):
        raise RPF9PayloadCryptoError('member cipher context must contain exactly 64 bytes')
    record = bytes(record)
    identifier, variant = struct.unpack_from('<IH', record)
    lead, block, step, tail = struct.unpack_from('<4Q', record, 24)
    return EntryCryptoContext(identifier, variant, record[6:22], lead, block, step, tail)


def validate_context(context: EntryCryptoContext) -> None:
    """Cheap supported-profile checks, suitable before reading stored bytes."""
    if not isinstance(context, EntryCryptoContext):
        raise RPF9PayloadCryptoError('invalid member cipher context', code='crypto_context')
    if type(context.type) is not int:
        raise RPF9PayloadCryptoError('member cipher variant must be an integer',
                                    code='crypto_context')
    if context.type != 17:
        raise RPF9PayloadCryptoError('unsupported member cipher variant',
                                    cipher_type=context.type)
    if type(context.id) is not int or context.id not in _KEY_SLOTS:
        raise RPF9PayloadCryptoError('unsupported member cipher identifier')
    if type(context.iv) is not bytes or len(context.iv) != 16:
        raise RPF9PayloadCryptoError('member cipher IV must contain exactly 16 bytes',
                                    code='crypto_context')
    for name in ('lead', 'block', 'step', 'tail'):
        value = getattr(context, name)
        if type(value) is not int or not 0 <= value < 1 << 64:
            raise RPF9PayloadCryptoError('member cipher range fields must be unsigned integers',
                                        code='crypto_context', field=name)
        if value % 16:
            raise RPF9PayloadCryptoError('unsupported unaligned member cipher geometry',
                                        code='range_alignment', field=name)


def select_ranges(length, lead, block, step, tail, *, max_ranges=65536,
                  max_bytes=64 * 1024 * 1024):
    """Return merged encrypted byte intervals in an aligned allocation.

    This supported work profile conservatively requires aligned raw fields;
    unobserved unaligned combinations are refused even if clipping could hide
    them. A zero block selects no middle bytes, including when step is zero.
    """
    values = (length, lead, block, step, tail)
    if any(type(value) is not int or not 0 <= value < 1 << 64 for value in values):
        raise RPF9PayloadCryptoError('range arguments must be unsigned integers',
                                    code='range_argument')
    if (type(max_ranges) is not int or max_ranges < 1 or
            type(max_bytes) is not int or max_bytes < 1):
        raise RPF9PayloadCryptoError('range work budgets must be positive integers',
                                    code='range_budget')
    if length > max_bytes:
        raise RPF9PayloadCryptoError('range input exceeds byte work budget',
                                    code='range_budget', observed=length, limit=max_bytes)
    if any(value % 16 for value in values):
        raise RPF9PayloadCryptoError('unsupported unaligned range geometry',
                                    code='range_alignment')
    if length == 0:
        return ()
    selected = []

    def append(start, end):
        if start >= end:
            return
        if not 0 <= start < end <= length:
            raise RPF9PayloadCryptoError('selected range exceeds allocation',
                                        code='range_bounds')
        if selected and start <= selected[-1][1]:
            selected[-1] = (selected[-1][0], max(selected[-1][1], end))
        else:
            if len(selected) >= max_ranges:
                raise RPF9PayloadCryptoError('range count exceeds work budget',
                                            code='range_budget', limit=max_ranges)
            selected.append((start, end))

    append(0, min(lead, length))
    body_end = length - min(tail, length)
    if block and lead < body_end:
        if step == 0:
            append(lead, body_end)
        else:
            period = block + step
            count = (body_end - lead + period - 1) // period
            if count > max_ranges:
                raise RPF9PayloadCryptoError('range count exceeds work budget',
                                            code='range_budget', observed=count, limit=max_ranges)
            cursor = lead
            for _ in range(count):
                append(cursor, min(cursor + block, body_end))
                cursor += period
    append(body_end, length)
    return tuple(selected)


def _validate_profile(profile: bytes) -> bool:
    if len(profile) != _PROFILE_BYTES:
        return False
    if any(len(set(profile[i * 256:(i + 1) * 256])) != 256 for i in range(16)):
        return False
    tables = [struct.unpack_from('<256I', profile, 0x1000 + i * 0x400)
              for i in range(16)]
    differences = [[value ^ table[0] for value in table] for table in tables]
    if any(len(set(table)) != 256 or rpf9_crypto._rank(delta) != 8
           for table, delta in zip(tables, differences)):
        return False
    return all(rpf9_crypto._rank([value for table, _, _ in taps
                                 for value in differences[table]]) == 32
               for taps in _ROUND_TAPS)


@dataclass(frozen=True, repr=False)
class MemberCipherMaterial:
    """Immutable runtime schedules for the validated member profile."""

    _schedules: tuple[rpf9_crypto.KeySchedule, ...]

    @classmethod
    def from_bytes(cls, profile: bytes, keys: bytes):
        """Load caller-supplied material; useful for authored interoperability tests."""
        try:
            if (not isinstance(profile, (bytes, bytearray, memoryview)) or
                    not isinstance(keys, (bytes, bytearray, memoryview))):
                raise RPF9PayloadCryptoError('member cipher material must be binary bytes',
                                            code='crypto_material')
            profile, keys = bytes(profile), bytes(keys)
            if not _validate_profile(profile):
                raise RPF9PayloadCryptoError('unsupported member cipher table schema',
                                            code='crypto_material')
            material = rpf9_crypto.CipherMaterial(profile, keys)
            for slot in _KEY_SLOTS.values():
                if (slot >= material.key_count or
                        struct.unpack_from('<I', keys, slot * rpf9_crypto.KEY_BYTES)[0]
                        != _SECONDARY_FAMILY):
                    raise RPF9PayloadCryptoError('member key family or slot is unavailable',
                                                code='crypto_material')
            return cls(tuple(material.schedule(i) for i in range(material.key_count)))
        except (rpf9_crypto.RPF9CryptoError, TypeError, struct.error) as error:
            raise RPF9PayloadCryptoError('invalid member cipher material',
                                        code='crypto_material') from error

    def _schedule(self, identifier):
        slot = _KEY_SLOTS.get(identifier)
        if slot is None or slot >= len(self._schedules):
            raise RPF9PayloadCryptoError('unsupported member cipher identifier')
        return self._schedules[slot]


def _transform_block(schedule: rpf9_crypto.KeySchedule, block: bytes) -> bytes:
    if len(block) != 16:
        raise RPF9PayloadCryptoError('member cipher block must contain exactly 16 bytes',
                                    code='crypto_context')
    substituted = bytes(schedule._input[i * 256 + value] for i, value in enumerate(block))
    state = [word ^ schedule._round_keys[i]
             for i, word in enumerate(struct.unpack('>4I', substituted))]
    for round_index in range(13):
        out = []
        for word, taps in enumerate(_ROUND_TAPS):
            value = schedule._round_keys[4 + round_index * 4 + word]
            for table, source, shift in taps:
                value ^= schedule._tables[table][(state[source] >> shift) & 255]
            out.append(value)
        state = out
    return bytes(schedule._output[i * 256 + ((state[((i // 4) + (i % 4)) % 4]
                                               >> (24 - 8 * (i % 4))) & 255)]
                 for i in range(16))


def _xor_at(schedule, data: bytes, iv: bytes, offset: int) -> bytes:
    """CTR bytes at physical offset, with no geometry or prefix interpretation."""
    if len(iv) != 16 or type(offset) is not int or offset < 0:
        raise RPF9PayloadCryptoError('invalid member cipher IV or stream offset',
                                    code='crypto_context')
    counter = (int.from_bytes(iv, 'big') + offset // 16) % (1 << 128)
    skip, position = offset % 16, 0
    result = bytearray(len(data))
    while position < len(data):
        stream = _transform_block(schedule, counter.to_bytes(16, 'big'))
        count = min(16 - skip, len(data) - position)
        result[position:position + count] = bytes(
            a ^ b for a, b in zip(data[position:position + count], stream[skip:skip + count]))
        position += count
        skip = 0
        counter = (counter + 1) % (1 << 128)
    return bytes(result)


def decrypt_stored_bytes(stored, context: EntryCryptoContext, material: MemberCipherMaterial,
                         *, prefix_size=0, max_ranges=65536,
                         max_bytes=64 * 1024 * 1024) -> bytes:
    """Transform one allocation, preserving its caller-declared cipher prefix.

    Coordinates include chunk padding and continue across all encoded chunks.
    The caller selects the validated cipher origin separately from physical
    chunk positions. These differ for mapped compact archives. Directory and
    signature authentication is not performed.
    """
    validate_context(context)
    if not isinstance(stored, (bytes, bytearray, memoryview)):
        raise RPF9PayloadCryptoError('stored member must be binary bytes', code='crypto_context')
    size = stored.nbytes if isinstance(stored, memoryview) else len(stored)
    if type(max_bytes) is not int or max_bytes < 1 or size > max_bytes:
        raise RPF9PayloadCryptoError('stored member exceeds cipher byte work budget',
                                    code='range_budget')
    if type(prefix_size) is not int or prefix_size not in (0, 16) or prefix_size > size:
        raise RPF9PayloadCryptoError('unsupported member cipher prefix', code='crypto_prefix')
    ranges = select_ranges(size - prefix_size, context.lead, context.block,
                           context.step, context.tail, max_ranges=max_ranges,
                           max_bytes=max_bytes)
    if not isinstance(material, MemberCipherMaterial):
        raise RPF9PayloadCryptoError('member cipher material is required', code='crypto_material')
    schedule = material._schedule(context.id)
    stored = bytes(stored)
    result = bytearray(stored)
    for start, end in ranges:
        result[prefix_size + start:prefix_size + end] = _xor_at(
            schedule, stored[prefix_size + start:prefix_size + end], context.iv, start)
    return bytes(result)


@lru_cache(maxsize=2)
def _from_executable_cached(path, identity):
    descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(descriptor, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or
                rpf9_crypto._source_identity(opened) != identity):
            raise RPF9PayloadCryptoError('member executable changed while opening',
                                        code='crypto_source_changed')
        # Reuse the independently validated baseline key loader, without changing
        # its CBC tables, IV recipe or implementation.
        baseline, _ = rpf9_crypto.from_executable(path)
        sections = rpf9_crypto._initialized_data_sections(stream, identity[2])
        if not any(start <= _PROFILE_OFFSET and
                   _PROFILE_OFFSET + _PROFILE_BYTES <= start + length
                   for start, length in sections):
            raise RPF9PayloadCryptoError('member profile is outside initialized image data',
                                        code='crypto_material')
        stream.seek(_PROFILE_OFFSET)
        profile = stream.read(_PROFILE_BYTES)
        if hashlib.sha256(profile).hexdigest() != _PROFILE_FINGERPRINT:
            raise RPF9PayloadCryptoError('executable does not match the supported member profile',
                                        code='crypto_material')
        material = MemberCipherMaterial.from_bytes(profile, baseline._keys)
        if (rpf9_crypto._source_identity(os.fstat(stream.fileno())) != identity or
                rpf9_crypto._source_identity(os.stat(path)) != identity):
            raise RPF9PayloadCryptoError('member executable changed while loading',
                                        code='crypto_source_changed')
        return material


def from_executable(executable) -> MemberCipherMaterial:
    """Derive the fixed member profile from a compatible caller-owned image."""
    if executable is None:
        raise RPF9PayloadCryptoError('encrypted member requires a compatible local executable',
                                    code='crypto_material')
    try:
        path = str(Path(executable).resolve())
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise RPF9PayloadCryptoError('member executable source must be a regular file',
                                        code='crypto_material')
        identity = rpf9_crypto._source_identity(info)
        material = _from_executable_cached(path, identity)
        if rpf9_crypto._source_identity(os.stat(path)) != identity:
            raise RPF9PayloadCryptoError('member executable changed while obtaining material',
                                        code='crypto_source_changed')
        return material
    except rpf9_crypto.RPF9CryptoError as error:
        raise RPF9PayloadCryptoError(str(error), code='crypto_material') from error
