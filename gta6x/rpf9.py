"""Bounded, read-only RPF9 directory parsing.

Unsigned tables and signed column framing are derived from local archive bytes
and black-box observations. Encrypted buffer/key trials and compact record
layout also use forge9's MIT-licensed RPF9 implementation/documentation,
Copyright (c) 2026 nineforge0, commit 4381033b41de3bcddb2ef2c267ceaa14a5ccf5e6.
See LICENSES/forge9-MIT.txt and THIRD_PARTY_NOTICES.md. Game keys, executable
tables and archive fixtures are not bundled.
"""

from __future__ import annotations

import os
import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from types import MappingProxyType

MAGIC = b"9FPR"
HEADER_SIZE = 64
DEFAULT_MAX_ENTRIES = 1_000_000
DEFAULT_MAX_DIRECTORY_BYTES = 256 * 1024 * 1024
# Reader work budget, not a claim about the format's maximum record count.
MAX_BOOTSTRAP_RECORDS = 32


class RPF9Error(ValueError):
    """The archive is malformed, unsupported or exceeds a requested bound."""

    def __init__(self, *args, code: str = 'rpf9.error', details=None):
        super().__init__(*args)
        self.code = code
        self.details = MappingProxyType(dict(details or {}))

    def as_dict(self) -> dict:
        return {'code': self.code, 'message': str(self), 'details': dict(self.details)}


@dataclass(frozen=True)
class RPF9Header:
    """Plaintext header, with unverified fields retained by byte offset."""

    index_size: int
    field_08: int
    field_0c: int
    field_10: int
    field_14: int
    field_18: int
    field_1c: int
    field_20: int
    field_22: int
    field_24: int
    field_28: int
    field_2c: int
    field_30: int
    field_34: int
    field_38: int
    field_3c: int

    def as_dict(self) -> dict:
        return {"magic": MAGIC.decode("ascii"), **asdict(self)}


def _read_exact(stream, length: int, what: str) -> bytes:
    raw = stream.read(length)
    if len(raw) != length:
        raise RPF9Error(f"truncated {what}: expected {length} bytes, got {len(raw)}")
    return raw


def _parse_header(raw: bytes) -> RPF9Header:
    if len(raw) != HEADER_SIZE:
        raise RPF9Error("RPF9 header must contain 64 bytes")
    if raw[:4] != MAGIC:
        raise RPF9Error(f"unsupported archive magic: {raw[:4]!r}")
    return RPF9Header(*struct.unpack_from("<7I2H7I", raw, 4))


def _archive_span(path: str | os.PathLike, start: int, length: int | None) -> tuple[int, int]:
    if isinstance(start, bool) or not isinstance(start, int) or start < 0:
        raise RPF9Error("archive start must be a nonnegative integer")
    size = os.path.getsize(path)
    if start > size:
        raise RPF9Error("archive start exceeds file size")
    if length is None:
        length = size - start
    if isinstance(length, bool) or not isinstance(length, int) or length < HEADER_SIZE:
        raise RPF9Error("archive length must be at least 64 bytes")
    if length > size - start:
        raise RPF9Error("archive span exceeds file size")
    return start, length


def read_header(path: str | os.PathLike, *, start: int = 0,
                length: int | None = None) -> RPF9Header:
    """Read the plaintext header at an explicitly bounded archive span."""
    start, _ = _archive_span(path, start, length)
    with Path(path).open("rb") as stream:
        stream.seek(start)
        return _parse_header(_read_exact(stream, HEADER_SIZE, "RPF9 header"))


@dataclass(frozen=True)
class RPF9Table:
    identifier: int
    count: int
    offset: int
    record_size: int
    field_14: int

    def as_dict(self) -> dict:
        result = asdict(self)
        result['identifier'] = f'{self.identifier:016x}'
        return result


@dataclass(frozen=True)
class RPF9Entry:
    index: int
    kind: str
    offset: int
    stored_size: int
    size: int | None
    type: int
    hash64: str | None
    hash32: str | None
    table_indices: tuple[int | None, ...]
    raw_file_words: tuple[int, ...]
    record_layout: str = 'file24'
    size_hint: int | None = None
    system_size: int | None = None

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class RPF9Directory:
    path: str
    start: int
    length: int
    header: RPF9Header
    tables: tuple[RPF9Table, ...]
    entries: tuple[RPF9Entry, ...]
    signature_status: str
    encrypted: bool = False
    directory_key_index: int | None = None

    def as_dict(self) -> dict:
        parameter_tail = None
        if self.header.field_22:
            declared = self.header.index_size - self.header.field_08
            minimum = _parameter_minimum(self.header, self.tables[-self.header.field_22:])
            parameter_tail = {
                'decoded': False, 'declared_bytes': declared,
                'minimum_bytes': minimum,
                'uninterpreted_surplus_bytes': declared - minimum,
            }
        return {
            'path': self.path, 'start': self.start, 'length': self.length,
            'header': self.header.as_dict(),
            'tables': [table.as_dict() for table in self.tables],
            'entry_count': len(self.entries),
            'entries': [entry.as_dict() for entry in self.entries],
            'signature_status': self.signature_status,
            'encrypted': self.encrypted,
            'directory_key_index': self.directory_key_index,
            'parameter_table_count': self.header.field_22,
            'parameter_tables_decoded': not bool(self.header.field_22),
            'parameter_tail': parameter_tail,
        }


# Identifiers measured in independently authored unsigned writer outputs.
_FILE_TABLE = 0x33F70DFAF2C50989
_HASH64_TABLE = 0x73BCB72DCE74F11F
_HASH32_TABLE = 0xB7076B6245D35FB5
_COMPACT_FILE_TABLE = 0xBA180AFB232D1B4B

# Recognized bootstrap prologue; other record fields remain uninterpreted.
_BOOTSTRAP_PREFIX = (1, 0, 5, 24, 6, 48)


@dataclass(frozen=True)
class _SignedFraming:
    descriptor_start: int
    bootstrap_key_index: int


def _align16(value: int) -> int:
    return (value + 15) & ~15


def _bootstrap_extent(header: RPF9Header) -> int:
    """Bound the observed cell count; its aligned end determines the anchor."""
    count = header.field_18 >> 16
    if count > MAX_BOOTSTRAP_RECORDS:
        raise RPF9Error('bootstrap record count exceeds reader work budget',
            code='rpf9.budget.bootstrap_records',
            details={'phase': 'header', 'record_count': count,
                     'maximum_records': MAX_BOOTSTRAP_RECORDS})
    if count < 4:
        raise RPF9Error('unsupported bootstrap record count',
            code='rpf9.header.profile_unsupported',
            details={'phase': 'header', 'record_count': count})
    return _align16(count * 8)


def _positive_limit(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise RPF9Error(f'{name} must be a positive integer')


def _parameter_minimum(header: RPF9Header, parameters: tuple[RPF9Table, ...]) -> int:
    """Bound opaque index/record capacity without decoding its contents."""
    if not parameters:
        return 0
    for table in parameters:
        if table.record_size >> 16 != 1 or not table.record_size & 0xffff:
            raise RPF9Error('unsupported parameter column descriptor')
    record_end = max(table.offset + table.count * (table.record_size & 0xffff)
                     for table in parameters)
    indices = header.field_24 * len(parameters) * (header.field_2c & 0xff)
    return ((indices + 7) & ~7) + record_end


def _directory_shape(header: RPF9Header, encrypted: bool,
                     descriptor_start: int | None = None) -> tuple[int, int, int]:
    """Validate the supported profile before reading or decrypting its body."""
    table_count, row_count = header.field_20, header.field_24
    width = header.field_2c & 0xff
    if not 1 <= table_count <= 256 or width not in (1, 2, 4):
        raise RPF9Error('unsupported directory dimensions or row index width',
            code='rpf9.header.dimensions_unsupported',
            details={'phase': 'header', 'table_count': table_count, 'index_width': width})
    if row_count >= 1 << (8 * width):
        raise RPF9Error('directory row count exceeds the supported index width')
    if header.field_22 >= table_count:
        raise RPF9Error('unsupported parameter column count')
    fixed_count = table_count - header.field_22
    mode = (header.field_2c >> 16) & 0xff
    if encrypted:
        if (mode != 9 or header.field_30 < 16 or header.field_30 % 16
                or not header.field_1c or header.field_1c % 16
                or header.field_30 > header.field_1c):
            raise RPF9Error('unsupported encrypted directory framing profile',
                code='rpf9.header.profile_unsupported', details={'phase': 'header'})
        anchor = header.field_1c + _bootstrap_extent(header)
        if descriptor_start is not None and descriptor_start != anchor:
            raise RPF9Error('unsupported encrypted descriptor location',
                code='rpf9.bootstrap.record_bounds', details={'phase': 'bootstrap'})
        descriptor_start = anchor
    else:
        if mode not in (0, 2, 8):
            raise RPF9Error('unsupported directory mode in field_2c')
        if header.field_1c or header.field_30:
            raise RPF9Error('unsupported plain directory prefix profile')
        descriptor_start = 0
    if header.field_22:
        parameter_bytes = header.index_size - header.field_08
        index_minimum = (row_count * header.field_22 * width + 7) & ~7
        if parameter_bytes < index_minimum:
            raise RPF9Error('parameter column span disagrees with directory bounds')
    return descriptor_start, fixed_count, width


def _parse_directory(header: RPF9Header, directory: bytes, *, payload_end: int,
                     encrypted: bool = False, descriptor_start: int | None = None,
                     directory_offset: int = 0
                     ) -> tuple[tuple[RPF9Table, ...], tuple[RPF9Entry, ...]]:
    """Parse exact descriptor/matrix locations, without scanning for records."""
    table_count, row_count = header.field_20, header.field_24
    descriptor_start, fixed_count, width = _directory_shape(header, encrypted, descriptor_start)
    if (directory_offset < 0 or directory_offset > descriptor_start or
            directory_offset + len(directory) > header.field_08 - HEADER_SIZE):
        raise RPF9Error('decrypted directory view exceeds its declared bounds')
    absolute_mapping_end = (descriptor_start + table_count * 24 +
                            row_count * fixed_count * width)
    descriptor_start -= directory_offset
    descriptor_end = descriptor_start + table_count * 24
    # Record data follows the row matrix at an 8-byte boundary.
    data_base = ((absolute_mapping_end + 7) & ~7) - directory_offset
    if data_base > len(directory):
        raise RPF9Error('directory descriptor/index tables exceed directory bounds')
    tables = tuple(RPF9Table(*struct.unpack_from('<QIIII', directory, at))
                   for at in range(descriptor_start, descriptor_end, 24))
    if len({table.identifier for table in tables}) != len(tables):
        raise RPF9Error('duplicate directory table identifier')
    fixed_tables = tables[:fixed_count]
    identifiers = [table.identifier for table in fixed_tables]
    if header.field_22:
        minimum = _parameter_minimum(header, tables[fixed_count:])
        if minimum > header.index_size - header.field_08:
            raise RPF9Error('parameter index/record extents exceed opaque tail bounds')
    for table in fixed_tables:
        if table.record_size >> 16:
            raise RPF9Error('parameter column appears among fixed record columns')
        if table.record_size < 1:
            raise RPF9Error('directory table record size must be positive')
        if table.offset + table.count * table.record_size > len(directory) - data_base:
            raise RPF9Error('directory record table exceeds directory bounds')
    if _FILE_TABLE not in identifiers and _COMPACT_FILE_TABLE not in identifiers:
        raise RPF9Error('required file directory table is missing')
    for ident, minimum in ((_FILE_TABLE, 24), (_COMPACT_FILE_TABLE, 20),
                           (_HASH64_TABLE, 8), (_HASH32_TABLE, 4)):
        if ident not in identifiers:
            if ident != _HASH64_TABLE:
                continue
            raise RPF9Error('required file or identity directory table is missing')
        if fixed_tables[identifiers.index(ident)].record_size < minimum:
            raise RPF9Error('directory table record size is too small for its type')
    entries = []
    for index in range(row_count):
        mapping_at = descriptor_end + index * fixed_count * width
        missing = (1 << (8 * width)) - 1
        indices = tuple(None if value == missing else value for value in (
            int.from_bytes(directory[mapping_at + i * width:
                                     mapping_at + (i + 1) * width], 'little')
            for i in range(fixed_count)))
        for table, record_index in zip(fixed_tables, indices):
            if record_index is not None and record_index >= table.count:
                raise RPF9Error(f'entry {index} references a nonexistent table record')

        def record(identifier: int) -> int | None:
            if identifier not in identifiers:
                return None
            table_index = identifiers.index(identifier)
            table = fixed_tables[table_index]
            selected = indices[table_index]
            return (None if selected is None else
                    data_base + table.offset + selected * table.record_size)

        file_at, compact_at, hash_at = record(_FILE_TABLE), record(_COMPACT_FILE_TABLE), record(_HASH64_TABLE)
        if (file_at is None) == (compact_at is None):
            raise RPF9Error(f'entry {index} lacks a unique file record')
        if file_at is not None:
            words = struct.unpack_from('<3Q', directory, file_at)
            offset = (words[0] & ((1 << 40) - 1)) * 16
            stored = (words[1] & ((1 << 40) - 1)) * 16
            size = words[2] & ((1 << 44) - 1)
            kind_type = (words[0] >> 40) & 0xff
            kind = 'archive' if kind_type == 0 else 'file'
            layout, size_hint, system_size = 'file24', None, None
        else:
            words = struct.unpack_from('<5I', directory, compact_at)
            offset, stored = words[3] * 16, words[2] * 16
            kind_type = words[4] & 0xff
            kind = 'resource' if kind_type else 'archive'
            # Masks and summed sizes independently checked with authored
            # black-box records; low nibbles remain available in raw words.
            system_size = words[0] & 0xfffffff0
            size = system_size + (words[1] & 0xfffffff0)
            if size > 0xffffffff:
                raise RPF9Error(f'entry {index} compact resource decoded size overflows 32 bits')
            size_hint, layout = words[0], 'resource20'
        if offset < header.index_size or offset > payload_end:
            raise RPF9Error(f'entry {index} payload offset falls outside archive body')
        if stored > payload_end - offset:
            raise RPF9Error(f'entry {index} stored payload exceeds archive body bounds')
        hash64 = (None if hash_at is None else
                  f"{struct.unpack_from('<Q', directory, hash_at)[0]:016x}")
        hash32_at = record(_HASH32_TABLE)
        hash32 = (None if hash32_at is None else
                  f"{struct.unpack_from('<I', directory, hash32_at)[0]:08x}")
        entries.append(RPF9Entry(index, kind,
                                 offset, stored, size, kind_type, hash64, hash32,
                                 indices + (None,) * header.field_22, words,
                                 layout, size_hint, system_size))
    ordered = sorted(entries, key=lambda entry: entry.offset)
    for previous, current in zip(ordered, ordered[1:]):
        if previous.offset + previous.stored_size > current.offset:
            raise RPF9Error('entry stored payload spans overlap')
    return tables, tuple(entries)


def _decrypt_cbc_range(schedule, ciphertext: bytes, iv: bytes,
                       start: int, end: int) -> bytes:
    """Decrypt an exact interval with bounded CBC chaining, without prefix work."""
    if len(ciphertext) % 16 or len(iv) != 16:
        raise RPF9Error('CBC range requires whole cipher blocks and a 16-byte IV')
    if (type(start) is not int or type(end) is not int or
            not 0 <= start <= end <= len(ciphertext)):
        raise RPF9Error('CBC range falls outside ciphertext bounds')
    if start == end:
        return b''
    first, last = start & ~15, _align16(end)
    chain = iv if first == 0 else ciphertext[first - 16:first]
    plain = schedule.decrypt_cbc(ciphertext[first:last], chain)
    if len(plain) != last - first:
        raise RPF9Error('cipher provider returned a truncated CBC range')
    return plain[start - first:end - first]


def _parse_bootstrap(header: RPF9Header, plain: bytes, key_index: int) -> _SignedFraming:
    """Validate a counted cell array without interpreting kinds or payloads.

    Only the first qualifier-1 value participates in the header binding. Other
    values are not dereferenced or assigned span/offset semantics.
    """
    aligned_end = _bootstrap_extent(header)
    cell_end = (header.field_18 >> 16) * 8
    if aligned_end > len(plain):
        raise RPF9Error('bootstrap records exceed captured prefix bounds',
            code='rpf9.bootstrap.record_bounds', details={'phase': 'bootstrap'})
    if struct.unpack_from('<6I', plain) != _BOOTSTRAP_PREFIX:
        raise RPF9Error('unsupported encrypted bootstrap header',
            code='rpf9.bootstrap.profile_unsupported', details={'phase': 'bootstrap'})
    first_qualified = None
    for cursor in range(24, cell_end, 8):
        _, qualifier, value = struct.unpack_from('<HHI', plain, cursor)
        if first_qualified is None and qualifier == 1:
            first_qualified = value
    if first_qualified is None or first_qualified + header.field_30 != header.field_1c:
        raise RPF9Error('bootstrap record span disagrees with archive header',
            code='rpf9.bootstrap.profile_unsupported', details={'phase': 'bootstrap'})
    # Counted alignment bytes and following contexts stay opaque. No kind is
    # treated as a terminator, and no context IV or signature is authenticated.
    return _SignedFraming(header.field_1c + aligned_end, key_index)


def _select_bootstrap(header: RPF9Header, ciphertext: bytes, material,
                      iv: bytes) -> _SignedFraming:
    prefix_bytes = max(96, _bootstrap_extent(header))
    if len(ciphertext) < prefix_bytes:
        raise RPF9Error('truncated encrypted bootstrap',
            code='rpf9.bootstrap.record_bounds', details={'phase': 'bootstrap'})
    selected = []
    unsupported_candidates = bounds_failures = 0
    for index in range(material.key_count):
        plain = material.schedule(index).decrypt_cbc(ciphertext[:prefix_bytes], iv)
        if len(plain) != prefix_bytes:
            raise RPF9Error('cipher provider returned a truncated bootstrap')
        try:
            framing = _parse_bootstrap(header, plain, index)
        except RPF9Error as error:
            if error.code == 'rpf9.bootstrap.record_bounds':
                bounds_failures += 1
            else:
                unsupported_candidates += 1
            continue
        selected.append(framing)
        if len(selected) > 1:
            raise RPF9Error('multiple bootstrap keys match; refusing ambiguity',
                code='rpf9.bootstrap.ambiguous',
                details={'phase': 'bootstrap', 'attempted_keys': index + 1,
                         'accepted_candidates': len(selected),
                         'unsupported_candidates': unsupported_candidates,
                         'bounds_failures': bounds_failures})
    if not selected:
        raise RPF9Error('no key produced supported encrypted bootstrap records',
            code='rpf9.bootstrap.unsupported',
            details={'phase': 'bootstrap', 'attempted_keys': material.key_count,
                     'accepted_candidates': 0,
                     'unsupported_candidates': unsupported_candidates,
                     'bounds_failures': bounds_failures})
    return selected[0]


def _decrypt_directory(header: RPF9Header, ciphertext: bytes, executable,
                       *, payload_end: int
                       ) -> tuple[tuple[RPF9Table, ...], tuple[RPF9Entry, ...], int]:
    """Require one key to produce a complete bounded structural parse.

    Buffer/key trials adapt forge9's MIT reader. Selection uses exact descriptor
    locations and every row, rather than its heuristic longest record run.
    """
    from . import rpf9_crypto

    meaningful = header.field_08 - HEADER_SIZE
    if len(ciphertext) % 16 or meaningful % 16:
        raise RPF9Error('encrypted directory spans must contain whole cipher blocks')
    if len(ciphertext) < max(96, _bootstrap_extent(header)):
        raise RPF9Error('truncated encrypted bootstrap',
            code='rpf9.bootstrap.record_bounds', details={'phase': 'bootstrap'})
    material, iv = rpf9_crypto.from_executable(executable)
    framing = _select_bootstrap(header, ciphertext, material, iv)
    descriptor_start, fixed_count, width = _directory_shape(header, True, framing.descriptor_start)
    descriptor_end = descriptor_start + header.field_20 * 24
    matrix_end = (descriptor_end + header.field_24 * fixed_count * width + 7) & ~7
    if matrix_end > meaningful:
        raise RPF9Error('directory descriptors/matrix exceed the decrypted directory boundary')
    accepted = []
    marker_candidates = structural_failures = 0
    for index in range(material.key_count):
        schedule = material.schedule(index)
        prefix = _decrypt_cbc_range(schedule, ciphertext, iv,
                                    descriptor_start, descriptor_end)
        identifiers = {struct.unpack_from('<Q', prefix, at)[0]
                       for at in range(0, len(prefix), 24)}
        if (_HASH64_TABLE not in identifiers or
                not {_FILE_TABLE, _COMPACT_FILE_TABLE}.intersection(identifiers)):
            continue
        marker_candidates += 1
        plain = _decrypt_cbc_range(schedule, ciphertext, iv,
                                   descriptor_start, meaningful)
        try:
            tables, entries = _parse_directory(header, plain, payload_end=payload_end,
                encrypted=True, descriptor_start=descriptor_start,
                directory_offset=descriptor_start)
        except RPF9Error:
            structural_failures += 1
            continue
        accepted.append((tables, entries, index))
        if len(accepted) > 1:
            raise RPF9Error('multiple keys produce valid directories; refusing ambiguity',
                code='rpf9.directory_key.ambiguous',
                details={'phase': 'directory', 'attempted_keys': index + 1,
                         'accepted_candidates': len(accepted),
                         'marker_candidates': marker_candidates,
                         'structural_failures': structural_failures})
    if not accepted:
        raise RPF9Error('no key produced a complete supported RPF9 directory',
            code='rpf9.directory_key.unsupported',
            details={'phase': 'directory', 'attempted_keys': material.key_count,
                     'accepted_candidates': 0, 'marker_candidates': marker_candidates,
                     'structural_failures': structural_failures})
    return accepted[0]


def read_directory(path: str | os.PathLike, executable: str | os.PathLike | None = None,
                   *, start: int = 0, length: int | None = None,
                   max_entries: int = DEFAULT_MAX_ENTRIES,
                   max_directory_bytes: int = DEFAULT_MAX_DIRECTORY_BYTES
                   ) -> RPF9Directory:
    """Read directory metadata without reading or extracting file payloads.

    ``start`` and ``length`` bound a nested archive in its carrier. All reported
    entry offsets are relative to that archive, never to its carrier.
    """
    _positive_limit(max_entries, 'max_entries')
    _positive_limit(max_directory_bytes, 'max_directory_bytes')
    start, length = _archive_span(path, start, length)
    with Path(path).open('rb') as stream:
        stream.seek(start)
        raw_header = _read_exact(stream, HEADER_SIZE, 'RPF9 header')
        header = _parse_header(raw_header)
        if header.field_24 > max_entries:
            raise RPF9Error(f'directory entry count exceeds max_entries ({max_entries})',
                code='rpf9.budget.entries',
                details={'phase': 'header', 'entry_count': header.field_24,
                         'max_entries': max_entries})
        if not HEADER_SIZE <= header.index_size <= length:
            raise RPF9Error('directory boundary falls outside archive span')
        if not HEADER_SIZE <= header.field_08 <= header.index_size:
            raise RPF9Error('declared directory boundary falls outside stored index')
        # Fresh authored mutations establish field_0c as the trailing byte span.
        # Payloads may reach its start, but cannot consume any declared trailer.
        payload_end = length - header.field_0c
        if payload_end < header.index_size:
            raise RPF9Error('declared trailer overlaps directory or exceeds archive span')
        if header.index_size > max_directory_bytes:
            raise RPF9Error('directory exceeds max_directory_bytes',
                code='rpf9.budget.directory_bytes',
                details={'phase': 'header', 'directory_bytes': header.index_size,
                         'max_directory_bytes': max_directory_bytes})
        mode = (header.field_2c >> 16) & 0xff
        if mode not in (0, 2, 8, 9):
            raise RPF9Error('unsupported directory mode in field_2c',
                code='rpf9.header.mode_unsupported',
                details={'phase': 'header', 'mode': mode})
        encrypted = mode == 9
        if encrypted:
            if executable is None:
                raise RPF9Error('encrypted directory requires the matching game executable')
        descriptor_start, fixed_count, width = _directory_shape(header, encrypted)
        minimum_directory = (descriptor_start + header.field_20 * 24 +
                             header.field_24 * fixed_count * width + 7) & ~7
        if minimum_directory > header.field_08 - HEADER_SIZE:
            raise RPF9Error('directory descriptor/index tables exceed directory bounds')
        if encrypted and ((header.index_size - HEADER_SIZE) % 16
                          or (header.field_08 - HEADER_SIZE) % 16):
            raise RPF9Error('encrypted directory spans must contain whole cipher blocks')
        # field_08 bounds the fixed-column directory; index_size can also include
        # an opaque parameter stream or unsigned padding. Neither reaches body.
        end = header.index_size if encrypted or header.field_22 else header.field_08
        directory = _read_exact(stream, end - HEADER_SIZE, 'RPF9 directory')
    if encrypted:
        tables, entries, key_index = _decrypt_directory(header, directory, executable,
                                                        payload_end=payload_end)
    else:
        tables, entries = _parse_directory(header, directory[:header.field_08 - HEADER_SIZE],
                                           payload_end=payload_end)
        key_index = None
    return RPF9Directory(str(Path(path)), start, length, header, tables, entries,
                         'unverified' if encrypted else 'unsigned', encrypted, key_index)
