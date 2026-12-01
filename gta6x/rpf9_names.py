"""Opt-in decoding of opaque RPF9 lookup values, not plaintext member names.

The stored-value association and parameter addressing were derived from
authored archives and ordinary black-box listings. Directory/signature
authentication remains the native directory reader's unverified status.
Unknown parameter contents are not decoded or used as name strings.
"""
from dataclasses import asdict, dataclass
from pathlib import Path
import struct

from . import rpf9
from .rpf9_payload import _fingerprint

_LOOKUP_TABLE = 0xB6F5BDB2C66DA2E9


def _fail(message, code='bounds', **details):
    raise rpf9.RPF9Error(message, code='rpf9.lookup.' + code,
                         details={'phase': 'lookup', **details})


@dataclass(frozen=True)
class RPF9LookupEntry:
    entry_index: int
    lookup_hash: str | None
    parameter_index: int | None
    status: str

    def as_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class RPF9LookupResult:
    directory: rpf9.RPF9Directory
    entries: tuple[RPF9LookupEntry, ...]
    lookup_table_index: int | None

    def as_dict(self):
        """Compact opt-in data; canonical directory is available separately."""
        return {'lookup_column': (f'{_LOOKUP_TABLE:016x}'
                                  if self.lookup_table_index is not None else None),
                'lookup_table_index': self.lookup_table_index,
                'entry_count': len(self.entries),
                'entries': [entry.as_dict() for entry in self.entries],
                'names_resolved': False}


def _parameter_plaintext(directory, raw_index, executable):
    header = directory.header
    if rpf9._parse_header(raw_index[:64]) != header:
        _fail('archive header changed while preparing lookup metadata', 'source_changed')
    tail = raw_index[header.field_08:header.index_size]
    if not directory.encrypted:
        return tail
    from . import rpf9_crypto
    try:
        material, global_iv = rpf9_crypto.from_executable(executable)
        ciphertext = raw_index[64:]
        framing = rpf9._select_bootstrap(header, ciphertext, material, global_iv)
        context_start = rpf9._bootstrap_extent(header)
        iv_start, iv_end = context_start + 6, context_start + 22
        if iv_end > framing.descriptor_start or iv_end > len(ciphertext):
            _fail('lookup cipher window exceeds bootstrap prefix', 'crypto_profile')
        iv = rpf9._decrypt_cbc_range(material.schedule(framing.bootstrap_key_index),
                                    ciphertext, global_iv, iv_start, iv_end)
        if len(tail) % 16:
            _fail('lookup parameter ciphertext is not block aligned', 'crypto_profile')
        plain = material.schedule(directory.directory_key_index).decrypt_cbc(tail, iv)
    except rpf9.RPF9Error:
        raise
    except ValueError as error:
        raise rpf9.RPF9Error('directory cipher material unavailable for lookup metadata',
            code='rpf9.lookup.crypto_material', details={'phase': 'lookup'}) from error
    if len(plain) != len(tail):
        _fail('lookup cipher returned a truncated parameter tail', 'crypto_profile')
    return plain


def read_lookup_hashes(path, executable=None, *, start=0, length=None,
                       max_entries=rpf9.DEFAULT_MAX_ENTRIES,
                       max_directory_bytes=rpf9.DEFAULT_MAX_DIRECTORY_BYTES) -> RPF9LookupResult:
    """Decode the recognized eight-byte parameter column without naming files.

    This optional reader is stricter than read_directory for the recognized
    lookup column: malformed selectors and unsupported record shapes refuse.
    Missing selectors return None, whereas stored zero remains a 16-digit
    hexadecimal value. Other parameter columns and all strings stay opaque.
    Existing entry/directory budgets bound indices, tail storage and results.
    """
    before = _fingerprint(path)
    directory = rpf9.read_directory(path, executable, start=start, length=length,
        max_entries=max_entries, max_directory_bytes=max_directory_bytes)
    targets = [(index, table) for index, table in enumerate(directory.tables)
               if table.identifier == _LOOKUP_TABLE]
    if len(targets) > 1:
        _fail('multiple lookup columns are ambiguous', 'profile_unsupported')
    if not targets:
        result = RPF9LookupResult(directory, tuple(RPF9LookupEntry(entry.index, None, None,
            'column_absent') for entry in directory.entries), None)
    else:
        table_index, table = targets[0]
        header = directory.header
        parameters = header.field_22
        fixed = len(directory.tables) - parameters
        if table_index < fixed or table.record_size != 0x10008:
            _fail('unsupported lookup parameter column record shape', 'profile_unsupported')
        with Path(path).open('rb') as stream:
            stream.seek(directory.start)
            raw_index = rpf9._read_exact(stream, header.index_size, 'lookup directory')
        tail = _parameter_plaintext(directory, raw_index, executable)
        width = header.field_2c & 0xff
        matrix_size = len(directory.entries) * parameters * width
        record_base = (matrix_size + 7) & ~7
        if record_base > len(tail) or record_base + table.offset + table.count * 8 > len(tail):
            _fail('lookup index/record extent exceeds parameter tail')
        ordinal, sentinel = table_index - fixed, (1 << (width * 8)) - 1
        entries = []
        for entry in directory.entries:
            at = (entry.index * parameters + ordinal) * width
            selected = int.from_bytes(tail[at:at + width], 'little')
            if selected == sentinel:
                entries.append(RPF9LookupEntry(entry.index, None, None, 'missing'))
                continue
            if selected >= table.count:
                _fail('lookup parameter index exceeds its record table', 'index_bounds',
                      entry_index=entry.index, parameter_index=selected, record_count=table.count)
            value = struct.unpack_from('<Q', tail, record_base + table.offset + selected * 8)[0]
            entries.append(RPF9LookupEntry(entry.index, f'{value:016x}', selected, 'available'))
        result = RPF9LookupResult(directory, tuple(entries), table_index)
    if _fingerprint(path) != before:
        _fail('archive changed while reading lookup metadata', 'source_changed')
    return result
