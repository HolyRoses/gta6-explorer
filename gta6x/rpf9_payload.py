"""Bounded native RPF9 member decoding, with explicit unsupported refusals.

Chunk layouts are derived from authored archives and ordinary black-box output.
The independent-stream model also uses forge9's MIT RPF9 documentation/reader,
Copyright (c) 2026 nineforge0, commit 4381033b41de3bcddb2ef2c267ceaa14a5ccf5e6.
See LICENSES/forge9-MIT.txt and THIRD_PARTY_NOTICES.md. No game assets or cipher
material are bundled. Directory signatures remain unverified.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path
import stat
import struct
import tempfile
import zlib

from . import rpf9

DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_STORED_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_CHUNKS = 65536
_CHUNK_TABLE = 0xE0C12D7A5D4884C5
_CONTEXT_TABLE = 0x286030A358A789FB


@dataclass(frozen=True)
class RPF9Chunk:
    offset: int
    read_size: int
    size: int
    codec: int


@dataclass(frozen=True)
class RPF9PayloadResult:
    output: str
    entry_index: int
    size: int
    sha256: str

    def as_dict(self) -> dict:
        return asdict(self)


def _fail(message, code='bounds', **details):
    raise rpf9.RPF9Error(message, code='rpf9.payload.' + code,
                         details={'phase': 'payload', **details})


def _limit(value, name):
    if type(value) is not int or value < 1:
        _fail(f'{name} must be a positive integer', 'budget_invalid')


def _crypto_error(error):
    _fail(str(error), error.code, **error.details)


def _inflate_exact(encoded, expected_size, *, wbits, allow_trailing=False):
    try:
        decoder = zlib.decompressobj(wbits)
        result = decoder.decompress(encoded, expected_size + 1)
    except zlib.error as error:
        raise rpf9.RPF9Error('member compression stream is invalid or unsupported',
            code='rpf9.payload.compression_invalid', details={'phase': 'payload'}) from error
    if (len(result) != expected_size or not decoder.eof or decoder.unconsumed_tail
            or (decoder.unused_data and not allow_trailing)):
        _fail('member compression stream disagrees with its declared extent or size',
              'compression_invalid')
    return result


def _validate_chunks(stored_size: int, chunks: tuple[RPF9Chunk, ...], *, expected_size: int,
                     max_output_bytes: int, max_chunks: int, prefix_size: int = 0) -> None:
    """Check a map without reading, transforming or inflating its allocation."""
    _limit(max_output_bytes, 'max_output_bytes')
    _limit(max_chunks, 'max_chunks')
    if type(expected_size) is not int or not 0 <= expected_size <= max_output_bytes:
        _fail('declared member size exceeds max_output_bytes', 'output_budget')
    if type(prefix_size) is not int or not 0 <= prefix_size <= stored_size:
        _fail('member prefix exceeds stored allocation')
    if not chunks or len(chunks) > max_chunks:
        _fail('member chunk count is empty or exceeds max_chunks', 'chunk_budget')
    previous_end, total = prefix_size, 0
    for index, chunk in enumerate(chunks):
        if not isinstance(chunk, RPF9Chunk) or any(type(value) is not int for value in
                (chunk.offset, chunk.read_size, chunk.size, chunk.codec)):
            _fail('invalid member chunk descriptor')
        minimum = prefix_size if index == 0 else rpf9._align16(previous_end)
        if (chunk.offset < minimum or chunk.offset % 16 or
                (index == 0 and chunk.offset != prefix_size) or
                chunk.read_size < 0 or chunk.size < 0 or
                chunk.offset + chunk.read_size > stored_size):
            _fail('member chunk falls outside its stored allocation')
        if chunk.codec not in (0, 3):
            _fail('unsupported member chunk codec', 'codec_unsupported', codec=chunk.codec)
        if chunk.codec == 0 and chunk.read_size != chunk.size:
            _fail('raw member chunk has inconsistent sizes')
        total += chunk.size
        if total > expected_size or total > max_output_bytes:
            _fail('member chunks exceed declared output size', 'output_budget')
        previous_end = chunk.offset + chunk.read_size
    if total != expected_size:
        _fail('member chunk sizes disagree with declared output size')


def _decode_chunks(stored: bytes, chunks: tuple[RPF9Chunk, ...], *, expected_size: int,
                   max_output_bytes: int, max_chunks: int, prefix_size: int = 0) -> bytes:
    """Decode an explicit map; prefix/alignment byte contents stay opaque."""
    _validate_chunks(len(stored), chunks, expected_size=expected_size,
        max_output_bytes=max_output_bytes, max_chunks=max_chunks, prefix_size=prefix_size)
    parts = []
    for chunk in chunks:
        encoded = memoryview(stored)[chunk.offset:chunk.offset + chunk.read_size]
        parts.append(bytes(encoded) if chunk.codec == 0 else
                     _inflate_exact(encoded, chunk.size, wbits=15))
    return b''.join(parts)


def _fingerprint(path):
    value = os.stat(path)
    if not stat.S_ISREG(value.st_mode):
        _fail('member extraction requires a regular archive file', 'input_invalid')
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _member_map(directory, entry, raw_index, executable, max_chunks):
    """Read only validated fixed columns and their bounded relative arrays."""
    header = directory.header
    if rpf9._parse_header(raw_index[:64]) != header:
        _fail('archive header changed while preparing member extraction', 'source_changed')
    if directory.encrypted:
        from . import rpf9_crypto
        material, iv = rpf9_crypto.from_executable(executable)
        anchor, fixed, width = rpf9._directory_shape(header, True)
        plain = rpf9._decrypt_cbc_range(material.schedule(directory.directory_key_index),
            raw_index[64:], iv, anchor, header.field_08 - 64)
    else:
        anchor, fixed, width = rpf9._directory_shape(header, False)
        plain = raw_index[64:header.field_08]
    base = (anchor + header.field_20 * 24 + header.field_24 * fixed * width + 7) & ~7

    def record(identifier, stride):
        for index, table in enumerate(directory.tables[:fixed]):
            if table.identifier != identifier or entry.table_indices[index] is None:
                continue
            if table.record_size != stride:
                _fail('unsupported member metadata record size', 'metadata_unsupported')
            position = base + table.offset + entry.table_indices[index] * stride
            start = position - anchor
            if not 0 <= start <= len(plain) - stride:
                _fail('member metadata record exceeds fixed directory')
            return position, plain[start:start + stride]
        return None

    context_record = record(_CONTEXT_TABLE, 64)
    context = None
    if context_record is not None:
        from . import rpf9_payload_crypto as crypto
        try:
            context = crypto.parse_context_record(context_record[1])
            crypto.validate_context(context)
        except crypto.RPF9PayloadCryptoError as error:
            _crypto_error(error)
    mapped = record(_CHUNK_TABLE, 8)
    if mapped is None:
        return None, 0, context
    position, raw = mapped
    relative, packed = struct.unpack('<2I', raw)
    count, profile = packed & 0xffff, packed >> 24
    if not 1 <= count <= max_chunks:
        _fail('member chunk count is empty or exceeds max_chunks', 'chunk_budget', chunk_count=count)
    if profile not in (2, 3, 4):
        _fail('unsupported member chunk array profile', 'metadata_unsupported', profile=profile)
    # Bits16..23 are not required to equal the observed value8. All supported
    # profiles have eight-byte records independently of that opaque byte.
    start = position + relative - anchor
    if not 0 <= start <= len(plain) - count * 8:
        _fail('member chunk array exceeds fixed directory')
    if entry.record_layout not in ('file24', 'resource20'):
        _fail('unsupported mapped member record layout', 'metadata_unsupported')
    prefix = 16 if entry.record_layout == 'resource20' else 0
    chunks, offset = [], prefix
    for index in range(count):
        word = struct.unpack_from('<Q', plain, start + index * 8)[0]
        if profile == 3:
            # Bits32..59 correlate with offsets in sampled game data, but
            # authored contrasts prove they do not select stored positions.
            chunk = RPF9Chunk(offset,
                65536 - ((word >> 16) & 0xffff), 65536 - (word & 0xffff), (word >> 60) & 3)
        elif profile == 2:
            allocation, trim = ((word >> 32) & 0x03ffffff) * 16, (word >> 58) & 15
            if trim > allocation:
                _fail('member chunk trim exceeds allocation')
            chunk = RPF9Chunk(offset, allocation - trim, (word & 0xffffffff) * 16, word >> 62)
        else:
            size = word & 0x0fffffff
            allocation, trim = ((word >> 28) & 0xffffff) * 16, (word >> 52) & 15
            if not size:
                _fail('profile4 member chunk decoded size must be positive')
            if trim > allocation:
                _fail('member chunk trim exceeds allocation')
            chunk = RPF9Chunk(offset, allocation - trim, size, (word >> 56) & 3)
        chunks.append(chunk)
        offset = rpf9._align16(offset + chunk.read_size)
    return tuple(chunks), prefix, context


def read_member(path, index, executable=None, *, start=0, length=None,
                max_output_bytes=DEFAULT_MAX_OUTPUT_BYTES,
                max_stored_bytes=DEFAULT_MAX_STORED_BYTES, max_chunks=DEFAULT_MAX_CHUNKS,
                max_entries=rpf9.DEFAULT_MAX_ENTRIES,
                max_directory_bytes=rpf9.DEFAULT_MAX_DIRECTORY_BYTES) -> bytes:
    """Return one bounded logical member; unsupported profiles are refused."""
    for value, name in ((max_output_bytes, 'max_output_bytes'),
                        (max_stored_bytes, 'max_stored_bytes'), (max_chunks, 'max_chunks')):
        _limit(value, name)
    if type(index) is not int or index < 0:
        _fail('member index must be a nonnegative integer', 'index_invalid')
    before = _fingerprint(path)
    directory = rpf9.read_directory(path, executable, start=start, length=length,
        max_entries=max_entries, max_directory_bytes=max_directory_bytes)
    if index >= len(directory.entries):
        _fail('member index exceeds directory entry count', 'index_invalid', entry_index=index)
    entry = directory.entries[index]
    if entry.size is None or entry.size > max_output_bytes:
        _fail('declared member size exceeds max_output_bytes', 'output_budget')
    if entry.stored_size > max_stored_bytes:
        _fail('stored member allocation exceeds max_stored_bytes', 'stored_budget')
    with Path(path).open('rb') as stream:
        stream.seek(directory.start)
        raw_index = rpf9._read_exact(stream, directory.header.index_size, 'member directory')
        chunks, prefix, context = _member_map(directory, entry, raw_index, executable, max_chunks)
        if chunks is not None:
            _validate_chunks(entry.stored_size, chunks, expected_size=entry.size,
                max_output_bytes=max_output_bytes, max_chunks=max_chunks, prefix_size=prefix)
        cipher_material = None
        if context is not None:
            from . import rpf9_payload_crypto as crypto
            try:
                cipher_material = crypto.from_executable(executable)
            except crypto.RPF9PayloadCryptoError as error:
                _crypto_error(error)
        stream.seek(directory.start + entry.offset)
        stored = rpf9._read_exact(stream, entry.stored_size, 'stored member')
    if _fingerprint(path) != before:
        _fail('archive changed while reading member', 'source_changed')
    if context is not None:
        try:
            # Chunk positions follow the typed record layout. Cipher origin is
            # a separate dispatch: a compact archive transforms its prefix too.
            cipher_prefix = prefix if entry.kind == 'resource' else 0
            stored = crypto.decrypt_stored_bytes(stored, context, cipher_material,
                prefix_size=cipher_prefix, max_bytes=max_stored_bytes)
        except crypto.RPF9PayloadCryptoError as error:
            _crypto_error(error)
    if chunks is not None:
        return _decode_chunks(stored, chunks, expected_size=entry.size,
            max_output_bytes=max_output_bytes, max_chunks=max_chunks, prefix_size=prefix)
    if len(stored) >= entry.size:
        return stored[:entry.size]
    return _inflate_exact(stored, entry.size, wbits=-15, allow_trailing=True)


def _destination(output, inputs):
    try:
        text = os.fspath(output)
        if (not isinstance(text, str) or not text or '\x00' in text
                or text.endswith(os.sep)):
            _fail('member output must name a file', 'output_invalid')
        target = Path(text)
        if target.name in ('', '.', '..') or target.is_dir():
            _fail('member output must name a file', 'output_invalid')
    except (TypeError, ValueError) as error:
        if isinstance(error, rpf9.RPF9Error):
            raise
        raise rpf9.RPF9Error('member output must name a valid file',
            code='rpf9.payload.output_invalid', details={'phase': 'payload'}) from error
    for source in inputs:
        if source is None:
            continue
        candidate = Path(source)
        if target.resolve() == candidate.resolve() or (
                target.exists() and candidate.exists() and os.path.samefile(target, candidate)):
            _fail('member output aliases an input archive or executable', 'output_alias')
    return target


def extract_member(path, index, output, executable=None, **options) -> RPF9PayloadResult:
    """Atomically replace output only after a complete bounded member decode."""
    target = _destination(output, (path, executable))
    decoded = read_member(path, index, executable, **options)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='wb', dir=target.parent,
                                         prefix='.' + target.name + '.', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(decoded)
        _destination(output, (path, executable))
        os.replace(temporary, target)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return RPF9PayloadResult(str(target), index, len(decoded), hashlib.sha256(decoded).hexdigest())
