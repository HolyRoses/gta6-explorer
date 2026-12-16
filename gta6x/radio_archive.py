"""Bounded physical radio-bank ownership through native RPF9 metadata.

Only direct raw archive views are traversed. AWC headers establish container
extents, not songs, stations, plaintext member names or credit assignments.
"""
from collections import Counter, deque
from dataclasses import dataclass, fields
import copy
import hashlib
import heapq
import os
from pathlib import Path

from . import media, rpf9, rpf9_names, rpf9_payload

_INDEX_TOKEN = object()


@dataclass(frozen=True)
class RadioArchiveLimits:
    max_archives: int = 4096
    max_entries: int = 1_000_000
    max_directory_bytes: int = 256 * 1024 * 1024
    max_depth: int = 16
    max_total_chunks: int = 8_000_000
    max_awc_headers: int = 4096
    max_awc_header_bytes: int = media.AWC_MAX_HEADER
    max_total_awc_header_bytes: int = 64 * 1024 * 1024
    max_link_candidates: int = 1_000_000
    max_catalog_records: int = 20_000
    max_stream_ids: int = 1_000_000

    def validate(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int or value < (0 if field.name == 'max_depth' else 1):
                raise ValueError('invalid radio archive work budget: ' + field.name)
        if self.max_depth > 64:
            raise ValueError('radio archive depth exceeds safety limit64')


def _fail(message, code='bounds'):
    raise rpf9.RPF9Error(message, code='radio.archive.' + code,
                         details={'phase': 'radio_archive'})


def _error(error):
    return {'code': getattr(error, 'code', 'io_error' if isinstance(error, OSError)
                           else 'invalid_argument'), 'message': str(error)}


def _uint(value, label):
    if type(value) is not int or not 0 <= value < 1 << 63:
        raise ValueError(label + ' must be a nonnegative physical offset')
    return value


def _charge(work, limits, key, amount):
    if amount < 0 or work[key] + amount > getattr(limits, 'max_' + key):
        _fail('radio archive exceeds max_' + key, key + '_budget')
    work[key] += amount


def _ref(row):
    keys = ('archive_id', 'archive_start', 'entry_index', 'physical_offset', 'size',
            'stored_size', 'kind', 'record_layout', 'hash64', 'hash32',
            'lookup_hash', 'lookup_status', 'direct_view')
    return {key: row[key] for key in keys}


def _source_check(path, expected):
    if rpf9_payload._fingerprint(path) != expected:
        _fail('source changed during native radio linking', 'source_changed')


class RadioArchiveIndex:
    """Prepared native metadata; construct with index_archive()."""
    def __init__(self, path, identity, limits, report, *, _token=None):
        if _token is not _INDEX_TOKEN:
            raise TypeError('construct native radio indices with index_archive()')
        self._path, self._identity = Path(path).resolve(), identity
        self._limits, self._report = limits, report

    def as_dict(self):
        return copy.deepcopy(self._report)

    def link_catalog(self, catalog, *, extra_offsets=()):
        """Check explicit physical offsets and retain every native candidate.

        Header bytes only are read. Unsupported/transformed members are never
        materialized, and no catalog labels are copied or promoted by a link.
        """
        limits = self._limits
        data = catalog.get('data', catalog) if isinstance(catalog, dict) else None
        records = data.get('recordings') if isinstance(data, dict) else None
        if not isinstance(records, list) or len(records) > limits.max_catalog_records:
            raise ValueError('invalid or excessive radio catalog recordings')
        source = self._path.name
        grouped, catalog_links = {}, []
        for index, recording in enumerate(records):
            if not isinstance(recording, dict):
                raise ValueError('invalid radio recording')
            offset = _uint(recording.get('offset'), 'catalog offset')
            archive = recording.get('archive')
            if (not isinstance(archive, str) or not archive or '\x00' in archive
                    or '/' in archive or '\\' in archive or archive in ('.', '..')):
                raise ValueError('catalog archive must be a basename')
            if archive != source:
                catalog_links.append(dict(recording_index=index, offset=offset, status='source_mismatch'))
                continue
            grouped.setdefault(offset, []).append(index)
        for count, offset in enumerate(extra_offsets):
            if count >= limits.max_awc_headers:
                _fail('extra AWC offsets exceed header work budget', 'awc_headers_budget')
            grouped.setdefault(_uint(offset, 'extra AWC offset'), [])
        if len(grouped) > limits.max_awc_headers:
            _fail('AWC offset union exceeds header work budget', 'awc_headers_budget')
        _source_check(self._path, self._identity)
        report = self.as_dict()
        report['format'] = 'gta6x-radio-native-links-v1'
        report['scope'].update(awc_headers_only=True, audio_decoded=False,
                               names_resolved=False, credit_assignments_modified=False)
        work = Counter(report['work'])
        banks, active, endings = [], {}, []
        # Sweep all known stored intervals once; never do a full entry scan for
        # each bank. Native archive ancestors remain separate from leaf owners.
        ordered = sorted(enumerate(self._report['entries']),
                         key=lambda pair: pair[1]['physical_offset'])
        cursor = 0
        with self._path.open('rb') as stream:
            opened = os.fstat(stream.fileno())
            opened_identity = (opened.st_dev, opened.st_ino, opened.st_size,
                               opened.st_mtime_ns, opened.st_ctime_ns)
            if opened_identity != self._identity:
                _fail('source changed before AWC header reads', 'source_changed')
            for offset in sorted(grouped):
                _charge(work, limits, 'awc_headers', 1)
                while cursor < len(ordered) and ordered[cursor][1]['physical_offset'] <= offset:
                    uid, row = ordered[cursor];cursor += 1
                    end = row['physical_offset'] + row['stored_size']
                    if end > offset:
                        active[uid] = row;heapq.heappush(endings, (end, uid))
                while endings and endings[0][0] <= offset:
                    _, uid = heapq.heappop(endings);active.pop(uid, None)
                _charge(work, limits, 'link_candidates', len(active))
                candidates = [row for row in active.values()
                              if row['physical_offset'] + row['stored_size'] >= offset + 16]
                bank = dict(offset=offset, catalog_recording_indices=grouped[offset],
                    status='invalid_header', confirmed=False, header=None, owners=[],
                    stored_candidates=[_ref(row) for row in candidates if row['kind'] != 'archive'],
                    containers=[])
                prefix_owners = [row for row in candidates if row['kind'] != 'archive'
                    and row['direct_view'] and offset + 16 <= row['physical_offset'] + row['size']]
                if not prefix_owners:
                    # Unknown/transformed physical bytes are not a logical AWC
                    # view, even if their stored allocation happens to contain
                    # an ADAT-like prefix. Do not read them to test that guess.
                    bank['status'] = 'unresolved_owner' if bank['stored_candidates'] else 'missing'
                    banks.append(bank)
                    for index in grouped[offset]:
                        catalog_links.append(dict(recording_index=index, offset=offset, status=bank['status']))
                    continue
                try:
                    if offset > self._identity[2] - 16:
                        raise ValueError('AWC prefix exceeds source bounds')
                    _charge(work, limits, 'total_awc_header_bytes', 16)
                    stream.seek(offset);prefix = stream.read(16)
                    needed = media.awc_header_length(prefix)
                    if (needed is None or needed > limits.max_awc_header_bytes
                            or needed > self._identity[2] - offset):
                        raise ValueError('invalid or out-of-bounds AWC header')
                    if not any(offset + needed <= row['physical_offset'] + row['size']
                               for row in prefix_owners):
                        bank['status'] = 'unresolved_owner'
                        raise ValueError('declared AWC header exceeds direct native leaf bounds')
                    _charge(work, limits, 'total_awc_header_bytes', needed - 16)
                    raw = prefix + stream.read(needed - 16)
                    meta = media.validate_awc(raw)
                    if meta is None or meta['size'] > self._identity[2] - offset:
                        raise ValueError('invalid AWC table or extent outside source')
                    _charge(work, limits, 'stream_ids', len(meta['stream_list']))
                    end = offset + meta['size']
                    bank['header'] = dict(header_size=needed, size=meta['size'],
                        streams=meta['streams'], tags=meta['tags'], flags_u32=meta['flags_u32'],
                        stream_ids=[item['id'] for item in meta['stream_list']],
                        sha256=hashlib.sha256(raw).hexdigest())
                    owners = [row for row in candidates if row['kind'] != 'archive'
                        and row['direct_view'] and end <= row['physical_offset'] + row['size']]
                    bank['owners'] = [_ref(row) for row in owners]
                    bank['containers'] = [_ref(row) for row in candidates if row['kind'] == 'archive'
                        and row['direct_view'] and end <= row['physical_offset'] + row['size']]
                    if len(owners) == 1:
                        bank.update(status='linked_exact' if owners[0]['physical_offset'] == offset
                                    else 'linked_contained', confirmed=True)
                    elif owners:
                        ranges = {(row['physical_offset'], row['size']) for row in owners}
                        bank.update(status='aliased' if len(ranges) == 1 else 'conflict',
                                    confirmed=len(ranges) == 1)
                    else:
                        bank['status'] = 'unresolved_owner' if bank['stored_candidates'] else 'missing'
                except ValueError as error:
                    if getattr(error, 'code', '').endswith('_budget'):
                        raise
                    bank['error'] = _error(error)
                banks.append(bank)
                for index in grouped[offset]:
                    catalog_links.append(dict(recording_index=index, offset=offset, status=bank['status']))
        _source_check(self._path, self._identity)
        report['complete'] = (report['complete'] and all(bank['confirmed'] for bank in banks)
                              and all(row['status'] != 'source_mismatch' for row in catalog_links))
        report.update(banks=banks, catalog_links=sorted(catalog_links, key=lambda row: row['recording_index']),
                      work=dict(work), summary=dict(archives=len(report['archives']),
                        entries=len(report['entries']), banks=len(banks),
                        confirmed=sum(row['confirmed'] for row in banks),
                        statuses=dict(Counter(row['status'] for row in banks))))
        return report


def index_archive(path, executable=None, *, limits=None):
    """Inventory native metadata through direct raw archive views only."""
    limits = RadioArchiveLimits() if limits is None else limits
    if not isinstance(limits, RadioArchiveLimits):
        raise ValueError('limits must be RadioArchiveLimits')
    limits.validate()
    identity = rpf9_payload._fingerprint(path)
    work, archives, entries, errors = Counter(), [], [], []
    pending, seen = deque([(0, identity[2], None, 0)]), {}
    while pending:
        start, length, parent, depth = pending.popleft()
        _source_check(path, identity)
        _charge(work, limits, 'archives', 1)
        aid = len(archives)
        node = dict(id=aid, start=start, length=length, parent=parent, depth=depth, status='refused')
        archives.append(node)
        if (start, length) in seen:
            node.update(status='alias', alias_of=seen[start, length]);continue
        seen[start, length] = aid
        if depth > limits.max_depth:
            node['error'] = dict(code='radio.archive.depth_budget', message='direct archive depth exceeds budget')
            errors.append(dict(archive_id=aid, **node['error']));continue
        try:
            header = rpf9.read_header(path, start=start, length=length)
            _charge(work, limits, 'directory_bytes', header.index_size)
            remaining = limits.max_entries - work['entries']
            if header.field_24 > remaining:
                _fail('radio archive exceeds max_entries', 'entries_budget')
            inspector = rpf9_payload.inspect_members(path, executable, start=start, length=length,
                max_entries=max(1, remaining), max_directory_bytes=header.index_size,
                max_output_bytes=(1 << 63) - 1, max_stored_bytes=(1 << 63) - 1)
            directory = inspector.directory
            _charge(work, limits, 'entries', len(directory.entries))
            node.update(status='indexed', entry_count=len(directory.entries),
                index_size=header.index_size, signature_status=directory.signature_status)
            lookup = None
            try:
                looked = rpf9_names.read_lookup_hashes(path, executable, start=start, length=length,
                    max_entries=max(1, len(directory.entries)), max_directory_bytes=header.index_size)
                if looked.directory.header != directory.header or looked.directory.entries != directory.entries:
                    _fail('native directory changed while preparing lookup values', 'source_changed')
                lookup = looked.entries
            except (OSError, ValueError) as error:
                node['lookup_error'] = _error(error)
                errors.append(dict(archive_id=aid, **_error(error)))
            for entry in directory.entries:
                info = inspector.inspect(entry.index, max_chunks=max(0,
                    limits.max_total_chunks - work['total_chunks'])).as_dict()
                _charge(work, limits, 'total_chunks', info['chunk_count'])
                value = None if lookup is None else lookup[entry.index]
                direct = (info['supported'] and not info['mapped'] and info['cipher_type'] is None
                          and entry.size is not None and entry.stored_size >= entry.size)
                row = dict(archive_id=aid, archive_start=start, entry_index=entry.index,
                    offset=entry.offset, physical_offset=start + entry.offset, size=entry.size,
                    stored_size=entry.stored_size, kind=entry.kind, record_layout=entry.record_layout,
                    hash64=entry.hash64, hash32=entry.hash32,
                    lookup_hash=None if value is None else value.lookup_hash,
                    lookup_status='unsupported' if value is None else value.status,
                    lookup_parameter_index=None if value is None else value.parameter_index,
                    direct_view=direct, payload=info)
                entries.append(row)
                if entry.kind == 'archive':
                    if direct:
                        pending.append((start + entry.offset, entry.size,
                                        dict(archive_id=aid, entry_index=entry.index), depth + 1))
                    else:
                        errors.append(dict(archive_id=aid, entry_index=entry.index,
                            code='radio.archive.transformed_child',
                            message='physical ownership cannot traverse a transformed archive'))
        except (OSError, ValueError) as error:
            if getattr(error, 'code', '').endswith('_budget'):
                raise
            node['error'] = _error(error);errors.append(dict(archive_id=aid, **_error(error)))
    _source_check(path, identity)
    report = dict(format='gta6x-radio-native-index-v1', source=Path(path).name,
        complete=not errors, scope=dict(native_metadata=True, physical_views_only=True,
            payload_audio_decoded=False, names_resolved=False),
        archives=archives, entries=entries, errors=errors, work=dict(work))
    return RadioArchiveIndex(path, identity, limits, report, _token=_INDEX_TOKEN)


def link_catalog(path, executable, catalog, *, extra_offsets=(), limits=None):
    """Convenience entry point: native inventory plus bounded header links."""
    return index_archive(path, executable, limits=limits).link_catalog(catalog, extra_offsets=extra_offsets)
