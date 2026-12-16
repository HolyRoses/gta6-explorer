"""Bounded archive traversal, metadata coverage and native batch extraction.

Traversal uses canonical archive entries and the native reader's metadata API;
it never scans payloads for archive signatures or invents original filenames.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, fields
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import uuid

from . import rpf9, rpf9_payload


@dataclass(frozen=True)
class WalkLimits:
    max_depth: int = 16
    max_archives: int = 4096
    max_entries: int = 1_000_000
    max_directory_bytes: int = 256 * 1024 * 1024
    max_member_output: int = 64 * 1024 * 1024
    max_member_stored: int = 64 * 1024 * 1024
    max_total_output: int = 1024 * 1024 * 1024
    max_total_stored: int = 1024 * 1024 * 1024
    max_temp_bytes: int = 256 * 1024 * 1024
    max_chunks: int = 65536
    max_total_chunks: int = 8_000_000

    def validate(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int or value < (0 if field.name == 'max_depth' else 1):
                raise ValueError(f'{field.name} must be a valid integer budget')
        if self.max_depth > 64:
            raise ValueError('max_depth exceeds the traversal safety limit of 64')


class _Stop(Exception):
    def __init__(self, error):
        self.error = error
        self.archive_id = None
        self.entry_index = None


def _identity(path):
    value = os.stat(path)
    if not stat.S_ISREG(value.st_mode):
        raise ValueError('archive input must be a regular file')
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _error(error):
    return {'code': getattr(error, 'code', 'io_error' if isinstance(error, OSError)
                          else 'invalid_argument'), 'message': str(error)}


class _Output:
    """New collection only; controlled components and no-follow directory FDs."""
    def __init__(self, path, inputs):
        self.path = Path(os.path.abspath(path))
        if os.path.lexists(self.path):
            raise ValueError('batch output directory must not already exist')
        for source in inputs:
            if source is not None and self.path.resolve() == Path(source).resolve():
                raise ValueError('batch output must not alias an input')
        self.fd = None

    def _open(self):
        if self.fd is not None:
            return
        # Resolve existing ancestors before creating anything. Descendants are
        # subsequently opened by descriptor and may never follow symlinks.
        parent = self.path.parent
        if not parent.is_dir():
            raise ValueError('batch output parent must be an existing directory')
        parent = parent.resolve(strict=True)
        self.path = parent / self.path.name
        os.mkdir(self.path, 0o700)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def write(self, relative, data):
        self._open()
        parts = Path(relative).parts
        if not parts or any(p in ('', '.', '..') or '/' in p for p in parts):
            raise ValueError('invalid generated batch path')
        fd = os.dup(self.fd)
        try:
            for component in parts[:-1]:
                try:
                    os.mkdir(component, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=fd)
                os.close(fd)
                fd = child
            # Exclusive publication protects existing files and input aliases.
            name = parts[-1]
            staged = '.stage-' + uuid.uuid4().hex
            target = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=fd)
            try:
                with os.fdopen(target, 'wb') as stream:
                    stream.write(data)
                os.link(staged, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            finally:
                os.unlink(staged, dir_fd=fd)
        finally:
            os.close(fd)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def inspect_archive(path, executable=None, *, start=0, length=None, recursive=False,
                    census_only=False, output_dir=None, kinds=(), hashes=(), types=(),
                    limits=None, with_lookup_hashes=False, name_index=None):
    """Index one bounded archive tree and optionally export selected members.

    Metadata support is a structural assessment, never a payload integrity claim.
    All archives are visited independently of export filters. Archive containers
    themselves are exported only when explicitly selected with ``kinds``.
    """
    limits = WalkLimits() if limits is None else limits
    limits.validate()
    kinds, hashes, types = set(kinds), set(hashes), set(types)
    if kinds - {'archive', 'file', 'resource'}:
        raise ValueError('unknown entry kind filter')
    if any(type(t) is not int or not 0 <= t <= 255 for t in types):
        raise ValueError('type filters must be bytes')
    hashes = {str(h).lower() for h in hashes}
    if any(len(h) not in (8, 16) or any(c not in '0123456789abcdef' for c in h) for h in hashes):
        raise ValueError('hash filters must contain 8 or 16 hexadecimal digits')
    path = Path(path)
    initial = _identity(path)
    output = None if output_dir is None else _Output(output_dir, (path, executable))
    report = dict(format='gta6x-rpf9-collection-v1', source=str(path), recursive=bool(recursive),
                  census_only=bool(census_only), limits={f.name: getattr(limits, f.name)
                  for f in fields(limits)}, archives=[], entries=[], errors=[], complete=True,
                  payload_validation='only successfully extracted/materialized members',
                  filters=dict(kinds=sorted(kinds), hashes=sorted(hashes), types=sorted(types)))
    if with_lookup_hashes:
        report['lookup_hashes_requested'] = True
    if name_index is not None:
        from . import rpf9_labels
        report['name_dictionary_sha256'] = name_index.sha256
        report['max_name_candidates'] = rpf9_labels.MAX_REPORT_CANDIDATES
    work = Counter()
    counts = {key: Counter() for key in ('kinds', 'layouts', 'types', 'chunk_profiles',
              'chunk_codecs', 'cipher_types', 'cipher_ids', 'metadata_refusals')}
    seen = set()

    def failure(error, archive_id=None, entry_index=None):
        report['errors'].append(dict(archive_id=archive_id, entry_index=entry_index,
                                     **_error(error)))
        report['complete'] = False

    def charge(field, amount):
        cap = getattr(limits, 'max_' + field)
        if work[field] + amount > cap:
            error = rpf9.RPF9Error(f'collection exceeds max_{field}',
                                  code='rpf9.walk.' + field + '_budget')
            raise _Stop(error)
        work[field] += amount

    def decode(inspector, entry):
        if entry.size is None or entry.size > limits.max_member_output:
            raise rpf9.RPF9Error('member exceeds max_member_output',
                                code='rpf9.walk.member_output_budget')
        if entry.stored_size > limits.max_member_stored:
            raise rpf9.RPF9Error('member exceeds max_member_stored',
                                code='rpf9.walk.member_stored_budget')
        charge('total_stored', entry.stored_size)
        charge('total_output', entry.size)
        # Charges are conservative attempted work; a failed decode is not free.
        return inspector.read(entry.index,
            max_output_bytes=limits.max_member_output,
            max_stored_bytes=limits.max_member_stored, max_chunks=limits.max_chunks)

    def visit(source, offset, extent, depth, parent, expected_identity=None):
        charge('archives', 1)
        archive_id = len(report['archives'])
        node = dict(id=archive_id, depth=depth, parent=parent, start=offset, length=extent,
                    status='refused')
        report['archives'].append(node)
        try:
            before = _identity(source)
            if expected_identity is not None and before != expected_identity:
                raise rpf9.RPF9Error('archive changed before child traversal',
                                    code='rpf9.walk.source_changed')
            header = rpf9.read_header(source, start=offset, length=extent)
            charge('directory_bytes', header.index_size)
            remaining = limits.max_entries - work['entries']
            if header.field_24 > remaining:
                raise _Stop(rpf9.RPF9Error('collection exceeds max_entries',
                                          code='rpf9.walk.entries_budget'))
            inspector = rpf9_payload.inspect_members(source, executable, start=offset,
                length=extent, max_entries=max(1, remaining),
                max_directory_bytes=limits.max_directory_bytes,
                max_output_bytes=(1 << 63) - 1, max_stored_bytes=(1 << 63) - 1,
                max_chunks=limits.max_chunks)
            directory = inspector.directory
            if _identity(source) != before:
                raise rpf9.RPF9Error('archive changed while preparing traversal',
                                    code='rpf9.walk.source_changed')
            charge('entries', len(directory.entries))
            node.update(status='indexed', length=directory.length,
                        entry_count=len(directory.entries), signature_status=directory.signature_status,
                        encrypted=directory.encrypted)
            identity = before
            key = (identity, offset, directory.length)
            if key in seen:
                node['status'] = 'duplicate'
                return
            seen.add(key)
            lookup_rows = None
            if with_lookup_hashes:
                from . import rpf9_names
                try:
                    lookup = rpf9_names.read_lookup_hashes(source, executable,
                        start=directory.start, length=directory.length,
                        max_entries=max(1, len(directory.entries)),
                        max_directory_bytes=directory.header.index_size)
                    if (lookup.directory.header != directory.header
                            or lookup.directory.entries != directory.entries
                            or _identity(source) != identity):
                        raise rpf9.RPF9Error('archive changed while reading lookup hashes',
                                            code='rpf9.walk.source_changed')
                    lookup_rows = lookup.entries
                    node['lookup_table_index'] = lookup.lookup_table_index
                except (OSError, ValueError) as error:
                    node['lookup_error'] = _error(error)
                    failure(error, archive_id)
            for entry in directory.entries:
                if _identity(source) != identity:
                    raise rpf9.RPF9Error('archive changed during traversal',
                                        code='rpf9.walk.source_changed')
                info = inspector.inspect(entry.index, max_chunks=max(
                    0, limits.max_total_chunks - work['total_chunks'])).as_dict()
                info['chunk_codecs'] = list(info['chunk_codecs'])
                charge('total_chunks', info['chunk_count'])
                row = dict(archive_id=archive_id, **entry.as_dict(), payload=info)
                # Canonical IDs/words can be obtained through the single-reader
                # API; collection manifests retain only fields needed to locate
                # and classify the member.
                row.pop('raw_file_words', None)
                row.pop('table_indices', None)
                lookup_hash = None
                if with_lookup_hashes:
                    value = None if lookup_rows is None else lookup_rows[entry.index]
                    lookup_hash = None if value is None else value.lookup_hash
                    row.update(lookup_hash=lookup_hash,
                        lookup_status='unsupported' if value is None else value.status,
                        lookup_parameter_index=None if value is None else value.parameter_index)
                if name_index is not None:
                    candidates = name_index.candidates(row, lookup_hash)
                    if work['name_candidates'] + len(candidates) > rpf9_labels.MAX_REPORT_CANDIDATES:
                        raise _Stop(rpf9.RPF9Error('collection exceeds name candidate budget',
                            code='rpf9.walk.name_candidates_budget'))
                    work['name_candidates'] += len(candidates)
                    row['name_candidates'] = candidates
                for category, value in (('kinds', entry.kind), ('layouts', entry.record_layout),
                        ('types', str(entry.type)), ('chunk_profiles', str(info['chunk_profile'])),
                        ('cipher_types', str(info['cipher_type'])), ('cipher_ids', str(info['cipher_id']))):
                    counts[category][value] += 1
                for codec in info['chunk_codecs']:
                    counts['chunk_codecs'][str(codec)] += 1
                if not info['supported']:
                    counts['metadata_refusals'][info['refusal_code']] += 1
                selected = ((entry.kind in kinds if kinds else entry.kind != 'archive')
                    and (not hashes or entry.hash64 in hashes or entry.hash32 in hashes
                         or lookup_hash is not None and lookup_hash in hashes)
                    and (not types or entry.type in types))
                row['selected'] = selected
                if not census_only or output is not None:
                    report['entries'].append(row)
                descend = recursive and entry.kind == 'archive'
                if descend and depth >= limits.max_depth:
                    failure(rpf9.RPF9Error('nested archive exceeds max_depth',
                        code='rpf9.walk.depth_budget'), archive_id, entry.index)
                    descend = False
                data = None
                direct = (info['supported'] and not info['mapped'] and info['cipher_type'] is None
                          and entry.size is not None and entry.stored_size >= entry.size)
                try:
                    if descend and work['archives'] >= limits.max_archives:
                        raise _Stop(rpf9.RPF9Error('collection exceeds max_archives',
                            code='rpf9.walk.archives_budget'))
                    if (output is not None and selected) or (descend and not direct):
                        if descend and not direct and entry.size is not None and (
                                work['temp_bytes'] + entry.size > limits.max_temp_bytes):
                            raise _Stop(rpf9.RPF9Error('collection exceeds max_temp_bytes',
                                code='rpf9.walk.temp_bytes_budget'))
                        data = decode(inspector, entry)
                        if _identity(source) != identity:
                            raise rpf9.RPF9Error('archive changed before publication',
                                                code='rpf9.walk.source_changed')
                    if output is not None and selected:
                        relative = f'a{archive_id:06d}/e{entry.index:08d}-{entry.hash64 or entry.hash32 or "unknown"}'
                        relative += '.rpf' if entry.kind == 'archive' else '.bin'
                        output.write(relative, data)
                        row['extraction'] = dict(status='extracted', path=relative,
                            size=len(data), sha256=hashlib.sha256(data).hexdigest())
                        work['extracted'] += 1
                    if descend:
                        link = dict(archive_id=archive_id, entry_index=entry.index)
                        if direct:
                            visit(source, directory.start + entry.offset, entry.size, depth + 1, link,
                                  expected_identity=identity)
                        else:
                            charge('temp_bytes', len(data))
                            work['peak_temp_bytes'] = max(work['peak_temp_bytes'], work['temp_bytes'])
                            try:
                                with tempfile.TemporaryDirectory(prefix='gta6x-rpf9-') as temporary:
                                    child = Path(temporary) / 'archive.rpf'
                                    child.write_bytes(data)
                                    visit(child, 0, len(data), depth + 1, link)
                            finally:
                                work['temp_bytes'] -= len(data)
                except _Stop as stop:
                    row['operation_error'] = _error(stop.error)
                    if stop.archive_id is None:
                        stop.archive_id, stop.entry_index = archive_id, entry.index
                    raise
                except (OSError, ValueError) as error:
                    failure(error, archive_id, entry.index)
                    row['operation_error'] = _error(error)
                    # Exporting a raw archive blob can fail a member budget
                    # while its bounded directory view remains indexable.
                    if descend and direct:
                        visit(source, directory.start + entry.offset, entry.size, depth + 1,
                              dict(archive_id=archive_id, entry_index=entry.index),
                              expected_identity=identity)
                finally:
                    del data
        except (OSError, ValueError) as error:
            node['error'] = _error(error)
            failure(error, archive_id)

    try:
        try:
            visit(path, start, length, 0, None, expected_identity=initial)
        except _Stop as stop:
            failure(stop.error, stop.archive_id, stop.entry_index)
            report['stopped'] = True
        try:
            if _identity(path) != initial:
                failure(rpf9.RPF9Error('root archive changed during traversal',
                                      code='rpf9.walk.source_changed'))
        except (OSError, ValueError) as error:
            failure(error)
        report['coverage'] = {key: dict(sorted(value.items())) for key, value in counts.items()}
        report['work'] = dict(work)
        if output is not None:
            output.write('manifest.json', (json.dumps(report, indent=2) + '\n').encode())
        return report
    finally:
        if output is not None:
            output.close()
