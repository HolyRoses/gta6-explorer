"""Native wave/companion evidence, separate from provisional bank associations.

Pure bounded-byte/metadata APIs. Caller channel queries remain query evidence;
shared reference targets retain unknown roles. No audio, executable or file I/O.
"""
from collections import Counter, defaultdict
import hashlib
import struct

from . import names
from .radio_bank_selection import _Work, _u32, _input, _source_key


def _range_fields(directory, table, start, end, work):
    lo, hi = 0, table['count']
    while lo < hi:
        directory.charge()
        mid = (lo + hi) // 2
        value = _u32(directory.data, table['offset'] + 4 * mid)
        if value < start:
            lo = mid + 1
        else:
            hi = mid
    result = []
    while lo < table['count']:
        directory.charge()
        value = _u32(directory.data, table['offset'] + 4 * lo)
        if value >= end:
            break
        work.charge()
        result.append(value - start)
        lo += 1
    return result


def reference_targets(data, view, paths, directory, *, max_nodes=1000000, _node_consume=None):
    """Describe indexed targets, without assigning the reference's runtime role."""
    _input(data)
    work = _Work(max_nodes, _node_consume)
    records = {r['name_hash']: r for r in view['records']}
    counts = Counter()
    for path in paths:
        for ref in path.get('other_wave_references', ()):
            work.charge()
            counts[ref['reference_hash'], ref['raw_flags']] += 1
    result = []
    for (key, flags), count in sorted(counts.items()):
        work.charge()
        row = dict(reference_hash=key, raw_flags=flags, observed_uses=count,
                   binding_status='unresolved', runtime_role='unknown')
        result.append(row)
        target = records.get(key) if flags == 2 else None
        if target is None:
            continue
        at, span = target['data_offset'], target['byte_length']
        row.update(binding_status='local_primary_candidate', target=dict(target))
        # Unknown large targets remain metadata only, not an invitation to scan.
        if span != 18 or data[at:at + 4] != bytes.fromhex('11110040'):
            row['profile_status'] = 'unsupported_target_profile'
            continue
        fields = {str(i): _range_fields(directory, directory.tables[i], at, at + span, work)
                  for i in (0, 1, 2, 4)}
        row.update(listed_fields=fields, body_sha256=hashlib.sha256(data[at:at + span]).hexdigest(),
                   raw_after_prefix_hex=data[at + 4:at + span].hex(),
                   profile_status=('bounded_kind17_no_listed_fields' if not any(fields.values())
                                   else 'kind17_with_listed_fields'))
    return dict(targets=result, nodes=work.used,
                interpretation='Full local indexed candidates only; kind17 payload and runtime roles unresolved')


def trace_wave_queries(data, view, directory, aliases, channel_queries, parents, registry, *,
                      recording_files=(), covered_files=(), source=None,
                      max_nodes=1000000, _node_consume=None):
    """Share fixed native wave/provider checks across alias and recording queries.

    An alias name never becomes a confirmed bank link. File candidates must
    share the query's exact native offset and satisfy both filename hashes,
    one registry-key definition, size pairs and listed provider/parent edges.
    """
    _input(data)
    if view['raw_family'] != 166:
        raise ValueError('alias wave tracing requires family166')
    work = _Work(max_nodes, _node_consume)
    by_offset = defaultdict(list)
    for query in channel_queries:
        work.charge()
        # The explicit caller namespace and offset provenance are retained;
        # public credits/name-list queries cannot stand in for channel fields.
        offset = query['source'].get('offset')
        if (query['namespace'] == 'catalog_internal_name_hash'
                and type(offset) is int and 0 <= offset < 1 << 64):
            by_offset[offset].append(query)
    requests = []
    refusals = {'alias_wave':[], 'recording_wave':[]}
    paths = {'alias_wave':[], 'recording_wave':[]}
    counts = {'alias_wave':Counter(), 'recording_wave':Counter()}
    if not isinstance(covered_files,(list,tuple,set,frozenset)) or len(covered_files)>max_nodes:
        raise ValueError('covered recording coordinates exceed query budget')
    work.charge(len(covered_files))
    covered = set(covered_files)
    for alias in aliases:
        work.charge()
        seen = set()
        for entry in alias['native_entries']:
            work.charge()
            for query in by_offset.get(entry.get('physical_offset'), ()):
                work.charge()
                key = query['value'], _source_key(query['source'])
                if key not in seen:
                    seen.add(key)
                    requests.append((alias, query, 'alias_wave'))
                    covered.add((query['source']['offset'],query['value']))
        if not seen:
            work.charge()
            refusals['alias_wave'].append(dict(alias_bank_record_id=alias['record_id'],
                                 reason='native_offset_channel_query_unavailable'))
    for recording in recording_files:
        work.charge()
        query = recording['channel_query']
        offset = query['source'].get('offset')
        if (query['namespace'] != 'catalog_internal_name_hash' or type(offset) is not int
                or not 0 <= offset < 1 << 64 or not isinstance(query['value'],str)
                or len(query['value']) != 8
                or any(c not in '0123456789abcdef' for c in query['value'])):
            raise ValueError('recording wave query requires a full channel hash and native offset')
        if (offset,query['value']) not in covered:
            requests.append((recording,query,'recording_wave'))
            covered.add((offset,query['value']))
    for kind in counts:
        counts[kind].update(row['reason'] for row in refusals[kind])
    def result():
        return {kind:dict(source=source,source_sha256=view['sha256'],paths=paths[kind],
            refusals=refusals[kind],summary=dict(counts[kind]),nodes=work.used,
            node_accounting='shared_wave_query_pass',
            interpretation=('Reverse full channel queries and native listed paths; alias-bank association stays provisional'
                if kind=='alias_wave' else 'Source-bound full channel/filename queries; no bank record or station identity inferred'))
            for kind in paths}
    if not requests:
        return result()
    requested = {int(query['value'], 16) for _, query, _ in requests}
    waves = defaultdict(list)
    for record in view['records']:
        if record['raw_kind_u8'] != 12 or record['byte_length'] != 21:
            continue
        work.charge()
        at = record['data_offset']
        channel = _u32(data, at + 6)
        if channel not in requested or data[at:at + 2] != b'\x0c\0':
            continue
        if not directory.contains(directory.tables[1], at + 2):
            continue
        refs = [directory.reference(at + offset) for offset in (13, 17)]
        if any(ref is None for ref in refs):
            continue
        waves[channel].append(dict(record=record, bank_key32=f'0x{_u32(data, at + 2):08x}',
                                   other_wave_references=refs))
    selected_keys = {wave['record']['name_hash'] for rows in waves.values() for wave in rows}
    providers = defaultdict(list)
    ref_table = directory.tables[3]
    for record in view['records']:
        if not selected_keys or record['raw_kind_u8'] != 8 or record['byte_length'] != 25:
            continue
        work.charge()
        at = record['data_offset']
        if data[at:at + 5] != bytes.fromhex('080b000102'):
            continue
        ordinal = _u32(data, at + 21)
        # This raw word is only a cheap prefilter. It cannot supply an edge
        # until reference() verifies explicit field-location authority.
        if ordinal >= ref_table['count']:
            continue
        directory.charge()
        key, flags = struct.unpack_from('<II', data, ref_table['offset'] + 8 * ordinal)
        key = f'0x{key:08x}'
        if key not in selected_keys or flags != 2:
            continue
        ref = directory.reference(at + 21)
        if ref is not None and ref['raw_flags'] == 2:
            providers[key].append(dict(provider_key=record['name_hash'], provider_offset=at,
                wave_reference=ref, duration_ms=_u32(data, at + 15)))
    by_parent = defaultdict(list)
    for parent in parents:
        work.charge()
        ref = parent['companion_reference']
        if ref['raw_flags'] == 2:
            by_parent[ref['reference_hash']].append(parent)
    by_size = defaultdict(list)
    for entry in registry['entries']:
        work.charge()
        by_size[entry['bank_key32']].append(entry)
    for request, query, kind in requests:
        candidates = waves.get(int(query['value'], 16), ())
        if not candidates:
            counts[kind]['channel_wave_missing_or_unsupported'] += 1
            work.charge()
            refusal = dict(channel_query=query,reason='channel_wave_missing_or_unsupported')
            if kind=='alias_wave':refusal['alias_bank_record_id']=request['record_id']
            refusals[kind].append(refusal)
        for wave in candidates:
            work.charge()
            record = wave['record']
            provider_rows = []
            for provider in providers[record['name_hash']]:
                work.charge()
                provider_rows.append(dict(provider, kind15_parents=by_parent.get(provider['provider_key'], [])))
            row = dict(source=source, channel_query=query,
                channel_hash32='0x' + query['value'], stream_id29=int(query['value'], 16) & 0x1fffffff,
                wave_record_id=record['name_hash'], wave_offset=record['data_offset'],
                wave_bank_key32=wave['bank_key32'], other_wave_references=wave['other_wave_references'],
                provider_paths=provider_rows, provider_definition_count=len(provider_rows),
                wave_definition_count=len(candidates),
                native_entries=[], status='provider_or_parent_missing',
                station_membership='unproven')
            if kind=='alias_wave':
                row.update(alias_source=request['source'],alias_bank_record_id=request['record_id'],
                           stored_bank_name=request['stored_name'],bank_binding='provisional_alias')
            else:
                row.update(recording_binding='source_bound_full_channel_and_filename_query',
                           filename_preimage=request['filename_preimage'])
            paths[kind].append(row)
            sizes = by_size.get(wave['bank_key32'], [])
            row['bank_size_rows'] = sizes
            if len(sizes) != 1:
                row['status'] = 'bank_size_missing_or_ambiguous'
            elif sizes[0]['size_0'] != sizes[0]['size_1']:
                row['status'] = 'unsupported_size_profile'
            elif any(provider['kind15_parents'] for provider in provider_rows):
                filename = request['filename_preimage']
                h64, h32 = f'{names.hash64(filename):016x}', f'{names.joaat(filename):08x}'
                seen = set()
                for entry in request['native_entries']:
                    work.charge()
                    identity = entry['archive_start'], entry['entry_index']
                    if (entry['kind'] != 'file' or entry['hash64'] != h64 or entry['hash32'] != h32
                            or entry.get('physical_offset') != query['source'].get('offset')
                            or entry.get('size') != sizes[0]['size_0']
                            or entry.get('stored_size') != sizes[0]['size_1'] or identity in seen):
                        continue
                    seen.add(identity)
                    row['native_entries'].append(dict(entry, filename_preimage=filename))
                row['status'] = ('unique_wave_filename_size_candidate' if len(row['native_entries']) == 1
                                 else 'ambiguous_wave_filename_size_candidates' if row['native_entries']
                                 else 'no_wave_filename_size_candidate')
            counts[kind][row['status']] += 1
    return result()


def trace_alias_waves(data, view, directory, aliases, channel_queries, parents, registry, *,
                      source=None, max_nodes=1000000, _node_consume=None):
    """Compatibility entry point for provisional bank-alias queries only."""
    return trace_wave_queries(data,view,directory,aliases,channel_queries,parents,registry,
        source=source,max_nodes=max_nodes,_node_consume=_node_consume)['alias_wave']
