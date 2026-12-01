"""Bounded station-profile paths to checked companion parents.

Reuse the frozen kind16 parser's first-list metadata. Additional family86
kind17 +68 / counted-kind2 paths retain unknown playback and inclusion roles.
No names, catalog membership, executable or file I/O supplies a native edge.
"""
from collections import Counter
import hashlib

from .radio_bank_selection import _Work, _u32, _input, _source_key


_KIND2_PREFIX = bytes.fromhex('02aaaaaaaa000000')
_KIND17_PREFIX = bytes.fromhex('110080aaaa000000')


def trace(data, view, directory, stations, parents, *, select_kind2_ids=None,
          max_nodes=1000000, _node_consume=None):
    """Compose stored first-list/companion paths without claiming membership.

    Inputs include a checked primary index, directory and unchanged station
    parser output. The optional kind2 selector leaves other kind2 bodies unread
    for versioned record-profile evaluations; it is not a station filter.
    """
    _input(data)
    work = _Work(max_nodes, _node_consume)
    digest = hashlib.sha256(data).hexdigest()
    if (view['raw_family'] != 86 or view['sha256'] != digest
            or stations['source_sha256'] != digest or directory.data != data):
        raise ValueError('station companion inputs disagree on family/source bytes')
    selected = None
    if select_kind2_ids is not None:
        selected = set()
        for key in select_kind2_ids:
            work.charge()
            if (not isinstance(key, str) or len(key) != 10 or key[:2] != '0x'
                    or any(c not in '0123456789abcdefABCDEF' for c in key[2:])):
                raise ValueError('kind2 selection requires full32 keys')
            selected.add(key.lower())
    records = {r['name_hash']: r for r in view['records']}
    reference_cache = {}

    def reference(at):
        if at not in reference_cache:
            work.charge()
            reference_cache[at] = directory.reference(at)
        return reference_cache[at]

    by_parent = {}
    refusals, paths, profiles, counts = [], [], [], Counter()
    source = stations['source']
    for parent in parents:
        work.charge()
        if _source_key(parent['source']) != _source_key(source):
            continue
        key, at = parent['kind15_id'], parent['kind15_offset']
        target = records.get(key)
        if (target is None or target['raw_kind_u8'] != 15 or target['byte_length'] != 20
                or target['data_offset'] != at or _u32(data, at + 8) != int(key, 16)):
            refusals.append(dict(kind15_id=key, reason='selected_parent_profile_mismatch'))
            continue
        stored = reference(at + 12)
        if stored is None or stored != parent['companion_reference'] or stored['raw_flags'] != 2:
            refusals.append(dict(kind15_id=key, reason='selected_companion_reference_mismatch'))
            continue
        # Duplicate caller provenance must not manufacture a second stored edge.
        by_parent[key] = parent
    station_index = {s['record_id']: s for s in stations['stations']
                     if s['profile_status'] == 'validated'}

    def local(ref, kind, span=None):
        if ref is None or ref['raw_flags'] != 4:
            return None
        target = records.get(ref['reference_hash'])
        if target is None or target['raw_kind_u8'] != kind:
            return None
        if span is not None and target['byte_length'] != span:
            return None
        return target

    def stored_metadata(edge):
        if edge is None:
            return None
        at = edge['field_offset']
        ref = reference(at)
        if (ref is None or edge['reference_hash'] != ref['reference_hash']
                or edge['reference_index'] != ref['reference_index']
                or edge['raw_flags'] != ref['raw_flags']):
            return None
        target = records.get(ref['reference_hash']) if ref['raw_flags'] == 4 else None
        if (target is None or edge.get('target_record_id') != target['name_hash']
                or edge.get('target_offset') != target['data_offset']
                or edge.get('target_index_span') != target['byte_length']):
            return None
        return ref

    def in_first_list(station, offset):
        first = station['counted_lists'][0]
        delta = offset - first['offset']
        return first['stride'] == 12 and 0 <= delta < first['count'] * 12 and delta % 12 == 0

    def emit(station, parent, edges, route):
        work.charge()
        paths.append(dict(station_record_id=station['record_id'],
            station_record_offset=station['record_offset'], kind15_id=parent['kind15_id'],
            kind15_offset=parent['kind15_offset'], companion_reference=parent['companion_reference'],
            bank_record_id=parent['bank_record_id'], route_kind=route, edges=edges,
            station_membership='unproven', playback_role='unknown',
            inclusion_semantics='unknown', order_semantics='unknown'))
        counts[route] += 1

    # Existing first-list -> counted-kind17 -> kind15 routes remain useful even
    # where the final +16 bank edge was missing. Verify stored words, not names.
    for path in stations['paths']:
        work.charge()
        edges = path['edges']
        station = station_index.get(path['station_record_id'])
        if station is None or len(edges) < 2 or edges[1] is None:
            continue
        parent = by_parent.get(edges[1].get('target_record_id'))
        if parent is None or edges[0] is None or not in_first_list(station, edges[0]['field_offset']):
            continue
        first, item = stored_metadata(edges[0]), stored_metadata(edges[1])
        group = local(first, 17)
        if group is None or item is None or item['reference_hash'] != parent['kind15_id']:
            continue
        at, span = group['data_offset'], group['byte_length']
        if span < 76 or span != 76 + 4 * _u32(data, at + 72):
            continue
        delta = item['word_offset'] - at - 76
        if delta < 0 or delta % 4 or item['word_offset'] + 4 > at + span:
            continue
        emit(station, parent, [first, item], 'kind17_counted_array')

    cache = {}

    def kind2(record):
        key = record['name_hash']
        if key in cache:
            return cache[key]
        work.charge()
        profile = dict(record_id=key, record_offset=record['data_offset'],
                       index_span=record['byte_length'], status='unsupported_kind2_profile')
        profiles.append(profile)
        cache[key] = []
        if selected is not None and key not in selected:
            profile['status'] = 'unselected_kind2_profile'
            return []
        at, span = record['data_offset'], record['byte_length']
        if span < 12 or data[at:at + 8] != _KIND2_PREFIX:
            return []
        count = _u32(data, at + 8)
        if count > (span - 12) // 4 or span != 12 + 4 * count:
            return []
        work.charge(count)
        profile.update(status='validated_counted_extent', count=count, valid_kind15_items=0,
                       unresolved_items=0)
        for i, ref in enumerate(directory.reference_run(at + 12, count)):
            target = local(ref, 15, 20)
            if target is None or _u32(data, target['data_offset'] + 8) != int(target['name_hash'], 16):
                work.charge()
                profile['unresolved_items'] += 1
                refusals.append(dict(kind2_id=key, item_index=i, reference=ref,
                                     reason='unresolved_kind15_item'))
                continue
            profile['valid_kind15_items'] += 1
            parent = by_parent.get(target['name_hash'])
            if parent is not None:
                cache[key].append((parent, ref))
        return cache[key]

    for station in station_index.values():
        for edge in station['references']:
            work.charge()
            if not in_first_list(station, edge['field_offset']):
                continue
            first = stored_metadata(edge)
            group = local(first, 17, 76)
            if group is None:
                continue
            at = group['data_offset']
            if data[at:at + 8] != _KIND17_PREFIX or _u32(data, at + 72) != 0:
                continue
            second = reference(at + 68)
            target = local(second, 2)
            if target is None:
                work.charge()
                refusals.append(dict(kind17_id=group['name_hash'],
                                     reason='unresolved_kind2_reference', reference=second))
                continue
            for parent, item in kind2(target):
                emit(station, parent, [first, second, item], 'kind17_kind2_array')
    return dict(format='gta6x-radio-station-companions-v1', source=source,
        source_sha256=digest, paths=paths, kind2_profiles=profiles, refusals=refusals,
        summary=dict(counts), nodes=work.used, station_membership='unproven',
        interpretation='Stored source-scoped paths to companion parents; inclusion, playback and list order unresolved')
