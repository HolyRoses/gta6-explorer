"""Bounded stored-reference paths from family-86 kind-16 records.

This observed grammar establishes relocation-backed record paths, not station
membership, playback, inclusion, scheduling or playlist order. Inputs are
already-decoded bytes. This module performs no file or executable I/O.
"""
from bisect import bisect_left
from collections import Counter
import hashlib
import struct

from . import audio_config
from .radio_config_banks import _source


class _Work:
    def __init__(self, limit, consume=None):
        if type(limit) is not int or not 1 <= limit <= audio_config.MAX_NODES:
            raise ValueError('max_nodes must be a positive bounded integer')
        self.limit, self.counts = limit, Counter(nodes=0)
        self.consume = consume

    def charge(self, name, count=1):
        if self.counts['nodes'] + count > self.limit:
            raise audio_config.ConfigLimitError('station reference work exceeds max_nodes')
        if self.consume is not None:
            self.consume(count)
        self.counts['nodes'] += count
        self.counts[name] += count


def _u32(data, at):
    return struct.unpack_from('<I', data, at)[0]


def _auxiliary(data, view, work, maximum, shared):
    if type(maximum) is not int or not 1 <= maximum <= audio_config.MAX_NODES:
        raise ValueError('max_aux_entries must be a positive bounded integer')
    at = view['opaque_tail']['data_offset']
    tables, total = [], 0
    # Preflight all counts and extents before allocating or walking any array.
    for label, width in (('opaque_offsets_0', 4), ('opaque_offsets_1', 4),
                         ('opaque_offsets_2', 4), ('reference_entries', 8),
                         ('reference_locations', 4)):
        if at + 4 > len(data):
            raise ValueError('family86 auxiliary count is truncated')
        count = _u32(data, at)
        if count > (len(data) - at - 4) // width:
            raise ValueError('family86 auxiliary array exceeds source bytes')
        total += count
        if total > maximum:
            raise audio_config.ConfigLimitError('station auxiliary tables exceed max_aux_entries')
        tables.append(dict(role=label, offset=at + 4, count=count, width=width))
        at += 4 + count * width
    if at != len(data):
        raise ValueError('unsupported family86 auxiliary surplus')
    if shared is not None:
        consume, _used = shared
        consume(total)
    # Dense metadata arrays have their own local/shared hard budget, matching
    # the existing config parsers; do not also debit the traversal-node budget.
    work.counts['auxiliary_entries'] = total
    data_end = view['data_region']['data_offset'] + view['data_region']['byte_length']
    arrays = []
    for table in tables[:3] + tables[4:]:
        values = []
        previous = None
        for i in range(table['count']):
            value = _u32(data, table['offset'] + 4 * i)
            if not 8 <= value <= data_end - 4 or previous is not None and value <= previous:
                raise ValueError('family86 listed offsets are unordered or out of bounds')
            previous = value
            values.append(value)
        arrays.append(values)
    table = tables[3]
    refs = [struct.unpack_from('<II', data, table['offset'] + 8 * i)
            for i in range(table['count'])]
    return refs, arrays[-1], dict(entries=total, tables=tables)


def _counted(data, at, end, width):
    if at + 4 > end:
        raise ValueError('counted record is truncated')
    count = _u32(data, at)
    start = at + 4
    if count > (end - start) // width:
        raise ValueError('counted record array exceeds indexed extent')
    return start, count, start + count * width


def _station(data, record):
    start, span = record['data_offset'], record['byte_length']
    end = start + span
    if span < 72 or data[start] != 16 or _u32(data, start + 8) != int(record['name_hash'], 16):
        raise ValueError('unsupported kind16 self-ID or prefix extent')
    at, lists = start + 60, []
    for width in (12, 8, 12):
        begin, count, at = _counted(data, at, end, width)
        lists.append(dict(offset=begin, count=count, stride=width))
    if at != end:
        raise ValueError('kind16 counted arrays do not exhaust indexed extent')
    return lists


def parse_resource(data, *, source=None, select_station_ids=None,
                   max_nodes=1_000_000, max_aux_entries=1_000_000,
                   _aux_budget=None, _node_consume=None):
    """Return structural 16 -> 17 -> 15 -> 12 reference paths only.

    ``select_station_ids`` accepts complete unsigned 32-bit primary index keys
    (integers or ``0x`` hex strings). Unselected kind16 bodies are not parsed.
    The optional private auxiliary budget receives the preflight table cost in
    one reservation before array loops. Local format/work caps remain intact.
    Other counted lists and references remain visible without invented roles.
    """
    work = _Work(max_nodes, _node_consume)
    source = _source({} if source is None else source)
    if not isinstance(data, bytes) or not 32 <= len(data) <= audio_config.MAX_RESOURCE:
        raise ValueError('station resource must be bounded decoded bytes')
    if _u32(data, 0) != 86:
        raise ValueError('station reference profile requires family86')
    work.charge('resources')
    selected = None
    if select_station_ids is not None:
        selected = set()
        for value in select_station_ids:
            work.charge('selection_keys')
            if isinstance(value, str):
                if len(value) != 10 or value[:2] != '0x' or any(c not in '0123456789abcdefABCDEF' for c in value[2:]):
                    raise ValueError('station selection requires full32 keys')
                value = int(value, 16)
            if type(value) is not int or not 0 <= value <= 0xffffffff:
                raise ValueError('station selection requires full32 keys')
            selected.add(value)
    size = _u32(data, 4)
    index_at = 8 + size
    if size < 5 or index_at + 20 > len(data) or data[index_at:index_at + 16] != audio_config.FOOTER:
        raise ValueError('station resource index prefix is unsupported')
    count = _u32(data, index_at + 16)
    if not count or count > (len(data) - index_at - 20) // 8:
        raise ValueError('station resource index count exceeds available bytes')
    # Reserve before the index parser loops, including attempts that later fail.
    work.charge('indexed_nodes', count + 1)
    view = audio_config.parse_index(data, max_nodes=count + 1)
    records = {int(row['name_hash'], 16): row for row in view['records']}
    refs, locations, auxiliary = _auxiliary(data, view, work, max_aux_entries, _aux_budget)
    stations, paths = [], []
    cache = {}

    def listed(at):
        position = bisect_left(locations, at)
        if position == len(locations) or locations[position] != at:
            return None
        work.charge('dereferenced_words')
        index = _u32(data, at)
        if index >= len(refs):
            raise ValueError('listed station-path reference ordinal exceeds reference table')
        key, flags = refs[index]
        target = records.get(key) if flags == 4 else None
        return dict(field_offset=at, reference_index=index,
                    reference_hash=f'0x{key:08x}', raw_flags=flags,
                    target_record_id=target['name_hash'] if target else None,
                    target_offset=target['data_offset'] if target else None,
                    target_index_span=target['byte_length'] if target else None)

    def profile(edge, kind):
        if edge is None or edge['raw_flags'] != 4 or edge['target_record_id'] is None:
            return None
        key = int(edge['target_record_id'], 16)
        token = key, kind
        if token in cache:
            return cache[token]
        work.charge('target_profiles')
        row = records[key]
        at, span = row['data_offset'], row['byte_length']
        result = None
        if data[at] == kind:
            if kind == 17 and span >= 76:
                begin, count, end = _counted(data, at + 72, at + span, 4)
                if end == at + span:
                    result = dict(row, array_offset=begin, count=count)
            elif kind == 15 and span == 20 and _u32(data, at + 8) == key:
                result = row
            elif kind == 12 and span >= 100 and _u32(data, at + 8) == key:
                count = _u32(data, at + 96)
                if count <= (span - 100) // 8 and 100 + 8 * count == span:
                    slot = data[at + 12:at + 76]
                    nul = slot.find(b'\0')
                    if nul > 0 and all(32 <= c < 127 for c in slot[:nul]):
                        result = dict(row, stored_name=slot[:nul].decode('ascii'))
        cache[token] = result
        return result

    def emit(station_id, edges, status, bank=None):
        work.charge('output_paths')
        paths.append(dict(station_record_id=station_id, edges=edges, status=status,
                          bank_record_id=bank['name_hash'] if bank else None,
                          stored_bank_name=bank['stored_name'] if bank else None))

    for key, record in records.items():
        if record['raw_kind_u8'] != 16 or selected is not None and key not in selected:
            continue
        work.charge('station_records')
        station = dict(record_id=record['name_hash'], record_offset=record['data_offset'],
                       index_span=record['byte_length'], profile_status='candidate',
                       refusal_reason=None, counted_lists=[], references=[])
        stations.append(station)
        try:
            lists = _station(data, record)
        except ValueError as exc:
            station['refusal_reason'] = str(exc)
            continue
        station.update(profile_status='validated', counted_lists=lists)
        begin, end = record['data_offset'], record['data_offset'] + record['byte_length']
        for at in locations[bisect_left(locations, begin):bisect_left(locations, end)]:
            if at + 4 > end:
                raise ValueError('listed station word crosses indexed extent')
            work.charge('output_references')
            station['references'].append(listed(at))
        first = lists[0]
        work.charge('station_first_items', first['count'])
        for i in range(first['count']):
            edge1 = listed(first['offset'] + first['stride'] * i)
            intermediary = profile(edge1, 17)
            if intermediary is None:
                emit(record['name_hash'], [edge1], 'unresolved_kind17_path')
                continue
            work.charge('kind17_array_items', intermediary['count'])
            if not intermediary['count']:
                emit(record['name_hash'], [edge1], 'empty_kind17_array')
            for j in range(intermediary['count']):
                edge2 = listed(intermediary['array_offset'] + 4 * j)
                item = profile(edge2, 15)
                if item is None:
                    emit(record['name_hash'], [edge1, edge2], 'unresolved_kind15_path')
                    continue
                edge3 = listed(item['data_offset'] + 16)
                bank = profile(edge3, 12)
                emit(record['name_hash'], [edge1, edge2, edge3],
                     'stored_bank_record_path' if bank else 'unresolved_bank_path', bank)
    present = {int(row['record_id'], 16) for row in stations}
    work.counts['total_validated_items'] = work.counts['nodes'] + auxiliary['entries']
    return dict(format='gta6x-radio-config-stations-v1', source=source,
                source_sha256=hashlib.sha256(data).hexdigest(), stations=stations,
                paths=paths, unselected_or_absent_ids=[] if selected is None else
                [f'0x{key:08x}' for key in sorted(selected - present)],
                auxiliary=auxiliary, work=dict(work.counts),
                relation='stored relocation-backed record paths',
                station_membership='unproven', playback_role='unknown',
                inclusion_semantics='unknown', order_semantics='unknown')
