"""Bounded native config indexes and relocation-backed identifier candidates.

Only existing config grammars supply fields. Exact full-width intersections
with caller queries do not establish filename namespaces, recordings, stations
or playback order. No payload scanning, carving, low-bit joins or relabeling.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
import hashlib
from pathlib import Path
import struct

from . import audio_config, audio_config_sections, audio_config_references
from . import audio_config_kind27, rpf9, rpf9_payload

MAX_CONFIG_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_QUERIES = 20000
DEFAULT_AUX_ENTRIES = 3000000
MAX_AUX_ENTRIES = 4000000


def _limit(value, name, maximum):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f'{name} must be an integer in 1..{maximum}')


def _origin(value):
    if not isinstance(value, dict) or len(value) > 32:
        raise ValueError('config provenance must be a bounded flat object')
    result = {}
    for key, item in value.items():
        if not isinstance(key, str) or not 1 <= len(key) <= 64:
            raise ValueError('invalid config provenance key')
        if item is not None and type(item) not in (str, int, bool):
            raise ValueError('config provenance values must be scalar')
        if isinstance(item, str) and len(item) > 4096:
            raise ValueError('config provenance string exceeds limit')
        if type(item) is int and not -(1 << 63) <= item < 1 << 64:
            raise ValueError('config provenance integer exceeds limit')
        result[key] = item
    return result


def _word(value, bits):
    if isinstance(value, str):
        text = value[2:] if value.lower().startswith('0x') else value
        if len(text) != bits // 4 or any(c not in '0123456789abcdefABCDEF' for c in text):
            raise ValueError('config query requires a full-width hexadecimal word')
        value = int(text, 16)
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError('config query word is out of range')
    return value


def _queries(native_entries, full32_queries, full64_queries, maximum):
    _limit(maximum, 'max_queries', MAX_QUERIES)
    index = defaultdict(list)
    count = 0
    def add(bits, value, namespace, source):
        nonlocal count
        count += 1
        if count > maximum:
            raise audio_config.ConfigLimitError('config identifier queries exceed limit')
        if not isinstance(namespace, str) or not 1 <= len(namespace) <= 128:
            raise ValueError('config query requires a bounded explicit namespace')
        word = _word(value, bits)
        index[bits, word].append(dict(bits=bits, value=f'{word:0{bits//4}x}',
                                     namespace=namespace, source=_origin(source)))
    for bits, rows in ((32, full32_queries), (64, full64_queries)):
        if not isinstance(rows, (tuple, list)) or len(rows) > maximum:
            raise ValueError('config queries must be a bounded sequence')
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError('config query must be an object')
            add(bits, row.get('value'), row.get('namespace'), row.get('source', {}))
    if not isinstance(native_entries, (tuple, list)) or len(native_entries) > maximum:
        raise ValueError('native entry queries must be a bounded sequence')
    for entry in native_entries:
        if not isinstance(entry, dict):
            raise ValueError('native entry query must be an object')
        source = {key: entry[key] for key in ('archive', 'archive_id', 'archive_start',
                  'entry_index', 'index', 'physical_offset') if key in entry}
        for field, bits in (('hash32', 32), ('hash64', 64), ('lookup_hash', 64)):
            if entry.get(field) is not None:
                add(bits, entry[field], 'native_entry.' + field, source)
    return index, count


class _Budget:
    def __init__(self, limit):
        _limit(limit, 'max_nodes', audio_config.MAX_NODES)
        self.limit, self.used = limit, 0

    def charge(self, count=1):
        if self.used + count > self.limit:
            raise audio_config.ConfigLimitError('native config report exceeds node limit')
        self.used += count


class _AuxBudget:
    """Aggregate multiple resources while preserving each parser's own cap."""
    def __init__(self, limit):
        _limit(limit, 'max_aux_entries', MAX_AUX_ENTRIES)
        self.limit, self.used = limit, 0

    def for_resource(self):
        local = 0
        def consume(count=1):
            nonlocal local
            if local + count > audio_config.MAX_NODES or self.used + count > self.limit:
                raise audio_config.ConfigLimitError('native config auxiliary work exceeds limit')
            local += count
            self.used += count
        return consume, lambda: self.used


def _parse_index(data, budget):
    """Reserve existing parser work before loops, including failed parses."""
    before = budget.used
    if len(data) < 32:
        budget.charge()
        return audio_config.parse_index(data, max_nodes=1)
    family, size = struct.unpack_from('<II', data)
    if family == 166:
        from . import radio_bank_selection
        remaining = budget.limit - budget.used
        if remaining <= 0:
            raise audio_config.ConfigLimitError('provider index exhausts config node budget')
        return radio_bank_selection.parse_provider_index(data, max_nodes=remaining,
                                                        _node_consume=budget.charge)
    at = 8 + size
    if family == 581:
        # Reuse the existing section validator for its counted work profile.
        if size < 5 or at > len(data) - 28:
            budget.charge()
            raise ValueError('extended config data extent is invalid')
        first, at = audio_config_sections._section(data, at, budget.charge)
        second, at = audio_config_sections._section(data, at, budget.charge)
        if not first['group_count'] or second['group_count']:
            raise ValueError('unsupported extended config section profile')
        count_at = at
    else:
        if (family > 65535 or size < 5 or at > len(data) - 28
                or data[at:at + 16] != audio_config.FOOTER):
            budget.charge()
            return audio_config.parse_index(data, max_nodes=1)
        count_at = at + 16
    if count_at + 4 > len(data):
        budget.charge()
        raise ValueError('truncated config index count')
    count, = struct.unpack_from('<I', data, count_at)
    if not count or count > (len(data) - count_at - 4) // 8:
        budget.charge()
        raise ValueError('config index count exceeds source')
    budget.charge(1 + count)
    cost = budget.used - before
    parser = audio_config_sections if family == 581 else audio_config
    return parser.parse_index(data, max_nodes=cost)


def trace_resources(resources, *, native_entries=(), full32_queries=(), full64_queries=(),
                    max_config_bytes=MAX_CONFIG_BYTES, max_total_bytes=MAX_TOTAL_BYTES,
                    max_queries=MAX_QUERIES, max_nodes=1000000, max_aux_entries=DEFAULT_AUX_ENTRIES,
                    bank_entries=(), recording_files=(), with_rules=False):
    """Inspect complete caller-owned native resource bytes, never arbitrary words.

    Resources are ``{'source': flat_provenance, 'data': bytes}``. Queries are
    ``{'value': full_word, 'namespace': str, 'source': flat_provenance}``.
    Matches are stored index keys or explicitly listed reference hashes, not
    confirmed links into the supplied query namespace. Unknown flags remain raw.
    """
    _limit(max_config_bytes, 'max_config_bytes', MAX_CONFIG_BYTES)
    _limit(max_total_bytes, 'max_total_bytes', MAX_TOTAL_BYTES)
    _limit(max_aux_entries, 'max_aux_entries', MAX_AUX_ENTRIES)
    budget = _Budget(max_nodes)
    if type(with_rules) is not bool:
        raise ValueError('with_rules must be boolean')
    queries, query_count = _queries(native_entries, full32_queries, full64_queries, max_queries)
    if not isinstance(recording_files,(list,tuple)) or len(recording_files)>max_queries:
        raise ValueError('recording file queries must be a bounded sequence')
    budget.charge(len(recording_files))
    if not isinstance(resources, (tuple, list)) or len(resources) > max_nodes:
        raise ValueError('config resources must be a bounded sequence')
    normalized, total = [], 0
    for resource in resources:
        if not isinstance(resource, dict) or type(resource.get('data')) is not bytes:
            raise ValueError('config resource must contain complete bytes')
        data = resource['data']
        total += len(data)
        if len(data) > max_config_bytes or total > max_total_bytes:
            raise audio_config.ConfigLimitError('native config input exceeds byte limit')
        normalized.append((_origin(resource.get('source', {})), data))
    prepared_indexes = []
    for source, data in normalized:
        budget.charge()
        try:
            view = _parse_index(data, budget)
        except audio_config.ConfigLimitError:
            raise
        except ValueError as error:
            prepared_indexes.append((source, data, None, str(error)))
        else:
            prepared_indexes.append((source, data, view, None))
    bank_links = None
    if bank_entries:
        from . import radio_config_banks
        bank_links = radio_config_banks.link_resources(
            [dict(source=source, data=data) for source, data, view, error in prepared_indexes
             if view is not None and view['raw_family'] == 86],
            bank_entries=bank_entries, max_nodes=max_nodes - budget.used,
            _prepared_indexes=[view for source, data, view, error in prepared_indexes
                               if view is not None and view['raw_family'] == 86])
        budget.charge(bank_links['work']['nodes'])
        automatic = []
        for link in bank_links['records']:
            if link['profile_status'] != 'validated':
                continue
            automatic.append(dict(value=link['record_id'], namespace='config.family86.bank_record_id',
                source={**link['source'], 'record_offset': link['record_offset'],
                        'stored_name': link['stored_name']}))
        extra, count = _queries((), automatic, (), max_queries)
        if query_count + count > max_queries:
            raise audio_config.ConfigLimitError('config identifier queries exceed limit')
        for key, rows in extra.items():
            queries[key].extend(rows)
        query_count += count
    aux_budget = _AuxBudget(max_aux_entries)
    report = dict(format='gta6x-native-radio-config-v1', status='parsed', resources=[], matches=[],
        interpretation='Stored full-width indexed definitions and relocation-backed query intersections only; native query namespaces, recording identity, song/station membership and playback roles remain unconfirmed.',
        recording_links_established=False, station_membership_established=False)
    report['station_path_interpretation'] = (
        'Legacy station-path outcomes describe stored group/companion/bank traversal, '
        'not missing filenames or song membership. Empty direct arrays may have '
        'indirect lists; companions may have no bank edge. Category selection, '
        'conditions and runtime scheduling require separate evidence.')
    if bank_links is not None:
        report['bank_name_links'] = bank_links['bank_name_links']
        report['bank_alias_candidates'] = bank_links['bank_alias_candidates']
        report['bank_records'] = bank_links['records']
        report['bank_name_work'] = bank_links['work']
    summary = Counter()
    if bank_links is not None:
        summary['bank_profile_records'] = len(bank_links['records'])
        summary['validated_bank_profiles'] = sum(
            row['profile_status'] == 'validated' for row in bank_links['records'])
        summary['bank_filename_link_groups'] = len(bank_links['bank_name_links'])
        summary['bank_filename_native_bindings'] = sum(
            len(row['native_entries']) for row in bank_links['bank_name_links'])
        summary['provisional_bank_alias_candidates'] = len(bank_links['bank_alias_candidates'])
        summary['provisional_bank_alias_native_bindings'] = sum(
            len(row['native_entries']) for row in bank_links['bank_alias_candidates'])

    registries, used_name_tables = [], {}
    if bank_links is not None:
        from . import radio_bank_selection
        from . import names
        registry_key = f'0x{names.joaat("BankSizes"):08x}'
        for rid, (source, data, view, error) in enumerate(prepared_indexes):
            if (view is None or view['raw_family'] != 26
                    or not any(r['name_hash'] == registry_key for r in view['records'])):
                continue
            for tid, (table_source, table, table_view, table_error) in enumerate(prepared_indexes):
                if (table_view is not None or not table or not 32 <= table[0] < 127
                        or table[-1:] != b'\0' or table.count(b'\0') != len(view['records'])):
                    continue
                remaining = budget.limit - budget.used
                if remaining <= 0:
                    raise audio_config.ConfigLimitError('registry exhausts config node budget')
                try:
                    registry = radio_bank_selection.parse_registry(data, table, max_nodes=remaining,
                        _node_consume=budget.charge, _view=view)
                except audio_config.ConfigLimitError:
                    raise
                except ValueError:
                    continue
                registry.update(source=source, name_table_source=table_source)
                registries.append((rid, registry))
                used_name_tables[tid] = rid
        report['bank_size_registries'] = [r for _, r in registries]
    companions, unbound_companions, station_contexts = [], [], []

    def emit(kind, resource_id, record, bits, word, **extra):
        matched = queries.get((bits, word), ())
        if not matched:
            return
        budget.charge(1 + len(matched))
        report['matches'].append(dict(kind=kind, resource_id=resource_id,
            config_record=record, value=f'{word:0{bits//4}x}', bits=bits,
            query_matches=list(matched), namespace_status='unconfirmed', **extra))
        summary[kind] += 1

    for resource_id, (source, data, view, index_error) in enumerate(prepared_indexes):
        row = dict(id=resource_id, source=source, byte_length=len(data),
                   sha256=hashlib.sha256(data).hexdigest(), status='unsupported')
        report['resources'].append(row)
        if view is None:
            if resource_id in used_name_tables:
                row.update(status='name_table', binds_resource_id=used_name_tables[resource_id])
                summary['verified_name_tables'] += 1
                continue
            row['reason'] = index_error
            report['status'] = 'partial'
            summary['unsupported_resources'] += 1
            continue
        family = view['raw_family']
        if family == 166:
            row['opaque_index_section'] = view['opaque_index_section']
        registry_for_row = [r for rid, r in registries if rid == resource_id]
        records = sorted(view['records'], key=lambda record: record['data_offset'])
        starts = [record['data_offset'] for record in records]
        by_offset = {record['data_offset'] - 8: record for record in records}
        row.update(status='indexed', family=family, record_count=len(records),
                   reference_status='unsupported_family')
        if registry_for_row:
            row['reference_status'] = 'named_bank_sizes_registry'
        summary['indexed_resources'] += 1
        summary['indexed_records'] += len(records)
        def identity(record):
            return {key: record[key] for key in ('name_hash', 'data_offset', 'byte_length', 'raw_kind_u8')}
        for record in records:
            emit('stored_indexed_key_definition', resource_id, identity(record),
                 32, int(record['name_hash'], 16))
        if family == 86:
            from . import radio_config_stations
            remaining = budget.limit - budget.used
            if remaining <= 0:
                raise audio_config.ConfigLimitError('native config station work exhausts node budget')
            try:
                resource_aux = aux_budget.for_resource()
                station_view = radio_config_stations.parse_resource(data, source=source,
                    max_nodes=remaining,
                    max_aux_entries=min(max_aux_entries, audio_config.MAX_NODES),
                    _node_consume=budget.charge, _aux_budget=resource_aux)
            except audio_config.ConfigLimitError:
                raise
            except ValueError as error:
                row.update(reference_status='unsupported', reference_reason=str(error))
                report['status'] = 'partial'
                continue
            statuses = Counter(path['status'] for path in station_view['paths'])
            profiles = Counter(station['profile_status'] for station in station_view['stations'])
            row.update(reference_status='stored_station_paths', reference_summary=dict(
                station_profiles=dict(profiles), path_statuses=dict(statuses)))
            report.setdefault('station_resources', []).append(station_view)
            summary['kind16_profile_records'] += len(station_view['stations'])
            summary['validated_kind16_profiles'] += profiles['validated']
            summary['stored_station_bank_paths'] += statuses['stored_bank_record_path']
            summary['unresolved_station_paths'] += sum(
                count for status, count in statuses.items() if status != 'stored_bank_record_path')
            summary['paths_without_final_bank_edge'] += statuses['unresolved_bank_path']
            summary['empty_direct_group_arrays'] += statuses['empty_kind17_array']
            if profiles['candidate']:
                report['status'] = 'partial'
            if bank_links is not None:
                from . import radio_bank_selection
                directory = radio_bank_selection._Directory(data, view,
                    min(max_aux_entries, audio_config.MAX_NODES), resource_aux,
                    _validated_tables=station_view['auxiliary']['tables'])
                selected_banks = [r for r in bank_links['records'] if r['source'] == source]
                remaining = budget.limit - budget.used
                if remaining <= 0:
                    raise audio_config.ConfigLimitError('bank companions exhaust config node budget')
                bank_view = radio_bank_selection.collect_companions(data, view, selected_banks,
                    max_nodes=remaining, _node_consume=budget.charge, _directory=directory)
                companions.extend(bank_view['companions'])
                unbound_companions.extend(dict(source=source, **parent)
                    for parent in bank_view['unbound_companions'])
                summary['companion_only_kind15_records'] += len(bank_view['unbound_companions'])
                report.setdefault('bank_companion_resources', []).append(dict(source=source, **bank_view))
                station_contexts.append((source, data, view, directory, station_view))
            continue
        if family not in (581, 61):
            continue
        try:
            # The reference parser validates the complete primary index again;
            # reserve that work before invoking its dense, shared auxiliary budget.
            budget.charge(view['nodes'])
            parser = audio_config_references if family == 581 else audio_config_kind27
            directory = parser.parse(data, max_nodes=view['nodes'],
                max_aux_entries=min(max_aux_entries, audio_config.MAX_NODES),
                _aux_budget=aux_budget.for_resource())
        except audio_config.ConfigLimitError:
            raise
        except ValueError as error:
            row.update(reference_status='unsupported', reference_reason=str(error))
            report['status'] = 'partial'
            continue
        row.update(reference_status='listed_directory_validated', reference_summary=directory.summary)
        summary['listed_reference_words'] += len(directory.locations)
        if family == 581:
            aliases = directory.aliases.items()
        else:
            table = directory.summary['tables'][0]
            aliases = ((offset, key) for key, offset in
                       (struct.unpack_from('<QI', data, table['data_offset'] + 4 + i * 12)
                        for i in range(table['count'])))
        for offset, key in aliases:
            emit('stored_alternate_key_definition', resource_id, identity(by_offset[offset]), 64, key)
        for location in directory.locations:
            index, = struct.unpack_from('<I', data, location)
            key, flags = directory.rows[index]
            if (32, key) not in queries:
                continue
            ordinal = bisect_right(starts, location) - 1
            owner = records[ordinal] if ordinal >= 0 else None
            if owner is not None and location + 4 > owner['data_offset'] + owner['byte_length']:
                owner = None
            binding = 'namespace_unresolved'
            extra = {}
            if family == 581:
                reference = directory.resolve_at(location)
                binding = reference['binding_status']
                if 'local_target' in reference:
                    extra['config_local_target'] = reference['local_target']
            emit('listed_reference_hash_match', resource_id, None if owner is None else identity(owner),
                 32, key, word_offset=location, reference_index=index, raw_flags=flags,
                 config_binding_status=binding,
                 placement='index_upper_bound_span' if owner is not None else 'no_containing_index_span',
                 **extra)
    if (companions or unbound_companions) and registries:
        from . import radio_bank_selection, radio_wave_selection
        # A registry is not selected by source order or matching size. Only a
        # bank key with one definition across every supplied registry qualifies.
        combined_registry = dict(entries=[dict(entry, registry_source=registry['source'],
            registry_name_table_source=registry['name_table_source'],
            registry_sha256=registry['source_sha256'])
            for _, registry in registries for entry in registry['entries']])
        channel_queries = [query for (bits, key), rows in queries.items() if bits == 32
                           for query in rows if query['namespace'] == 'catalog_internal_name_hash']
        def remaining_selection_nodes():
            remaining = budget.limit - budget.used
            if remaining <= 0:
                raise audio_config.ConfigLimitError('wave selection exhausts config node budget')
            return remaining
        for source, data, view, error in prepared_indexes:
            if view is None or view['raw_family'] != 166:
                continue
            remaining = budget.limit - budget.used
            if remaining <= 0:
                raise audio_config.ConfigLimitError('bank providers exhaust config node budget')
            resource_aux = aux_budget.for_resource()
            directory = radio_bank_selection._Directory(data, view,
                min(max_aux_entries, audio_config.MAX_NODES), resource_aux)
            traced = radio_bank_selection.trace_providers(data, companions, combined_registry,
                bank_links['bank_name_links'], source=source, max_nodes=remaining,
                max_aux_entries=min(max_aux_entries, audio_config.MAX_NODES), _view=view,
                _node_consume=budget.charge, _directory=directory)
            report.setdefault('bank_selection_resources', []).append(traced)
            for status, count in traced['summary'].items():
                summary['bank_selection_' + status] += count
            covered = {(entry['physical_offset'],path['channel_hash32'][2:])
                for path in traced['paths'] for entry in path['native_entries']}
            wave_views = radio_wave_selection.trace_wave_queries(data, view, directory,
                bank_links['bank_alias_candidates'], channel_queries,
                companions + unbound_companions, combined_registry, source=source,
                recording_files=recording_files, covered_files=covered,
                max_nodes=remaining_selection_nodes(), _node_consume=budget.charge)
            alias_view, recording_view = wave_views['alias_wave'], wave_views['recording_wave']
            report.setdefault('alias_wave_resources', []).append(alias_view)
            for status, count in alias_view['summary'].items():
                summary['alias_wave_' + status] += count
            report.setdefault('recording_wave_resources', []).append(recording_view)
            for status, count in recording_view['summary'].items():
                summary['recording_wave_' + status] += count
            targets = radio_wave_selection.reference_targets(data, view,
                traced['paths'] + alias_view['paths'] + recording_view['paths'], directory,
                max_nodes=remaining_selection_nodes(), _node_consume=budget.charge)
            traced['wave_reference_targets'] = targets['targets']
            summary['wave_reference_target_profiles'] += len(targets['targets'])
        definitions = Counter()
        for traced in report.get('bank_selection_resources', ()):
            for path in traced['paths']:
                if 'provider_offset' in path:
                    definitions[(radio_bank_selection._source_key(path['source']), path['kind15_id'])] += 1
        for traced in report.get('bank_selection_resources', ()):
            for path in traced['paths']:
                path['provider_definition_count'] = definitions[
                    (radio_bank_selection._source_key(path['source']), path['kind15_id'])]
        wave_definitions = Counter()
        def alias_query_key(path):
            return (radio_bank_selection._source_key(path['alias_source']), path['alias_bank_record_id'],
                    path['channel_hash32'], radio_bank_selection._source_key(path['channel_query']['source']))
        for traced in report.get('alias_wave_resources', ()):
            for path in traced['paths']:
                wave_definitions[alias_query_key(path)] += 1
        for traced in report.get('alias_wave_resources', ()):
            for path in traced['paths']:
                path['wave_definition_count'] = wave_definitions[alias_query_key(path)]
        recording_definitions = Counter()
        for resource in report.get('recording_wave_resources', ()):
            for path in resource['paths']:
                recording_definitions[(path['channel_hash32'],
                    radio_bank_selection._source_key(path['channel_query']['source']))] += 1
        for resource in report.get('recording_wave_resources', ()):
            for path in resource['paths']:
                path['wave_definition_count'] = recording_definitions[(path['channel_hash32'],
                    radio_bank_selection._source_key(path['channel_query']['source']))]
        report['bank_selection_status'] = ('candidate_paths' if report.get('bank_selection_resources')
                                           else 'provider_source_unavailable')
    elif companions or unbound_companions:
        report['bank_selection_status'] = 'registry_unavailable'
    selected_parents = set()
    if station_contexts:
        from . import radio_bank_selection, radio_station_companions, radio_profile_keys
        for resource in report.get('bank_selection_resources', ()):
            for path in resource['paths']:
                budget.charge()
                if path['native_entries']:
                    selected_parents.add((radio_bank_selection._source_key(path['source']),
                                          path['kind15_id'], path['kind15_offset']))
        for resource in (*report.get('alias_wave_resources', ()), *report.get('recording_wave_resources', ())):
            for path in resource['paths']:
                for provider in path['provider_paths']:
                    for parent in provider['kind15_parents']:
                        budget.charge()
                        if path['native_entries']:
                            selected_parents.add((radio_bank_selection._source_key(parent['source']),
                                                  parent['kind15_id'], parent['kind15_offset']))
        for source, data, view, directory, station_view in station_contexts:
            parents = []
            for parent in companions + unbound_companions:
                budget.charge()
                token = (radio_bank_selection._source_key(parent['source']),
                         parent['kind15_id'], parent['kind15_offset'])
                if token in selected_parents and parent['source'] == source:
                    parents.append(parent)
            if not parents:
                continue
            remaining = budget.limit - budget.used
            if remaining <= 0:
                raise audio_config.ConfigLimitError('station companion paths exhaust node budget')
            routed = radio_station_companions.trace(data, view, directory, station_view, parents,
                max_nodes=remaining, _node_consume=budget.charge)
            routed['selection_scope'] = 'parents of native file candidates only'
            report.setdefault('station_companion_resources', []).append(routed)
            for status, count in routed['summary'].items():
                summary['station_companion_' + status] += count
            remaining = budget.limit - budget.used
            if remaining <= 0:
                raise audio_config.ConfigLimitError('station profile directory exhausts node budget')
            typed = radio_profile_keys.station_directories(data, view, max_nodes=remaining,
                                                           _node_consume=budget.charge)
            report.setdefault('station_profile_directories', []).append(dict(source=source, **typed))
            summary['station_profile_directory_count'] += len(typed['directories'])
    if with_rules:
        from . import radio_rules, radio_rule_evidence
        selected_station_keys = {'0x'+q['value'] for rows in queries.values() for q in rows
            if q['namespace']=='catalog_name_hash' and q['source'].get('kind')=='station_key'}
        curve_sources = [dict(source=source,data=data,_view=view)
            for source,data,view,error in prepared_indexes if view is not None and view['raw_family']==25]
        report['rule_selection_scope'] = 'literal catalog station-key profiles only; no scheduler or membership inference'
        report['rule_resources'] = []
        for source,data,view,directory,station_view in station_contexts:
            by_key = {r['name_hash']:r for r in view['records']}
            bindings = []
            for station in station_view['stations']:
                budget.charge()
                if station['profile_status']!='validated' or station['record_id'] not in selected_station_keys:
                    continue
                for ref in station['references']:
                    if ref['field_offset']!=station['record_offset']+24 or ref['raw_flags']!=4:
                        continue
                    target = by_key.get(ref['reference_hash'])
                    if target is not None and target['raw_kind_u8']==30:
                        budget.charge()
                        bindings.append(dict(station_record_id=station['record_id'],reference=ref,
                                             rule_root=target['name_hash']))
            if not bindings:
                continue
            remaining = budget.limit-budget.used
            if remaining<=0:
                raise audio_config.ConfigLimitError('radio rule graph exhausts config node budget')
            rules = radio_rules.parse(data,sorted({b['rule_root'] for b in bindings}),
                curve_sources=curve_sources,max_nodes=remaining,_view=view,_directory=directory,
                _node_consume=budget.charge)
            remaining = budget.limit-budget.used
            if remaining<=0:
                raise audio_config.ConfigLimitError('radio rule evidence exhausts config node budget')
            rules['state_evidence'] = radio_rule_evidence.inspect(data,view,directory,rules,bindings,
                max_nodes=remaining,_node_consume=budget.charge)
            report['rule_resources'].append(dict(source=source,station_bindings=bindings,**rules))
            summary['rule_station_bindings'] += len(bindings)
            summary['rule_root_records'] += len(rules['root_keys'])
            summary['rule_graph_records'] += len(rules['records'])
            summary['rule_curve_candidates'] += len(rules['curve_candidates'])
            if rules['structure_status']=='partial':
                report['status']='partial'
    report['summary'] = dict(summary)
    report['work'] = dict(input_bytes=total, queries=query_count, nodes=budget.used,
                          auxiliary_entries=aux_budget.used)
    if bank_links is not None:
        report['work']['bank_nodes'] = bank_links['work']['nodes']
    return report


def inspect_entries(path, selections, executable=None, *, native_entries=(), full32_queries=(),
                    full64_queries=(), max_config_bytes=MAX_CONFIG_BYTES,
                    max_total_bytes=MAX_TOTAL_BYTES, max_queries=MAX_QUERIES,
                    max_nodes=1000000, max_aux_entries=DEFAULT_AUX_ENTRIES, expected_source_identity=None,
                    max_directory_bytes=rpf9.DEFAULT_MAX_DIRECTORY_BYTES,
                    max_total_chunks=1000000, bank_entries=(), recording_files=(), with_rules=False):
    """Decode only explicit native-inventory selections, then trace complete bytes.

    Each selection has archive_start/archive_length/entry_index and optional
    expected_size/expected_stored_size/expected_hash64. Nonroot archive spans
    must be explicit. The caller supplies verified inventory locators; this API
    never discovers archive positions by scanning or decompressing arbitrary data.
    """
    _limit(max_config_bytes, 'max_config_bytes', MAX_CONFIG_BYTES)
    _limit(max_total_bytes, 'max_total_bytes', MAX_TOTAL_BYTES)
    _limit(max_nodes, 'max_nodes', audio_config.MAX_NODES)
    _limit(max_aux_entries, 'max_aux_entries', MAX_AUX_ENTRIES)
    _limit(max_directory_bytes, 'max_directory_bytes', rpf9.DEFAULT_MAX_DIRECTORY_BYTES)
    _limit(max_total_chunks, 'max_total_chunks', 8000000)
    _queries(native_entries, full32_queries, full64_queries, max_queries)
    if type(with_rules) is not bool:
        raise ValueError('with_rules must be boolean')
    bank_preflight_nodes = 0
    if bank_entries:
        from . import radio_config_banks
        preflight = radio_config_banks.link_resources([], bank_entries=bank_entries, max_nodes=max_nodes)
        bank_preflight_nodes = preflight['work']['nodes']
        if bank_preflight_nodes >= max_nodes:
            raise audio_config.ConfigLimitError('bank metadata preflight exhausts config node budget')
    if not isinstance(selections, (tuple, list)) or len(selections) > max_nodes:
        raise ValueError('config selections must be a bounded sequence')
    before = rpf9_payload._fingerprint(path)
    if expected_source_identity is not None and tuple(expected_source_identity) != before:
        raise ValueError('native config source changed since inventory')
    sessions, prepared, seen = {}, [], set()
    total = stored_total = directory_entries = directory_bytes = chunks_total = 0
    for ordinal, selection in enumerate(selections):
        if not isinstance(selection, dict):
            raise ValueError('config selection must be an object')
        start, length, index = (selection.get('archive_start', 0),
                                selection.get('archive_length'), selection.get('entry_index'))
        if (type(start) is not int or start < 0 or type(index) is not int or index < 0
                or (length is not None and (type(length) is not int or length < 1))
                or (start and length is None)):
            raise ValueError('invalid explicit native config locator')
        key = start, length
        if (start, length, index) in seen:
            raise ValueError('duplicate native config selection')
        seen.add((start, length, index))
        if key not in sessions:
            header = rpf9.read_header(path, start=start, length=length)
            directory_entries += header.field_24
            directory_bytes += header.index_size
            if directory_entries > max_nodes:
                raise audio_config.ConfigLimitError('native config directory entries exceed limit')
            if directory_bytes > max_directory_bytes:
                raise audio_config.ConfigLimitError('native config directories exceed byte limit')
            sessions[key] = rpf9_payload.inspect_members(path, executable, start=start, length=length,
                max_entries=max_nodes, max_output_bytes=max_config_bytes,
                max_stored_bytes=max_config_bytes, max_directory_bytes=header.index_size)
        session = sessions[key]
        if index >= len(session):
            raise ValueError('native config selection index exceeds directory')
        entry = session.directory.entries[index]
        if entry.kind == 'archive':
            raise ValueError('native config selections must identify leaves')
        for field, actual in (('expected_size', entry.size), ('expected_stored_size', entry.stored_size),
                              ('expected_hash64', entry.hash64)):
            if field in selection and selection[field] != actual:
                raise ValueError('native config selection disagrees with inventory')
        if entry.size is None or entry.size > max_config_bytes or entry.stored_size > max_config_bytes:
            raise audio_config.ConfigLimitError('native config entry exceeds member byte limit')
        total += entry.size
        stored_total += entry.stored_size
        if total > max_total_bytes or stored_total > max_total_bytes:
            raise audio_config.ConfigLimitError('native config selection exceeds aggregate byte limit')
        info = session.inspect(index, max_chunks=max(0, max_total_chunks - chunks_total))
        chunks_total += info.chunk_count
        if chunks_total > max_total_chunks:
            raise audio_config.ConfigLimitError('native config chunk metadata exceeds aggregate limit')
        source = dict(selection_index=ordinal, archive_start=start, archive_length=session.directory.length,
            entry_index=index, physical_offset=start + entry.offset, hash64=entry.hash64,
            hash32=entry.hash32, record_layout=entry.record_layout)
        prepared.append((session, entry, source, info))
    if rpf9_payload._fingerprint(path) != before:
        raise ValueError('native config source changed during selection')
    resources, refused = [], []
    for session, entry, source, info in prepared:
        if not info.supported:
            refused.append(dict(source=source, status='read_refused', reason=info.refusal_reason,
                                code=info.refusal_code))
            continue
        try:
            data = session.read(entry.index, max_output_bytes=max_config_bytes,
                                max_stored_bytes=max_config_bytes)
        except (OSError, ValueError) as error:
            refused.append(dict(source=source, status='read_refused', reason=str(error),
                                code=getattr(error, 'code', 'io_error' if isinstance(error, OSError)
                                             else 'invalid_argument')))
        else:
            resources.append(dict(source=source, data=data))
    if rpf9_payload._fingerprint(path) != before:
        raise ValueError('native config source changed while reading entries')
    report = trace_resources(resources, native_entries=native_entries, full32_queries=full32_queries,
        full64_queries=full64_queries, max_config_bytes=max_config_bytes, max_total_bytes=max_total_bytes,
        max_queries=max_queries, max_nodes=max_nodes - bank_preflight_nodes, max_aux_entries=max_aux_entries,
        bank_entries=bank_entries, recording_files=recording_files, with_rules=with_rules)
    report.update(source=str(Path(path)), source_identity=list(before), read_refusals=refused,
                  selection_count=len(prepared), selection_policy='explicit_native_inventory_leaves')
    report['work'].update(native_directory_bytes=directory_bytes,
        native_directory_entries=directory_entries, reserved_logical_bytes=total,
        reserved_stored_bytes=stored_total, native_chunks=chunks_total)
    report['work']['nodes'] += bank_preflight_nodes
    report['work']['bank_metadata_preflight_nodes'] = bank_preflight_nodes
    if refused:
        report['status'] = 'partial'
    return report
