"""Native profile-directory checks and catalog recording-set corroboration.

Cohort associations are separate from native name preimages and playback rules.
Only complete supported first-list footprints with checked file ownership are
compared. Pure bounded bytes/metadata; no filesystem or external decoder I/O.
"""
from collections import Counter, defaultdict
import hashlib
import struct

from . import names
from .radio_bank_selection import _Work, _input, _source_key, _u32


def station_directories(data, view, *, max_nodes=1000000, _node_consume=None):
    """Accept kind255 maps only when all pairs equal the full kind16 index."""
    _input(data)
    digest = hashlib.sha256(data).hexdigest()
    if view['raw_family'] != 86 or view['sha256'] != digest:
        raise ValueError('station directory family/source disagrees with index')
    work = _Work(max_nodes, _node_consume)
    expected = {r['name_hash']:r for r in view['records'] if r['raw_kind_u8'] == 16}
    work.charge(len(expected))
    directories, refused = [], []
    if not expected:
        return dict(source_sha256=digest, directories=[], refusals=[], nodes=work.used)
    for record in view['records']:
        if record['raw_kind_u8'] != 255:
            continue
        work.charge()
        at, span = record['data_offset'], record['byte_length']
        if span < 5:
            continue
        count = _u32(data, at + 1)
        if count != len(expected):
            continue  # Other kind255 maps have no assigned role here.
        if count > (span - 5) // 8:
            refused.append(dict(record_id=record['name_hash'],reason='directory_count_exceeds_extent'))
            continue
        work.charge(count + 1)
        entries, seen, previous = [], set(), -1
        for i in range(count):
            key, offset = struct.unpack_from('<II',data,at + 5 + 8*i)
            text = f'0x{key:08x}'
            target = expected.get(text)
            if (key <= previous or text in seen or target is None
                    or view['data_region']['data_offset'] + offset != target['data_offset']):
                break
            entries.append(dict(profile_key=text,relative_offset=offset,data_offset=target['data_offset']))
            seen.add(text)
            previous = key
        if seen != set(expected):
            refused.append(dict(record_id=record['name_hash'],reason='directory_primary_index_disagrees'))
            continue
        tail = at + 5 + 8*count
        directories.append(dict(record_id=record['name_hash'],record_offset=at,index_span=span,
            status='complete_kind16_index_match',entry_count=count,entries=entries,
            uninterpreted_tail=dict(data_offset=tail,byte_length=at+span-tail,
                sha256=hashlib.sha256(data[tail:at+span]).hexdigest())))
    return dict(source_sha256=digest,directories=directories,refusals=refused,nodes=work.used,
                interpretation='Complete primary-index pair agreement; suffix and directory runtime role unresolved')


def recording_set_associations(report, catalog, *, max_nodes=1000000, _node_consume=None):
    """Compare complete native music-file footprints to existing catalog groups.

    No names or titles provide a join, and no approximate match produces an
    association. Existing name-preimage labels and curated memberships stay intact.
    """
    work = _Work(max_nodes, _node_consume)
    if report.get('catalog_sha256') != catalog.get('sha256') or not catalog.get('sha256'):
        raise ValueError('profile association catalog checksum disagrees with native report')
    config, data = report.get('config', {}), catalog['data']
    recordings = data['recordings']
    offsets, music = {}, set()
    for i, record in enumerate(recordings):
        work.charge()
        offsets[record['offset']] = i
        if record['role'] == 'music':
            music.add(i)
    catalog_sets = defaultdict(list)
    for station in data['stations']:
        work.charge(1 + len(station['members']))
        if any(offset not in offsets for offset in station['members']):
            raise ValueError('profile association catalog references missing recording')
        indices = {offsets[offset] for offset in station['members']}
        identities = frozenset((recordings[i]['archive'],recordings[i]['offset']) for i in indices & music)
        if len(identities) >= 2:
            catalog_sets[identities].append(dict(station_key=station['key'],station_name=station['name']))
    profiles, original_edges = {}, {}
    for resource in config.get('station_resources', ()):
        source = _source_key(resource['source'])
        for station in resource['stations']:
            work.charge()
            if station['profile_status'] != 'validated':
                continue
            key = source, station['record_id']
            # Only literal full-key preimages exclude an already-named profile.
            named = any(names.joaat(label['text']) == int(station['record_id'],16)
                        for label in station.get('catalog_station_candidates', ()))
            profiles[key] = dict(station=station,source=resource['source'],
                source_sha256=resource['source_sha256'],named=named,groups={})
            original_edges[key] = {e['field_offset']:e for e in station['references']}
    directory_keys = set()
    for resource in config.get('station_profile_directories', ()):
        for directory in resource['directories']:
            if directory['status'] != 'complete_kind16_index_match':
                continue
            for entry in directory['entries']:
                work.charge()
                directory_keys.add((_source_key(resource['source']),resource['source_sha256'],
                                    entry['profile_key'],entry['data_offset']))
    file_cache = {}

    def checked_files(candidate, route, source):
        token = candidate['resource_kind'],candidate['resource_index'],candidate['path_index']
        field, ri, pi = token
        if field not in ('bank_selection_resources','alias_wave_resources','recording_wave_resources'):
            raise ValueError('unknown native file-candidate namespace')
        resources = config.get(field, ())
        if type(ri) is not int or not 0 <= ri < len(resources):
            raise ValueError('native file-candidate resource is out of bounds')
        paths = resources[ri]['paths']
        if type(pi) is not int or not 0 <= pi < len(paths):
            raise ValueError('native file-candidate path is out of bounds')
        path = paths[pi]
        if (path['native_selection_status'] != candidate['native_selection_status']
                or candidate['native_selection_status'] != 'unique_native_candidate'
                or path['catalog_recording_indices'] != candidate['catalog_recording_indices']):
            return None
        provider = route['companion_reference']
        if provider['raw_flags'] != 2:
            return None
        def same_parent(parent, provider_key):
            return (_source_key(parent['source']) == source
                and parent['kind15_id'] == route['kind15_id']
                and parent['kind15_offset'] == route['kind15_offset']
                and provider_key == provider['reference_hash'])
        if field == 'bank_selection_resources':
            if not same_parent(path,path['provider_key']):
                return None
        else:
            work.charge(sum(len(p['kind15_parents']) for p in path['provider_paths']))
            if not any(same_parent(parent,p['provider_key']) for p in path['provider_paths']
                       for parent in p['kind15_parents']):
                return None
        if token in file_cache:
            return file_cache[token]
        work.charge()
        work.charge(len(path['catalog_recording_indices']) + len(path['native_entries']))
        compatible = {(entry['archive_start'],entry['entry_index'],entry['physical_offset'])
            for entry in path['native_entries'] if any(check['header_verified'] and
                check['stream_id29_matches'] for check in entry.get('awc_checks', ()))}
        if len(compatible) != 1:
            file_cache[token] = None
            return None
        answer = set()
        for i in path['catalog_recording_indices']:
            if type(i) is not int or not 0 <= i < len(recordings):
                raise ValueError('native recording index exceeds catalog')
            record = recordings[i]
            owned = any(entry['physical_offset'] == record['offset'] and any(
                check['header_verified'] and check['stream_id29_matches']
                and i in check['catalog_recording_indices'] for check in entry.get('awc_checks', ()))
                for entry in path['native_entries'])
            if not owned:
                answer = None
                break
            answer.add(i)
        if not answer:
            answer = None
        file_cache[token] = answer
        return answer

    for resource in config.get('station_companion_resources', ()):
        source = _source_key(resource['source'])
        kind2 = {p['record_id']:p for p in resource['kind2_profiles']}
        for path in resource['paths']:
            work.charge()
            key = source,path['station_record_id']
            profile = profiles.get(key)
            if profile is None or profile['named']:
                continue
            if resource['source_sha256'] != profile['source_sha256']:
                raise ValueError('station footprint source checksum disagrees with profile')
            edges = path['edges']
            at = edges[0]['word_offset']
            first = profile['station']['counted_lists'][0]
            delta = at-first['offset']
            old = original_edges[key].get(at)
            if (not old or first['stride'] != 12 or delta < 0 or delta % 12 or delta >= first['count']*12
                    or old['reference_hash'] != edges[0]['reference_hash'] or old['raw_flags'] != 4
                    or any(edge.get('raw_flags') != 4 for edge in edges)
                    or edges[-1].get('reference_hash') != path['kind15_id']):
                raise ValueError('station footprint is outside validated first-list authority')
            if path['route_kind'] == 'kind17_kind2_array' and len(edges) == 3:
                declaration = kind2.get(edges[1]['reference_hash'])
                expected = (declaration['count'] if declaration and
                    declaration['status'] == 'validated_counted_extent' and not declaration['unresolved_items']
                    and declaration['index_span'] == 12+4*declaration['count'] else None)
                array_start = declaration['record_offset']+12 if declaration else None
            elif path['route_kind'] == 'kind17_counted_array' and len(edges) == 2:
                span = old['target_index_span']
                expected = (span-76)//4 if span >= 76 and (span-76)%4 == 0 else None
                array_start = old['target_offset']+76
            else:
                expected = array_start = None
            group = profile['groups'].setdefault(at,dict(expected=expected,positions={},bad=False))
            item = edges[-1]['word_offset']-array_start if array_start is not None else -1
            if (expected is None or group['expected'] != expected or item < 0 or item%4
                    or item >= expected*4):
                group['bad'] = True
            indices = set()
            if not path['file_path_candidates']:
                group['bad'] = True
            for candidate in path['file_path_candidates']:
                work.charge()
                found = checked_files(candidate,path,source)
                if found is None:
                    group['bad'] = True
                else:
                    indices.update(found)
            position = edges[-1]['word_offset']
            group['positions'].setdefault(position,set()).update(indices)
    associations, summary = [], Counter()
    for (source,key), profile in profiles.items():
        if profile['named']:
            continue
        work.charge()
        station, groups = profile['station'],profile['groups']
        first = station['counted_lists'][0]
        complete = (first['count'] > 0 and len(groups) == first['count'] and all(
            not g['bad'] and g['expected'] == len(g['positions']) and all(g['positions'].values())
            for g in groups.values()))
        if not complete:
            summary['incomplete_first_list_footprints'] += 1
            continue
        if (source,profile['source_sha256'],key,station['record_offset']) not in directory_keys:
            summary['unverified_profile_directory'] += 1
            continue
        indices = {i for group in groups.values() for items in group['positions'].values() for i in items}
        indices &= music
        identities = frozenset((recordings[i]['archive'],recordings[i]['offset']) for i in indices)
        if len(identities) < 2:
            summary['insufficient_distinct_music_files'] += 1
            continue
        candidates = catalog_sets.get(identities, ())
        if not candidates:
            summary['no_exact_catalog_music_set'] += 1
            continue
        work.charge(1 + len(indices) + len(candidates))
        status = 'recording_set_corroborated' if len(candidates) == 1 else 'ambiguous_catalog_recording_sets'
        associations.append(dict(source=profile['source'],source_sha256=profile['source_sha256'],
            profile_key=key,profile_offset=station['record_offset'],status=status,
            method='exact_deduplicated_music_recording_set',native_name_status='unresolved',
            first_list_coverage='complete_supported_arrays',distinct_music_files=len(identities),
            catalog_recording_indices=sorted(indices),catalog_group_candidates=list(candidates),
            inclusion_semantics='unknown',playback_role='unknown',order_semantics='unknown'))
        summary[status] += 1
    return dict(format='gta6x-radio-profile-associations-v1',catalog_sha256=catalog['sha256'],
        associations=associations,summary=dict(summary),nodes=work.used,
        evidence='Existing catalog groups corroborated by native file footprints; not recovered native name preimages')
