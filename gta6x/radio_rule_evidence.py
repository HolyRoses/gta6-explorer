"""Static evidence for native rule inputs and curve shapes, never evaluation.

Numeric observations and shared graph inputs do not establish runtime state,
units, interpolation, counter updates or station-local versus global storage.
"""
from collections import Counter, defaultdict
import hashlib
import math

from .radio_bank_selection import _Work, _input, _u32


_OWNER_CONTROL_CATEGORY_KEYS = frozenset((
    0x83e676b5, 0xa9c580a5, 0xb90d8504, 0xbe28a96b, 0xd74f5bb8,
    0xdf102503, 0xe78cfc33, 0xed092f33, 0xfd79e36e, 0x00d9f0a2,
    0x41d8a917, 0x4f39f397, 0x588e8640, 0x6acdaabe, 0x711fd128,
))


def owner_poll_control_flag(category_key):
    """Measured full-key classifier stored at owner+3ab during setup.

    None explicitly represents a null category pointer. This flag establishes
    neither station identity, a song/talk distinction nor playback completion.
    """
    if category_key is None:
        return 0
    if type(category_key) is not int or not 0 <= category_key <= 0xffffffff:
        raise ValueError('explicit uint32 category key or null pointer required')
    return int(category_key in _OWNER_CONTROL_CATEGORY_KEYS)


def _number(value):
    try:
        if type(value) not in (int,float) or not math.isfinite(value):
            raise ValueError('curve evidence requires finite numbers')
        return float(value)
    except OverflowError as exc:
        raise ValueError('curve evidence value exceeds finite range') from exc


def curve_shape(candidate, *, max_nodes=1000000, _node_consume=None):
    """Describe stored coordinates/values without interpolating or inventing a grid."""
    work = _Work(max_nodes,_node_consume)
    work.charge()
    if candidate.get('status')!='unique_full_key_curve_candidate':
        return dict(record_id=candidate['record_id'],status='unavailable',
                    reason=candidate.get('status'),nodes=work.used)
    count = candidate['count']
    if type(count) is not int or not 0<=count<=16384:
        raise ValueError('curve evidence count exceeds bound')
    header = candidate['header_values']
    if not isinstance(header,list) or len(header)!=2:
        raise ValueError('curve evidence needs two raw header values')
    header = [_number(v) for v in header]
    work.charge(2+count)
    out = dict(record_id=candidate['record_id'],status='observed_shape',count=count,
               header_values=header,evaluation_implemented=False)
    if candidate['layout']=='counted_float32_pairs':
        pairs = candidate['pairs']
        if not isinstance(pairs,list) or len(pairs)!=count:
            raise ValueError('curve evidence pair count disagrees')
        points=[];runs=defaultdict(list)
        for i,pair in enumerate(pairs):
            if not isinstance(pair,list) or len(pair)!=2:
                raise ValueError('curve evidence needs complete pairs')
            x,y=map(_number,pair);points.append((x,y));runs[x].append((i,y))
        repeated=[dict(first_coordinate=x,pair_indices=[i for i,_ in rows],
            second_coordinates=[y for _,y in rows],different_second_coordinates=len({y for _,y in rows})>1)
            for x,rows in runs.items() if len(rows)>1]
        xs=[x for x,_ in points];values=[y for _,y in points]
        out.update(layout='stored_coordinate_pairs',nondecreasing_first_coordinates=all(a<=b for a,b in zip(xs,xs[1:])),
            first_coordinate_range=[min(xs),max(xs)] if xs else None,
            repeated_first_coordinates=repeated,
            conflicting_equal_coordinates=any(r['different_second_coordinates'] for r in repeated),
            header_equals_first_coordinate_endpoints=header==[xs[0],xs[-1]] if xs else None,
            interpretation='Equal stored first coordinates may have different second values; no boundary-side or interpolation rule chosen')
    elif candidate['layout']=='counted_float32_values':
        raw=candidate['values']
        if not isinstance(raw,list) or len(raw)!=count:
            raise ValueError('curve evidence scalar count disagrees')
        values=[_number(v) for v in raw]
        out.update(layout='stored_scalar_array',implicit_coordinates='unknown',
                   interpretation='No uniform grid, integer lookup, polynomial or four-number step inferred')
    else:
        raise ValueError('unsupported curve evidence layout')
    out.update(stored_value_range=[min(values),max(values)] if values else None,
        header_equals_value_range=header==[min(values),max(values)] if values else None,
        header_contains_values=min(header)<=min(values)<=max(values)<=max(header) if values else None,
        nodes=work.used)
    return out


def _shared_lookup_candidate(data, records, original, reference, raw_word, work, cache):
    """Observed fallback path only; this does not create or inspect runtime state."""
    work.charge()
    def profile_flags(record):
        key = record['name_hash']
        if key not in cache:
            work.charge(4)
            at = record['data_offset']
            valid = (record['raw_kind_u8']==28 and record['byte_length']==32
                and _u32(data,at)==0xaaaaaa1c and _u32(data,at+4)==0xaa
                and _u32(data,at+8)==int(key,16))
            cache[key] = _u32(data,at+24) if valid else None
        return cache[key]
    if profile_flags(original) is None:
        return dict(status='unresolved_redirect',reason='unsupported_original_category_profile')
    selected = original
    hops = 0
    if reference is None:
        if raw_word != 0xffffffff:
            return dict(status='unresolved_redirect',reason='unlisted_non_sentinel_word')
    else:
        if reference['raw_flags'] != 4:
            return dict(status='unresolved_redirect',reason='unsupported_reference_namespace')
        selected = records.get(reference['reference_hash'])
        if selected is None:
            return dict(status='unresolved_redirect',reason='missing_local_category')
        hops = 1
    key = selected['name_hash']
    flags = profile_flags(selected)
    if flags is None:
        return dict(status='unresolved_redirect',reason='unsupported_selected_category_profile')
    # The native path reads the selected definition's flag, not the source's.
    # It never examines a second +28 reference or follows a parent chain.
    gate = bool(flags & 2)
    return dict(status='eligible_key_candidate' if gate else 'stored_gate_closed',
        selected_category_id=key,selected_flags_u32=f'0x{flags:08x}',
        gate_open=gate,substitution_hops=hops)


def _context_lookup_candidate(selected, work):
    """Reuse only validated category selection; the shared gate is not local."""
    work.charge()
    if selected['status']=='unresolved_redirect':
        return dict(status='unresolved_redirect',reason=selected['reason'])
    return dict(status='key_candidate',
        selected_category_id=selected['selected_category_id'],
        substitution_hops=selected['substitution_hops'])


def inspect(data,view,directory,graph,station_bindings=(),*,max_nodes=1000000,_node_consume=None):
    """Expose category descriptors, operator/curve associations and shared contexts."""
    _input(data)
    work = _Work(max_nodes,_node_consume)
    digest=hashlib.sha256(data).hexdigest()
    if (view['raw_family']!=86 or view['sha256']!=digest or graph['source_sha256']!=digest
            or directory.data!=data):
        raise ValueError('rule evidence inputs disagree on source bytes')
    if (not isinstance(graph['records'],list) or len(graph['records'])>2048
            or not isinstance(graph['curve_candidates'],list) or len(graph['curve_candidates'])>2048
            or not isinstance(station_bindings,(list,tuple)) or len(station_bindings)>2048):
        raise ValueError('rule evidence graph exceeds record limits')
    records={r['name_hash']:r for r in view['records']}
    nodes={r['record_id']:r for r in graph['records']}
    if len(nodes)!=len(graph['records']):raise ValueError('rule evidence has duplicate graph IDs')
    curves={r['record_id']:r for r in graph['curve_candidates']}
    if len(curves)!=len(graph['curve_candidates']):raise ValueError('rule evidence has duplicate curve IDs')
    work.charge(len(nodes)+len(curves))
    category_keys=set();edges={};operators={};summary=Counter()
    for key,node in nodes.items():
        work.charge()
        source=records.get(key)
        if (source is None or source['data_offset']!=node['record_offset']
                or source['byte_length']!=node['index_span'] or source['raw_kind_u8']!=node['raw_kind_u8']):
            raise ValueError('rule evidence graph identity disagrees with source index')
        children=[]
        if node.get('category'):category_keys.add(node['category'])
        if node.get('default_table'):children.append(node['default_table'])
        entries=node.get('entries',())
        if not isinstance(entries,(list,tuple)) or len(entries)>16384:
            raise ValueError('rule evidence selector list exceeds bound')
        work.charge(len(entries))
        for row in entries:
            if row.get('category'):category_keys.add(row['category'])
            if row.get('table'):children.append(row['table'])
            factors=row.get('factors',())
            if not isinstance(factors,(list,tuple)) or len(factors)>16384:
                raise ValueError('rule evidence factor list exceeds bound')
            work.charge(len(factors))
            children.extend(factors)
        for field in ('predicate','branch_a','branch_b'):
            if node.get(field):children.append(node[field])
        if any(child not in nodes for child in children):raise ValueError('rule evidence graph has missing child')
        work.charge(len(children));edges[key]=children
        if node.get('layout')=='category_curve_reference':
            curve=curves.get(node['curve'])
            kind=node['raw_kind_u8']
            if kind not in (35,36) or curve is None:raise ValueError('rule evidence has invalid category operator')
            stored=directory.reference_run(source['data_offset']+8,2)
            if (stored[0] is None or stored[0]['raw_flags']!=4
                    or stored[0]['reference_hash']!=node['category'] or stored[1] is None
                    or stored[1]['raw_flags']!=256 or stored[1]['reference_hash']!=node['curve']
                    or node['semantic_hypothesis']!=('count' if kind==35 else 'since')
                    or node['raw_type_u32']!=f"0x{_u32(data,source['data_offset']):08x}"):
                raise ValueError('rule evidence operator disagrees with listed native fields')
            operators[key]=dict(record_id=key,raw_type_u32=node['raw_type_u32'],category=node['category'],
                semantic_hypothesis=node['semantic_hypothesis'],curve=node['curve'],curve_status=curve['status'],
                curve_layout=curve.get('layout'))
            summary['count_like_operators' if kind==35 else 'since_like_operators']+=1
            summary[('count_like_' if kind==35 else 'since_like_')+curve.get('layout','unresolved_curve')]+=1
    descriptors=[]
    shared_lookup_cache={}
    for key in sorted(category_keys):
        work.charge()
        r=records.get(key)
        if (r is None or r['raw_kind_u8']!=28 or r['byte_length']!=32
                or _u32(data,r['data_offset']+8)!=int(key,16)):
            raise ValueError('rule evidence category has wrong local identity/extent')
        at=r['data_offset']
        refs=directory.reference_run(at+12,5)
        related=[]
        for ref in refs:
            if ref is None:continue
            target=records.get(ref['reference_hash']) if ref['raw_flags']==4 else None
            related.append(dict(relative_offset=ref['word_offset']-at,reference=ref,
                target_kind=None if target is None else target['raw_kind_u8']))
        word=_u32(data,at+24)
        raw_words=[_u32(data,at+i) for i in range(0,32,4)]
        shared_lookup=_shared_lookup_candidate(data,records,r,
            next((ref for ref in refs if ref is not None and ref['word_offset']==at+28),None),
            raw_words[7],work,shared_lookup_cache)
        descriptors.append(dict(record_id=key,record_offset=at,index_span=32,
            raw_words=[f'0x{word:08x}' for word in raw_words],
            shared_state_lookup=shared_lookup,
            context_state_lookup=_context_lookup_candidate(shared_lookup,work),
            global_entry_exclusion_mode=(word & 8) >> 3,
            owner_setup_control_flag_from_key=owner_poll_control_flag(int(key,16)),
            raw_plus24_set_bits=[i for i in range(32) if word&(1<<i)],references=related,
            state_storage='not identified; fields are not interpreted as counters, timestamps, indices or reset rules'))
    roots_by_operator=defaultdict(set)
    if not isinstance(graph['root_keys'],list) or len(graph['root_keys'])>2048:
        raise ValueError('rule evidence root list exceeds bound')
    work.charge(len(graph['root_keys']))
    for root in graph['root_keys']:
        if root not in nodes:raise ValueError('rule evidence has missing root')
        pending=[(root,0)];seen=set()
        while pending:
            key,depth=pending.pop()
            if depth>64:raise ValueError('rule evidence path exceeds depth limit')
            if key in seen:continue
            seen.add(key);work.charge()
            if key in operators:roots_by_operator[key].add(root)
            pending.extend((child,depth+1) for child in edges[key])
    stations_by_root=defaultdict(set)
    for binding in station_bindings:
        work.charge()
        root=binding['rule_root'];station=records.get(binding['station_record_id']);ref=binding['reference']
        if (root not in graph['root_keys'] or station is None or station['raw_kind_u8']!=16
                or ref['field_offset']!=station['data_offset']+24 or ref['raw_flags']!=4
                or ref['reference_hash']!=root or _u32(data,ref['field_offset'])!=ref['reference_index']):
            raise ValueError('rule evidence station binding disagrees with source identity')
        stored=directory.reference(ref['field_offset'])
        if (stored is None or stored['reference_index']!=ref['reference_index']
                or stored['reference_hash']!=root or stored['raw_flags']!=4):
            raise ValueError('rule evidence station binding is not a listed local reference')
        stations_by_root[root].add(binding['station_record_id'])
    for key,row in operators.items():
        row['root_keys']=sorted(roots_by_operator[key])
        row['station_record_ids']=sorted({s for r in roots_by_operator[key] for s in stations_by_root[r]})
        row['runtime_scope']='unknown; shared category references do not identify global versus per-station state'
    shapes=[]
    for curve in curves.values():
        remaining=max_nodes-work.used
        if remaining<=0:
            from .audio_config import ConfigLimitError
            raise ConfigLimitError('rule evidence curves exhaust node budget')
        shape=curve_shape(curve,max_nodes=remaining,_node_consume=work.charge)
        shapes.append(shape)
        if shape.get('conflicting_equal_coordinates'):summary['curves_with_conflicting_equal_coordinates']+=1
    summary.update(category_descriptors=len(descriptors),operator_dependencies=len(operators),curve_shapes=len(shapes))
    return dict(format='gta6x-native-radio-rule-evidence-v1',source_sha256=digest,
        category_descriptors=descriptors,operators=list(operators.values()),curve_shapes=shapes,
        summary=dict(summary),nodes=work.used,
        evaluation_implemented=False,
        context_state_storage=dict(status='lookup_path_identified',
            scope='context-local bucket values; global fallback map belongs to the published radio context',
            timing_update='same bucket-value path for a common receiver',
            runtime_values_extracted=False,clock_units='unknown',count_resets='unresolved'),
        state_semantics='Count/since units, resets, scope and initial state are not established by serialized graph data',
        interpretation='Static topology and numeric shape observations only; no scheduler, interpolation or inferred counter updates')
