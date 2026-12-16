"""Bounded native radio rule graphs and curve candidates.

Stored tables and expression shapes are decoded independently from discovery
bytes. Count/since names remain hypotheses; this module does not evaluate a
scheduler, choose runtime branches, or assign station membership.
"""
from collections import Counter, defaultdict
import hashlib
import math
import struct

from . import audio_config
from .radio_bank_selection import _Directory, _Work, _input, _u32
from .radio_config_banks import _source


def _key(value):
    if (not isinstance(value,str) or len(value)!=10 or value[:2]!='0x'
            or any(c not in '0123456789abcdefABCDEF' for c in value[2:])):
        raise ValueError('radio rule keys must be full32 hexadecimal words')
    return value.lower()


def _floats(data, at, count):
    values = list(struct.unpack_from('<'+'f'*count,data,at))
    if not all(math.isfinite(v) for v in values):
        raise ValueError('radio rule payload contains nonfinite float32 values')
    return values


def parse(data, root_keys, *, curve_sources=(), max_nodes=1000000, max_depth=64,
          max_records=2048, max_body_bytes=131072, _view=None, _directory=None,
          _node_consume=None):
    """Return raw source-scoped rule tables, expressions and typed curve candidates.

    Curve resources are ``{'data': bytes, 'source': flat metadata}``. Flag256
    equality is reported as a candidate; absent/ambiguous definitions never
    become a guessed curve. No input is executed or written.
    """
    _input(data)
    work = _Work(max_nodes,_node_consume)
    for value,maximum in ((max_depth,64),(max_records,2048),(max_body_bytes,131072)):
        if type(value) is not int or not 1<=value<=maximum:
            raise ValueError('radio rule graph limit is invalid')
    if not isinstance(root_keys,(list,tuple)) or len(root_keys)>max_records:
        raise ValueError('radio rule roots must be a bounded sequence')
    work.charge(len(root_keys))
    roots = list(dict.fromkeys(_key(k) for k in root_keys))
    if _view is None:
        view = audio_config.parse_index(data,max_nodes=max_nodes-work.used)
        work.charge(view['nodes'])
    else:
        view = _view
    digest = hashlib.sha256(data).hexdigest()
    if (view['raw_family']!=86 or view['sha256']!=digest or view['byte_length']!=len(data)):
        raise ValueError('radio rule index disagrees with source bytes/family')
    directory = _directory or _Directory(data,view,1000000)
    if directory.data!=data:
        raise ValueError('radio rule directory disagrees with source bytes')
    records = {r['name_hash']:r for r in view['records']}
    if not isinstance(curve_sources,(list,tuple)) or len(curve_sources)>64:
        raise ValueError('radio rule curve resources exceed limit')
    definitions = defaultdict(list)
    total_bytes = len(data)
    for resource in curve_sources:
        work.charge()
        if not isinstance(resource,dict) or type(resource.get('data')) is not bytes:
            raise ValueError('radio curve resource requires complete bytes')
        _source(resource.get('source',{}))
        raw = resource['data']
        _input(raw)
        total_bytes += len(raw)
        if total_bytes>64*1024*1024:
            raise audio_config.ConfigLimitError('radio rule resources exceed byte budget')
        cv = resource.get('_view')
        if cv is None:
            cv = audio_config.parse_index(raw,max_nodes=max_nodes-work.used)
            work.charge(cv['nodes'])
        if (cv['raw_family']!=25 or cv['sha256']!=hashlib.sha256(raw).hexdigest()
                or cv['byte_length']!=len(raw)):
            raise ValueError('radio curve index disagrees with family25 source bytes')
        for r in cv['records']:
            definitions[r['name_hash']].append((resource,cv,r))
    nodes, curve_nodes, visiting, counts = {}, {}, set(), Counter()
    body_bytes = 0

    def reserve(span):
        nonlocal body_bytes
        if len(nodes)+len(curve_nodes)>=max_records or body_bytes+span>max_body_bytes:
            raise audio_config.ConfigLimitError('radio rule records/body bytes exceed limit')
        work.charge()
        body_bytes += span

    def category(ref):
        target = records.get(ref['reference_hash']) if ref and ref['raw_flags']==4 else None
        if (target is None or target['raw_kind_u8']!=28 or target['byte_length']!=32
                or _u32(data,target['data_offset']+8)!=int(target['name_hash'],16)):
            raise ValueError('radio rule category requires a listed full local kind28 identity')
        return target['name_hash']

    def curve(ref):
        if ref is None or ref['raw_flags']!=256:
            raise ValueError('radio rule curve field requires a listed flag256 reference')
        key = ref['reference_hash']
        if key in curve_nodes:
            return key
        matches = definitions.get(key,())
        row = dict(record_id=key,status='missing_curve_candidate',candidate_count=len(matches))
        reserve(0)
        curve_nodes[key] = row
        if len(matches)!=1:
            row['status'] = 'ambiguous_curve_candidates' if matches else 'missing_curve_candidate'
            counts[row['status']] += 1
            return key
        resource,cv,r = matches[0]
        raw,at,span = resource['data'],r['data_offset'],r['byte_length']
        if body_bytes+span>max_body_bytes:
            raise audio_config.ConfigLimitError('radio curve body bytes exceed limit')
        # The placeholder already reserved its record slot.
        add_body_bytes(span)
        row.update(source=resource.get('source',{}),source_sha256=cv['sha256'],
                   record_offset=at,index_span=span,status='unsupported_curve_profile')
        if span<20:
            counts[row['status']]+=1
            return key
        kind = _u32(raw,at)
        row['raw_type_u32'] = f'0x{kind:08x}'
        if kind not in (0xaaaaaa04,0xaaaaa804,0xaaaaaa06,0xaaaaa806) or _u32(raw,at+4)!=0xaa:
            counts[row['status']]+=1
            return key
        n = _u32(raw,at+16)
        width = 8 if kind&255==4 else 4
        if n>(span-20)//width or span!=20+width*n:
            raise ValueError('radio curve count does not exhaust indexed extent')
        work.charge(n)
        row.update(status='unique_full_key_curve_candidate',header_values=_floats(raw,at+8,2),count=n,
            interpretation='Typed full-key candidate; interpolation, header/mode semantics and runtime use unproven')
        values = _floats(raw,at+20,n*(width//4))
        if width==8:
            row['layout']='counted_float32_pairs'
            row['pairs']=[values[i:i+2] for i in range(0,len(values),2)]
            row['first_coordinates_nondecreasing']=all(a[0]<=b[0] for a,b in zip(row['pairs'],row['pairs'][1:]))
        else:
            row.update(layout='counted_float32_values',values=values)
        counts[row['layout']]+=1
        return key

    def add_body_bytes(span):
        nonlocal body_bytes
        body_bytes += span

    def visit(key, expected=None, depth=0):
        if depth>max_depth:
            raise audio_config.ConfigLimitError('radio rule graph exceeds depth limit')
        if key in visiting:
            raise ValueError('radio rule expression graph contains a cycle')
        record = records.get(key)
        if record is None or expected is not None and record['raw_kind_u8']!=expected:
            raise ValueError('radio rule reference has missing/wrong local target kind')
        if key in nodes:
            return key
        at,span,kind = record['data_offset'],record['byte_length'],record['raw_kind_u8']
        reserve(span)
        node = dict(record_id=key,record_offset=at,index_span=span,raw_kind_u8=kind,
                    raw_type_u32=f'0x{_u32(data,at):08x}' if span>=4 else None,status='unsupported_expression_profile')
        nodes[key] = node
        counts['kind_'+str(kind)]+=1
        visiting.add(key)
        if kind not in (5,30,31,33,35,36,37,38,39,49,196) or span<8 or span%4:
            visiting.remove(key)
            counts['unsupported_expressions']+=1
            return key
        raw_type = _u32(data,at)
        refs = directory.reference_run(at,span//4)
        fields = {at+4*i:r for i,r in enumerate(refs) if r}
        used = set()
        def ref(rel, flags=4, optional=False):
            value = fields.get(at+rel)
            if value is None and optional and _u32(data,at+rel)==0xffffffff:
                return None
            if value is None or value['raw_flags']!=flags:
                raise ValueError('radio rule field lacks the required listed reference flags')
            used.add(at+rel)
            return value
        def child(rel, expected=None, optional=False):
            edge = ref(rel,optional=optional)
            return (None,None) if edge is None else (edge,visit(edge['reference_hash'],expected,depth+1))
        if kind==30:
            if raw_type!=0xaaaaaa1e or _u32(data,at+4)!=0xaa or span<16:
                raise ValueError('unsupported kind30 rule header')
            n = _u32(data,at+12)
            # Native consumers use byte counts; do not reinterpret upper bytes.
            if n>255:raise ValueError('unsupported high bits in kind30 count field')
            if n>(span-16)//8 or span!=16+8*n:
                raise ValueError('kind30 rule count exceeds indexed extent')
            work.charge(n)
            # A listed table or the measured unlisted all-ones sentinel.
            # Absence supplies no numeric fallback or runtime selection rule.
            edge,default = child(8,31,optional=True)
            pairs=[]
            for i in range(n):
                cat = ref(16+8*i)
                table_ref,table = child(20+8*i,31)
                pairs.append(dict(category=category(cat),category_reference=cat,table=table,table_reference=table_ref))
            node.update(status='decoded_structure',layout='category_table_map',default_table=default,
                        default_reference=edge,entries=pairs)
        elif kind==31:
            if raw_type!=0xaaaaaa1f or _u32(data,at+4)&255!=0xaa:
                raise ValueError('unsupported kind31 table header')
            n = _u32(data,at+4)>>8
            if n>255:raise ValueError('unsupported high bits in kind31 row-count field')
            if n>(span-8)//8:
                raise ValueError('kind31 row count exceeds indexed extent')
            work.charge(n)
            pos,rows = 8,[]
            for _ in range(n):
                if pos+8>span:raise ValueError('kind31 row is truncated')
                cat = ref(pos)
                count = _u32(data,at+pos+4)
                if count>255:raise ValueError('unsupported high bits in kind31 factor-count field')
                if count>(span-pos-8)//4:raise ValueError('kind31 factors exceed indexed extent')
                work.charge(count)
                edges,keys=[],[]
                for j in range(count):
                    edge,k = child(pos+8+4*j)
                    edges.append(edge);keys.append(k)
                selector=records.get(cat['reference_hash'])
                if selector is None:raise ValueError('kind31 selector has no local target')
                is_category=selector['raw_kind_u8']==28
                if not is_category:counts['noncategory_table_selectors']+=1
                rows.append(dict(category=category(cat) if is_category else None,
                    selector_reference=cat,selector_kind=selector['raw_kind_u8'],
                    selector_record_id=cat['reference_hash'],factors=keys,factor_references=edges,
                    selector_semantics='category' if is_category else 'unknown_noncategory_selector'))
                pos += 8+4*count
            if pos!=span:raise ValueError('kind31 rows do not exhaust indexed extent')
            node.update(status='decoded_structure',layout='selector_factor_lists',entries=rows)
        elif kind==196:
            node.update(status='opaque_runtime_predicate',opaque_sha256=hashlib.sha256(data[at:at+span]).hexdigest())
            if (span==12 and raw_type==0xaaaaaac4 and _u32(data,at+4)==0xaa
                    and _u32(data,at+8)==0 and not fields):
                node.update(layout='empty_context_flag_predicate',
                    predicate_control='any_context_flags_low2_equal_3',
                    context_meaning='unknown; live context rows must be supplied')
            counts['opaque_predicates']+=1
            visiting.remove(key)
            return key
        else:
            spans={5:20,33:12,35:16,36:16,37:16,38:16,39:12,49:20}
            allowed={5:(0xaaaaaa05,),33:(0xaaaaa821,0xaaaaa921,0xaaaaaa21),
                35:(0xaaaaa823,0xaaaaa923),36:(0xaaaaa824,0xaaaaa924),
                37:(0xaaaaa825,),38:(0xaaaaa826,),39:(0xaaaaa827,),49:(0xaaaaa831,)}
            if span!=spans[kind] or raw_type not in allowed[kind] or _u32(data,at+4)!=0xaa:
                counts['unsupported_expressions']+=1
                visiting.remove(key)
                return key
            node['status']='decoded_structure'
            if kind==33:node.update(layout='float32_constant',value=_floats(data,at+8,1)[0])
            elif kind in (35,36):
                cat=ref(8);cr=ref(12,256)
                node.update(layout='category_curve_reference',category=category(cat),category_reference=cat,
                    curve=curve(cr),curve_reference=cr,
                    semantic_hypothesis='count' if kind==35 else 'since',runtime_state_semantics='unverified')
            elif kind==5:
                pred_ref,pred=child(8,196)
                left_ref,left=child(12,optional=True);right_ref,right=child(16,optional=True)
                node.update(layout='conditional_references',predicate=pred,predicate_reference=pred_ref,
                    branch_a=left,branch_b=right,branch_a_reference=left_ref,branch_b_reference=right_ref,
                    selected_branch=None,
                    branch_semantics='a on predicate true; b on false; failed resolution is not unity')
            elif kind==37:
                node.update(layout='context_flag_two_values',values=_floats(data,at+8,2),
                    predicate_control='any_context_flags_low2_equal_3',
                    value_order=['predicate_true','predicate_false'],context_meaning='unknown')
            elif kind==38:
                node.update(layout='owner_identity_two_values',values=_floats(data,at+8,2),
                    value_order=['same_owner','different_owner'],owner_meaning='unknown',
                    selected_value=None)
            elif kind==39:
                cr=ref(8,256);node.update(layout='curve_reference',curve=curve(cr),curve_reference=cr,input_semantics='unknown')
            elif kind==49:
                cat=ref(8);node.update(layout='category_two_values',category=category(cat),category_reference=cat,
                    values=_floats(data,at+12,2),state_semantics='unknown')
        if set(fields)!=used:
            raise ValueError('radio rule profile has unexpected listed fields')
        visiting.remove(key)
        return key

    for key in roots:visit(key,30)
    return dict(format='gta6x-native-radio-rules-v1',source_sha256=digest,root_keys=roots,
        records=list(nodes.values()),curve_candidates=list(curve_nodes.values()),summary=dict(counts),
        work=dict(nodes=work.used,body_bytes=body_bytes,records=len(nodes)+len(curve_nodes)),
        scheduler_implemented=False,count_since_semantics='provisional hypotheses; no runtime state or units confirmed',
        structure_status=('partial' if counts['unsupported_expressions'] or counts['missing_curve_candidate']
                          or counts['ambiguous_curve_candidates'] or counts['unsupported_curve_profile'] else 'decoded'),
        interpretation='Stored category/condition graph only; factors are not evaluated or treated as station membership')
