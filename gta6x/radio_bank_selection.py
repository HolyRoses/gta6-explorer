"""Bounded native bank/provider/BankSizes paths, with explicit file candidates.

Derived from permitted audio data. No executable or file I/O. Opaque sections,
flags and the two size-word roles remain unassigned. Filename/size candidates
need independent AWC verification; they do not establish playback or playlists.
"""
from collections import Counter, defaultdict
import hashlib
import struct

from . import audio_config, audio_config_sections, names


def _source_key(source):
    return tuple(sorted(source.items())) if isinstance(source, dict) else source


class _Work:
    def __init__(self, limit, callback=None):
        if type(limit) is not int or not 1 <= limit <= audio_config.MAX_NODES:
            raise ValueError('max_nodes must be in 1..1000000')
        self.limit, self.callback, self.used = limit, callback, 0

    def charge(self, count=1):
        if self.used + count > self.limit:
            raise audio_config.ConfigLimitError('bank selection node budget exceeded')
        if self.callback is not None:
            self.callback(count)
        self.used += count


def _input(data):
    if type(data) is not bytes or not 32 <= len(data) <= audio_config.MAX_RESOURCE:
        raise ValueError('bank selection resource size is unsupported')


def _u32(data, at):
    if type(at) is not int or not 0 <= at <= len(data) - 4:
        raise ValueError('bank selection word exceeds source')
    return struct.unpack_from('<I', data, at)[0]


def parse_provider_index(data, *, max_nodes=1000000, _node_consume=None):
    """Family166: counted first section, bounded opaque second, primary index."""
    _input(data)
    work = _Work(max_nodes, _node_consume)
    family, size = struct.unpack_from('<II', data)
    if family != 166 or size < 5 or 8 + size > len(data) - 28:
        raise ValueError('unsupported family166 data extent')
    end = 8 + size
    first, at = audio_config_sections._section(data, end, work.charge)
    if not first['group_count']:
        raise ValueError('unsupported family166 empty first section')
    length = _u32(data, at)
    opaque_end = at + 4 + length
    if length < 4 or length % 4 or opaque_end > len(data) - 4:
        raise ValueError('family166 opaque section extent is invalid')
    opaque = dict(data_offset=at, byte_length=4 + length,
        raw_header_word=_u32(data, at + 4), sha256=hashlib.sha256(data[at:opaque_end]).hexdigest(),
        interpretation='declared opaque section; internal layout and roles unresolved')
    count = _u32(data, opaque_end)
    if not count or count > (len(data) - opaque_end - 4) // 8:
        raise ValueError('family166 primary count exceeds source')
    work.charge(count + 1)
    canonical = data[:end] + audio_config.FOOTER + data[opaque_end:]
    view = audio_config.parse_index(canonical, max_nodes=count + 1)
    index_end = opaque_end + 4 + 8 * count
    view.update(byte_length=len(data), sha256=hashlib.sha256(data).hexdigest(),
        index_sections=[first], opaque_index_section=opaque, nodes=work.used,
        layout_status='family166 bounded structural profile')
    view['index'].update(data_offset=end, byte_length=index_end - end,
                         pairs_data_offset=opaque_end + 4)
    view['opaque_tail']['data_offset'] = index_end
    return view


class _Directory:
    """Validate serialized auxiliary arrays; charge later binary lookups too."""
    def __init__(self, data, view, maximum, shared=None, _validated_tables=None):
        if type(maximum) is not int or not 1 <= maximum <= 1000000:
            raise ValueError('max_aux_entries must be in 1..1000000')
        self.data, self.limit, self.shared, self.used = data, maximum, shared, 0
        self.end = view['data_region']['data_offset'] + view['data_region']['byte_length']
        at = view['opaque_tail']['data_offset']; tables = []
        for width in (4, 4, 4, 8, 4):
            count = _u32(data, at)
            if count > (len(data) - at - 4) // width:
                raise ValueError('bank selection auxiliary array exceeds source')
            tables.append(dict(offset=at + 4, count=count, width=width))
            at += 4 + count * width
        if at != len(data):
            raise ValueError('bank selection auxiliary surplus is unsupported')
        if _validated_tables is not None:
            supplied = [(t['offset'], t['count'], t['width']) for t in _validated_tables]
            if shared is None or supplied != [(t['offset'], t['count'], t['width']) for t in tables]:
                raise ValueError('bank selection auxiliary cache disagrees with source')
            self.tables = tables
            return
        self.charge(sum(t['count'] for t in tables))
        for table in tables[:3] + tables[4:]:
            previous = -1
            for i in range(table['count']):
                value = _u32(data, table['offset'] + 4 * i)
                if not 8 <= value <= self.end - 4 or value <= previous:
                    raise ValueError('bank selection auxiliary locations are invalid')
                previous = value
        self.tables = tables

    def charge(self, count=1):
        if self.used + count > self.limit:
            raise audio_config.ConfigLimitError('bank selection auxiliary budget exceeded')
        if self.shared is not None:
            self.shared[0](count)
        self.used += count

    def contains(self, table, at):
        lo, hi = 0, table['count']
        while lo < hi:
            self.charge()
            mid = (lo + hi) // 2
            word = _u32(self.data, table['offset'] + 4 * mid)
            if word < at: lo = mid + 1
            else: hi = mid
        self.charge()
        return lo < table['count'] and _u32(self.data, table['offset'] + 4 * lo) == at

    def reference(self, at):
        if not 8 <= at <= self.end - 4:
            raise ValueError('bank selection reference exceeds data region')
        if not self.contains(self.tables[4], at):
            return None
        ordinal = _u32(self.data, at)
        rows = self.tables[3]
        if ordinal >= rows['count']:
            raise ValueError('bank selection listed ordinal exceeds rows')
        self.charge()
        key, flags = struct.unpack_from('<II', self.data, rows['offset'] + 8 * ordinal)
        return dict(word_offset=at, reference_index=ordinal, reference_hash=f'0x{key:08x}', raw_flags=flags)

    def reference_run(self, start, count):
        """Read consecutive u32 fields using the same explicit listed authority."""
        if (type(start) is not int or type(count) is not int or count < 0
                or not 8 <= start <= self.end or count > (self.end - start) // 4):
            raise ValueError('bank selection reference run exceeds data region')
        self.charge(count)  # Reserve requests before allocating the result.
        if not count:
            return []
        locations, rows = self.tables[4], self.tables[3]
        lo, hi = 0, locations['count']
        while lo < hi:
            self.charge()
            mid = (lo + hi) // 2
            if _u32(self.data, locations['offset'] + 4 * mid) < start:
                lo = mid + 1
            else:
                hi = mid
        result = []
        for i in range(count):
            at = start + 4 * i
            while lo < locations['count'] and _u32(self.data, locations['offset'] + 4 * lo) < at:
                self.charge()
                lo += 1
            if lo == locations['count'] or _u32(self.data, locations['offset'] + 4 * lo) != at:
                result.append(None)
                continue
            ordinal = _u32(self.data, at)
            if ordinal >= rows['count']:
                raise ValueError('bank selection listed ordinal exceeds rows')
            self.charge()
            key, flags = struct.unpack_from('<II', self.data, rows['offset'] + 8 * ordinal)
            result.append(dict(word_offset=at, reference_index=ordinal,
                               reference_hash=f'0x{key:08x}', raw_flags=flags))
            lo += 1
        return result


def collect_companions(data, view, bank_records, *, max_nodes=1000000,
                       max_aux_entries=1000000, _node_consume=None, _directory=None):
    """Read checked kind15 bank-backed or unlisted-all-ones companion profiles."""
    _input(data)
    if view['raw_family'] != 86:
        raise ValueError('bank companions require family86')
    work = _Work(max_nodes, _node_consume)
    directory = _directory or _Directory(data, view, max_aux_entries)
    banks = {r['record_id']: r for r in bank_records if r['profile_status'] == 'validated'}
    result, unbound, refused = [], [], []
    for record in view['records']:
        if record['raw_kind_u8'] != 15 or record['byte_length'] != 20:
            continue
        work.charge()
        at = record['data_offset']
        if _u32(data, at + 8) != int(record['name_hash'], 16):
            refused.append(dict(record_id=record['name_hash'], reason='self_id_mismatch'))
            continue
        bank = directory.reference(at + 16)
        if bank is None and _u32(data, at + 16) == 0xffffffff:
            companion = directory.reference(at + 12)
            if companion is not None and companion['raw_flags'] == 2:
                work.charge()
                unbound.append(dict(kind15_id=record['name_hash'], kind15_offset=at,
                    companion_reference=companion, bank_reference_status='unlisted_all_ones',
                    bank_record_id=None))
                continue
        if bank is None or bank['raw_flags'] != 4 or bank['reference_hash'] not in banks:
            refused.append(dict(record_id=record['name_hash'], reason='unsupported_bank_reference'))
            continue
        companion = directory.reference(at + 12)
        if companion is None or companion['raw_flags'] != 2:
            refused.append(dict(record_id=record['name_hash'], reason='unsupported_companion_reference'))
            continue
        work.charge()
        target = banks[bank['reference_hash']]
        result.append(dict(source=target['source'], kind15_id=record['name_hash'],
            kind15_offset=at, bank_record_id=target['record_id'], stored_bank_name=target['stored_name'],
            bank_reference=bank, companion_reference=companion))
    referenced = set()
    table = directory.tables[3]
    directory.charge(table['count'])
    for i in range(table['count']):
        key = _u32(data, table['offset'] + 8 * i)
        if f'0x{key:08x}' in banks:
            referenced.add(f'0x{key:08x}')
    return dict(companions=result, unbound_companions=unbound, refused=refused, nodes=work.used,
        auxiliary_entries=directory.used,
        bank_ids_without_directory_references=sorted(set(banks) - referenced))


def parse_registry(data, name_table, *, max_nodes=1000000, _node_consume=None, _view=None):
    """Complete name/index bijection and exact counted BankSizes records."""
    _input(data)
    work = _Work(max_nodes, _node_consume)
    if _view is None:
        count_at = 8 + _u32(data, 4) + 16
        count = _u32(data, count_at)
        work.charge(count + 1)
        view = audio_config.parse_index(data, max_nodes=count + 1)
    else:
        view = _view
    if view['raw_family'] != 26:
        raise ValueError('BankSizes requires family26')
    if type(name_table) is not bytes or not 0 < len(name_table) <= audio_config.MAX_RESOURCE:
        raise ValueError('BankSizes name table is unsupported')
    strings = name_table.count(b'\0')
    work.charge(strings + len(view['records']))
    named = audio_config.attach_names(view, data, name_table)
    if named is None:
        raise ValueError('BankSizes name table has no complete offset/hash bijection')
    key = f'0x{names.joaat("BankSizes"):08x}'
    found = [r for r in named if r['name_hash'] == key and r['name'] == 'BankSizes']
    if len(found) != 1:
        raise ValueError('BankSizes named definition is absent or ambiguous')
    record = found[0]; at = record['data_offset']; span = record['byte_length']
    if span < 12 or data[at] != 27 or data[at + 4:at + 8] != b'\xaa' * 4:
        raise ValueError('BankSizes header profile is unsupported')
    count = _u32(data, at + 8)
    if count > (span - 12) // 24 or span != 12 + count * 24:
        raise ValueError('BankSizes count does not exhaust indexed span')
    work.charge(1 + count)
    entries = []
    for i in range(count):
        offset = at + 12 + 24 * i
        values = struct.unpack_from('<6I', data, offset)
        entries.append(dict(ordinal=i, word_offset=offset, bank_key32=f'0x{values[0]:08x}',
            size_0=values[1], size_1=values[2], raw_words_3_5=list(values[3:])))
    return dict(source_sha256=view['sha256'], name_table_sha256=hashlib.sha256(name_table).hexdigest(),
        record_id=key, record_offset=at, index_span=span, entries=entries, nodes=work.used,
        interpretation='named BankSizes rows; size-word distinction and remaining words unresolved')


def trace_providers(data, companions, registry, strict_links, *, source=None, max_nodes=1000000,
                    max_aux_entries=1000000, _view=None, _node_consume=None, _aux_budget=None,
                    _directory=None):
    """Return family166 provider/wave/size/name candidates, never a guessed file."""
    _input(data)
    work = _Work(max_nodes, _node_consume)
    if _view is None:
        view = parse_provider_index(data, max_nodes=max_nodes, _node_consume=work.charge)
    else:
        view = _view
    if view['raw_family'] != 166:
        raise ValueError('bank providers require family166')
    directory = _directory or _Directory(data, view, max_aux_entries, _aux_budget)
    records = {r['name_hash']: r for r in view['records']}
    by_size = defaultdict(list)
    for row in registry['entries']:
        work.charge()
        by_size[row['bank_key32']].append(row)
    by_bank = defaultdict(list)
    for link in strict_links:
        work.charge()
        by_bank[(link['record_id'], _source_key(link['source']))].append(link)
    paths, counts = [], Counter()
    for row in companions:
        work.charge()
        key = row['companion_reference']['reference_hash']
        result = dict(**row, provider_source=source, provider_key=key,
                      status='provider_missing', native_entries=[])
        paths.append(result)
        record = records.get(key)
        if record is None:
            counts[result['status']] += 1; continue
        at = record['data_offset']; span = record['byte_length']
        result['provider_offset'] = at
        if span != 25 or data[at:at + 5] != bytes.fromhex('080b000102'):
            result['status'] = 'unsupported_provider_profile'
            counts[result['status']] += 1; continue
        work.charge()
        result['duration_ms'] = _u32(data, at + 15)
        reference = directory.reference(at + 21)
        result['wave_reference'] = reference
        target = records.get(reference['reference_hash']) if reference and reference['raw_flags'] == 2 else None
        if target is None:
            result['status'] = 'unresolved_wave_reference'
            counts[result['status']] += 1; continue
        wave = target['data_offset']
        if (target['byte_length'] != 21 or data[wave:wave + 2] != b'\x0c\0'
                or not directory.contains(directory.tables[1], wave + 2)):
            result['status'] = 'unsupported_wave_profile'
            counts[result['status']] += 1; continue
        work.charge()
        bank_key, channel = _u32(data, wave + 2), _u32(data, wave + 6)
        other = [directory.reference(wave + offset) for offset in (13, 17)]
        if any(r is None for r in other):
            result['status'] = 'unlisted_wave_fields'
            counts[result['status']] += 1; continue
        result.update(wave_record_id=target['name_hash'], wave_offset=wave,
            wave_bank_key32=f'0x{bank_key:08x}', channel_hash32=f'0x{channel:08x}',
            stream_id29=channel & 0x1fffffff, other_wave_references=other)
        sizes = by_size.get(result['wave_bank_key32'], [])
        result['bank_size_rows'] = sizes
        if len(sizes) != 1:
            result['status'] = 'bank_size_missing_or_ambiguous'
            counts[result['status']] += 1; continue
        size = sizes[0]
        if size['size_0'] != size['size_1']:
            result['status'] = 'unsupported_size_profile'
            counts[result['status']] += 1; continue
        seen = set()
        for link in by_bank.get((row['bank_record_id'], _source_key(row['source'])), []):
            work.charge()
            filename = link['filename_preimage']
            if filename not in (row['stored_bank_name'] + '.awc', row['stored_bank_name'].lower() + '.awc'):
                continue
            h64, h32 = f'{names.hash64(filename):016x}', f'{names.joaat(filename):08x}'
            for entry in link['native_entries']:
                work.charge()
                identity = entry['archive_start'], entry['entry_index']
                if (entry['kind'] != 'file' or entry['hash64'] != h64 or entry['hash32'] != h32
                        or entry.get('size') != size['size_0'] or entry.get('stored_size') != size['size_1']
                        or identity in seen):
                    continue
                seen.add(identity)
                result['native_entries'].append(dict(entry, filename_preimage=filename))
        result['status'] = ('unique_filename_size_candidate' if len(result['native_entries']) == 1
                            else 'ambiguous_filename_size_candidates' if result['native_entries']
                            else 'no_filename_size_candidate')
        counts[result['status']] += 1
    return dict(source=source, source_sha256=view['sha256'], paths=paths, summary=dict(counts),
        work=dict(nodes=work.used, auxiliary_entries=directory.used),
        interpretation='stored flag2/provider/wave/BankSizes plus full filename hashes and sizes; AWC validation separate',
        playback_role='unknown', station_membership='unproven')
