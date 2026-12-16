"""Bounded family-86 stored-name candidates and full native filename links.

This observed kind-12 profile associates a stored string with its source index
ID. It does not assign station, song, playlist or playback meanings to records
or their counted opaque eight-byte items. All inputs are already-decoded bytes
and native metadata; this module performs no source or executable I/O.
"""
from collections import Counter, defaultdict
import hashlib
import struct

from . import audio_config, names

MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_ALIAS_SPELLINGS = 100000
_ALIAS_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789_ -.'!"
_LOCATOR_KEYS = ('archive_id', 'archive_start', 'entry_index', 'physical_offset',
                 'offset', 'size', 'stored_size', 'kind', 'record_layout',
                 'hash64', 'hash32', 'lookup_hash', 'lookup_status')


class _Budget:
    def __init__(self, limit):
        if type(limit) is not int or not 1 <= limit <= audio_config.MAX_NODES:
            raise ValueError('max_nodes must be a positive bounded integer')
        self.limit, self.work = limit, Counter(nodes=0)

    def charge(self, category, amount=1):
        if amount < 0 or self.work['nodes'] + amount > self.limit:
            raise audio_config.ConfigLimitError('bank-name metadata exceeds max_nodes')
        self.work['nodes'] += amount
        self.work[category] += amount


def _hex(value, digits):
    if value is None:
        return None
    if (not isinstance(value, str) or len(value) != digits
            or any(character not in '0123456789abcdefABCDEF' for character in value)):
        raise ValueError('native bank identifier has invalid full width')
    return value.lower()


def _source(value):
    if isinstance(value, str) and len(value) <= 2048:
        return value
    if not isinstance(value, dict) or len(value) > 64:
        raise ValueError('resource source must be bounded flat metadata')
    if any(not isinstance(key, str) or len(key) > 128
           or type(item) not in (str, int, bool, type(None))
           or isinstance(item, str) and len(item) > 2048
           or type(item) is int and abs(item) >= 1 << 64 for key, item in value.items()):
        raise ValueError('resource source must be bounded flat metadata')
    return dict(value)


def _native_index(bank_entries, budget):
    result = defaultdict(list)
    for row in bank_entries:
        budget.charge('native_entries')
        if not isinstance(row, dict):
            raise ValueError('native bank entry must be metadata')
        h64, h32 = _hex(row.get('hash64'), 16), _hex(row.get('hash32'), 8)
        _hex(row.get('lookup_hash'), 16)
        for key in ('kind', 'record_layout', 'lookup_status'):
            value = row.get(key)
            if value is not None and (not isinstance(value, str) or len(value) > 128):
                raise ValueError('native bank classifications must be bounded text')
        for key in ('archive_id', 'archive_start', 'entry_index', 'physical_offset', 'offset', 'size', 'stored_size'):
            value = row.get(key)
            if value is not None and (type(value) is not int or not 0 <= value < 1 << 64):
                raise ValueError('native bank locator must contain unsigned integers')
        if row.get('kind') != 'file' or h64 is None or h32 is None:
            continue
        locator = {key: row[key] for key in _LOCATOR_KEYS if key in row}
        locator.update(hash64=h64, hash32=h32)
        result[h64, h32].append(locator)
    return result


def _records(data, source, budget, prepared=None):
    if not isinstance(data, bytes) or not 4 <= len(data) <= audio_config.MAX_RESOURCE:
        raise ValueError('bank-name resource must be bounded decoded bytes')
    budget.charge('resources')
    if struct.unpack_from('<I', data)[0] != 86:
        return []
    if prepared is None:
        view = audio_config.parse_index(data, max_nodes=budget.limit - budget.work['nodes'])
        budget.charge('indexed_nodes', view['nodes'])
    else:
        budget.charge('prepared_indexes')
        if (not isinstance(prepared, dict) or prepared.get('raw_family') != 86
                or prepared.get('byte_length') != len(data)
                or prepared.get('sha256') != hashlib.sha256(data).hexdigest()):
            raise ValueError('prepared bank index disagrees with source bytes')
        view = prepared
    output = []
    for record in view['records']:
        if record['raw_kind_u8'] != 12:
            continue
        budget.charge('kind12_records')
        at, span = record['data_offset'], record['byte_length']
        row = dict(source=source, record_id=record['name_hash'], record_ordinal=record['ordinal'],
            record_offset=at, index_span=span, name_offset=at + 12,
            profile_status='candidate', refusal_reason=None, stored_name=None,
            opaque_item_count=None, opaque_items=[])
        output.append(row)
        if span < 100:
            row['refusal_reason'] = 'record_too_short';continue
        if struct.unpack_from('<I', data, at + 8)[0] != int(record['name_hash'], 16):
            row['refusal_reason'] = 'source_index_id_mismatch';continue
        count = struct.unpack_from('<I', data, at + 96)[0]
        row['opaque_item_count'] = count
        if 100 + 8 * count != span:
            row['refusal_reason'] = 'counted_extent_mismatch';continue
        slot = data[at + 12:at + 76]
        end = slot.find(b'\0')
        if end <= 0 or any(not 32 <= byte < 127 for byte in slot[:end]):
            row['refusal_reason'] = 'unsupported_name_slot';continue
        # Unknown bytes stay opaque: sampled AA/zero/FF values impose no guard.
        row.update(profile_status='validated', stored_name=slot[:end].decode('ascii'),
            raw_prefix_hex=data[at:at + 8].hex(),
            name_padding_sha256=hashlib.sha256(slot[end + 1:]).hexdigest(),
            opaque_after_name_hex=data[at + 76:at + 96].hex())
        budget.charge('opaque_items', count)
        for index in range(count):
            position = at + 100 + index * 8
            value = struct.unpack_from('<Q', data, position)[0]
            row['opaque_items'].append(dict(field_offset=position, raw_u64=f'{value:016x}',
                low_u32=f'{value & 0xffffffff:08x}', high_u32=f'{value >> 32:08x}'))
    return output


def _filename_aliases(text, native, h32_values, budget):
    """Verify bounded nearby filename preimages; bank association stays provisional."""
    lower = text.lower()
    bases = {lower, lower.replace(' ', '_'), lower.replace(' ', ''),
             lower.replace('_', ''), lower.replace(' ', '_').replace('__', '_')}
    attempts = sum(1 + len(stem) + max(0, len(stem) - 1)
                   + (2 * len(stem) + 1) * len(_ALIAS_ALPHABET)
                   for stem in bases)
    if budget.work['alias_generation_attempts'] + attempts > MAX_ALIAS_SPELLINGS:
        raise audio_config.ConfigLimitError('bank filename alias spellings exceed limit')
    budget.charge('alias_generation_attempts', attempts)
    candidates = set(bases)
    for stem in bases:
        for i in range(len(stem)):
            candidates.add(stem[:i] + stem[i + 1:])
            if i + 1 < len(stem):
                candidates.add(stem[:i] + stem[i + 1] + stem[i] + stem[i + 2:])
            for char in _ALIAS_ALPHABET:
                candidates.add(stem[:i] + char + stem[i + 1:])
        for i in range(len(stem) + 1):
            for char in _ALIAS_ALPHABET:
                candidates.add(stem[:i] + char + stem[i:])
    budget.charge('alias_hash32_candidates', len(candidates))
    result, seen = [], set()
    for stem in sorted(candidates):
        h32 = f'{names.joaat(stem + ".awc"):08x}'
        if h32 not in h32_values:
            continue
        for case in dict.fromkeys((stem, stem.upper(), stem.title(), stem[:1].upper() + stem[1:])):
            for extension in ('.awc', '.AWC'):
                budget.charge('alias_hash64_candidates')
                filename = case + extension
                h64 = f'{names.hash64(filename):016x}'
                matches = native.get((h64, h32), ())
                if matches and filename not in seen:
                    seen.add(filename)
                    budget.charge('alias_native_bindings', len(matches))
                    result.append(dict(filename_preimage=filename, hash64=h64, hash32=h32,
                        status='verified_filename_preimage', bank_binding='provisional_alias',
                        native_alias_status='matched' if len(matches) == 1 else 'aliased',
                        native_entries=[dict(match) for match in matches],
                        method='bounded normalization and single-edit filename preimages',
                        station_role='unknown', playback_role='unknown', song_identity='unverified',
                        audio_header_verified=False))
    return result


def link_resources(resources, *, bank_entries=(), max_nodes=1_000_000, _prepared_indexes=None):
    """Link stored fields and separately expose provisional filename aliases.

    Both complete Murmur64 and JOAAT32 must match the same native file entry.
    Native aliases are retained. A filename preimage is not an AWC header or
    song identity proof; callers may attach independently checked ownership.
    Strict links use the literal/lowercase names. Bounded normalization and
    single-edit preimages are separate provisional bank-association candidates.
    Empty resources still validate bank_entries before any caller body read.
    """
    budget = _Budget(max_nodes)
    if _prepared_indexes is not None and (not isinstance(resources, (list, tuple))
            or not isinstance(_prepared_indexes, (list, tuple))
            or len(resources) != len(_prepared_indexes)):
        raise ValueError('prepared bank indexes must correspond to input resources')
    native = _native_index(bank_entries, budget)
    records, links, aliases, total = [], [], [], 0
    native_h32 = None
    for ordinal, resource in enumerate(resources):
        if not isinstance(resource, dict):
            raise ValueError('bank-name resources must be decoded resource metadata')
        source = _source(resource.get('source', {}))
        data = resource.get('data')
        if not isinstance(data, bytes):
            raise ValueError('bank-name resource must contain decoded bytes')
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise audio_config.ConfigLimitError('bank-name resources exceed aggregate byte limit')
        parsed = _records(data, source, budget,
                          None if _prepared_indexes is None else _prepared_indexes[ordinal])
        records.extend(parsed)
        if not native:
            continue
        for record in parsed:
            if record['profile_status'] != 'validated':
                continue
            text = record['stored_name']
            matched = False
            for filename in dict.fromkeys((text + '.awc', text.lower() + '.awc')):
                budget.charge('filename_candidates')
                h64, h32 = f'{names.hash64(filename):016x}', f'{names.joaat(filename):08x}'
                matches = native.get((h64, h32), ())
                if not matches:
                    continue
                matched = True
                budget.charge('matched_native_entries', len(matches))
                links.append(dict(source=source, record_id=record['record_id'],
                    record_offset=record['record_offset'], index_span=record['index_span'],
                    name_offset=record['name_offset'], stored_name=text,
                    filename_preimage=filename, hash64=h64, hash32=h32,
                    status='matched' if len(matches) == 1 else 'aliased',
                    native_entries=[dict(match) for match in matches],
                    station_role='unknown', playback_role='unknown', song_identity='unverified',
                    audio_header_verified=False))
            if not matched:
                if native_h32 is None:
                    budget.charge('alias_native_index', len(native))
                    native_h32 = {pair[1] for pair in native}
                for alias in _filename_aliases(text, native, native_h32, budget):
                    aliases.append(dict(source=source, record_id=record['record_id'],
                        record_offset=record['record_offset'], index_span=record['index_span'],
                        name_offset=record['name_offset'], stored_name=text, **alias))
    return dict(format='gta6x-radio-config-banks-v1', records=records,
        bank_name_links=links, bank_alias_candidates=aliases,
        work=dict(budget.work), station_role='unknown',
        playback_role='unknown', song_identity='unverified')


def parse_bank_records(data, *, source=None, max_nodes=1_000_000):
    """Parse this bounded candidate profile without any native filename join."""
    return link_resources([dict(source={} if source is None else source, data=data)],
                          max_nodes=max_nodes)
