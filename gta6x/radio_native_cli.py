"""Read-only native archive/config radio analysis, separate from library export."""
from collections import defaultdict
import json
from pathlib import Path
import sys

from . import names, radio_archive, radio_catalog, radio_library, rpf9_payload


def configure(parser):
    parser.add_argument('--native-links', action='store_true',
        help='link catalog AWC offsets to native archive entries; no library changes')
    parser.add_argument('--config-links', action='store_true',
        help='also trace bounded native chunk-mapped config candidates; implies --native-links')
    parser.add_argument('--exe', metavar='FILE', help='compatible executable for native directories and members')
    parser.add_argument('--native-out', metavar='JSON', help='write the native analysis report atomically')
    parser.add_argument('--native-offset', action='append', default=[], type=lambda n: int(n, 0),
        help='additional physical AWC offset to check (repeatable; decimal or hex)')
    parser.add_argument('--native-max-headers', type=int, default=4096,
        help='shared native AWC header count limit (default4096)')
    parser.add_argument('--native-max-nodes', type=int, default=1_000_000,
        help='config index/match work limit (default1000000)')
    parser.add_argument('--native-max-aux-entries', type=int, default=3_000_000,
        help='shared config auxiliary-directory work limit (default3000000; per resource1000000)')


def requested(args):
    supplied = getattr(args, '_supplied_options', ())
    return (getattr(args, 'native_links', False) or getattr(args, 'config_links', False)
            or getattr(args, 'native_out', None) is not None
            or getattr(args, 'exe', None) is not None or bool(getattr(args, 'native_offset', ()))
            or any(option.startswith('--native-') for option in supplied))


def filename_preimages(entries, catalog, *, max_spellings=200_000, max_matches=100_000):
    """Verify catalog spelling + .awc against both complete native name hashes.

    These are filename preimages, not original-case strings, channel names,
    title assignments or station membership. Never use them as filesystem paths.
    """
    spellings = {row['text'] for row in catalog['data']['names']}
    spellings.update(row['native_name'] for row in catalog['data']['recordings']
                     if row['native_name'])
    spellings.update(row['native_file']['name'] for row in catalog['data']['recordings']
                     if row.get('native_file'))
    variants = defaultdict(set)
    for original in spellings:
        for form in (original, original.lower(), original.upper()):
            base = form if form.lower().endswith('.awc') else form + '.awc'
            for text in (base, base.lower(), base.upper()):
                variants[text].add(original)
                if len(variants) > max_spellings:
                    raise ValueError('native filename preimages exceed spelling budget')
    by_hash = defaultdict(list)
    for text, originals in variants.items():
        key = (f'{names.hash64(text):016x}', f'{names.joaat(text):08x}')
        by_hash[key].append(dict(text=text, catalog_spellings=sorted(originals)))
    result = []
    for entry in entries:
        if entry['kind'] != 'file' or not entry.get('hash64') or not entry.get('hash32'):
            continue
        candidates = by_hash.get((entry['hash64'], entry['hash32']))
        if candidates:
            result.append(dict(archive_id=entry['archive_id'], archive_start=entry['archive_start'],
                entry_index=entry['entry_index'], physical_offset=entry['physical_offset'],
                filename_preimages=sorted(candidates, key=lambda row: row['text']),
                evidence='exact full MurmurHash3-low64 and lowercase JOAAT filename preimages'))
            if len(result) > max_matches:
                raise ValueError('native filename preimages exceed report budget')
    return result


def config_selections(report):
    """Mapped native leaves are candidates; their role requires strict parsing."""
    archives = {row['id']: row for row in report['archives']}
    return [dict(archive_start=entry['archive_start'],
                 archive_length=archives[entry['archive_id']]['length'],
                 entry_index=entry['entry_index'], expected_size=entry['size'],
                 expected_stored_size=entry['stored_size'], expected_hash64=entry['hash64'])
            for entry in report['entries']
            if entry['kind'] != 'archive' and entry['payload']['mapped']]


def config_queries(catalog):
    result = []
    for index, recording in enumerate(catalog['data']['recordings']):
        if recording.get('hash_b'):
            result.append(dict(value=recording['hash_b'], namespace='catalog_internal_name_hash',
                source=dict(catalog_index=index, archive=recording['archive'], offset=recording['offset'])))
    for index, row in enumerate(catalog['data']['names']):
        result.append(dict(value=row['hash32'], namespace='catalog_name_hash',
                           source=dict(catalog_name_index=index, text=row['text'], kind=row['kind'])))
    return result


def attach_catalog_labels(report, catalog):
    """Display existing credits separately; never convert them to native claims."""
    for row in report['catalog_links']:
        recording = catalog['data']['recordings'][row['recording_index']]
        label = radio_catalog.label(catalog, recording)
        row['catalog_credit'] = {key: label[key] for key in
                                ('title', 'artist', 'credit_status', 'provisional',
                                 'credit_conflicts') if key in label}
        row['catalog_native_name'] = recording['native_name']


def attach_header_bindings(report):
    """Attach independently verified AWC ownership to pure config name matches."""
    bindings = defaultdict(list)
    for bank in report['banks']:
        if not bank['confirmed']:
            continue
        for owner in bank['owners']:
            bindings[owner['archive_start'], owner['entry_index']].append(dict(
                awc_offset=bank['offset'], ownership_status=bank['status'],
                catalog_recording_indices=list(bank['catalog_recording_indices'])))
    config = report.get('config', {})
    for link in (*config.get('bank_name_links', ()), *config.get('bank_alias_candidates', ())):
        rows = []
        for entry in link['native_entries']:
            rows.append(dict(archive_start=entry['archive_start'], entry_index=entry['entry_index'],
                awc_banks=bindings.get((entry['archive_start'], entry['entry_index']), [])))
        link['native_header_bindings'] = rows
        link['audio_header_verified'] = bool(rows) and all(row['awc_banks'] for row in rows)


def attach_station_bindings(report, catalog):
    """Join helper outputs within one resource, preserving catalog labels as such."""
    config = report.get('config', {})
    links = config.get('bank_name_links', ())
    by_bank = defaultdict(list)
    for index, link in enumerate(links):
        key = json.dumps(link['source'], sort_keys=True), link['record_id'], link['stored_name']
        by_bank[key].append(index)
    by_alias = defaultdict(list)
    aliases = config.get('bank_alias_candidates', ())
    for index, link in enumerate(aliases):
        key = json.dumps(link['source'], sort_keys=True), link['record_id'], link['stored_name']
        by_alias[key].append(index)
    station_names = defaultdict(list)
    for row in catalog['data']['names']:
        if row['kind'] == 'station_key':
            station_names[int(row['hash32'], 16)].append(
                {key: row[key] for key in ('text', 'title', 'source') if key in row})
    named = unnamed = 0
    for resource in config.get('station_resources', ()):
        source = json.dumps(resource['source'], sort_keys=True)
        for station in resource['stations']:
            station['catalog_station_candidates'] = station_names.get(int(station['record_id'], 16), [])
            if station['catalog_station_candidates']:
                named += 1
            else:
                unnamed += 1
        for path in resource['paths']:
            matched = []
            if path['status'] == 'stored_bank_record_path':
                matched = by_bank.get((source, path['bank_record_id'], path['stored_bank_name']), [])
            path['bank_name_link_indices'] = list(matched)
            path['catalog_recording_indices'] = sorted({index
                for link_index in matched
                for binding in links[link_index].get('native_header_bindings', ())
                for bank in binding['awc_banks'] for index in bank['catalog_recording_indices']})
            candidate = (by_alias.get((source, path['bank_record_id'], path['stored_bank_name']), [])
                         if path['status'] == 'stored_bank_record_path' else [])
            path['provisional_bank_alias_indices'] = list(candidate)
            path['provisional_catalog_recording_indices'] = sorted({index
                for alias_index in candidate
                for binding in aliases[alias_index].get('native_header_bindings', ())
                for bank in binding['awc_banks'] for index in bank['catalog_recording_indices']})
    config.setdefault('summary', {}).update(catalog_station_key_profiles=named,
                                            unlabeled_kind16_profiles=unnamed)


def attach_native_selection_headers(report):
    """Independently check candidate owners and the format's 29-bit stream IDs."""
    owners = defaultdict(list)
    for bank in report['banks']:
        if bank['confirmed']:
            for owner in bank['owners']:
                owners[owner['archive_start'], owner['entry_index']].append(bank)
    statuses = defaultdict(int)
    for resource in report.get('config', {}).get('bank_selection_resources', ()):
        for path in resource['paths']:
            compatible = []
            for entry in path['native_entries']:
                found = owners.get((entry['archive_start'], entry['entry_index']), ())
                entry['awc_checks'] = [dict(offset=bank['offset'], header_verified=True,
                    stream_id29_matches=path['stream_id29'] in bank['header']['stream_ids'],
                    catalog_recording_indices=bank['catalog_recording_indices']) for bank in found]
                if any(row['stream_id29_matches'] for row in entry['awc_checks']):
                    compatible.append(entry)
            if path.get('provider_definition_count', 1) > 1:
                status = 'ambiguous_provider_definitions'
            elif len(compatible) == 1:
                status = 'unique_native_candidate'
            elif compatible:
                status = 'ambiguous_native_candidates'
            else:
                status = 'no_verified_awc_candidate'
            path['native_selection_status'] = status
            path['catalog_recording_indices'] = sorted({i for entry in compatible
                for check in entry['awc_checks'] if check['stream_id29_matches']
                for i in check['catalog_recording_indices']})
            statuses[status] += 1
    report.get('config', {}).setdefault('summary', {}).update(
        {'bank_selection_' + key: value for key, value in statuses.items()})


def run(args):
    from .cli import _check_output_paths
    try:
        if not (args.native_links or args.config_links):
            raise ValueError('native analysis options require --native-links or --config-links')
        if any((args.out, args.audio_dir, args.list, args.list_tracks, args.list_credits,
                args.dry_run, args.catalog_out, args.names_out, args.overwrite,
                args.exact_chapters, args.station, args.song, args.max is not None)):
            raise ValueError('native analysis cannot combine with library/export actions or station/song filters')
        for name in ('archive', 'catalog', 'exe', 'native_out'):
            value = getattr(args, name)
            if value is not None and (not value.strip() or '\x00' in value):
                raise ValueError('--' + name.replace('_', '-') + ' requires a nonempty path')
        if not 1 <= args.native_max_nodes <= 1_000_000:
            raise ValueError('native config node budget must be in 1..1000000')
        if not 1 <= args.native_max_aux_entries <= 4_000_000:
            raise ValueError('native config auxiliary budget must be in 1..4000000')
        limits = radio_archive.RadioArchiveLimits(max_awc_headers=args.native_max_headers)
        limits.validate()
        if (len(args.native_offset) > args.native_max_headers
                or any(offset < 0 or offset >= 1 << 63 for offset in args.native_offset)):
            raise ValueError('native offsets exceed count or physical-address limits')
        archive = Path(args.archive) if args.archive else Path(args.root) / 'audio.rpf'
        inputs = [archive, args.catalog or radio_catalog.DEFAULT_CATALOG]
        if args.exe:
            inputs.append(args.exe)
        if args.native_out:
            target = Path(args.native_out)
            if target.is_dir() or args.native_out.endswith(('/', '\\')):
                raise ValueError('--native-out must name a file, not a directory')
            if target.suffix.lower() != '.json':
                raise ValueError('--native-out must name a JSON file')
            _check_output_paths(inputs, [args.native_out])
        catalog = radio_catalog.load(args.catalog)
        before = rpf9_payload._fingerprint(archive)
        index = radio_archive.index_archive(archive, args.exe, limits=limits)
        report = index.link_catalog(catalog, extra_offsets=args.native_offset)
        report['catalog_sha256'] = catalog['sha256']
        attach_catalog_labels(report, catalog)
        report['filename_candidates'] = filename_preimages(report['entries'], catalog)
        if args.config_links:
            from . import radio_archive_config
            owners = {(r['archive_start'], r['entry_index']): r
                      for bank in report['banks'] if bank['confirmed'] for r in bank['owners']}
            report['config'] = radio_archive_config.inspect_entries(archive,
                config_selections(report), args.exe, native_entries=list(owners.values()),
                full32_queries=config_queries(catalog), max_nodes=args.native_max_nodes,
                max_aux_entries=args.native_max_aux_entries, expected_source_identity=before,
                bank_entries=report['entries'])
            report['config_selection_scope'] = 'native chunk-mapped non-archive candidates only'
            attach_header_bindings(report)
            attach_station_bindings(report, catalog)
            attach_native_selection_headers(report)
            if report['config']['status'] != 'parsed':
                report['complete'] = False
        if rpf9_payload._fingerprint(archive) != before:
            raise ValueError('audio archive changed during native analysis')
        if args.native_out:
            radio_library._json(args.native_out, report)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
        else:
            summary = dict(report['summary'], filename_candidate_entries=len(report['filename_candidates']))
            if args.config_links:
                summary['config'] = report['config']['summary']
            print(json.dumps(summary, indent=2))
            if args.native_out:
                print('Native report: ' + str(Path(args.native_out)))
            print('Native ownership and identifier candidates; catalog labels and playlists are unchanged.')
        return int(not report['complete'])
    except (OSError, ValueError) as error:
        if args.json:
            print(json.dumps(dict(status='refused', error=dict(
                code=getattr(error, 'code', 'invalid_argument'), message=str(error)))))
        print('Native radio analysis refused: ' + str(error), file=sys.stderr)
        return 1
