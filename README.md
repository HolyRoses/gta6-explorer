# gta6x — GTA VI package explorer

Explore a local **GTA VI** package, extract assets, and inspect its
metadata from the command line. Inspect supported native archive directories,
export textures, audio, video and shaders, or build a searchable asset browser.

The native toolkit uses Python's standard library and opens package data
read-only. No installation or build step is required. Optional tools add model
and world exports, and supported audio-to-WAV conversion.

## Capabilities

| Area | What you can do |
| --- | --- |
| **Archives** | Recursively index native RPF9 archives, summarize decoding coverage and batch-export supported members with hash manifests. |
| **Textures** | List streamed and embedded textures; export supported mip chains, arrays and cubemaps to DDS; generate PNG previews, including BC1–BC7. Inspect DDS files and export selected planes without re-encoding. |
| **Audio and music** | Inspect archived or extracted AWC streams and music channels; extract native payloads; remux supported Opus to playable Ogg; export supported WAV audio with libopus. Browse audio-config records and TRACKID chapter metadata. |
| **Radio libraries** | Extract researched stations with named, tagged files; build portable VLC playlists, continuous broadcasts, chapter splits, CUE sheets and marker sidecars. Includes a bundled song/station name-and-hash catalog. |
| **Video** | Find Bink2 movies, inspect dimensions and duration, and extract the original files. |
| **Metadata** | Browse PSIN schemas, enums, supported instance values and record links; compare extracted schema declarations; export JSON and recover complete XML/PSIN resources. |
| **Shaders** | Extract DXBC binaries; inspect signatures and features; query logical resource bindings by stage, register, space and type. |
| **Animation** | List names and clips; inspect extracted resource metadata, native bone tables, packed buffers, binding keys and raw code rows; compare skeleton records, trace supported key-holder chains and browse MoVE/RBF metadata. |
| **Native world inspection** | Browse level-resource schemas and blocks, inspect supported primitive storage, trace checked local references and export their DOT graphs. |
| **Asset browsing** | Build JSON or SQLite catalogs, generate a searchable HTML browser, retrieve individual assets and use an interactive terminal browser. |
| **3D exports** | Export models to glTF/GLB and world data such as placements, collision, navmeshes and paths through the optional SixNG backend. |

## Quick start

You need **Python 3.10+** and a local, readable package. Run commands from this
checkout's root directory. Core commands use Python's standard library;
optional workflows have additional requirements described below.

```bash
git clone https://github.com/HolyRoses/gta6-explorer.git
cd gta6-explorer

export GTA6_ROOT="/path/to/gta6"

python3 -m gta6x info
python3 -m gta6x textures --max 20
python3 -m gta6x --help
```

You can pass `--root PATH` instead of setting `GTA6_ROOT`. Global options go
before the command:

```bash
python3 -m gta6x --root "$GTA6_ROOT" --json info
python3 -m gta6x textures --help
```

The general syntax is `python3 -m gta6x [--root PATH] [--json] COMMAND [OPTIONS]`.
Use `COMMAND --help` for its full options. Archive and pool filters usually
accept name fragments, such as `levels` or `vehicles`.

## Common workflows

### Native archive inspection and extraction

List file and resource entries or save their directory metadata as JSON, including
directories nested inside another archive. Encrypted archives require your
compatible local executable; accepted unsigned archives do not.

```bash
python3 -m gta6x rpf9 "$GTA6_ROOT/appdata0.rpf" --exe /path/to/game.exe
python3 -m gta6x --json rpf9 "$GTA6_ROOT/appdata0.rpf" \
  --exe /path/to/game.exe --out ./exports/directory.json
python3 -m gta6x rpf9 "$GTA6_ROOT/appdata0.rpf" --exe /path/to/game.exe \
  --extract 0 --output ./exports/member.bin
python3 -m gta6x rpf9 "$GTA6_ROOT/appdata0.rpf" --exe /path/to/game.exe \
  --recursive --census
python3 -m gta6x rpf9 "$GTA6_ROOT/appdata0.rpf" --exe /path/to/game.exe \
  --recursive --extract-all --output-dir ./exports/archive-members
python3 -m gta6x rpf9 "$GTA6_ROOT/appdata0.rpf" --exe /path/to/game.exe \
  --lookup-hashes --names /path/to/names.json
```

Batch export requires a new destination under an existing parent directory. It
creates stable filenames and `manifest.json` with native hashes, source entry
links, output hashes and per-entry failures. Use repeatable `--kind`, `--hash`
and `--type` filters to select exports. Files and resources are selected by
default; archive containers require `--kind archive`. `--recursive --out FILE`
saves the complete tree index. Census reports metadata recognition, not proof
that every payload decodes. Traversal and extraction have shared work budgets;
incomplete runs report their refusals and exit 1.

`--lookup-hashes` exposes the separately stored native lookup key and enables
matching it with `--hash` in batch exports. Optional `--names` reads a local
`names build` dictionary and shows verified hash preimage candidates, including
which field matched. Lookup keys can be shared; candidates do not establish
original filenames or change export filenames.

The reader loads cipher material into memory without executing the game or using
an external archive tool. No keys or tables are bundled or extracted to disk.
Unsupported profiles refuse explicitly. RSA signatures are **not verified**;
signed-directory reports say `signature_status: unverified`. Parameter columns
remain explicitly opaque. Names remain hash-only where unknown. `--extract`
selects the directory's numeric entry index and writes the logical file or
resource payload. Chunk layouts are detected automatically, including mixed
raw/zlib chunks; whole-member raw DEFLATE is also supported. Known type-17
encrypted members use the same caller-supplied executable. Unsupported cipher
types, key identifiers and chunk
profiles refuse explicitly. Existing carving workflows remain available.

Extraction defaults to 64 MiB each for stored and decoded member bytes and 65,536
chunks. Adjust `--max-stored-bytes`, `--max-output-bytes` and `--max-chunks` for
larger members. Failed decoding preserves an existing output file; inputs cannot
be overwritten. Add `--out FILE.json` for an extraction report with size and SHA-256.

For a nested archive, supply its known byte extent inside the parent file:

```bash
python3 -m gta6x rpf9 /path/to/parent.rpf --exe /path/to/game.exe \
  --offset 0x10000 --length 0x20000 --out ./exports/nested-directory.json
```

Entry offsets are relative to the selected archive. A nonzero `--offset` requires
`--length`. `--max` limits displayed rows; JSON retains the complete accepted
directory. Reader budgets are available through `--help`. Failed reads preserve
existing JSON output, and export paths cannot alias either input. With `--json`,
refusals return a structured error code on stdout and exit 1.

### Textures

List a pool, export DDS files with PNG previews, or inspect embedded textures:

```bash
python3 -m gta6x textures --pool vehicles --max 20
python3 -m gta6x textures --pool vehicles --max 20 --out ./exports/textures --png
python3 -m gta6x textures --embedded --archive textures --max 20 --out ./exports/embedded --png
```

Supported DDS exports retain their mip chains. Use `--all` to remove
the texture-count limit, or filter with `--hash-prefix` and `--min-size`.
`--png-mip`, `--png-slice` and `--png-z` select a supported preview subresource;
DDS retains the supported texture layout. `textures.json` records exports and
skip reasons. Textures without recovered names retain their hash identifiers.
PNG previews use fixed display-rounding conventions; DDS preserves native blocks
and their original formats.

For complete native **BC1/BC3/BC4/BC5/BC6H/BC7 BCPack** support, the preferred
option is to supply your own
`BCPack.dll` and generate a private table profile once.
Unsupported DLL versions are rejected. SDK binaries and table contents are not bundled.

From the checkout's root directory, in a macOS/Linux shell:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install unicorn

python3 -m gta6x bcpack-tables \
  --dll "/path/to/BCPack.dll" \
  --out "$PWD/work/bcpack_gdk"

export GTA6_ROOT="/path/to/gta6"
export GTA6X_BCPACK_TABLES="$PWD/work/bcpack_gdk"

python3 -m gta6x textures --pool vehicles --max 20 \
  --bcpack --png --out ./exports/textures
```

Extraction emulates the DLL with Unicorn; it never loads it natively. Afterward,
decoding needs only Python and the three generated profile files kept together;
the DLL and Unicorn are no longer required. Profiles under `work/` are gitignored.
In a new shell, set the environment variables again, or supply the profile with
`--bcpack-tables DIR`. Always pass `--bcpack` to enable decoding.

To generate a single compact `bcpack-tables.bin` from the same DLL, add
`--format compact`. `--out` remains an output directory:

```bash
python3 -m gta6x bcpack-tables \
  --dll "/path/to/BCPack.dll" \
  --format compact --out "$PWD/work/bcpack_compact"
```

This runs the same initialization and 4,096 probes, then writes only
`bcpack-tables.bin`. Its 77,982 bytes must match SHA-256
`1f1d4760419202bb5672f0c428ce51e456b5d08fbaec8f371d043fd94e01c36b`;
the extractor verifies that identity before replacing an existing compact file.
The default `--format profile` still writes the three-file profile above.
The standalone `python3 -m gta6x.bc.bcpack.sdk_extract` accepts the same option.

A supported `bcpack-tables.bin` supplies all six codecs:

```bash
python3 -m gta6x textures --pool vehicles --max 20 --bcpack \
  --bcpack-table-file /path/to/bcpack-tables.bin --png --out ./exports/textures
```

`GTA6X_BCPACK_TABLE_FILE` provides the same fallback. A preferred profile set by
`--bcpack-tables` or `GTA6X_BCPACK_TABLES` wins; invalid preferred profiles are
reported instead of silently switching sources. To select a compact file
explicitly, `--bcpack-tables /path/to/bcpack-tables.bin` also works. A selected
directory containing both formats prefers its SDK profile.

Only the verified compact file is accepted, using its size and checksum. The
extractor can reproduce it from the supported SDK without reading an existing
table file. A compact file carries no provenance metadata; `textures.json`
labels its origin as undocumented and records the file hash. No external decoder
is imported and the blob is not distributed with gta6x. Without either complete table source, limited
fitted observations are used and missing or withdrawn presets are refused.

### Synthetic BCPack interoperability fixtures

The [BCPack fixture pack](tests/data/bcpack_synthetic_v1/README.md) contains
48 authored inputs covering BC1, BC3, BC4, BC5, BC6H and BC7, paired with exact
expected BCn output bytes. It includes SHA-256 hashes, codec and size metadata,
dictionary-entry coverage, reference-decoder identities and MIT reuse terms.
All fixtures agree byte for byte between `bcpack-rs`, the Python reference
implementation and Microsoft BCPack.dll 1.2603.3.0 executed under Unicorn
emulation. No game assets, SDK binaries or raw dictionary files are included.

Verify the pack without game data, an SDK or additional Python packages:

```bash
python3 tests/data/bcpack_synthetic_v1/verify.py
python3 -m unittest discover -s tests -p 'test_bcpack_synthetic_v1.py' -v
```

See the [coverage guide](tests/data/bcpack_synthetic_v1/COVERAGE.md) for individual
cases and hashes. The pack README describes replay against another decoder and
reproduction using caller-supplied reference tools.

### Audio and video

```bash
python3 -m gta6x awc --archive audio --limit 64 --max 10
python3 -m gta6x awc --archive audio --limit 64 --ogg-out ./exports/audio
python3 -m gta6x awc --archive audio --limit 64 --music-out ./exports/music
python3 -m gta6x movies --archive movies --limit 64 --out ./exports/movies
```

For supported PCM WAV export, install a compatible **libopus** system library
and use `--wav-out` or `--music-wav-out`. Raw and Ogg export need no audio library.
Use `music --config` for audio-config browsing and `awc --radio` for native
markers and TRACKID chapters. Add `--parameters` to config browsing for checked
stored scalar values; `--name '^Radio\.DjSpeech\.'` filters the display to DJ
settings. Runtime effects and clip-to-song relationships remain unconfirmed.
`--slot-hierarchy` adds stored config hash trees and exact slot/key candidates
to JSON exports; it does not assign stations or songs.
`--keyed-maps` exposes sorted config key/value maps; `--map-key HASH` selects
maps containing an exact key. Add `--references` to trace relocation-listed
values through checked directories to available local records. Station and song
roles remain unconfirmed. `--target-profiles` adds supported local target layouts
and groups unresolved flag-2/flag-4 symbols. Add `--symbol-uses` to locate their
other listed uses in the same resource, or `--kind27-links` to trace supported
cross-family key candidates and checked native names. With that view,
`--downstream-symbols` adds checked downstream reference fields and symbol uses.
These views do not assign song metadata or station membership.

### Radio libraries and VLC playlists

Install [FFmpeg and ffprobe](https://ffmpeg.org/download.html), then export the
bundled stations or select a station by name:

```bash
python3 -m gta6x radio --list
python3 -m gta6x radio --list-credits --station "The Vault Radio"
python3 -m gta6x radio --out ./exports/radio
python3 -m gta6x radio --station "Flash FM" --out ./exports/flash-fm
python3 -m gta6x radio --station "The Sniper of La Perle" --out ./exports/sniper
python3 -m gta6x radio --station "Weazel News" --out ./exports/weazel-news
python3 -m gta6x radio --list-tracks --station "Flash FM"
python3 -m gta6x radio --names-out ./radio-names.json
python3 -m gta6x radio --config-links --exe /path/to/game.exe \
  --native-out ./exports/radio-native.json
```

The bundled catalog keeps recovered channel names separate from display credits
and verified native filenames. `--names-out` includes 32-bit channel/filename
hashes and 64-bit filename hashes for use with the name lookup tools.

`--native-links` checks catalog recordings against native archive entries and
AWC headers. `--config-links` also traces supported config records, stored
bank-name matches, station-record reference paths and companion/provider links
through named bank-size registries. File candidates require complete filename
hashes, exact sizes and compatible AWC headers; conflicts remain visible.
These are category/list reachability paths; they do not prove song membership,
scheduling or playback order. These metadata-only reports preserve unknowns and conflicts;
they do not change credits or playlists. Unsupported config formats produce a
partial report and exit 1. These modes require the compatible local executable
for encrypted directories and members, but do not require FFmpeg.
Misspelled bank names can produce separate provisional filename-alias candidates;
each candidate must match both complete native filename hashes.
Reports trace full channel and verified filename queries through native
wave/provider records even without a bank-name record, preserving provisional
bank associations and unknown reference roles.
Station reports include companion-only reference paths and separately marked
profile associations from complete recording-set matches.
Add `--config-rules` to inspect native category-rule tables, optional defaults,
expression references, curve candidates and lookup candidates for context-local
and shared state.
Count/since meanings remain provisional; this view does not simulate scheduling
or generate playlists.

Open `playlists/All Stations.m3u8` or an individual station playlist in VLC.
All Stations leaves out talk stations. `All Stations with Talk Shows.m3u8`
includes The Wipe, WKTT and Weazel News alongside the music.
Both aggregate views omit selected Bonus alternates, which remain in Bonus Tracks.
Default Opus exports preserve compressed audio; `--format flac`, `mp3`, `m4a`
or `wav` converts explicitly. Broadcasts include native marker/seek metadata;
native intervals support chapter files, embedded Opus chapters and CUE. Shows
without native song boundaries provide stored program audio and separately tagged
identification excerpts. Mapped broadcast song cuts provide longer song sections
in the main station and All Stations playlists, as well as separate song-cut
playlists, retaining DJ transitions and provisional boundary labels.
Identified-location playlists jump into the program and continue playback. Bundled
standalone recordings for premixed stations are kept separate from broadcast chapters.
Sniper, Worldwide FM and Radio On-U default to standalone tracks and normal station files;
DJ song versions are labelled `(DJ broadcast)` in separate playlists; spoken DJ segments
keep their talk titles. Continuous broadcasts and chapter navigation remain available.
Bodega and DJ Stevie J combine standalone songs and labelled broadcast song cuts
in their default playlists. All Stations uses those same selections, with full
broadcasts kept separate. Other premixed stations retain
their `standalone/` folders and `(standalone tracks)` playlists. Bundled
acoustic and user-supplied credits name supported Vault, Worldwide, Radio
On-U and Sniper chapter occurrences, including artist tags and explicit `Song A → Song B (transition)` labels for
audited overlaps. Unmatched intervals retain their TRACKIDs. Copy cuts follow
packet boundaries;
`--exact-chapters` re-encodes interval cuts on the selected audio timeline.

Talk stations are included; `--include-imaging` adds station beds and imaging.
Weazel News exports numbered news segments as a separate collection with tags,
playlists and available native chapter metadata.
Named bonus playlists are listed separately from station groups. Conflicting
fingerprint credits remain available as alternatives to the selected display metadata.
Matched classical recordings can carry separate performer and composer tags;
`--song` also searches those composer credits.
Liquid City performances recovered from spoken show segments export as provisional
broadcast cuts, with the original show segments in a separate playlist.
Bonus Tracks collects identified recordings whose original station or use is unknown.
`--audio-dir DIR` reuses addressed Opus extractions; source-bound credits require
native archive input. Matching files and sidecar hashes permit
safe reruns; changed settings or conflicting files require
`--overwrite`. The [bundled catalog](gta6x/data/README.md) preserves research
provenance and conflicting credits; it needs no files from `exports/` or `work/`.
`--list-credits` also browses public song lists whose audio remains unidentified.
Fuller public credits supply display metadata while JSON retains alternatives
and provisional matching evidence. Public list order never names
unknown TRACKID intervals.

### Metadata, shaders and animation

```bash
python3 -m gta6x psin --archive levels --schema --out schemas.json
python3 -m gta6x psin --archive levels --instances --record-graph --out instances.json
python3 -m gta6x shaders --metadata --out ./exports/shaders
python3 -m gta6x --json shaders --bindings --binding-type 3 --max 10
python3 -m gta6x anim --resources --clips --out ./exports/animations
python3 -m gta6x world --kind resources --schemas --extract-resources --out ./exports/world
```

PSIN supports local name dictionaries and cross-file schema registries.
Use `--find-field`, `--find-type` or `--same-layout`; add `--registry-only --registry FILE`
for offline queries. `--context-record BLOCK:RECORD` traces checked record links.
Inspect paths with `--context-field BLOCK:RECORD:FIELD[.FIELD...]` or `--field-tree`;
`--context-map` and `--context-enum` inspect selected map and enum evidence.
`--context-pool` and `--pool-incoming BLOCK:RECORD` trace storage and incoming evidence.
`--hash-use WORD` finds opaque-word usages; `--typed-hash-candidates --names names.json`
adds candidate names without asset bindings. `--graph-dot FILE` exports checked graphs;
`--type5c-spans` checks spans; `--type5c-graph` adds candidate links.
`--type5c-diagnostics` explains unresolved headers, coverage gaps and missing targets.
`--type5c-pool-context` compares candidate spans with existing reference-pool users.
`psin --manifest FILE` queries verified exports; `--manifest-limit` selects a prefix.

Native world inspection traces supported direct and fixed-embedded references
with `--links`, including supported container entries and counted-value pool
references. Pool grouping requires complete coverage; keys and value meanings
remain unknown. Use `--primitive-layouts`, `--reference-context`
and `--context-record BLOCK:RECORD` for the supported storage views. Bound scans with
`--start`, `--scan-mib` and `--max-nodes`; `--extent-diagnostics` reports gaps
and missing declared bytes. `--extract-resources` exports complete checked PSIN
files and skips unknown boundaries. To inspect an extracted file directly, use
`--raw-resources --archive FILE`; raw inputs are never carved or joined.
`--manifest FILE` verifies and inspects a batch from a native export manifest.
Add `--value-words` to inspect raw primitive bits and full key slots; it implies
`--links`. Use `--names FILE` for verified hash-preimage candidates whose native
meanings remain unconfirmed.
`--graph-dot FILE` exports checked reference ranges as a source-scoped graph;
it implies `--links`. Large graphs may need a higher `--max-nodes` budget.
Add `--graph-record SOURCE:BLOCK:RECORD` to show direct incoming and outgoing
ranges for selected records; repeat the option to select more than one.

For animation research, `anim --binding-layout` traces raw binding keys to
slot-directory entries and checks local animation-dictionary membership,
identifier hashes and member buckets.
`anim --sample-codes` exports conditional raw row codes
and packed entry bits; use `--out DIR` to save JSON and `--max-nodes N` to set
the output budget. Numeric samples, poses, timing and bone bindings remain
unresolved.

`anim --key-holders` inspects supported native key-holder and parent references
in archives or with `--raw-resource`; archive mode implies `--resources`.
Use `--max-nodes` to set the inspection budget;
bone and rig meanings remain unconfirmed.

For a decompressed native pack stream, `anim --raw-skeleton FILE` inspects bone
names, stored keys and parent/sibling/subtree relationships. Add `--bone-keys`
to compare alternate keys with the fitted name formula, or `--pose-layout` for
checked parallel records and raw numeric word views. `--out DIR` saves
`skeleton.json`. Unexplained keys, pose meanings and animation-to-skeleton
ownership remain explicit.
`--skeleton-context` adds local reference paths, active zero-key context and
quaternion/matrix consistency checks. Bound the expanded inspection with
`--max-nodes`; larger tables may need a higher budget.
Use `--provider-targets` to trace supported nested references, or `--bone-names`
to inspect the compact name-to-bone-index lookup.
Add `--skeleton-dot FILE` to export the checked stored-parent forest as a DOT
graph; pose and animation ownership remain unconfirmed.

Inspect selected rows from an extracted packed buffer using its parent metadata's
binding count:

```bash
python3 -m gta6x --json anim --raw-buffer packed.bin --binding-count 64 \
  --sample-source 0 --sample-rows 0:4
```

Shader `--binding-stage`, `--binding-space`, `--binding-register` and
`--binding-type` filter reported declarations. These describe logical registers;
game texture and material identities remain unknown.

### Work with extracted files

Inspect assets without scanning the game archives:

```bash
python3 -m gta6x dds texture.dds --dds-out selected.dds --png preview.png
python3 -m gta6x awc --raw bank.awc --out bank.json
python3 -m gta6x awc --raw bank.awc --stream-index 0 --tag-index 1 --chunk-out payload.bin
python3 -m gta6x awc --raw clip.awc --stream-index 0 --ogg-file clip.opus
python3 -m gta6x --json shaders --raw shader.cso --bindings
python3 -m gta6x psin-diff before.psin after.psin --out comparison.json
python3 -m gta6x anim-diff before.0drp after.0drp --out declarations.json
python3 -m gta6x skeleton-diff first.bin second.bin --out skeleton-comparison.json
python3 -m gta6x --json anim --raw-resource extracted.0drp --out ./exports/metadata
python3 -m gta6x world --kind resources --raw-resources --archive level.bin \
  --out ./exports/world --graph-dot ./exports/world/links.dot --max-nodes 300000
```

DDS inspection supports tightly packed DX10 layouts, legacy DXT1/3/5 and supported
BC4/BC5 FourCCs, and exact RGBA8/BGRA8/BGRX8 mask layouts.
Preview selectors are `--mip`, `--slice` and `--z`
where the layout permits them; the same selectors apply to lossless `--dds-out`
export. `awc --raw` accepts whole container files, with optional `--radio` views
and ordered `--source-sha256` pins. `--chunk-out` extracts exact stored bytes by
stream/tag ordinal from one container; the result is not decoded audio.
For standalone mono 48 kHz Opus, `--ogg-file` remuxes unchanged packets using
declared duration. `--ogg-pre-skip` overrides the conventional 312-sample default;
the original alignment remains unconfirmed.
Repeat `anim --raw-resource FILE` to inspect a
batch; `--expected-sha256` pins each input in order. This reads bounded native
0DRP metadata without scanning archives or joining files.
Add `--find-structure`, `--find-field`, `--find-type`, `--find-aux` or `--find-size`
to query native declarations; `--find-enum` selects a separate enum query.
`anim-diff` compares complete stored structure and enum declarations, retaining
unknown words and ambiguous matches. It reports literal differences without
claiming schema compatibility.
`skeleton-diff` compares checked named records and stored parent links; name
alignment is a candidate, with pose and rig compatibility unconfirmed.
Raw shader mode accepts multiple files and writes inspection JSON
with `--out DIR`. PSIN comparison preserves unknowns and ambiguous declarations;
matching hashes do not establish semantic compatibility.

### Catalog and browse assets

```bash
python3 -m gta6x catalog --archive levels --limit 64 --db gta6.db
python3 -m gta6x browse --db gta6.db --out ./site
python3 -m gta6x tui --db gta6.db
```

Open `site/index.html` to browse the catalog. Use `get` to extract a cataloged
asset by hash or archive offset. Catalogs can also be written as JSON; `report`
generates Markdown or HTML inventories.

### Models and world exports with SixNG

Set `GTA6X_SIXNG` or pass `--backend PATH` to use an optional
[SixNG](https://github.com/holdmysocks/SixNG) executable.

```bash
export GTA6X_SIXNG="/path/to/sixng"

python3 -m gta6x models index --archive packs
python3 -m gta6x models extract --archive packs --max 5 --out ./exports/models
python3 -m gta6x world --via sixng --kind placements --archive levels --out ./exports/placements
```

Backend indexes are cached in `.sixng-work/`. `models list` previews available
entries. Other world export kinds include `collision`, `navmesh`, `paths`,
`lights` and `interiors`. Backend results depend on SixNG's format support and
may be incomplete. `world --kind resources` uses the native reader instead.

## More commands

| Commands | Purpose |
| --- | --- |
| `info`, `headers`, `resources` | Inspect package identity, archive headers and texture-pool indexes. |
| `rpf9` | Index native archive trees, summarize coverage and extract individual or filtered batches of members. |
| `scan`, `extract`, `zlib` | Find media carriers or carve compressed resource streams. |
| `structured`, `rbf`, `move` | Recover XML/PSIN resources or inspect supported RBF and MoVE metadata. |
| `names build`, `names lookup` | Build or query a local name-hash dictionary. |
| `get`, `hunt` | Retrieve cataloged assets or identify geometry-like byte patterns. |
| `report`, `verify` | Generate inventories or check a SHA-256 manifest. |
| `selftest` | Run built-in parser checks without game data. |

For scan-based commands, `--limit` generally sets MiB per archive and `--full`
scans the whole archive where supported. Display limits such as `--max` do not
necessarily cap extraction. Native world uses `--scan-mib` for scan size and
`--limit` for resource count; check each command's help before a large export.

## Current limits

- **Archive access:** native directory inspection supports bounded unsigned and
  encrypted column profiles. Encryption requires a compatible user-supplied
  executable. RSA signatures are unverified; parameter contents remain opaque.
  Supported plaintext and type-17 encrypted members can be extracted; unknown
  key identifiers, chunk layouts and compression profiles refuse explicitly.
  Scanning and carving do not provide a complete original filename tree.
- **Textures:** some formats and layouts remain unsupported, including native
  compressed or multi-mip volume export. Full BCPack profiles require user-local
  SDK constants or a supported external compact table file; reconstruction
  itself uses only Python's standard library.
  The bundled fitted profiles have limited coverage and retain provisional
  labels; conflicting observations have been withdrawn. Missing dependencies,
  malformed streams and nonzero padding are refused. An explicitly selected
  `--bcpack-helper` remains available after native refusals.
- **Audio:** XMA2 decoding and some Opus timing/skip profiles are unsupported.
  Native song-title, station-membership and playlist links remain unresolved.
- **Animation and world:** native inspection exposes metadata and checked
  storage relationships, not decoded animation curves, placements or geometry.
  Asset bindings, transform meanings and semantic ownership remain unconfirmed.

Unsupported cases are reported with reasons. Exported data goes to the paths
you choose. No game executables, media assets or keys are bundled. The repository
includes derived name/hash metadata and authored synthetic test fixtures.

## License and credits

[MIT License](LICENSE). Copyright (c) 2026 HolyRoses. Third-party decoder
attributions and license details are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Includes decoder code adapted from
[bcpack-rs](https://github.com/Ahmet-Dedeler/bcpack-rs).
