# Synthetic BCPack interoperability fixtures

48 authored fixtures for BC1, BC3, BC4, BC5, BC6H and BC7. Each contains a
complete BCPack compressed input and its exact expected raw BCn output, with
SHA-256 hashes, codec/size metadata, authored lane symbols and dictionary-entry
coverage. The fixtures are licensed for reuse under [MIT](LICENSE), including
interoperability testing in other decoders.

**All 48 inputs match byte for byte in three decoding paths:**

1. Microsoft `BCPack.dll`, file version **1.2603.3.0**, directly executing
   `BCPackDecompress` under bounded x86-64 Unicorn 2.1.4 emulation.
2. The independently implemented Python entropy decoder and SDK-profile-backed
   reconstruction in `gta6x`.
3. `bcpack-rs` 0.2.0 at `dbb286b25701da2c9196809bcdd0fd745d91ca22`.

The expected `.bcn` files are the **SDK decoder's actual returned bytes**, checked
against both implementations. They are not merely outputs of the decoder under
test. This is emulated SDK agreement, not a native Windows, Xbox hardware, GPU,
image-quality or performance test. Python BC6H reconstruction informed the Rust
implementation, so the directly executed SDK is the primary independent oracle.
Both software implementations use dictionaries from the same SDK family.

The inputs are generated solely from authored symbol sequences and deterministic
seeds by `bcpack-rs`; no game files or image assets are read. SDK DLLs, initialized
SDK data snapshots, private profiles, dictionary files and executables are not
included. Preset contents can influence the expected block bytes by design;
the manifest names the entries exercised, without supplying raw table files.

## Contents

| File | Purpose |
| --- | --- |
| `fixtures/*.bcpack` | Complete compressed input; no container header |
| `fixtures/*.bcn` | Exact expected BCn block bytes; no DDS header |
| `fixtures/*.lanes.json` | Authored symbols: outer array = lane, inner array = symbols in stream order |
| `manifest.json` | Per-fixture codecs, sizes, hashes, recipes, coverage and reference identities |
| `validation.json` | Recorded three-way comparison results and per-case output hashes |
| `verification-results.json` | Test counts, fixture replay and clean-regeneration hash comparison |
| `COVERAGE.md` | Human-readable per-fixture coverage and hashes |
| `SHA256SUMS` | SHA-256 inventory of every delivered file except itself |
| `verify.py` | Dependency-free integrity/metadata check and optional decoder replay |
| `tools/generate.rs` | Reproducible input authoring through `bcpack-rs` |
| `tools/build_pack.py` | Input generation, SDK/Python/Rust comparison and manifest creation |
| `tools/replay.rs` | Rust replay against the stored SDK output files |
| `tools/test_verify.py` | Verifier regression tests, including corruption and reference-addressing checks |
| `licenses/` | Dependency credits and license notices |

There are **4,837 blocks**, **113,039 compressed input bytes** and **64,752 expected
output bytes**. Each codec has eight cases:

| Case | Purpose |
| --- | --- |
| `neutral` | Two blocks using neutral prediction; avoids unreliable one-block SDK probes |
| `endpoint-presets` | Selected initial endpoint histories, independent of index histories |
| `index-presets` | Selected initial index histories, independent of endpoint histories |
| `split-presets` | Different endpoint/index preset references plus nonzero residuals |
| `history-transitions` | Separate previous-block references, residual arithmetic and changing BC6H/BC7 controls |
| `ring-fragments` | 520 blocks, two 256-entry ring boundaries, references up to 255 blocks back and 31-symbol fragments |
| `seeded-rans` | Deterministic random symbols and varied legal fragment models (`q`/`z`) |
| codec-specific case | BC1: all 256 quadrant ranks in all four lanes. BC3/4/5: selected endpoint slots withdrawn in the November 28 audit. BC6H: all 324 legal mode/partition controls. BC7: all 285 legal controls. |

The selected audit probes address these legacy `gta6x` history-array slots:

| Codec | Legacy storage slots |
| --- | --- |
| BC3 | 2, 29, 30, 35, 71, 126, 166, 246 |
| BC4 | 25, 84, 93, 119, 154, 184, 223, 247 |
| BC5 | 3, 16, 24, 70, 112, 166, 211, 251 |

Those slot numbers are **not** the manifest's zero-based `dictionary_index`.
Their relationship is documented below and in each reference record.

## Decode contract and coverage conventions

The normalized `codec` values are **1, 3, 4, 5, 6, 7**. `rds5_codec_bits` records
the corresponding container field values **0x04, 0x0c, 0x10, 0x14, 0x18, 0x1c**.
Do not interchange these two conventions. `output_size` is the exact requested
BCn byte count. BC1/BC4 blocks are 8 bytes; the other formats use 16 bytes.
BC6H fixtures describe unsigned BC6H; the pack does not validate signed HDR
pixel conversion.

Output consists of raw blocks in stream order, with little-endian block fields.
There is no texture width, height, detiling, DDS header, mip chain or RGBA
conversion required to run these tests. Compare every output byte and the exact
length. An image that looks similar is not sufficient.

Each block has independently selected endpoint and index distances. Distance 0
uses neutral prediction. For block `i`, distance `r <= i` and `r != 0` refers to
previous block `i-r`; `r > i` reaches a preset. In the manifest:

```text
initial_history_slot = r - i                 # 1..255, neutral slot 0 excluded
dictionary_index     = initial_history_slot - 1  # canonical 0..254 convention
bc1_ring_slot        = (-initial_history_slot) & 255
legacy_gta6x_history_slot = (-initial_history_slot) & 255  # legacy BC3/4/5 storage
```

`coverage.dictionary_references` lists every direct preset access, its block,
distance and slot conventions, separately for endpoints and indices.
`dictionary_entries` gives the distinct canonical indices. Previous-block
references can carry earlier preset contributions forward; they are recorded
as previous-block accesses rather than additional direct dictionary accesses.
`reference_source_counts`, `reference_distances`, `control_codes` and
`index_codebook_symbols` describe the remaining exercised inputs. Codebook
symbol coverage names the input ranks, not private table values.

These are finite regression fixtures, not exhaustive proof of every dictionary
entry, codebook combination, malformed input, SDK revision or platform. Control
coverage does not establish every combination of controls, residuals and history
transitions.

## Verify or use with another decoder

Python 3.9+ suffices for the delivered checks:

```bash
python3 verify.py
python3 -m unittest discover -s tools -p 'test_*.py' -v
```

To replay another decoder exposing the protocol `decoder decode <codec>
<output_size>`, reading binary input on stdin and writing only BCn bytes on
stdout:

```bash
python3 verify.py --decoder-command '["/path/to/decoder", "decode"]'
```

The command is an argv array; no shell is used. Wrap a different CLI or library
API to implement this protocol, or read `manifest.json` directly.

To repeat both independent reference checks locally, provide the reference
checkout, your private authenticated profile and the supported SDK DLL:

```bash
python3 verify.py \
  --reference-root /path/to/Rockstar_explorer \
  --profile /private/path/to/bcpack_gdk \
  --sdk-dll /private/path/to/BCPack.dll
```

SDK replay requires Unicorn 2.1.4 installed in that Python environment and an
environment that permits its JIT. Plain integrity checks do not require Unicorn,
the SDK, a profile, Rust or either decoder repository.

## Reproduce the pack

Use the recorded `bcpack-rs` and `gta6x` source identities from `manifest.json`.
Source-file hashes identify the actual decoder modules and Rust dictionaries
used; the reference DLL's file version, SHA-1 and SHA-256 identify the oracle.
The `gta6x` SDK/profile documentation describes how to regenerate a private
profile from the supported caller-supplied DLL. No SDK material is fetched by
these tools.

```bash
python3 tools/build_pack.py \
  --bcpack-root /path/to/bcpack-rs \
  --reference-root /path/to/Rockstar_explorer \
  --profile /private/path/to/bcpack_gdk \
  --sdk-dll /private/path/to/BCPack.dll \
  --output /path/to/regenerated-pack
```

Generation requires Cargo and its cached dependencies (`--offline` is used).
It creates a temporary dependent crate and does not modify decoder source.
The output directory receives fixtures, the manifest and validation results;
use this reviewed pack's tools/docs alongside them. Compare the generated input,
output and symbol hashes with this pack; wall-clock timings in `validation.json`
are not expected to reproduce exactly. `tools/checksums.py` refreshes the file
inventory only after intentional local edits.

`bcpack-rs` is by Ahmet Dedeler:
https://github.com/Ahmet-Dedeler/bcpack-rs . The Python reference/research project
is https://github.com/HolyRoses/gta6-explorer . Applicable notices are preserved
in `licenses/`; this fixture grant does not grant rights to SDK software.
