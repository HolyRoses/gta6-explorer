# bcpack-rs by Ahmet Dedeler (https://github.com/Ahmet-Dedeler, https://ahmetdedeler.com)
# Source: https://github.com/Ahmet-Dedeler/bcpack-rs
# SPDX-License-Identifier: MIT OR Apache-2.0
# If you copy, vendor or port this file, keep this header and credit bcpack-rs in your README.
# Fixture tooling: Copyright (c) 2026 HolyRoses. SPDX-License-Identifier: MIT
"""Author and independently validate fixtures. SDK/profile files remain private."""
import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import time


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def git_revision(root):
    return subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()


def reference_byte(rows, codec, lane, block):
    if codec in (1, 4):
        return rows[lane][block]
    even, odd = rows[lane][2*block:2*block+2]
    return sum(((even >> b) & 1) << (2*b) | ((odd >> b) & 1) << (2*b+1) for b in range(4))


def coverage(case, rows):
    """Report actual wire references; never include preset dictionary contents."""
    codec = case["codec"]
    refs = {"endpoint": [], "index": []}
    sources = {name: Counter() for name in refs}
    distances = {name: set() for name in refs}
    for block in range(case["block_count"]):
        d = reference_byte(rows, codec, 0, block)
        ix = reference_byte(rows, codec, 1, block)
        delta = -(d+1)//2 if d & 1 else d//2
        ep = (ix + delta) & 255
        for name, distance in (("endpoint", ep), ("index", ix)):
            distances[name].add(distance)
            source = "neutral" if distance == 0 else "previous_block" if distance <= block else "dictionary"
            sources[name][source] += 1
            if source == "dictionary":
                slot = distance - block
                refs[name].append({"block": block, "distance": distance,
                                   "initial_history_slot": slot,
                                   "dictionary_index": slot-1,
                                   **({"legacy_gta6x_history_slot": (-slot) & 255} if codec in (3,4,5) else {}),
                                   **({"bc1_ring_slot": (-slot) & 255} if codec == 1 else {})})
    controls = []
    if codec in (6, 7):
        controls = sorted({rows[15][2*b] | rows[15][2*b+1] << 5 for b in range(case["block_count"])})
    return {"dictionary_references": refs,
            "dictionary_entries": {name: sorted({r["dictionary_index"] for r in rr}) for name, rr in refs.items()},
            "reference_source_counts": {name: dict(counts) for name, counts in sources.items()},
            "reference_distances": {name: sorted(values) for name, values in distances.items()},
            "control_codes": controls,
            "index_codebook_symbols": {str(lane): sorted(set(row)) for lane, row in enumerate(rows)
                                       if (codec == 1 and lane >= 8) or (codec == 3 and lane in (3,4,5,6,10,11))
                                       or (codec in (4,5) and lane >= 4)}}


def file_version(raw):
    at = raw.find(b"\xbd\x04\xef\xfe")
    if at < 0:
        return None
    words = struct.unpack_from("<13I", raw, at)
    return ".".join(str(v) for word in words[2:4] for v in (word >> 16, word & 65535))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bcpack-root", type=Path, required=True)
    parser.add_argument("--reference-root", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--sdk-dll", type=Path, required=True)
    parser.add_argument("--candidates", type=Path, help="reuse already authored candidate files")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(args.reference_root.resolve()))
    from gta6x.bc.bcpack import decoder, ms_tables, native, sdk_runtime
    import unicorn

    raw = args.sdk_dll.read_bytes()
    if digest(raw) != sdk_runtime.DLL_SHA:
        raise ValueError("SDK reference identity not supported")
    profile = ms_tables.load(args.profile)
    tool_dir = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="bcpack-fixtures-") as temp:
        temp = Path(temp)
        candidates = args.candidates or temp / "candidates"
        if not args.candidates:
            crate = temp / "generator"
            crate.mkdir()
            # JSON strings are valid TOML basic strings for these absolute paths.
            (crate / "Cargo.toml").write_text('[package]\nname="fixture-generator"\nversion="1.0.0"\nedition="2021"\n'
                '[dependencies]\nserde_json="1.0"\nbcpack-rs={path=' + json.dumps(str(args.bcpack_root.resolve())) + ',default-features=false}\n'
                '[[bin]]\nname="generate"\npath=' + json.dumps(str(tool_dir / "generate.rs")) + '\n')
            subprocess.run(["cargo", "run", "--release", "--offline", "--manifest-path", str(crate/"Cargo.toml"), "--", str(candidates)], check=True)
        cases = json.loads((candidates / "cases.json").read_text())
        files = output / "fixtures"
        files.mkdir(exist_ok=True)
        machine = sdk_runtime.Machine(args.sdk_dll)
        results = []
        accepted = []
        for case in cases:
            ident = case["id"]
            started = time.monotonic()
            chunk = (candidates / f"{ident}.bcpack").read_bytes()
            rust = (candidates / f"{ident}.rust.bcn").read_bytes()
            rows = json.loads((candidates / f"{ident}.lanes.json").read_text())
            try:
                # Run the full Python entropy decoder, not only reconstruction.
                recovered, diagnostics = decoder.decode_codec_symbols(chunk,case["codec"],case["output_size"])
                if recovered != rows or diagnostics["consumed"] != len(chunk):
                    raise ValueError("independent entropy symbols or input consumption mismatch")
                python = native.assemble(recovered,case["codec"],case["output_size"],profile)
                expected = machine.decode(chunk,case["codec"],case["output_size"])
                if len(expected) != case["output_size"] or expected != rust or expected != python:
                    def mismatch(other):
                        return next((i for i,(a,b) in enumerate(zip(expected,other)) if a != b), None)
                    raise ValueError(f"reference mismatch: Rust first byte={mismatch(rust)}, Python first byte={mismatch(python)}; lengths SDK/Rust/Python={len(expected)}/{len(rust)}/{len(python)}")
                for suffix, payload in (("bcpack",chunk),("bcn",expected),("lanes.json",json.dumps(rows,separators=(",", ":")).encode()+b"\n")):
                    (files / f"{ident}.{suffix}").write_bytes(payload)
                metadata = {**case, "input": f"fixtures/{ident}.bcpack", "output": f"fixtures/{ident}.bcn",
                            "symbols": f"fixtures/{ident}.lanes.json", "input_size":len(chunk),
                            "input_sha256":digest(chunk), "output_sha256":digest(expected),
                            "symbols_sha256":digest((files / f"{ident}.lanes.json").read_bytes()),
                            "coverage":coverage(case,rows),
                            "validation":{"sdk_matches_rust":True,"sdk_matches_python":True,"python_entropy_matches_authored_symbols":True}}
                accepted.append(metadata)
                results.append({"id":ident,"passed":True,"seconds":round(time.monotonic()-started,4),
                                "rust_sha256":digest(rust),"python_sha256":digest(python),"sdk_sha256":digest(expected)})
                print(f"PASS {ident} ({time.monotonic()-started:.2f}s)",flush=True)
            except Exception as exc:
                results.append({"id":ident,"passed":False,"error":str(exc)})
                print(f"FAIL {ident}: {exc}",flush=True)
            write_json(output / "validation.json", {"cases":results})
            if machine.next_alloc - machine.heap > 0x2000000:
                del machine
                gc.collect()
                machine = sdk_runtime.Machine(args.sdk_dll)
        if len(accepted) != len(cases):
            raise SystemExit(f"{len(cases)-len(accepted)} fixtures failed; no validated manifest was written")

        source_files = [p for p in sorted((args.reference_root/"gta6x/bc").rglob("*.py"))]
        rust_files = sorted((args.bcpack_root/"src").rglob("*.rs")) + sorted((args.bcpack_root/"data").glob("*.json"))
        manifest = {"format":"bcpack-synthetic-fixtures-v1", "license":"MIT",
            "permission":"The authored fixtures and fixture tooling may be reused, modified and redistributed for interoperability testing under LICENSE. No rights to the SDK itself are granted.",
            "generator":{"name":"bcpack-rs", "version":"0.2.0", "commit":git_revision(args.bcpack_root),
                         "source":"https://github.com/Ahmet-Dedeler/bcpack-rs", "harness_sha256":digest((tool_dir/"generate.rs").read_bytes()),
                         "source_files_sha256":{str(p.relative_to(args.bcpack_root)):digest(p.read_bytes()) for p in rust_files},
                         "rustc":subprocess.check_output(["rustc","--version"],text=True).strip()},
            "reference":{"name":"Microsoft BCPack.dll / BCPackDecompress", "file_version":file_version(raw),
                         "dll_sha256":digest(raw), "dll_sha1":hashlib.sha1(raw).hexdigest(),
                         "execution":"x86-64 DLL executed in bounded Unicorn emulation, not native Windows or GPU hardware",
                         "unicorn_version":unicorn.__version__, "python_version":platform.python_version(),
                         "emulator_source_commit":git_revision(args.reference_root),
                         "emulator_source_sha256":digest(Path(sdk_runtime.__file__).read_bytes())},
            "secondary_reference":{"name":"gta6x independent Python entropy decoder and SDK-profile-backed reconstruction",
                         "source":"https://github.com/HolyRoses/gta6-explorer", "commit":git_revision(args.reference_root),
                         "source_files_sha256":{str(p.relative_to(args.reference_root)):digest(p.read_bytes()) for p in source_files},
                         "profile_provenance":"independently extracted from the supported SDK DLL; not fitted from the Rust outputs",
                         "profile_files_sha256":{name:digest((args.profile/name).read_bytes()) for name in ("ms_tables.bin","ms_tables.json","ms_indices.json")},
                         "independence_limit":"Python BC6H reconstruction informed the Rust implementation; the directly executed SDK decoder is the primary independent oracle. Both implementations use format dictionaries from the same SDK family."},
            "data_contract":{"output":"raw GPU-native BCn blocks in stream order, little-endian block fields; no DDS header, pixels or detiling",
                         "bc6h":"unsigned BC6H block interpretation", "codec":"normalized mode number: 1,3,4,5,6,7; rds5_codec_bits is codec << 2",
                         "dictionary_index":"0-based non-neutral preset index; initial_history_slot = dictionary_index + 1; BC1 physical ring slot = (-initial_history_slot) & 255",
                         "legacy_gta6x_history_slot":"BC3/BC4/BC5 historical storage slot = (-initial_history_slot) & 255; included to relate selected probes to the November 28 audit without changing the canonical dictionary_index convention",
                         "coverage_limit":"Named dictionary entries and codebook symbols are exercised, not a proof of complete dictionary or stream coverage. No raw dictionary files or SDK binaries are included."},
            "cases":accepted}
        write_json(output/"manifest.json",manifest)
        write_json(output/"validation.json", {"summary":{"fixtures":len(cases),"passed":len(accepted),"failed":0,
                    "blocks":sum(c["block_count"] for c in accepted),"input_bytes":sum(c["input_size"] for c in accepted),
                    "output_bytes":sum(c["output_size"] for c in accepted)},"cases":results})
        print(f"Validated {len(accepted)} fixtures",flush=True)


if __name__ == "__main__":
    main()
