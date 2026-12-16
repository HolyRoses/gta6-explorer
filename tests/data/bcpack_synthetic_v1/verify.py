#!/usr/bin/env python3
# Copyright (c) 2026 HolyRoses
# SPDX-License-Identifier: MIT
"""Verify fixture integrity/metadata and optionally replay an independent decoder."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys

MODES = {1:("bc1",8),3:("bc3",16),4:("bc4",8),5:("bc5",16),6:("bc6h",16),7:("bc7",16)}


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def read_member(root, name):
    path = PurePosixPath(name)
    if not name or path.is_absolute() or ".." in path.parts or "\\" in name:
        raise ValueError("unsafe fixture path")
    target = (root / name).resolve()
    if not target.is_relative_to(root.resolve()):
        raise ValueError("fixture path escapes pack")
    return target.read_bytes()


def validate_case(root, case):
    codec = case["codec"]
    if type(codec) is not int or codec not in MODES:
        raise ValueError("invalid codec")
    mode, block_bytes = MODES[codec]
    blocks = case["block_count"]
    if type(blocks) is not int or blocks < 2 or blocks > 1_000_000:
        raise ValueError("invalid block count")
    if case["mode"] != mode or case["block_bytes"] != block_bytes or case["rds5_codec_bits"] != codec << 2:
        raise ValueError("codec metadata mismatch")
    chunk = read_member(root,case["input"])
    expected = read_member(root,case["output"])
    symbols_raw = read_member(root,case["symbols"])
    for payload, key in ((chunk,"input"),(expected,"output"),(symbols_raw,"symbols")):
        if sha256(payload) != case[key+"_sha256"]:
            raise ValueError(key+" hash mismatch")
    if len(chunk) != case["input_size"] or case["rust_consumed_bytes"] != len(chunk):
        raise ValueError("input size/consumption mismatch")
    if len(expected) != case["output_size"] or len(expected) != blocks*block_bytes:
        raise ValueError("output size mismatch")
    rows = json.loads(symbols_raw)
    bits = case["lane_alphabet_bits"]
    if not isinstance(rows,list) or len(rows) != (16 if codec in (6,7) else 12) or len(bits) != len(rows):
        raise ValueError("wrong lane count")
    target = blocks*(block_bytes//8)
    for row, width in zip(rows,bits):
        if type(width) is not int or not 0 <= width <= 8 or len(row) != target:
            raise ValueError("wrong lane length or alphabet")
        if any(type(value) is not int or not 0 <= value < (1 << (width+1)) for value in row):
            raise ValueError("symbol outside alphabet")
    from tools.build_pack import coverage
    if coverage(case,rows) != case["coverage"]:
        raise ValueError("coverage metadata mismatch")
    if case["validation"] != {"sdk_matches_rust":True,"sdk_matches_python":True,"python_entropy_matches_authored_symbols":True}:
        raise ValueError("fixture lacks recorded three-way validation")
    return chunk,expected


def check_sums(root):
    listed = set()
    for line in (root/"SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ",1)
        if name in listed or len(digest) != 64:
            raise ValueError("invalid or duplicate checksum entry")
        listed.add(name)
        if sha256(read_member(root,name)) != digest:
            raise ValueError(f"checksum mismatch: {name}")
    actual = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()
              and p.name != "SHA256SUMS" and "__pycache__" not in p.parts and not p.name.endswith(".pyc")}
    if listed != actual:
        raise ValueError(f"checksum inventory differs: {sorted(listed ^ actual)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=Path(__file__).resolve().parent)
    parser.add_argument("--decoder-command",help='JSON argv, e.g. ["/path/oracle","decode"]; codec and output_size are appended; binary stdin/stdout')
    parser.add_argument("--reference-root",type=Path)
    parser.add_argument("--profile",type=Path)
    parser.add_argument("--sdk-dll",type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    check_sums(root)
    manifest = json.loads((root/"manifest.json").read_text())
    if manifest["format"] != "bcpack-synthetic-fixtures-v1":
        raise ValueError("unsupported fixture manifest")
    external = json.loads(args.decoder_command) if args.decoder_command else None
    if external is not None and (not isinstance(external,list) or not external or any(not isinstance(s,str) for s in external)):
        raise ValueError("decoder command must be a nonempty JSON string array")
    machine = None
    if args.reference_root:
        sys.path.insert(0,str(args.reference_root.resolve()))
        if args.sdk_dll:
            from gta6x.bc.bcpack.sdk_runtime import Machine
            if sha256(args.sdk_dll.read_bytes()) != manifest["reference"]["dll_sha256"]:
                raise ValueError("SDK identity differs from the recorded reference")
            machine = Machine(args.sdk_dll)
        if args.profile:
            from gta6x.bc.bcpack.decoder import decode_chunk
            from gta6x.bc.bcpack.ms_tables import load
            profile = load(args.profile)
    elif args.profile or args.sdk_dll:
        raise ValueError("--reference-root is required with --profile or --sdk-dll")
    ids = set()
    for case in manifest["cases"]:
        ident = case["id"]
        if ident in ids:
            raise ValueError("duplicate fixture id")
        ids.add(ident)
        chunk,expected = validate_case(root,case)
        if args.profile and decode_chunk(chunk,case["codec"],case["output_size"],tables=profile) != expected:
            raise ValueError(f"{ident}: Python replay mismatch")
        if machine and machine.decode(chunk,case["codec"],case["output_size"]) != expected:
            raise ValueError(f"{ident}: SDK replay mismatch")
        if external is not None:
            result = subprocess.run(external+[str(case["codec"]),str(case["output_size"])],input=chunk,capture_output=True,timeout=120,check=True)
            if result.stdout != expected:
                raise ValueError(f"{ident}: external decoder replay mismatch")
    print(f"PASS: {len(ids)} fixtures; hashes, sizes, coverage and file inventory verified"
          + ("; Python replay passed" if args.profile else "")
          + ("; SDK replay passed" if machine else "")
          + ("; external decoder replay passed" if external else ""))


if __name__ == "__main__":
    main()
