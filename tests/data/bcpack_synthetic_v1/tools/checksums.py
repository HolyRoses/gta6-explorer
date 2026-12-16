# Copyright (c) 2026 HolyRoses
# SPDX-License-Identifier: MIT
"""Refresh the inventory after deliberately changing this local fixture pack."""
import hashlib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
rows = []
for path in sorted(root.rglob("*")):
    if not path.is_file() or path.name == "SHA256SUMS" or "__pycache__" in path.parts or path.suffix == ".pyc":
        continue
    rows.append(hashlib.sha256(path.read_bytes()).hexdigest()+"  "+str(path.relative_to(root)))
(root/"SHA256SUMS").write_text("\n".join(rows)+"\n")
