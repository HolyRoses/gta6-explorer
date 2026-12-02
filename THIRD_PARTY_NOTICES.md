# Third-party notices

## bcpack-rs

The BC1 and original entropy implementation in `gta6x/bc/bcpack/decoder.py`,
`gta6x/bc/bcpack/tables.py`, `gta6x/bc/bcpack/data/bc1_window.json` and
`gta6x/bc/bcpack/data/bc1_quad_table.json` are ported from
[bcpack-rs](https://github.com/Ahmet-Dedeler/bcpack-rs) (Copyright (c) 2026
Ahmet Dedeler), licensed under MIT OR Apache-2.0. The byte-buffer entropy fast
path in `gta6x/bc/bcpack/rans_fast.py` also adapts its lookup, eager state-update
and burst scheduling, including commit `c23cf5cef7e4aa94f505734a76ebb25c42dc5621`.
The RDS5 table-termination correction in `gta6x/rds5.py` adapts the validated
sentinel, optional-zero-row and ETPF-boundary handling in `src/ttpf.rs`.
The full license texts are in
`LICENSES/bcpack-rs-MIT.txt` and `LICENSES/bcpack-rs-APACHE.txt`.

## Microsoft silicon-rans

The rANS model tables in `gta6x/bc/bcpack/tables.py` and the entropy-layer decoder
in `gta6x/bc/bcpack/decoder.py` and `gta6x/bc/bcpack/rans_fast.py` are derived
from `mdu_minirans.v` in
[microsoft/silicon-rans](https://github.com/microsoft/silicon-rans), licensed
under the MIT License, Copyright (c) Microsoft Corporation. The full notice is
in `LICENSES/bcpack-rs-THIRD_PARTY_NOTICES.md`.

## bc7decomp

`gta6x/bc/bc7.py` and `gta6x/bc/tables/bc7.py` are ported from
[bc7decomp.cpp](https://github.com/richgel999/bc7enc_rdo) by Richard Geldreich,
Jr., licensed under MIT OR public domain. The MIT text is in
`LICENSES/bc7decomp-MIT.txt`.

## bcdec

`gta6x/bc/bc6h.py` and `gta6x/bc/tables/bc6h.py` are ported from
[bcdec](https://github.com/iOrange/bcdec) by Sergii "iOrange" Kudlai, licensed
under MIT or public domain. The license text is in `LICENSES/bcdec-MIT.txt`.

## BCPack fitted data

`gta6x/bc/bcpack/data/bc1_window.json` and `gta6x/bc/bcpack/data/bc1_quad_table.json`
are the fitted BC1 preset window and quadrant codebook from bcpack-rs. They
contain codec constants, not game texture bytes.

## Native BC3/BC4/BC5 clean-room work

`gta6x/bc/bcpack/blocks.py` and `gta6x/bc/bcpack/data/bc345_tables.json` were
independently implemented/fitted from the repository specification, public
format facts and user-authorized black-box observations. Bundled table metadata records fitting counts, source-evidence limits and
provisional history entries. Local research documentation is excluded from
the published repository.

## forge9 RPF9 cipher, framing and independent streams

The native RPF9 cipher in `gta6x/rpf9_crypto.py`, encrypted buffer/key trials
and compact record layout in `gta6x/rpf9.py`, and the independent-stream model
in `gta6x/rpf9_payload.py` adapt the MIT-licensed RPF9
implementation and published format documentation from
[forge9](https://github.com/nineforge0/forge9), Copyright (c) 2026 nineforge0,
pinned to commit `4381033b41de3bcddb2ef2c267ceaa14a5ccf5e6`.
The full notice is in `LICENSES/forge9-MIT.txt`. This attribution does not cover
or authorize distribution of game key material, executable bytes or lookup
tables; those are not bundled. OpenSix is used only as an external black-box
validation reference and is not imported by the native decoder.
The descriptor/matrix framing and refined resource-size fields were checked
independently against local bytes and authored black-box observations; the
native reader does not use forge9's heuristic record-run scanner.
The type-17 primitive and CTR/range framing in `gta6x/rpf9_payload_crypto.py`
were derived independently from a caller-owned executable and authored black-box
tests, using the MIT port's runtime material provider. Its separate table profile
and key material are loaded only at runtime and are not bundled.
