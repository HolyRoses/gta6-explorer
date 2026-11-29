"""Standard BCn previews and native BCPack reconstruction.

``decode_rgba`` previews BC1-BC7 and supported numeric texture formats.
``decode_bcpack`` reconstructs stored-order BCn blocks. A validated user-local
SDK profile or recognized compact table file enables all six BCPack codecs;
otherwise sparse fitted profiles
remain available and unknown or withdrawn observations are refused.
SDK constants and binaries are not bundled or loaded by the decoder.
"""
from __future__ import annotations

from .bcn import decode_rgba
from .bcpack import decoder as _bcpack
from .bcpack.blocks import BCPackProvisionalWarning

BCPackError = _bcpack.BCPackError

__all__ = ['decode_rgba', 'decode_bcpack', 'BCPackError', 'BCPackProvisionalWarning']


def decode_bcpack(chunk: bytes, codec: int, out_size: int, *, tables=None) -> bytes:
    """Decode codecs 1/3/4/5/6/7 to exactly out_size bytes in stored order.

    ``tables`` accepts a local profile directory; GTA6X_BCPACK_TABLES is the
    environment default. Absent profiles retain limited fitted coverage.
    Malformed streams and unsupported dependencies raise ValueError.
    """
    return _bcpack.decode_chunk(chunk, codec, out_size, tables=tables)
