"""Native BCPack codecs and entropy inspection.

Use gta6x.bc.decode_bcpack for codec 1/3/4/5/6/7 dispatch. Complete profiles
use user-local SDK constants or a recognized external compact table file.
Bundled fitted profiles provide
limited coverage and refuse missing or withdrawn observations.
"""
from .decoder import BCPackError, decode_bc1, decode_chunk, decode_codec_symbols
from .blocks import BCPackProvisionalWarning

__all__ = ['BCPackError', 'BCPackProvisionalWarning', 'decode_bc1',
           'decode_chunk', 'decode_codec_symbols']
