"""Explicit hash preimage candidates for native archive metadata.

Matching a known spelling to an entry hash does not establish an original
filename. Lookup values remain a separate native namespace.
"""
import hashlib
import json
import os
import stat

from . import names

MAX_DICTIONARY_BYTES = 64 * 1024 * 1024
MAX_DICTIONARY_ROWS = 1_000_000
MAX_ENTRY_CANDIDATES = 64
MAX_REPORT_CANDIDATES = 100_000


class NameIndex:
    def __init__(self, dictionary):
        if not isinstance(dictionary, dict):
            raise ValueError('name dictionary must be an object')
        if not any(key in dictionary for key in ('hashes64', 'hashes', 'exact')):
            raise ValueError('name dictionary has no supported hash namespaces')
        self.sha256 = None
        self.buckets = {}
        count = 0
        for category, width, algorithm, function in (
                ('hashes64', 16, 'murmur3_x64_128_low64', names.hash64),
                ('hashes', 8, 'joaat_lower', names.joaat),
                ('exact', 8, 'joaat_exact', names.joaat_exact)):
            source = dictionary.get(category, {})
            if not isinstance(source, dict):
                raise ValueError(f'name dictionary {category} must be an object')
            for key, rows in source.items():
                if (not isinstance(key, str) or len(key) != width
                        or any(c not in '0123456789abcdefABCDEF' for c in key)
                        or not isinstance(rows, list)):
                    raise ValueError('invalid name dictionary bucket')
                for row in rows:
                    count += 1
                    if count > MAX_DICTIONARY_ROWS:
                        raise ValueError('name dictionary exceeds row budget')
                    if (not isinstance(row, (tuple, list)) or len(row) != 2
                            or not all(isinstance(v, str) for v in row)
                            or not row[0] or len(row[0]) > 4096 or len(row[1]) > 4096):
                        raise ValueError('invalid name dictionary candidate')
                    text, origin = row
                    # Recheck the supplied preimage rather than treating a
                    # dictionary label as independent name evidence.
                    if f'{function(text):0{width}x}' != key.lower():
                        raise ValueError('name dictionary candidate does not hash to its bucket')
                    value = (text, origin, algorithm)
                    bucket = self.buckets.setdefault((width, key.lower()), set())
                    bucket.add(value)
                    if len(bucket) > MAX_ENTRY_CANDIDATES:
                        raise ValueError('name dictionary bucket exceeds candidate budget')

    def candidates(self, entry, lookup_hash=None):
        result = []
        for field, value, width in (('hash64', entry.get('hash64'), 16),
                                    ('hash32', entry.get('hash32'), 8),
                                    ('lookup_hash', lookup_hash, 16)):
            if value is None:
                continue
            for text, origin, algorithm in sorted(self.buckets.get((width, value.lower()), ())):
                result.append(dict(text=text, source=origin, matched_field=field,
                                   algorithm=algorithm))
                if len(result) > MAX_ENTRY_CANDIDATES:
                    raise ValueError('entry exceeds name candidate budget')
        return result


def load(path):
    """Read an explicit local dictionary without modifying it."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('name dictionary must be a regular file')
        with os.fdopen(descriptor, 'rb') as stream:
            descriptor = None
            data = stream.read(MAX_DICTIONARY_BYTES + 1)
            after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('name dictionary changed while reading')
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if len(data) > MAX_DICTIONARY_BYTES:
        raise ValueError('name dictionary exceeds byte budget')
    try:
        dictionary = json.loads(data)
    except RecursionError as error:
        raise ValueError('name dictionary nesting exceeds parser limit') from error
    index = NameIndex(dictionary)
    index.sha256 = hashlib.sha256(data).hexdigest()
    return index
