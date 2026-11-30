# bcpack-rs by Ahmet Dedeler (https://github.com/Ahmet-Dedeler, https://ahmetdedeler.com)
# Source: https://github.com/Ahmet-Dedeler/bcpack-rs
# SPDX-License-Identifier: MIT OR Apache-2.0
# If you copy, vendor or port this file, keep this header and credit bcpack-rs in your README.
# Adapted from src/rans.rs, including c23cf5cef7e4aa94f505734a76ebb25c42dc5621.
# Original entropy decoder: Copyright (c) Microsoft Corporation, MIT.
# Full licenses and notices: LICENSES/bcpack-rs-*.txt and THIRD_PARTY_NOTICES.md.
"""Byte-buffer rANS decoder with clock-preserving PROC/DRAIN bursts.

The scalar decoder remains the reference and handles callback byte sources.
This module changes neither the shared feeder nor the fragment boundary rules.
Lookup tables are built lazily from the existing public entropy models; no
additional preset data or compiled dependencies are used.
"""
from array import array
from functools import lru_cache


@lru_cache(maxsize=144)
def _table(eab, q):
    from .decoder import model
    m = model(eab, q)
    count = 1 << (eab + 1)
    symbols = bytearray(65536) if eab < 8 else array('H', [0]) * 65536
    frequencies, cumulatives = [], []
    for symbol in range(count):
        frequency, cumulative = m.forward(symbol)
        frequencies.append(frequency)
        cumulatives.append(cumulative)
        fill = (bytes([symbol]) * frequency if eab < 8
                else array('H', [symbol]) * frequency)
        symbols[cumulative:cumulative + frequency] = fill
    # Strict decoding rejects cf=0. Preserve the scalar behavior for the legacy
    # non-strict entry point as well, including its modular state arithmetic.
    symbols[0] = m.inverse(0)
    return (bytes(symbols) if eab < 8 else symbols,
            tuple(frequencies), tuple(cumulatives))


class _Lane:
    __slots__ = ('ab', 'target', 'state', 'ib', 'ib_full', 'in_rem', 'out_rem',
                 'p1', 'hdr3', 'flush', 'q', 'eab', 'lookup', 'freq', 'cf',
                 'done', 'go', 'syms', 'nbytes', 'final', 'frags', 'fragment_states')

    def __init__(self, ab, target):
        self.ab, self.target = ab, target
        self.state = self.ib = self.in_rem = self.out_rem = self.p1 = 0
        self.ib_full = self.hdr3 = self.flush = self.done = False
        self.go = True
        self.q = self.eab = 0
        self.lookup = self.freq = self.cf = None
        self.syms, self.frags, self.fragment_states = [], [], []
        self.nbytes = 0
        self.final = None


def decode_lanes_fast(data, alphabet_bits, targets, window=8, *, strict=False):
    from .decoder import (BASE_TABLE, BCPackError, L, LEGAL,
                          IDLE, HDR0, HDR1, HDR2, PROC, DRAIN)
    n = len(alphabet_bits)
    if (not 1 <= n <= 16 or len(targets) != n
            or any(type(t) is not int or t <= 0 for t in targets)
            or any(type(ab) is not int or not 0 <= ab < len(BASE_TABLE)
                   for ab in alphabet_bits)
            or type(window) is not int or not 1 <= window <= 8):
        raise BCPackError('invalid lane configuration')
    lanes = [_Lane(ab, target) for ab, target in zip(alphabet_bits, targets)]
    pending = (1 << n) - 1
    slots = proc_mask = drain_mask = needs = full = 0
    pos = cycle = last_change = state_sum = 0
    end = len(data)
    max_cycles = 64 * (sum(targets) + end) + 1000
    while cycle < max_cycles:
        # Eager state updates below correspond to the next scalar phase-0
        # handoff. Stalls freeze them, preserving feeder and lockstep clocks.
        if pending and (proc_mask | drain_mask) & pending == pending:
            min_rem = min(ln.out_rem if not (
                (ln.in_rem < 2 and ln.p1 < L)
                or (ln.state == DRAIN and ln.p1 == L)) else 0
                for i, ln in enumerate(lanes) if pending & (1 << i))
            burst = min(max(0, min_rem - 1), (end - pos) // window,
                        max_cycles - cycle)
            if burst:
                for _ in range(burst):
                    blocked = full & slots
                    requests = needs & ~blocked
                    fed = 0
                    while requests and fed < window:
                        bit = requests & -requests
                        requests -= bit
                        ln = lanes[bit.bit_length() - 1]
                        ln.ib = data[pos + fed]
                        ln.nbytes += 1
                        fed += 1
                    pos += fed
                    stalled = blocked | requests
                    run = pending & ~stalled
                    pushes = full & run
                    slots |= pushes
                    needs &= stalled
                    full &= stalled
                    stop = False
                    for i, ln in enumerate(lanes):
                        bit = 1 << i
                        if not run & bit:
                            continue
                        x = ln.p1
                        if x < L:
                            ln.in_rem -= 1
                            needs |= bit
                            x = (x << 8) | ln.ib
                        if x > L:
                            low = x & 65535
                            if strict and low == 0:
                                raise BCPackError('lane %d: reserved rANS slot zero' % i)
                            symbol = ln.lookup[low]
                            ln.syms.append(symbol)
                            ln.out_rem -= 1
                            ln.p1 = (ln.freq[symbol] * (x >> 16) + low
                                     - ln.cf[symbol]) & 0xffffffff
                            full |= bit
                        else:
                            ln.p1 = x
                        stop |= ((ln.in_rem < 2 and ln.p1 < L)
                                 or (ln.state == DRAIN and ln.p1 == L))
                    if slots & pending == pending:
                        slots = 0
                    cycle += 1
                    if fed or pushes:
                        last_change = cycle
                    elif cycle - last_change > 64:
                        raise BCPackError('no progress (stream truncated or invalid BCPack) at byte %d' % pos)
                    if stop:
                        break
                for i, ln in enumerate(lanes):
                    bit = 1 << i
                    if proc_mask & bit:
                        ln.ib_full = not bool(needs & bit)
                continue

        before, previous_states = pos, state_sum
        blocked = full & slots
        requests = needs & ~blocked
        feed_end = min(pos + window, end)
        while requests and pos < feed_end:
            bit = requests & -requests
            requests -= bit
            ln = lanes[bit.bit_length() - 1]
            ln.ib = data[pos]
            ln.ib_full = True
            ln.nbytes += 1
            pos += 1
        stalled = blocked | requests
        pushes = full & ~stalled
        slots |= pushes
        needs &= stalled
        full &= stalled
        for i, ln in enumerate(lanes):
            bit = 1 << i
            if not pending & ~stalled & bit:
                continue
            st = ln.state
            if st in (PROC, DRAIN):
                x = ln.p1
                take = st == PROC and x < L
                if take:
                    x = (x << 8) | ln.ib
                    ln.in_rem -= 1
                    ln.ib_full = False
                nsf = x > L and ln.out_rem > 0
                ln.p1 = x
                if nsf:
                    low = x & 65535
                    if strict and low == 0:
                        raise BCPackError('lane %d: reserved rANS slot zero' % i)
                    symbol = ln.lookup[low]
                    ln.syms.append(symbol)
                    ln.out_rem -= 1
                    ln.p1 = (ln.freq[symbol] * (x >> 16) + low
                             - ln.cf[symbol]) & 0xffffffff
                    full |= bit
                if st == PROC and ln.in_rem:
                    if take:
                        needs |= bit
                    continue
                if st == DRAIN and x > L:
                    continue
                if st == DRAIN and strict and ln.flush and x not in LEGAL:
                    raise BCPackError('lane %d: flushed fragment did not converge' % i)
                if st == PROC and ln.out_rem == 0:
                    ln.fragment_states.append(ln.p1)
                elif st == DRAIN or x == L:
                    ln.fragment_states.append(x)
                if ln.out_rem == 0:
                    ln.done = True
                    ln.state = IDLE
                    ln.final = ln.p1
                elif st == PROC and x != L:
                    ln.state = DRAIN
                else:
                    ln.state = HDR0
                    if ln.flush:
                        ln.p1 = 0
                if st == PROC:
                    proc_mask &= ~bit
                    if ln.state == DRAIN:
                        drain_mask |= bit
                else:
                    drain_mask &= ~bit
            elif st == IDLE:
                if ln.go:
                    ln.go = False
                    ln.state = HDR0
                    ln.out_rem = ln.target
                    ln.p1 = 0
            elif st == HDR0:
                b = ln.ib
                ln.ib_full = False
                ln.in_rem = 0
                ln.state = HDR1
                ln.q = b & 15
                ln.hdr3 = bool(b & 32)
                ln.flush = bool(b & 16)
                e = ln.ab - (b >> 6)
                if strict and not 0 <= e < len(BASE_TABLE):
                    raise BCPackError('lane %d: unsupported symbol width %d' % (i, e + 1))
                e &= 15
                ln.eab = e if e < 10 else 9
                ln.frags.append([b, None])
                if ln.eab > 8:
                    raise BCPackError('lane %d: header selects alphabet index %d' % (i, ln.eab))
            elif st == HDR1:
                ln.ib_full = False
                ln.lookup, ln.freq, ln.cf = _table(ln.eab, ln.q)
                if ln.hdr3:
                    ln.in_rem = ln.ib
                    ln.state = HDR2
                else:
                    ln.in_rem = ln.ib + 1
                    ln.frags[-1][1] = ln.in_rem
                    ln.state = PROC
                    proc_mask |= bit
            elif st == HDR2:
                ln.ib_full = False
                ln.in_rem = (ln.ib << 8 | ln.in_rem) + 257
                ln.frags[-1][1] = ln.in_rem
                ln.state = PROC
                proc_mask |= bit
            state_sum += ln.state - st
            if ln.done and not full & bit:
                pending &= ~bit
            if not ln.ib_full and (ln.state in (HDR0, HDR1, HDR2)
                                  or ln.state == PROC and ln.in_rem > 0):
                needs |= bit
        if slots & pending == pending:
            slots = 0
        cycle += 1
        if not pending:
            bad = [i for i, ln in enumerate(lanes) if ln.final not in LEGAL]
            if bad:
                raise BCPackError('lanes %s ended in an illegal state' % bad)
            if strict:
                for i, ln in enumerate(lanes):
                    if (len(ln.syms) != ln.target or ln.out_rem != 0
                            or ln.in_rem != 0 or ln.ib_full
                            or len(ln.frags) != len(ln.fragment_states)):
                        raise BCPackError('lane %d: element/byte count mismatch' % i)
            return dict(syms=[ln.syms for ln in lanes], consumed=pos, cycles=cycle, order=[],
                        lanes=[dict(nbytes=ln.nbytes, final=ln.final, frags=ln.frags,
                                    fragment_states=ln.fragment_states) for ln in lanes])
        if cycle == 1 or pos != before or pushes or state_sum != previous_states:
            last_change = cycle
        elif cycle - last_change > 64:
            raise BCPackError('no progress (stream truncated or invalid BCPack) at byte %d' % pos)
    raise BCPackError('cycle limit reached')
