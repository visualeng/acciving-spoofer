#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tiny dependency-free RNG (no secrets/hashlib/random imports -> keeps binaries small)."""

import os


class Rng:
    def __init__(self, seed=None):
        self.s = (seed if seed is not None else int.from_bytes(os.urandom(8), "little")) & 0xFFFFFFFFFFFFFFFF
        if self.s == 0:
            self.s = 0x9E3779B97F4A7C15

    def _next(self):
        self.s = (self.s * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        return (self.s >> 16) & 0xFFFFFFFF

    def randbelow(self, n):
        if n <= 0:
            return 0
        return self._next() % n

    def randrange(self, a, b=None):
        if b is None:
            a, b = 0, a
        if b <= a:
            return a
        return a + self.randbelow(b - a)

    def choice(self, seq):
        return seq[self.randbelow(len(seq))]

    def randbits(self, k):
        if k <= 0:
            return 0
        v = 0
        bits = 0
        while bits < k:
            v = (v << 32) | self._next()
            bits += 32
        return v & ((1 << k) - 1)

    def token_hex(self, n):
        return "".join(f"{self.randbelow(256):02x}" for _ in range(n))


_default = Rng()


def randbelow(n):
    return _default.randbelow(n)


def randrange(a, b=None):
    return _default.randrange(a, b)


def choice(seq):
    return _default.choice(seq)


def randbits(k):
    return _default.randbits(k)


def token_hex(n):
    return _default.token_hex(n)


def urandom(n):
    return os.urandom(n)
