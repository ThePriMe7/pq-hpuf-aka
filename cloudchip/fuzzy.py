# Code-offset fuzzy extractors (BCH and repetition).
import os
import hashlib

import numpy as np


class RepetitionFuzzyExtractor:
    def __init__(self, secret_bits, repetition):
        if repetition % 2 == 0:
            raise ValueError("repetition must be odd")
        self.secret_bits = secret_bits
        self.repetition = repetition
        self.response_bits = secret_bits * repetition

    def _encode(self, secret):
        return np.repeat(secret, self.repetition)

    def _decode(self, word):
        blocks = word.reshape(self.secret_bits, self.repetition)
        return (blocks.sum(axis=1) * 2 > self.repetition).astype(np.uint8)

    @staticmethod
    def _key(secret):
        return hashlib.sha3_256(np.packbits(secret).tobytes()).digest()

    def gen(self, response, rng):
        w = np.asarray(response[: self.response_bits], dtype=np.uint8)
        secret = rng.integers(0, 2, size=self.secret_bits, dtype=np.uint8)
        helper = w ^ self._encode(secret)
        return self._key(secret), helper

    def rep(self, response, helper):
        w = np.asarray(response[: self.response_bits], dtype=np.uint8)
        secret = self._decode(w ^ helper)
        return self._key(secret)


class _OwnCode:
    def __init__(self, code):
        self.inner, self.t = code, code.t

    def encode(self, msgs):
        return np.stack([self.inner.encode(m) for m in np.atleast_2d(msgs)])

    def decode(self, words):
        return np.stack([self.inner.decode(w) for w in np.atleast_2d(words)])


class BchFuzzyExtractor:
    def __init__(self, n, k, blocks=1, backend=None):
        backend = backend or os.environ.get("PQ_BCH", "galois")
        if backend == "galois":
            import galois

            self.code = galois.BCH(n, k)
            self.field = galois.GF(2)
        elif backend == "own" and n == 255:
            from cloudchip.bch255 import Bch255

            self.code = _OwnCode(Bch255(k))
            self.field = lambda a: np.asarray(a, dtype=np.uint8)
        elif backend == "c" and n == 255:
            from cloudchip.bch255 import Bch255C

            lib = os.environ.get("PQ_BCH_LIB")
            if not lib or not os.path.exists(lib):
                raise FileNotFoundError(f"PQ_BCH_LIB not found: {lib}")
            self.code = _OwnCode(Bch255C(k, lib))
            self.field = lambda a: np.asarray(a, dtype=np.uint8)
        else:
            raise ValueError(f"BCH backend {backend} for n={n}")
        self.backend = backend
        self.n, self.k, self.blocks = n, k, blocks
        self.t = self.code.t
        self.response_bits = n * blocks
        self.secret_bits = k * blocks

    def gen(self, response, rng):
        w = np.asarray(response[: self.response_bits], dtype=np.uint8).reshape(self.blocks, self.n)
        secret = rng.integers(0, 2, size=(self.blocks, self.k), dtype=np.uint8)
        codewords = np.array(self.code.encode(self.field(secret)), dtype=np.uint8)
        helper = w ^ codewords
        return hashlib.sha3_256(np.packbits(secret).tobytes()).digest(), helper

    def rep(self, response, helper):
        w = np.asarray(response[: self.response_bits], dtype=np.uint8).reshape(self.blocks, self.n)
        noisy = self.field(w ^ helper)
        secret = np.array(self.code.decode(noisy), dtype=np.uint8)
        return hashlib.sha3_256(np.packbits(secret).tobytes()).digest()

    def rep_batch(self, responses, helper):
        return [self.rep(r, helper) for r in responses]
