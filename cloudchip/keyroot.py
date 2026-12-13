# Key roots built from simulated ring-oscillator pairs.
import hashlib

import numpy as np

from cloudchip.fuzzy import BchFuzzyExtractor, RepetitionFuzzyExtractor
from cloudchip.ropuf import N_CHALLENGES, TOFFOLI, RoPufDevice, fingerprint


def select_indices(challenge, count):
    seed = int.from_bytes(hashlib.sha3_256(b"WPUF-SEL" + challenge).digest()[:8], "little")
    return np.random.default_rng(seed).permutation(N_CHALLENGES)[:count]


class RepetitionKeyRoot:
    name = "rep"

    def __init__(self, device_seed, repetition=5, params=TOFFOLI):
        self.puf = RoPufDevice(params, device_seed)
        self.fe = RepetitionFuzzyExtractor(128, repetition)

    def _response(self, challenge, temp_c, rng):
        bits = fingerprint(self.puf, temp_c, rng)[0]
        return bits[select_indices(challenge, self.fe.response_bits)]

    def gen(self, challenge, temp_c, rng):
        return self.fe.gen(self._response(challenge, temp_c, rng), rng)

    def rep(self, challenge, helper, temp_c, rng):
        return self.fe.rep(self._response(challenge, temp_c, rng), helper)


class DisjointBchKeyRoot:
    name = "bch"

    def __init__(self, device_seed, group=2, n=255, k=131, blocks=1, enroll_reads=5, params=TOFFOLI):
        self.fe = BchFuzzyExtractor(n, k, blocks)
        self.group = group
        self.enroll_reads = enroll_reads
        self.puf = RoPufDevice(params, device_seed, n_ro=2 * self.fe.response_bits * group)
        self.helper = None

    def _bits(self, selected, temp_c, rng):
        counts = self.puf.counts(temp_c, rng)[0]
        return (counts[2 * selected] > counts[2 * selected + 1]).astype(np.uint8)

    def _enroll(self, rng):
        n_bits = self.fe.response_bits
        counts = self.puf.counts(25.0, rng, self.enroll_reads).mean(axis=0)
        diff = (counts[0::2] - counts[1::2]).reshape(n_bits, self.group)
        # Keep the pair with the largest margin; only its index is public.
        choice = np.argmax(np.abs(diff), axis=1)
        selected = np.arange(n_bits) * self.group + choice
        reference = (diff[np.arange(n_bits), choice] > 0).astype(np.uint8)
        uk, offset = self.fe.gen(reference, rng)
        self.helper = (selected, offset)
        return uk

    def gen(self, challenge, temp_c, rng):
        if self.helper is None:
            return self._enroll(rng), self.helper
        return self.rep(challenge, self.helper, temp_c, rng), self.helper

    def rep(self, challenge, helper, temp_c, rng):
        selected, offset = helper
        return self.fe.rep(self._bits(selected, temp_c, rng), offset)


def make_keyroot(kind, device_seed, **kwargs):
    return {"rep": RepetitionKeyRoot, "bch": DisjointBchKeyRoot}[kind](device_seed, **kwargs)
