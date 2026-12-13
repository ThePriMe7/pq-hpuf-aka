# Key root on the silicon array.
import numpy as np

from cloudchip.fuzzy import BchFuzzyExtractor


class ZcuKeyRoot:
    name = "zcu104"

    def __init__(self, puf, blocks=4, enroll_reads=5, window=7500, group=2, bch_k=131):
        self.puf = puf
        self.fe = BchFuzzyExtractor(255, bch_k, blocks)
        self.group = group
        self.enroll_reads = enroll_reads
        self.window = puf.set_window(window)
        n_bits = self.fe.response_bits
        if n_bits * group > puf.pairs:
            raise ValueError(f"{n_bits} key bits need {n_bits * group} pairs, the array has {puf.pairs}")
        self.helper = None
        self.read_times = []

    def _read(self, idx):
        import time

        t = time.perf_counter()
        out = np.array([self.puf.read_pair(int(i)) for i in idx], dtype=np.int64)
        self.read_times.append(time.perf_counter() - t)
        return out

    def _enroll(self, rng):
        n_bits = self.fe.response_bits
        idx = np.arange(n_bits * self.group)
        diff = np.mean([self._read(idx) for _ in range(self.enroll_reads)], axis=0).reshape(n_bits, self.group)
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
        bits = (self._read(selected) > 0).astype(np.uint8)
        return self.fe.rep(bits, offset)
