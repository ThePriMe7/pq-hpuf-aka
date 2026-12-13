# Challenge-response sources for the modeling attacks.
import numpy as np

from cloudchip.ropuf import INVERTER, TOFFOLI, RoPufDevice
from cloudchip.strong_puf import XorArbiterPuf


class HybridP2:
    def __init__(self, seed, sram_bits=12):
        rng = np.random.default_rng(seed)
        self.sram = rng.integers(0, 2, size=1 << sram_bits, dtype=np.uint8)
        self.sram_bits = sram_bits
        self.spuf = XorArbiterPuf(seed + 1, xors=1, sigma_noise=0.0)

    def respond(self, challenges, rng=None):
        c = np.asarray(challenges, dtype=np.uint8)
        shifted = np.hstack([np.zeros((c.shape[0], 2), dtype=np.uint8), c[:, :-2]])
        weights = 1 << np.arange(self.sram_bits)
        addr = shifted[:, -self.sram_bits:] @ weights
        return self.sram[addr] ^ self.spuf.respond(c)


def make_puf(name, seed):
    if name == "apuf":
        return XorArbiterPuf(seed, xors=1, sigma_noise=0.0), 64
    if name.startswith("xor"):
        return XorArbiterPuf(seed, xors=int(name[3:]), sigma_noise=0.0), 64
    if name == "p2_hybrid":
        return HybridP2(seed), 64
    if name in ("ro_inverter", "ro_toffoli"):
        return RoPufDevice(INVERTER if name == "ro_inverter" else TOFFOLI, seed), 10
    raise KeyError(name)


def crps(name, seed, count, noise_rng=None):
    puf, n_bits = make_puf(name, seed)
    rng = np.random.default_rng(seed + 424242)
    if n_bits == 10:
        count = min(count, 1024)
        ch_int = rng.permutation(1024)[:count]
        challenges = ((ch_int[:, None] >> np.arange(10)) & 1).astype(np.uint8)
        bits, _ = puf.respond(ch_int, 25.0, noise_rng or rng)
        return challenges, bits[0], ch_int
    challenges = rng.integers(0, 2, size=(count, n_bits), dtype=np.uint8)
    return challenges, puf.respond(challenges, noise_rng), None
