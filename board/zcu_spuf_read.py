# Driver and quality test of the silicon strong PUF.
import argparse
import json
import time

import numpy as np

ID = 0x5BF0C0DE
REG_ID, REG_STATUS, REG_CHAL_LO, REG_CHAL_HI, REG_START, REG_COUNT, REG_RAW, REG_SHAPE, REG_CFG = 0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18, 0x1C, 0x40
REG_BURST, REG_BIDX = 0x20, 0x24


class ZcuStrongPuf:
    def __init__(self, bit_path=None, base=0xA0010000, overlay=None):
        from pynq import MMIO, Overlay

        self.overlay = overlay if overlay is not None else Overlay(bit_path)
        self.mmio = MMIO(base, 0x1000)
        got = self.mmio.read(REG_ID)
        if got != ID:
            raise RuntimeError(f"strong PUF ID {got:#x}, expected {ID:#x}")
        shape = self.mmio.read(REG_SHAPE)
        self.stages, self.chains = shape & 0xFF, (shape >> 8) & 0xFF

    def configure(self, cfg_bits):
        cfg = np.asarray(cfg_bits, dtype=np.uint8).reshape(-1)
        if cfg.size != 2 * self.stages * self.chains:
            raise ValueError(f"config needs {2 * self.stages * self.chains} bits, got {cfg.size}")
        words = np.packbits(cfg.reshape(-1, 32)[:, ::-1], axis=1).view(">u4").reshape(-1)
        for k, w in enumerate(words):
            self.mmio.write(REG_CFG + 4 * k, int(w))

    def eval(self, challenge_bits, repeats=1):
        c = np.asarray(challenge_bits, dtype=np.uint8).reshape(-1)
        v = int("".join(str(int(b)) for b in c[::-1]), 2)
        self.mmio.write(REG_CHAL_LO, v & 0xFFFFFFFF)
        self.mmio.write(REG_CHAL_HI, v >> 32)
        self.mmio.write(REG_START, int(repeats))
        while not (self.mmio.read(REG_STATUS) & 0x4):
            pass
        cnt = self.mmio.read(REG_COUNT)
        return cnt & 0x1FF, self.mmio.read(REG_RAW)

    def burst(self, challenges, repeats=1):
        c = np.asarray(challenges, dtype=np.uint8)
        n = len(c)
        if not 0 < n <= 256:
            raise ValueError(f"burst of {n} challenges, limit 256")
        words = np.packbits(c[:, ::-1], axis=1).view(">u8").reshape(-1).astype(np.uint64)
        buf = np.empty(2 * n, dtype=np.uint32)
        buf[0::2] = (words & 0xFFFFFFFF).astype(np.uint32)
        buf[1::2] = (words >> 32).astype(np.uint32)
        self.mmio.array[0x800 // 4: 0x800 // 4 + 2 * n] = buf
        self.mmio.write(REG_BURST, (int(repeats) << 16) | n)
        while self.mmio.read(REG_STATUS) & 0x8:
            pass
        got = self.mmio.read(REG_BIDX)
        if got != n:
            raise RuntimeError(f"burst evaluated {got} of {n}")
        bits = np.array(self.mmio.array[0x400 // 4: 0x400 // 4 + 8], dtype=np.uint32)
        return np.unpackbits(bits.view(np.uint8), bitorder="little")[:n]

    def response(self, challenge_bits, repeats=15):
        ones, _ = self.eval(challenge_bits, repeats)
        return int(2 * ones > repeats)


class ZcuStrongPufDevice:
    def __init__(self, hw):
        self.hw = hw
        self.stages = hw.stages
        self.epoch = 0
        self.eval_count = 0

    def reconfigure(self, epoch_seed):
        import hashlib

        n = 2 * self.hw.stages * self.hw.chains
        stream = hashlib.shake_256(b"SPUF-CFG" + bytes(epoch_seed)).digest(n // 8)
        self.hw.configure(np.unpackbits(np.frombuffer(stream, dtype=np.uint8)))
        self.epoch += 1

    def respond(self, challenges, rng=None):
        out = np.concatenate([self.hw.burst(challenges[i:i + 256], 1) for i in range(0, len(challenges), 256)])
        self.eval_count += len(challenges)
        return out.astype(np.uint8)


def burst_check(bit, n_chal, seed):
    rng = np.random.default_rng(seed)
    puf = ZcuStrongPuf(bit)
    puf.configure(rng.integers(0, 2, 2 * puf.stages * puf.chains))
    chal = rng.integers(0, 2, (n_chal, puf.stages))
    single = np.array([int(2 * puf.eval(c, 31)[0] > 31) for c in chal])
    import time

    t = time.perf_counter()
    bursts = np.concatenate([puf.burst(chal[i:i + 256], 31) for i in range(0, n_chal, 256)])
    t_burst = time.perf_counter() - t
    t = time.perf_counter()
    for _ in range(20):
        puf.burst(chal[:256], 1)
    t1 = (time.perf_counter() - t) / 20
    return {"challenges": n_chal, "burst_equals_single_majority": float(np.mean(bursts == single)),
            "burst_31_ms_per_256": 1e3 * t_burst * 256 / n_chal, "burst_1_ms_per_256": 1e3 * t1}


def run(bit, n_chal, repeats, seed):
    rng = np.random.default_rng(seed)
    puf = ZcuStrongPuf(bit)
    n_cfg = 2 * puf.stages * puf.chains
    cfg_a, cfg_b = rng.integers(0, 2, n_cfg), rng.integers(0, 2, n_cfg)
    chal = rng.integers(0, 2, (n_chal, puf.stages))
    out = {"stages": puf.stages, "chains": puf.chains, "challenges": n_chal, "repeats": repeats}
    t0 = time.perf_counter()
    res = {}
    for name, cfg in (("a", cfg_a), ("b", cfg_b), ("a_again", cfg_a)):
        puf.configure(cfg)
        ones, raw = np.zeros(n_chal, int), np.zeros((n_chal, puf.chains), np.uint8)
        for i, c in enumerate(chal):
            ones[i], r = puf.eval(c, repeats)
            raw[i] = [(r >> k) & 1 for k in range(puf.chains)]
        res[name] = (ones, raw)
    out["eval_s_per_challenge"] = (time.perf_counter() - t0) / (3 * n_chal)
    p = res["a"][0] / repeats
    maj = {k: (v[0] * 2 > repeats).astype(np.uint8) for k, v in res.items()}
    out["xor_uniformity"] = float(maj["a"].mean())
    out["chain_uniformity_last_eval"] = res["a"][1].mean(axis=0).round(4).tolist()
    out["single_eval_flip_rate"] = float(np.mean(np.minimum(p, 1 - p)))
    out["fully_stable_fraction"] = float(np.mean((p == 0) | (p == 1)))
    out["majority_reproducibility_a_vs_a_again"] = float(np.mean(maj["a"] == maj["a_again"]))
    out["reconfig_hd_a_vs_b"] = float(np.mean(maj["a"] != maj["b"]))
    pb = res["b"][0] / repeats
    both = ((p == 0) | (p == 1)) & ((pb == 0) | (pb == 1))
    out["reconfig_hd_stable_only"] = float(np.mean(maj["a"][both] != maj["b"][both]))
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bit", required=True)
    ap.add_argument("--challenges", type=int, default=2000)
    ap.add_argument("--repeats", type=int, default=31)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", required=True)
    ap.add_argument("--burst-check", action="store_true")
    a = ap.parse_args()
    r = burst_check(a.bit, a.challenges, a.seed) if a.burst_check else run(a.bit, a.challenges, a.repeats, a.seed)
    json.dump(r, open(a.out, "w"), indent=1)
    print(json.dumps(r))
