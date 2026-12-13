# Collects challenge-response pairs from the silicon strong PUF.
import argparse
import json
import time

import numpy as np

from board.zcu_spuf_read import ZcuStrongPuf


def collect(bit, n, repeats, seed, out):
    rng = np.random.default_rng(seed)
    puf = ZcuStrongPuf(bit)
    cfg = rng.integers(0, 2, 2 * puf.stages * puf.chains)
    puf.configure(cfg)
    chal = rng.integers(0, 2, (n, puf.stages)).astype(np.uint8)
    resp = np.empty(n, dtype=np.uint8)
    t = time.perf_counter()
    for i in range(0, n, 256):
        resp[i:i + 256] = puf.burst(chal[i:i + 256], repeats)
    elapsed = time.perf_counter() - t
    np.savez_compressed(out, challenges=np.packbits(chal, axis=1), responses=resp, cfg=cfg.astype(np.uint8))
    return {"crps": n, "repeats": repeats, "seed": seed, "uniformity": float(resp.mean()), "seconds": elapsed, "file": out}


def reconfig(bit, n_cfg, n_chal, repeats, seed, out):
    rng = np.random.default_rng(seed)
    puf = ZcuStrongPuf(bit)
    chal = rng.integers(0, 2, (n_chal, puf.stages)).astype(np.uint8)
    cfgs = rng.integers(0, 2, (n_cfg, 2 * puf.stages * puf.chains)).astype(np.uint8)
    resp, again = [], []
    for c in cfgs:
        puf.configure(c)
        resp.append(np.concatenate([puf.burst(chal[i:i + 256], repeats) for i in range(0, n_chal, 256)]))
        again.append(np.concatenate([puf.burst(chal[i:i + 256], repeats) for i in range(0, n_chal, 256)]))
    resp, again = np.array(resp), np.array(again)
    hd = [float(np.mean(resp[i] != resp[j])) for i in range(n_cfg) for j in range(i + 1, n_cfg)]
    np.savez_compressed(out, resp=resp, again=again, cfgs=cfgs, chal=np.packbits(chal, axis=1))
    return {"configs": n_cfg, "challenges": n_chal, "repeats": repeats, "inter_config_hd_mean": float(np.mean(hd)),
            "inter_config_hd_min": float(np.min(hd)), "inter_config_hd_max": float(np.max(hd)), "identical_pairs": int(np.sum(np.array(hd) == 0)),
            "intra_config_reproducibility_mean": float(np.mean(resp == again)), "intra_config_reproducibility_min": float(np.min(np.mean(resp == again, axis=1))),
            "uniformity_mean": float(resp.mean()), "uniformity_min": float(resp.mean(1).min()), "uniformity_max": float(resp.mean(1).max())}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bit", required=True)
    ap.add_argument("--n", type=int, default=1_000_000)
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--out", required=True)
    ap.add_argument("--configs", type=int, default=0)
    a = ap.parse_args()
    if a.configs:
        print(json.dumps(reconfig(a.bit, a.configs, a.n - a.n % 256, a.repeats, a.seed, a.out)))
    else:
        print(json.dumps(collect(a.bit, a.n - a.n % 256, a.repeats, a.seed, a.out)))
