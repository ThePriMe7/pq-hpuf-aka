# CUSUM and Shewhart baselines and traffic-shift tests.
import numpy as np

from cloudchip import sentinel as S
from cloudchip import sentinel_diag as D
from cloudchip.progress import log

CHANS = [1, 2, 3, 4]


def _streams(seed, test_kw=None):
    rng = np.random.default_rng(seed)
    tr = S.stream(60000, rng)
    va = S.stream(30000, rng)
    te = S.stream(60000, rng, **(test_kw or {}))
    return tr, va, te


def _int_cusum(cw, lam0, lam1, bits):
    gain = np.log(lam1[CHANS] / lam0[CHANS, None])
    drift = lam1[CHANS] - lam0[CHANS, None]
    scale = (2 ** (bits - 1) - 1) / np.abs(np.concatenate([gain.ravel(), drift.ravel()])).max()
    g, d = np.rint(gain * scale).astype(np.int64), np.rint(drift * scale).astype(np.int64)
    n, w, _ = cw.shape
    c = cw.astype(np.int64)
    s = np.zeros((n, len(CHANS), lam1.shape[1]), dtype=np.int64)
    top = 2 ** 23 - 1
    for t in range(w):
        s = np.minimum(np.maximum(0, s + c[:, t, CHANS, None] * g[None] - d[None]), top)
    return s.max(axis=(1, 2)).astype(np.float64)


def _page_cusum(cw, mu, sd, k, chans):
    n, w, _ = cw.shape
    s = np.zeros((n, len(chans)))
    for t in range(w):
        s = np.maximum(0.0, s + (cw[:, t, chans] - mu[chans]) / sd[chans] - k)
    return s.max(axis=1)


def _shewhart(cw, mu, sd, chans):
    return ((cw[:, :, chans] - mu[chans]) / sd[chans]).max(axis=(1, 2))


def cusum_compare(seed):
    (xtr_s, ytr_s, _), (xva_s, yva_s, kva_s), (xte_s, yte_s, kte_s) = _streams(seed)
    ctr, cva, cte = (np.rint(np.expm1(a)).astype(np.float64) for a in (xtr_s, xva_s, xte_s))
    lam0, lam1, _ = D._llr_params(ctr[ytr_s == 0])
    benign = ctr[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 1e-3
    _, yva, _, iva = S.windows(xva_s, yva_s, kva_s, 1)
    _, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    mva, mte = D._mixed(yva_s, iva), D._mixed(yte_s, ite)
    cw = {k: np.stack([c[i - S.W + 1:i + 1] for i in idx]) for k, c, idx in (("va", cva, iva), ("te", cte, ite))}
    out = {"seed": seed, "adds_per_window": int(S.W * len(CHANS) * lam1.shape[1])}
    detectors = {
        "LLR-CUSUM, float64 on CPU (non-spiking)": lambda c: D._cusum_windows(c, lam0, lam1, CHANS).max(axis=(1, 2)),
        "Page CUSUM, Gaussian, k=0.5, 4 rejection channels": lambda c: _page_cusum(c, mu, sd, 0.5, CHANS),
        "Page CUSUM, Gaussian, k=0.5, all 7 channels": lambda c: _page_cusum(c, mu, sd, 0.5, list(range(len(S.CHANNELS)))),
        "Page CUSUM, Gaussian, k=1.0, 4 rejection channels": lambda c: _page_cusum(c, mu, sd, 1.0, CHANS),
        "Shewhart z-score, 4 rejection channels": lambda c: _shewhart(c, mu, sd, CHANS),
    }
    for bits in (16, 8, 6, 4):
        detectors[f"evidence neurons, integer {bits}-bit weights (spiking form)"] = lambda c, b=bits: _int_cusum(c, lam0, lam1, b)
    scores = {}
    for name, f in detectors.items():
        sv, st = f(cw["va"]), f(cw["te"])
        scores[name] = st
        out[name] = D._both(sv, yva, mva, st, yte, kte, ite, mte)
    ref = scores["LLR-CUSUM, float64 on CPU (non-spiking)"]
    for name, st in scores.items():
        out.setdefault("rank_agreement_with_float", {})[name] = float(np.corrcoef(np.argsort(np.argsort(ref)), np.argsort(np.argsort(st)))[0, 1])
    log("r1", "cusum_compare done", seed=seed)
    return D._report(out)


def guard_shift(seed, case, **test_kw):
    base = S.stream
    calls = {"n": 0}

    def shifted(n_bins, rng, **kw):
        calls["n"] += 1
        if calls["n"] == 3:
            kw = {**kw, **test_kw}
        return base(n_bins, rng, **kw)

    S.stream = shifted
    try:
        out = D.guard(seed)
    finally:
        S.stream = base
    out["case"] = case
    out["test_kw"] = test_kw
    return out


SHIFTS = {
    "nominal": {},
    "load x0.5": {"load_scale": 0.5},
    "load x0.75": {"load_scale": 0.75},
    "load x1.5": {"load_scale": 1.5},
    "load x2": {"load_scale": 2.0},
    "bursty gamma k=4": {"burst_shape": 4.0},
    "bursty gamma k=1": {"burst_shape": 1.0},
    "bursty gamma k=0.5": {"burst_shape": 0.5},
    "attack rate x0.5": {"attack_scale": 0.5},
    "attack rate x0.25": {"attack_scale": 0.25},
    "attack rate x0.1": {"attack_scale": 0.1},
    "attack share 0.10": {"attack_share": 0.10},
    "attack share 0.05": {"attack_share": 0.05},
    "attack share 0.01": {"attack_share": 0.01},
    "bursty k=1 and attack x0.25": {"burst_shape": 1.0, "attack_scale": 0.25},
}


BENIGN = {
    "misconfigured and restored devices, rare 0.05/bin": {"rare_benign": 0.05},
    "misconfigured and restored devices, rare 0.2/bin": {"rare_benign": 0.2},
    "misconfigured and restored devices, rare 0.5/bin": {"rare_benign": 0.5},
    "clock drift, message loss 3%": {"drop": 0.03},
    "clock drift, message loss 10%": {"drop": 0.10},
    "rare 0.2/bin and loss 3% and bursty k=1": {"rare_benign": 0.2, "drop": 0.03, "burst_shape": 1.0},
}
