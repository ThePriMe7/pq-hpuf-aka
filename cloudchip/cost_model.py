# Operation counts and primitive timings of Table 12.
import hashlib
import hmac
import os
import time

import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec as cec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cloudchip.progress import calc, log

SCHEMES = {
    "PUF-IWSN [P2]": {
        "device": {"h": 10, "fe_rep": 1, "fe_gen": 1, "puf": 3},
        "gateway": {"h": 16},
        "server": {"h": 8},
        "bytes": 1940 / 8,
        "messages": 6,
    },
    "PUF3FAka": {
        "device": {"h": 7, "pm": 3, "sym": 1, "fe_rep": 1},
        "server": {"h": 5, "pm": 5, "sym": 2, "fe_rep": 1, "puf": 1},
        "bytes": (80 + 32 + 32 + 4 + 33) + (32 + 33 + 4),
        "messages": 2,
    },
    "PQ-HPUF-AKA (ours)": {
        "device": {"h": 4, "hmac": 8, "sym": 2, "fe_rep": 1, "spuf_tmv": 1, "kem_keygen": 1, "kem_encaps": 1, "kem_decaps": 1},
        "server": {"h": 2, "hmac": 8, "sym": 4, "kem_encaps": 1, "kem_decaps": 1},
        "bytes": 3648,
        "messages": 4,
    },
}


def _time(fn, reps):
    fn()
    t0 = time.perf_counter()
    for _ in range(reps):
        fn()
    return 1e3 * (time.perf_counter() - t0) / reps


def primitives(reps=2000, kem_name="ML-KEM-768"):
    from cloudchip.fuzzy import RepetitionFuzzyExtractor
    from cloudchip.kem_backend import make_kem
    from cloudchip.keyroot import DisjointBchKeyRoot
    from cloudchip.strong_puf import XorArbiterPuf, expand_challenges

    rng = np.random.default_rng(0)
    msg = os.urandom(64)
    key = AESGCM.generate_key(256)
    aes = AESGCM(key)
    priv = cec.generate_private_key(cec.SECP256R1())
    peer = cec.generate_private_key(cec.SECP256R1()).public_key()
    kem = make_kem(kem_name, "c")
    ek, dk = kem.keygen()
    _, ct = kem.encaps(ek)
    rep = RepetitionFuzzyExtractor(128, 5)
    w = rng.integers(0, 2, rep.response_bits, dtype=np.uint8)
    _, hd = rep.gen(w, rng)
    root = DisjointBchKeyRoot(1)
    root.gen(None, 25.0, rng)
    spuf = XorArbiterPuf(7)
    challenges = expand_challenges(os.urandom(32), 256, spuf.stages)
    t = {
        "h": _time(lambda: hashlib.sha3_256(msg).digest(), reps),
        "hmac": _time(lambda: hmac.new(key, msg, hashlib.sha3_256).digest(), reps),
        "sym": _time(lambda: aes.encrypt(bytes(12), msg, None), reps),
        "pm": _time(lambda: priv.exchange(cec.ECDH(), peer), reps // 10),
        "kem_keygen": _time(kem.keygen, reps // 10),
        "kem_encaps": _time(lambda: kem.encaps(ek), reps // 10),
        "kem_decaps": _time(lambda: kem.decaps(dk, ct), reps // 10),
        "fe_gen": _time(lambda: rep.gen(w, rng), reps // 10),
        "fe_rep_rep5": _time(lambda: rep.rep(w, hd), reps // 10),
        "fe_rep_bch_25C": _time(lambda: root.rep(None, root.helper, 25.0, rng), 50),
        "puf": _time(lambda: spuf.respond(challenges, rng), reps // 10),
        "spuf_tmv": _time(lambda: [spuf.respond(challenges, rng) for _ in range(9)], reps // 20),
    }
    t["fe_rep"] = t["fe_rep_rep5"]
    for k, v in t.items():
        log("primitive", k, ms=v)
    return t


def totals(t, fe_for_ours="fe_rep_bch_25C"):
    out = {}
    for scheme, spec in SCHEMES.items():
        row = {}
        for side in ("device", "gateway", "server"):
            if side not in spec:
                continue
            ops = dict(spec[side])
            if scheme.endswith("(ours)") and "fe_rep" in ops:
                ops[fe_for_ours] = ops.pop("fe_rep")
            row[f"{side}_ms"] = sum(t[k] * n for k, n in ops.items())
            calc("model", f"{scheme} {side}_ms", " + ".join(f"{n} x {k}" for k, n in ops.items()), row[f"{side}_ms"],
                 **{k: f"{n} x {t[k]:.5f}" for k, n in ops.items()})
        row["total_ms"] = sum(v for k, v in row.items() if k.endswith("_ms"))
        row["bytes"] = spec["bytes"]
        row["messages"] = spec["messages"]
        out[scheme] = row
    return out


def measured_ours(seeds=5, sessions=50, kem_name="ML-KEM-768"):
    from cloudchip.protocol_experiments import build_pair

    dev_ms, srv_ms = [], []
    for seed in range(seeds):
        device, server = build_pair(100 + seed, kem_name, backend="c")
        for i in range(sessions + 1):
            t0 = time.perf_counter()
            m1 = device.start()
            t1 = time.perf_counter()
            m2 = server.respond(m1)
            t2 = time.perf_counter()
            m3 = device.finish(m2)
            t3 = time.perf_counter()
            m4, _ = server.update(m1["tid"], m3)
            t4 = time.perf_counter()
            device.confirm(m4)
            t5 = time.perf_counter()
            if i:
                dev_ms.append(1e3 * ((t1 - t0) + (t3 - t2) + (t5 - t4)))
                srv_ms.append(1e3 * ((t2 - t1) + (t4 - t3)))
    calc("measured", "device_ms_mean", "mean of device time per session", float(np.mean(dev_ms)), sessions=len(dev_ms))
    calc("measured", "server_ms_mean", "mean of server time per session", float(np.mean(srv_ms)), sessions=len(srv_ms))
    return {"device_ms_mean": float(np.mean(dev_ms)), "device_ms_p95": float(np.percentile(dev_ms, 95)),
            "server_ms_mean": float(np.mean(srv_ms)), "server_ms_p95": float(np.percentile(srv_ms, 95)), "n": len(dev_ms)}


def run(seed=0):
    t = primitives()
    return {"primitives_ms": t, "model_ms": totals(t), "measured_ours": measured_ours()}
