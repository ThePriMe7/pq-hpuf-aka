# Records every intermediate value of one session (Fig. 5).
import os
import json
from pathlib import Path

import numpy as np

from cloudchip.kem_backend import make_kem
from cloudchip.keyroot import make_keyroot
from cloudchip.neuro_graded import GMAX
from cloudchip.neuro_port import BETA, THR
from cloudchip.pq_hpuf_aka import TMV_VOTES, AuthError, Device, Server, h, xor
from cloudchip.ropuf import TOFFOLI
from cloudchip.strong_puf import XorArbiterPuf, expand_challenges

MODELS = os.environ.get("PQ_MODELS", "models")


def hx(b, n=8):
    return b[:n].hex()


def graded_trace(z, idx, levels):
    x = z["x_test"][idx].astype(np.float64)
    p = {k: z[k] for k in ("W1", "b1", "W2", "b2", "W3", "b3")}
    h1 = p["W1"].shape[0]
    v1, v2, v3 = np.zeros(h1), np.zeros(h1), 0.0
    o1s, o2s, v3s = [], [], []
    fire = lambda v: (v > THR, np.where(v > THR, np.maximum(1.0, np.round(np.clip(v, 0, GMAX) / GMAX * levels)), 0.0))
    for t in range(x.shape[0]):
        v1 = BETA * v1 + p["W1"] @ x[t] + p["b1"]
        s1, o1 = fire(v1)
        v1 = np.where(s1, 0.0, v1)
        v2 = BETA * v2 + p["W2"] @ o1 + p["b2"]
        s2, o2 = fire(v2)
        v2 = np.where(s2, 0.0, v2)
        v3 = BETA * v3 + float(p["W3"][0] @ o2 + p["b3"][0])
        o1s.append(o1.astype(int).tolist())
        o2s.append(o2.astype(int).tolist())
        v3s.append(v3)
    return {"input": x.astype(int).tolist(), "layer1": o1s, "layer2": o2s, "readout": v3s}


def run(device_seed=400, temp_c=70.0, out_path=None, k=131, blocks=1, group=2):
    kem = make_kem("ML-KEM-768", "c")
    server = Server(kem)
    root = make_keyroot("bch", device_seed, params=TOFFOLI, k=k, blocks=blocks, group=group)
    rec = {}
    counts_fn = root.puf.counts

    def counts_rec(t, rng, repeats=1):
        c = counts_fn(t, rng, repeats)
        rec.setdefault("counts", []).append({"temp_c": float(t), "mean": c.mean(axis=0).tolist()})
        return c

    root.puf.counts = counts_rec
    gen_fn, rep_fn = root.fe.gen, root.fe.rep

    def gen_rec(response, rng):
        key, helper = gen_fn(response, rng)
        rec["reference_bits"] = np.asarray(response).astype(int).tolist()
        rec["offset_bits"] = helper.ravel().astype(int).tolist()
        return key, helper

    def rep_rec(response, helper):
        rec["read_bits"] = np.asarray(response).astype(int).tolist()
        return rep_fn(response, helper)

    root.fe.gen, root.fe.rep = gen_rec, rep_rec
    device = Device(keyroot=root, spuf=XorArbiterPuf(device_seed + 10_000), server_ek=server.ek, kem=kem, rng=np.random.default_rng(device_seed + 20_000))
    tid0 = server.enroll(device)
    enroll_counts = rec["counts"][0]["mean"]
    selected, _ = root.helper
    rec["counts"] = []
    spuf_fn = device._spuf_key

    def spuf_rec(challenge, reconfigure=False):
        if reconfigure:
            device.spuf.reconfigure(challenge)
        ch = expand_challenges(h(b"SPUF", challenge), 256, device.spuf.stages)
        votes = np.sum([device.spuf.respond(ch, device.rng) for _ in range(TMV_VOTES)], axis=0)
        rec.setdefault("spuf", []).append({"challenge": hx(challenge, 8), "votes_first16": votes[:16].astype(int).tolist()})
        return np.packbits((votes * 2 > TMV_VOTES).astype(np.uint8)).tobytes()

    device._spuf_key = spuf_rec
    device.temp_c = temp_c
    device.precompute()
    m1 = device.start()
    p = dict(device.pending)
    read_counts = rec["counts"][0]["mean"]
    uk, ra = p["uk"], p["ra"]
    rk = xor(uk, ra)
    m2 = server.respond(m1)
    sess = dict(server.sessions[m1["tid"]])
    m3 = device.finish(m2)
    q = dict(device.pending)
    m4, sk_server = server.update(m1["tid"], m3)
    sk = device.confirm(m4)
    forged = 0
    for i in range(20):
        bad = dict(m1, c1=bytes([m1["c1"][0] ^ (i + 1)]) + m1["c1"][1:], ri=bytes(32 - 1) + bytes([i]))
        try:
            server.respond(bad)
        except AuthError:
            forged += 1
    ref = np.array(rec["reference_bits"])
    read = np.array(rec["read_bits"])
    groups = []
    for g in range(6):
        pairs = []
        for j in range(group):
            a, b = 2 * (group * g + j), 2 * (group * g + j) + 1
            pairs.append({"osc": [a, b], "enroll": [enroll_counts[a], enroll_counts[b]], "read70": [read_counts[a], read_counts[b]],
                          "diff": enroll_counts[a] - enroll_counts[b]})
        groups.append({"pairs": pairs, "chosen": int(selected[g] - group * g), "bit": int(ref[g]), "bit70": int(read[g])})
    out = {
        "device_seed": device_seed, "temp_c": temp_c, "n_osc": int(root.puf.n_ro), "n_pairs": int(root.puf.n_ro // 2), "n_bits": int(len(ref)),
        "groups": groups, "bit_errors_70": int((ref != read).sum()), "error_positions": np.nonzero(ref != read)[0].astype(int).tolist(),
        "t": int(root.fe.t), "group": int(group), "blocks": int(blocks), "reference_first64": ref[:64].tolist(), "read_first64": read[:64].tolist(), "offset_first64": rec["offset_bits"][:64],
        "U": hx(uk, 32), "R": hx(rk, 32), "A": hx(ra, 32), "A_mac": hx(p["a_mac"], 16), "A_kdf": hx(p["a_kdf"], 16),
        "spuf": rec["spuf"], "tid": hx(m1["tid"], 16), "r_D": hx(m1["ri"]), "ek_E": {"bytes": len(m1["ek_e"]), "head": hx(m1["ek_e"])},
        "c1": {"bytes": len(m1["c1"]), "head": hx(m1["c1"])}, "tag1": hx(m1["tag1"]), "K1": hx(p["k1"], 16),
        "r_S": hx(m2["rg"]), "c2": {"bytes": len(m2["c2"]), "head": hx(m2["c2"])}, "enc_challenge": {"bytes": len(m2["enc_challenge"]), "head": hx(m2["enc_challenge"])},
        "tag2": hx(m2["tag2"]), "K_hs": hx(sess["k_hs"], 16), "SK": hx(sess["sk"], 16), "SK_device_equal": sk == sk_server == sess["sk"],
        "tau": hx(sess["transcript"], 16), "next_tid": hx(sess["next_tid"], 16), "next_challenge": hx(sess["next_challenge"], 8),
        "A_next": hx(q["next"][3], 8), "enc_ra": {"bytes": len(m3["enc_ra"]), "head": hx(m3["enc_ra"])}, "tag4": hx(m4["tag4"]),
        "sizes": {"m1": sum(len(v) for v in m1.values()), "m2": sum(len(v) for v in m2.values()), "m3": sum(len(v) for v in m3.values()), "m4": sum(len(v) for v in m4.values())},
        "forged_m1_rejected": forged, "forged_m1_total": 20, "enrolled_tid": hx(tid0, 16),
    }
    out["K2"] = hx(kem.decaps(p["dk_e"], m2["c2"]), 16)
    z = np.load(Path(MODELS) / "sentinel_graded_b4_s0.npz")
    levels = int(z["levels"])
    y, k = z["y_test"], z["k_test"]
    thr = float(np.quantile(z["ref_val"][z["y_val"] == 0], 0.99))
    att = [i for i in np.nonzero((y == 1) & (z["ref_test"] > thr))[0]]
    ben = [i for i in np.nonzero((y == 0) & (z["ref_test"] < thr))[0]]
    ia = int(max(att, key=lambda i: z["x_test"][i].sum()))
    ib = int(ben[len(ben) // 2])
    out["sentinel"] = {"threshold": thr, "levels": levels, "attack_kind": int(k[ia]),
                       "attack": {**graded_trace(z, ia, levels), "score": float(z["ref_test"][ia])},
                       "benign": {**graded_trace(z, ib, levels), "score": float(z["ref_test"][ib])}}
    if out_path:
        Path(out_path).write_text(json.dumps(out))
    return out
