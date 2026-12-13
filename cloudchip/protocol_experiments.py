# Attack suite, forward-secrecy, fuzzing and ablation experiments on the protocol.
import copy
import time
from dataclasses import replace

import numpy as np

from cloudchip.kem_backend import make_kem
from cloudchip.progress import calc, log
from cloudchip.keyroot import make_keyroot
from cloudchip.pq_hpuf_aka import AuthError, Device, Server, run_session
from cloudchip.ropuf import TOFFOLI, RoPufDevice
from cloudchip.strong_puf import XorArbiterPuf


class TrngRefresh:
    stages = 64

    def __init__(self, seed):
        self.rng = np.random.default_rng(seed)
        self.bits = None
        self.epoch = 0

    def reconfigure(self, epoch_seed):
        self.bits = self.rng.integers(0, 2, 256).astype(np.uint8)
        self.epoch += 1

    def respond(self, challenges, rng=None):
        return self.bits[: len(challenges)].copy()


def make_refresh(kind, device_seed):
    if kind == "spuf":
        return XorArbiterPuf(device_seed + 10_000)
    if kind == "trng":
        return TrngRefresh(device_seed + 30_000)
    raise ValueError(f"refresh source {kind}")


def build_pair(device_seed, kem_name="ML-KEM-768", repetition=5, wpuf_params=None, keyroot="bch", backend="python", refresh="spuf"):
    kem = make_kem(kem_name, backend)
    server = Server(kem)
    params = wpuf_params or TOFFOLI
    root_kwargs = {"repetition": repetition, "params": params} if keyroot == "rep" else {"params": params}
    device = Device(
        keyroot=make_keyroot(keyroot, device_seed, **root_kwargs),
        spuf=make_refresh(refresh, device_seed),
        server_ek=server.ek,
        kem=kem,
        rng=np.random.default_rng(device_seed + 20_000),
    )
    server.enroll(device)
    return device, server


def sessions_at_temperature(temp_c, device_seed, sessions, kem_name, repetition=5, sigma_temp_coeff=None, keyroot="bch", backend="python"):
    params = TOFFOLI if sigma_temp_coeff is None else replace(TOFFOLI, sigma_temp_coeff=sigma_temp_coeff)
    device, server = build_pair(device_seed, kem_name, repetition, params, keyroot, backend)
    device.temp_c = temp_c
    log("setup", "device enrolled at 25 C, sessions run at temperature", temp_c=temp_c, device_seed=device_seed, kem=kem_name, keyroot=keyroot)
    outcomes = []
    sizes = None
    t_total = 0.0
    for i in range(sessions):
        t0 = time.perf_counter()
        try:
            sk_d, sk_s, sizes = run_session(device, server)
            outcomes.append("ok" if sk_d == sk_s else "key_mismatch")
        except AuthError as exc:
            outcomes.append(str(exc))
        t_total += time.perf_counter() - t0
        log("session", f"{i + 1}/{sessions}", outcome=outcomes[-1], keys_equal=outcomes[-1] == "ok", bytes=sum(sizes.values()) if sizes else None)
    calc("summary", "success_rate", "ok sessions / sessions", outcomes.count("ok") / sessions, ok=outcomes.count("ok"), sessions=sessions)
    return {
        "temp_c": temp_c,
        "device_seed": device_seed,
        "kem": kem_name,
        "keyroot": keyroot,
        "backend": backend,
        "repetition": repetition if keyroot == "rep" else None,
        "first_session_ok": outcomes[0] == "ok",
        "success_rate": outcomes.count("ok") / sessions,
        "outcomes": {o: outcomes.count(o) for o in set(outcomes)},
        "message_bytes": sizes,
        "ms_per_session": 1e3 * t_total / sessions,
    }


def _bound_builder(kem_name, keyroot, backend, refresh="spuf"):
    def builder(seed, _kem_name=None):
        return build_pair(seed, kem_name, keyroot=keyroot, backend=backend, refresh=refresh)

    return builder


def _flip(value):
    b = bytearray(value)
    b[len(b) // 2] ^= 0x01
    return bytes(b)


def _expect_fail(fn):
    try:
        fn()
    except AuthError as exc:
        return True, str(exc)
    except Exception as exc:
        return True, type(exc).__name__
    return False, "accepted"


def attack_suite(seed, kem_name="ML-KEM-768", keyroot="bch", backend="python", refresh="spuf"):
    results = {}
    build_pair = _bound_builder(kem_name, keyroot, backend, refresh)

    device, server = build_pair(seed, kem_name)
    sk_d, sk_s, sizes = run_session(device, server)
    results["honest"] = {"pass": sk_d == sk_s, "detail": sizes}

    for field in ("tid", "ri", "ek_e", "c1", "tag1"):
        device, server = build_pair(seed, kem_name)
        m1 = device.start()
        m1[field] = _flip(m1[field])
        rejected, why = _expect_fail(lambda: server.respond(m1))
        results[f"tamper_m1_{field}"] = {"pass": rejected, "detail": why}

    for field in ("rg", "c2", "enc_challenge", "tag2"):
        device, server = build_pair(seed, kem_name)
        m1 = device.start()
        m2 = server.respond(m1)
        m2[field] = _flip(m2[field])
        rejected, why = _expect_fail(lambda: device.finish(m2))
        results[f"tamper_m2_{field}"] = {"pass": rejected, "detail": why}

    device, server = build_pair(seed, kem_name)
    m1 = device.start()
    m3 = device.finish(server.respond(m1))
    m3["enc_ra"] = _flip(m3["enc_ra"])
    rejected, why = _expect_fail(lambda: server.update(m1["tid"], m3))
    results["tamper_m3"] = {"pass": rejected, "detail": why}

    device, server = build_pair(seed, kem_name)
    m1 = device.start()
    m3 = device.finish(server.respond(m1))
    m4, _ = server.update(m1["tid"], m3)
    m4["tag4"] = _flip(m4["tag4"])
    rejected, why = _expect_fail(lambda: device.confirm(m4))
    results["tamper_m4"] = {"pass": rejected, "detail": why}

    device, server = build_pair(seed, kem_name)
    m1 = device.start()
    server.respond(m1)
    rejected, why = _expect_fail(lambda: server.respond(m1))
    results["replay_m1"] = {"pass": rejected, "detail": why}

    device, server = build_pair(seed, kem_name)
    clone = copy.deepcopy(device)
    clone.keyroot.puf = RoPufDevice(TOFFOLI, seed + 999_999, n_ro=clone.keyroot.puf.n_ro)
    rejected, why = _expect_fail(lambda: server.respond(clone.start()))
    results["cloned_memory_other_chip"] = {"pass": rejected, "detail": why}

    device, server = build_pair(seed, kem_name)
    impostor = Server(make_kem(kem_name, backend))
    impostor.db = {k: v for k, v in server.db.items()}
    rejected, why = _expect_fail(lambda: device.finish(impostor.respond(device.start())))
    results["impostor_server_without_master_key"] = {"pass": rejected, "detail": why}

    device, server = build_pair(seed, kem_name)
    m1 = device.start()
    m3 = device.finish(server.respond(m1))
    server.update(m1["tid"], m3)
    try:
        sk_d, sk_s, _ = run_session(device, server)
        recovered = sk_d == sk_s
    except AuthError:
        recovered = False
    results["desync_lost_m4_recovers"] = {"pass": recovered, "detail": "next session after dropped M4"}

    device, server = build_pair(seed, kem_name)
    sk1, _, _ = run_session(device, server)
    sk2, _, _ = run_session(device, server)
    results["fresh_key_per_session"] = {"pass": sk1 != sk2, "detail": ""}

    device, server = build_pair(seed, kem_name)
    seen_tids = []
    for _ in range(5):
        seen_tids.append(device.state.tid)
        run_session(device, server)
    results["unlinkable_tid_rotation"] = {"pass": len(set(seen_tids)) == 5 and len(server.db) <= 2,
                                          "detail": f"distinct TIDs {len(set(seen_tids))}/5, server records {len(server.db)}"}

    device, server = build_pair(seed, kem_name)
    run_session(device, server)
    m1 = device.start()
    m3 = device.finish(server.respond(m1))
    server.update(m1["tid"], m3)
    stale = copy.deepcopy(device)
    try:
        run_session(stale, server)
        run_session(stale, server)
        recovered = True
    except AuthError:
        recovered = False
    results["desync_twice_after_rotation"] = {"pass": recovered, "detail": "dropped M4, then two sessions"}

    device, server = build_pair(seed, kem_name)
    calls = {"n": 0}
    original = server.kem.decaps

    def counting_decaps(dk, c):
        if dk == server.dk:
            calls["n"] += 1
        return original(dk, c)

    server.kem.decaps = counting_decaps
    try:
        rng = np.random.default_rng(seed)
        honest = device.start()
        rejected = 0
        for q in range(200):
            forged = dict(honest)
            crafted = bytearray(rng.bytes(len(honest["c1"])))
            forged["c1"] = bytes(crafted)
            forged["ri"] = rng.bytes(32)
            forged["tag1"] = rng.bytes(32)
            ok, _ = _expect_fail(lambda: server.respond(forged))
            rejected += ok
    finally:
        server.kem.decaps = original
    results["oracle_denial_200_chosen_ciphertexts"] = {"pass": calls["n"] == 0 and rejected == 200,
                                                        "detail": f"server decapsulations={calls['n']}, rejected={rejected}/200"}

    leak = helper_manipulation(seed, kem_name, backend=backend)
    results["helper_manipulation_oracle"] = {"pass": leak["bound"]["accepted"] == 0,
                                             "detail": f"bound: accepted {leak['bound']['accepted']}/{leak['bound']['trials']}; unbound: accept rate {leak['unbound']['accept_equal']:.3f} when the two pairs agree vs {leak['unbound']['accept_differ']:.3f} when they differ"}

    for name, v in results.items():
        log("case", name, passed=v["pass"], detail=v["detail"])
    log("summary", "attack suite", cases=len(results), passed=sum(v["pass"] for v in results.values()))
    return {"seed": seed, "kem": kem_name, "keyroot": keyroot, "backend": backend, "cases": results, "all_pass": all(v["pass"] for v in results.values())}


def forward_secrecy(seed, kem_name="ML-KEM-768", sessions=5, keyroot="bch", backend="python"):
    from cloudchip.pq_hpuf_aka import PROTOCOL_ID, h, hkdf, split_auth

    device, server = build_pair(seed, kem_name, keyroot=keyroot, backend=backend)
    broken = 0
    for _ in range(sessions):
        m1 = device.start()
        m2 = server.respond(m1)
        m3 = device.finish(m2)
        m4, sk = server.update(m1["tid"], m3)
        device.confirm(m4)
        leaked_k1 = server.kem.decaps(server.dk, m1["c1"])
        _, leaked_ra = server._open(m1["tid"], server.db[m1["tid"]])
        transcript = h(m1["tid"] + m1["ri"] + m1["ek_e"] + m1["c1"], m2["rg"], m2["c2"])
        guess_k2 = server.kem.decaps(server.dk, m2["c2"])
        candidate = hkdf(leaked_k1 + guess_k2 + split_auth(leaked_ra)[1], m1["ri"] + m2["rg"], PROTOCOL_ID + transcript, 96)[64:]
        broken += candidate == sk
        log("session", "leak dk_S, MK, stored A; K1 from dk_S; best K2 guess = Decaps(dk_S, c2); SK candidate = HKDF(K1|K2guess|A_k)", sk=sk, candidate=candidate, recovered=candidate == sk)
    calc("summary", "forward_secrecy_broken_rate", "sessions with SK recovered / sessions", broken / sessions, recovered=broken, sessions=sessions)
    return {"scheme": "PQ-HPUF-AKA (ours)", "sessions": sessions, "forward_secrecy_broken_rate": broken / sessions,
            "leaked": "server ML-KEM dk, master key, stored Ra, device memory",
            "note": "K2 needs the ephemeral dk_e, deleted after the session"}


def session_profile(seed, backend="c", kem_name="ML-KEM-768", reps=5):
    device, server = build_pair(seed, kem_name, backend=backend)
    rng = np.random.default_rng(seed)
    root = device.keyroot
    parts = {}
    root.rep(None, root.helper, 70.0, rng)
    run_session(device, server)

    def clock(label, fn):
        t0 = time.perf_counter()
        for _ in range(reps):
            fn()
        parts[label] = 1e3 * (time.perf_counter() - t0) / reps
        calc("timing", label, "wall time of reps / reps", parts[label], reps=reps, unit="ms")

    clock("keyroot_rep_25C", lambda: root.rep(None, root.helper, 25.0, rng))
    clock("keyroot_rep_70C", lambda: root.rep(None, root.helper, 70.0, rng))
    clock("spuf_tmv", lambda: device._spuf_key(device.state.challenge))
    clock("kem_keygen", server.kem.keygen)
    ek, dk = server.kem.keygen()
    k, c = server.kem.encaps(ek)
    clock("kem_encaps", lambda: server.kem.encaps(ek))
    clock("kem_decaps", lambda: server.kem.decaps(dk, c))
    t0 = time.perf_counter()
    for _ in range(reps):
        run_session(device, server)
    parts["full_session"] = 1e3 * (time.perf_counter() - t0) / reps
    calc("timing", "full_session", "wall time of reps / reps", parts["full_session"], reps=reps, unit="ms")
    return {"backend": backend, "ms": parts}


def _manipulate(device, server, rng, trials, margin):

    root = device.keyroot
    selected, offset = device.state.helper
    group = root.group
    counts = root.puf.counts(25.0, rng, root.enroll_reads).mean(axis=0)
    pair_bit = (counts[0::2] > counts[1::2]).astype(np.uint8)
    inject = max(root.fe.t - margin, 0)
    acc = {True: [0, 0], False: [0, 0]}
    original = device.state
    try:
        for _ in range(trials):
            i = int(rng.integers(selected.size))
            other = (selected[i] // group) * group + (selected[i] % group + 1) % group
            sel = selected.copy()
            sel[i] = other
            off = offset.copy().reshape(-1)
            pos = rng.choice(np.setdiff1d(np.arange(off.size), [i]), size=inject, replace=False)
            off[pos] ^= 1
            device.state = replace(original, helper=(sel, off.reshape(offset.shape)))
            same = bool(pair_bit[selected[i]] == pair_bit[other])
            try:
                server.respond(device.start())
                acc[same][0] += 1
            except Exception:
                pass
            acc[same][1] += 1
    finally:
        device.state = original
    return acc


def helper_manipulation(seed, kem_name="ML-KEM-768", trials=200, margin=0, backend="python"):
    import cloudchip.pq_hpuf_aka as P

    rng = np.random.default_rng(seed + 777)
    out = {}
    for tag, bind in (("bound", True), ("unbound", False)):
        P.BIND_HELPER = bind
        try:
            device, server = build_pair(seed, kem_name, backend=backend)
            acc = _manipulate(device, server, rng, trials, margin)
        finally:
            P.BIND_HELPER = True
        out[tag] = {"trials": trials, "accepted": acc[True][0] + acc[False][0],
                    "accept_equal": acc[True][0] / max(acc[True][1], 1), "accept_differ": acc[False][0] / max(acc[False][1], 1),
                    "n_equal": acc[True][1], "n_differ": acc[False][1]}
        log("case", f"helper manipulation ({tag})", **out[tag])
    return out


def _mutate(msg, rng):
    m = dict(msg)
    k = list(m)[int(rng.integers(len(m)))]
    v = m[k]
    op = int(rng.integers(4))
    if op == 0:
        m[k] = v[: int(rng.integers(len(v)))]
    elif op == 1:
        m[k] = v + rng.bytes(int(rng.integers(1, 16)))
    elif op == 2:
        m[k] = _flip(v)
    else:
        m[k] = rng.bytes(len(v))
    return m


def state_fuzz(seed, rounds=300, kem_name="ML-KEM-768", backend="python"):
    rng = np.random.default_rng(seed + 4242)
    device, server = build_pair(seed, kem_name, backend=backend)
    stats = {"rounds": rounds, "crashes": [], "key_mismatch": 0, "accepted_tampered": 0, "honest_after": 0, "ops": {}}
    old = []
    delivered = set()
    for r in range(rounds):
        op = ["honest", "dup_m1", "old_m1", "mut_m1", "mut_m2", "mut_m3", "mut_m4", "drop_m2", "drop_m4", "reorder"][int(rng.integers(10))]
        stats["ops"][op] = stats["ops"].get(op, 0) + 1
        try:
            m1 = device.start()
            old.append(m1)
            if op == "mut_m1":
                _expect_fail(lambda: server.respond(_mutate(m1, rng)))
                continue
            if op == "old_m1" and len(old) > 3:
                pick = old[int(rng.integers(len(old) - 1))]
                ok, _ = _expect_fail(lambda: server.respond(pick))
                if not ok and pick["ri"] not in delivered:
                    stats["late_undelivered_m1_accepted"] = stats.get("late_undelivered_m1_accepted", 0) + 1
                    delivered.add(pick["ri"])
                    continue
                if not ok:
                    stats["accepted_tampered"] += 1
                    stats.setdefault("accepted_ops", []).append(op)
                continue
            m2 = server.respond(m1)
            delivered.add(m1["ri"])
            if op == "dup_m1":
                ok, _ = _expect_fail(lambda: server.respond(m1))
                if not ok:
                    stats["accepted_tampered"] += 1
                    stats.setdefault("accepted_ops", []).append(op)
            if op == "drop_m2":
                continue
            if op == "mut_m2":
                ok, _ = _expect_fail(lambda: device.finish(_mutate(m2, rng)))
                if not ok:
                    stats["accepted_tampered"] += 1
                    stats.setdefault("accepted_ops", []).append(op)
                continue
            m3 = device.finish(m2)
            if op == "mut_m3":
                ok, _ = _expect_fail(lambda: server.update(m1["tid"], _mutate(m3, rng)))
                if not ok:
                    stats["accepted_tampered"] += 1
                    stats.setdefault("accepted_ops", []).append(op)
                continue
            if op == "reorder":
                _expect_fail(lambda: device.confirm({"tag4": m2["tag2"]}))
            m4, sk_s = server.update(m1["tid"], m3)
            if op == "drop_m4":
                continue
            if op == "mut_m4":
                ok, _ = _expect_fail(lambda: device.confirm(_mutate(m4, rng)))
                if not ok:
                    stats["accepted_tampered"] += 1
                    stats.setdefault("accepted_ops", []).append(op)
                continue
            sk_d = device.confirm(m4)
            stats["key_mismatch"] += int(sk_d != sk_s)
        except AuthError:
            pass
        except Exception as exc:
            stats["crashes"].append(f"round {r} {op}: {type(exc).__name__}: {exc}")
    try:
        sk_d, sk_s, _ = run_session(device, server)
        stats["honest_after"] = int(sk_d == sk_s)
    except Exception as exc:
        stats["crashes"].append(f"honest session after fuzz failed: {type(exc).__name__}: {exc}")
    stats["pass"] = not stats["crashes"] and stats["key_mismatch"] == 0 and stats["accepted_tampered"] == 0
    log("case", "state fuzz", rounds=rounds, crashes=len(stats["crashes"]), key_mismatch=stats["key_mismatch"], accepted_tampered=stats["accepted_tampered"], honest_after=stats["honest_after"])
    return stats


def trng_ablation(seed, devices=40, kem_name="ML-KEM-768", backend="python"):
    out = {"seed": seed, "devices": devices}
    for refresh in ("spuf", "trng"):
        suite = attack_suite(seed, kem_name, backend=backend, refresh=refresh)["cases"]
        out[f"{refresh}_suite_pass"] = sum(v["pass"] for v in suite.values())
        out[f"{refresh}_suite_cases"] = len(suite)
        out[f"{refresh}_suite_failed"] = sorted(k for k, v in suite.items() if not v["pass"])
        device, server = build_pair(seed, kem_name, backend=backend, refresh=refresh)
        t0 = time.perf_counter()
        for i in range(20):
            device._spuf_key(bytes([i]) * 32, reconfigure=True)
        out[f"{refresh}_refresh_ms"] = 1e3 * (time.perf_counter() - t0) / 20
    challenge = bytes(range(32))
    keys = {"spuf": [], "trng_healthy": [], "trng_same_boot_seed": []}
    for d in range(devices):
        keys["spuf"].append(np.unpackbits(np.frombuffer(Device._spuf_key(_RefreshHolder(XorArbiterPuf(seed * 1000 + d), d), challenge, True), np.uint8)))
        keys["trng_healthy"].append(np.unpackbits(np.frombuffer(Device._spuf_key(_RefreshHolder(TrngRefresh(seed * 1000 + d), d), challenge, True), np.uint8)))
        keys["trng_same_boot_seed"].append(np.unpackbits(np.frombuffer(Device._spuf_key(_RefreshHolder(TrngRefresh(seed), d), challenge, True), np.uint8)))
    for name, ks in keys.items():
        ks = np.array(ks)
        hd = [np.mean(ks[i] != ks[j]) for i in range(devices) for j in range(i + 1, devices)]
        out[f"{name}_inter_device_hd_mean"] = float(np.mean(hd))
        out[f"{name}_inter_device_hd_min"] = float(np.min(hd))
        out[f"{name}_identical_pairs"] = int(np.sum(np.array(hd) == 0))
    return out


class _RefreshHolder:
    def __init__(self, spuf, d):
        self.spuf = spuf
        self.rng = np.random.default_rng(d)
