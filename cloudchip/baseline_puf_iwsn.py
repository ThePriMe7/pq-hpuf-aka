# PUF-IWSN, re-implemented from the published description.
import hashlib
import os
import time

import numpy as np

from cloudchip.progress import calc, log

from cloudchip.fuzzy import RepetitionFuzzyExtractor

L = 20


def h(*parts):
    return hashlib.sha256(b"".join(parts)).digest()[:L]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def rnd():
    return os.urandom(L)


class PufIwsn:
    def __init__(self, seed, faithful=False):
        self.faithful = faithful
        self.rng = np.random.default_rng(seed)
        self.fe = RepetitionFuzzyExtractor(128, 5)
        self.wpuf_bits = self.rng.integers(0, 2, size=1024, dtype=np.uint8)
        self.spuf_key = rnd()
        self.mk_gw, self.id_gw, self.mk_j, self.id_j, self.id_i, self.pw_i = (rnd() for _ in range(6))
        self.alpha = rnd()
        self.timing = {"mu": 0.0, "gw": 0.0, "s": 0.0}

    def wpuf(self, challenge):
        idx = np.random.default_rng(int.from_bytes(h(b"W", challenge)[:8], "little")).permutation(1024)[:640]
        return self.wpuf_bits[idx]

    def spuf(self, challenge):
        return h(b"S", self.spuf_key, challenge)

    def register(self):
        tid_j, rs = rnd(), rnd()
        pid_j = h(tid_j, self.mk_gw)
        kfc = h(pid_j, rs)
        self.gw_si_j = xor(kfc, h(self.id_gw, self.mk_gw))
        self.s_o_j = xor(kfc + pid_j, h(self.id_j, self.mk_j) + h(b"2", self.id_j, self.mk_j))
        self.tid_j = tid_j
        hpw = h(self.pw_i, self.alpha)
        ca = rnd()
        cb = ca
        uk_full, hd = self.fe.gen(self.wpuf(cb), self.rng)
        uk = uk_full[:L]
        rk = self.spuf(ca)
        ra = xor(uk, rk)
        tid_i = rnd()
        hid = h(self.id_i, ra, self.mk_gw)
        x_i = h(tid_i, self.mk_gw, ra)
        self.gw_w = (hid, ca, ra)
        self.gw_x = x_i
        self.tid_i = tid_i
        self.md = {"hid": hid, "x": x_i, "rk": rk, "hd": hd, "cb": cb}

    def session(self):
        t = time.perf_counter()
        md = self.md
        ri = rnd()
        uk = self.fe.rep(self.wpuf(md["cb"]), md["hd"])[:L]
        ra = xor(uk, md["rk"])
        m1 = xor(ri, h(ra, md["x"]))
        mug = h(md["hid"], md["x"], ri, ra)
        log("MU->GW M1", "M1 = r_i ^ H(R_a|X_i), M_ug = H(HID_i|X_i|r_i|R_a)", r_i=ri, X_i_device=md["x"], M1=m1, M_ug=mug)
        self.timing["mu"] += time.perf_counter() - t

        t = time.perf_counter()
        hid, ca, ra_g = self.gw_w
        x_g = h(self.tid_i, self.mk_gw, ra_g) if self.faithful else self.gw_x
        ri_g = xor(m1, h(ra_g, x_g))
        log("GW check", "as published GW recomputes X_i = H(TID_i|MK_gw|R_a) with its current R_a" if self.faithful else "repaired: GW uses the stored X_i", X_i_gateway=x_g, X_i_device=md["x"], equal=x_g == md["x"])
        if h(hid, x_g, ri_g, ra_g) != mug:
            log("GW check", "M_ug does not verify: session rejected")
            raise ValueError("GW rejects M_u-g")
        rg, ca1 = rnd(), rnd()
        m2 = xor(rg + ca1, h(ri_g, ra_g, x_g) + h(b"2", ri_g, ra_g, x_g))
        mgu = h(hid, ri_g, rg, ra_g, x_g)
        self.timing["gw"] += time.perf_counter() - t

        t = time.perf_counter()
        mask = h(ri, ra, md["x"]) + h(b"2", ri, ra, md["x"])
        dec = xor(m2, mask)
        rg_u, ca1_u = dec[:L], dec[L:]
        if h(md["hid"], ri, rg_u, ra, md["x"]) != mgu:
            raise ValueError("MU rejects M_g-u")
        uk1_full, hd1 = self.fe.gen(self.wpuf(ca1_u), self.rng)
        rk1 = self.spuf(ca1_u)
        ra1 = xor(uk1_full[:L], rk1)
        m3 = xor(xor(xor(ra1, ri), rg_u), md["hid"])
        log("MU->GW M3", "M3 = R_a' ^ r_i ^ r_g ^ HID_i; device keeps X_i unchanged", R_a_next=ra1, M3=m3)
        hid1 = h(md["hid"], ra1)
        self.timing["mu"] += time.perf_counter() - t

        t = time.perf_counter()
        ra1_g = xor(xor(xor(m3, ri_g), rg), hid)
        hid1_g = h(hid, ra1_g)
        pid_j = h(self.tid_j, self.mk_gw)
        kfc = xor(self.gw_si_j, h(self.id_gw, self.mk_gw))
        m4 = xor(ri_g + rg, h(kfc, pid_j, self.tid_j) + h(b"2", kfc, pid_j, self.tid_j))
        mgs = h(pid_j, kfc, ri_g, rg)
        self.timing["gw"] += time.perf_counter() - t

        t = time.perf_counter()
        o = xor(self.s_o_j, h(self.id_j, self.mk_j) + h(b"2", self.id_j, self.mk_j))
        kfc_s, pid_s = o[:L], o[L:]
        d4 = xor(m4, h(kfc_s, pid_s, self.tid_j) + h(b"2", kfc_s, pid_s, self.tid_j))
        ri_s, rg_s = d4[:L], d4[L:]
        assert h(pid_s, kfc_s, ri_s, rg_s) == mgs
        rj = rnd()
        m5 = xor(rj, h(pid_s, kfc_s, rg_s))
        sk_s = h(ri_s, rg_s, rj)
        log("S->GW M5", "M5 = r_j ^ H(PID_j|KFC_j|r_g); SK = H(r_i|r_g|r_j)", r_j=rj, M5=m5, SK=sk_s)
        msg = h(pid_s, sk_s, kfc_s)
        self.timing["s"] += time.perf_counter() - t

        t = time.perf_counter()
        rj_g = xor(m5, h(pid_j, kfc, rg))
        sk_g = h(ri_g, rg, rj_g)
        assert h(pid_j, sk_g, kfc) == msg
        m6 = xor(rj_g, h(hid1_g, x_g, ri_g, rg))
        m7 = h(hid1_g, x_g, sk_g)
        self.gw_w = (hid1_g, ca1, ra1_g)
        self.timing["gw"] += time.perf_counter() - t

        t = time.perf_counter()
        rj_u = xor(m6, h(hid1, md["x"], ri, rg_u))
        sk_u = h(ri, rg_u, rj_u)
        assert h(hid1, md["x"], sk_u) == m7
        self.md = {"hid": hid1, "x": md["x"], "rk": rk1, "hd": hd1, "cb": ca1_u}
        self.timing["mu"] += time.perf_counter() - t

        transcript = {"tid_i": self.tid_i, "m1": m1, "mug": mug, "m2": m2, "mgu": mgu, "m3": m3,
                      "tid_j": self.tid_j, "m4": m4, "mgs": mgs, "m5": m5, "msg": msg, "m6": m6, "m7": m7}
        return sk_u, sk_g, sk_s, transcript


def forward_secrecy_break(proto, transcript, prior_gw_w):
    hid, ca, ra = prior_gw_w
    x = proto.gw_x
    ri = xor(transcript["m1"], h(ra, x))
    mask = h(ri, ra, x) + h(b"2", ri, ra, x)
    rg = xor(transcript["m2"], mask)[:L]
    pid_j = h(transcript["tid_j"], proto.mk_gw)
    kfc = xor(proto.gw_si_j, h(proto.id_gw, proto.mk_gw))
    rj = xor(transcript["m5"], h(pid_j, kfc, rg))
    return h(ri, rg, rj)


def evaluate(seed, sessions=20, faithful=False):
    proto = PufIwsn(seed, faithful)
    proto.register()
    ok = 0
    fs_broken = 0
    first_failure = None
    for n in range(sessions):
        prior = proto.gw_w
        try:
            sk_u, sk_g, sk_s, tr = proto.session()
        except ValueError as exc:
            first_failure = first_failure or f"session {n + 1}: {exc}"
            break
        ok += sk_u == sk_g == sk_s
        rec = forward_secrecy_break(proto, tr, prior)
        fs_broken += rec == sk_u
        log("attack", f"session {n + 1}: with MK_gw and GW records unmask r_i from M1, r_g from M2, r_j from M5, SK' = H(r_i|r_g|r_j)", SK=sk_u, SK_recovered=rec, recovered=rec == sk_u, keys_agree=sk_u == sk_g == sk_s)
    calc("summary", "success_rate", "completed sessions / attempted sessions", ok / sessions, completed=ok, attempted=sessions, first_failure=first_failure)
    calc("summary", "forward_secrecy_broken_rate", "sessions with SK recovered / attempted sessions", fs_broken / sessions, recovered=fs_broken)
    bits = {"M1": 3 * L, "M2": 3 * L, "M3": 2 * L, "M4": 3 * L, "M5": 2 * L, "M6": 2 * L}
    return {"scheme": "PUF-IWSN (Yu-Park 2026)", "faithful_as_published": faithful, "first_failure": first_failure,
            "sessions": sessions, "success_rate": ok / sessions,
            "forward_secrecy_broken_rate": fs_broken / sessions,
            "ms_per_session": {k: 1e3 * v / sessions for k, v in proto.timing.items()},
            "hash_output_bits": 8 * L, "note": "long-term secrets (MK_gw, SI_j) leaked after session recover past SK"}
