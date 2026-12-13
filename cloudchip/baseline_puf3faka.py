# PUF3FAka, re-implemented from the published description.
import hashlib
import os

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cloudchip import ec
from cloudchip.fuzzy import RepetitionFuzzyExtractor
from cloudchip.progress import calc, log
from cloudchip.ropuf import TOFFOLI, RoPufDevice, fingerprint

NONCE = bytes(12)
PW_MOD = 1 << 8


def h(*parts):
    return hashlib.sha256(b"".join(p if isinstance(p, bytes) else str(p).encode() for p in parts)).digest()


def hint(*parts):
    return int.from_bytes(h(*parts), "big")


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def enc(key, plain):
    return AESGCM(h(b"K", key)).encrypt(NONCE, plain, None)


def dec(key, blob):
    return AESGCM(h(b"K", key)).decrypt(NONCE, blob, None)


class Biometric:
    def __init__(self, rng, bits=640, flip=0.02):
        self.template = rng.integers(0, 2, bits, dtype=np.uint8)
        self.flip = flip

    def read(self, rng):
        return self.template ^ (rng.random(self.template.size) < self.flip).astype(np.uint8)


class RA:
    def __init__(self):
        self.s = os.urandom(32)
        self.server_keys = {}

    def register_server(self, id_j, k_j):
        b_j = os.urandom(32)
        big_b = h(b_j, self.s)
        self.server_keys[id_j] = enc(self.s, h(big_b, k_j))
        return big_b, h(big_b, k_j)

    def register_user(self, id_i, chi_i, id_j, kmj, server):
        a_i = os.urandom(32)
        uid = h(id_i, a_i, self.s)
        mid_j = h(id_j)
        server.db[uid] = enc(kmj, id_i + chi_i + a_i)
        return a_i, uid, mid_j


class MecServer:
    def __init__(self, seed, faithful, rng):
        self.id = os.urandom(16)
        self.puf = RoPufDevice(TOFFOLI, seed)
        self.fe = RepetitionFuzzyExtractor(128, 5)
        self.faithful = faithful
        self.rng = rng
        self.challenge = 0
        self.db = {}
        self.seen = set()

    def _response(self):
        return fingerprint(self.puf, 25.0, self.rng)[0][: self.fe.response_bits]

    def register(self, ra):
        k_j, self.theta = self.fe.gen(self._response(), self.rng)
        self.big_b, kmj = ra.register_server(self.id, k_j)
        return kmj

    def respond(self, m1):
        tau, x1, s_sig, t1, r1_point = m1
        if t1 in self.seen:
            raise ValueError("replay")
        self.seen.add(t1)
        hmid = hint(h(self.id), t1) % ec.N
        x_star = ec.mul(pow(s_sig, -1, ec.N), ec.add(ec.mul(hmid), ec.mul(x1, r1_point)))
        if x_star is None or x_star[0] != x1:
            raise ValueError("signature")
        plain = dec(x_star[1].to_bytes(32, "big"), tau)
        uid = xor(plain[32:], plain[:32])
        if uid not in self.db:
            raise ValueError("unknown uid")
        k_j = self.fe.gen(self._response(), self.rng)[0] if self.faithful else self.fe.rep(self._response(), self.theta)
        log("S login", "as published: K_j = Gen(PUF) with fresh helper data" if self.faithful else "repaired: K_j = Rep(PUF, stored theta_j)", K_j=k_j)
        kmj = h(self.big_b, k_j)
        record = dec(kmj, self.db[uid])
        log("S login", "user record decrypted", uid=uid)
        id_i, chi_i, a_i = record[:16], record[16:48], record[48:]
        y = int.from_bytes(os.urandom(32), "big") % ec.N
        t2 = t1 + 1
        sk = h(id_i, h(self.id), a_i, chi_i, ec.encode(ec.mul(y, x_star)), t1, t2)
        auth = h(id_i, sk, a_i, ec.encode(r1_point), t2)
        return (auth, ec.mul(y), t2), sk


class User:
    def __init__(self, rng):
        self.id = os.urandom(16)
        self.pw = os.urandom(8)
        self.bio = Biometric(rng)
        self.fe = RepetitionFuzzyExtractor(128, 5)
        self.rng = rng
        self.t = 1000

    def register(self, ra, server, kmj):
        delta, self.theta = self.fe.gen(self.bio.read(self.rng), self.rng)
        chi = h(self.id, delta)
        a_i, uid, self.mid = ra.register_user(self.id, chi, server.id, kmj, server)
        d_i = hint(self.id, self.pw, delta) % PW_MOD
        self.d = d_i
        self.pid = xor(h(b"PID", self.id, self.pw, delta), uid)
        self.l = xor(a_i, h(self.id, d_i))

    def start(self):
        delta = self.fe.rep(self.bio.read(self.rng), self.theta)
        if hint(self.id, self.pw, delta) % PW_MOD != self.d:
            raise ValueError("login")
        uid = xor(h(b"PID", self.id, self.pw, delta), self.pid)
        x = int.from_bytes(os.urandom(32), "big") % ec.N
        r1 = int.from_bytes(os.urandom(32), "big") % ec.N
        big_x, r1_point = ec.mul(x), ec.mul(r1)
        self.t += 2
        hmid = hint(self.mid, self.t) % ec.N
        s_sig = (hmid + big_x[0] * r1) * pow(x, -1, ec.N) % ec.N
        r1_bytes = r1.to_bytes(32, "big")
        tau = enc(big_x[1].to_bytes(32, "big"), r1_bytes + xor(r1_bytes, uid))
        log("U->S M1", "X = xP, R1 = r1 P, S = (HMID_j + X1 r1) x^-1 mod q, tau = Enc_X2(r1 | r1^UID_i)", X1=big_x[0], S=s_sig, T1=self.t)
        a_i = xor(self.l, h(self.id, self.d))
        self.pending = (x, a_i, h(self.id, delta), self.t, r1_point)
        return tau, big_x[0], s_sig, self.t, r1_point

    def finish(self, m2):
        auth, y_point, t2 = m2
        x, a_i, chi, t1, r1_point = self.pending
        sk = h(self.id, self.mid, a_i, chi, ec.encode(ec.mul(x, y_point)), t1, t2)
        if auth != h(self.id, sk, a_i, ec.encode(r1_point), t2):
            raise ValueError("server auth")
        return sk


def eavesdrop(m1, m2, server_id, long_term=None):
    tau, x1, s_sig, t1, r1_point = m1
    hmid = hint(h(server_id), t1) % ec.N
    big_x = ec.mul(pow(s_sig, -1, ec.N), ec.add(ec.mul(hmid), ec.mul(x1, r1_point)))
    plain = dec(big_x[1].to_bytes(32, "big"), tau)
    r1 = int.from_bytes(plain[:32], "big")
    uid = xor(plain[32:], plain[:32])
    x = (hmid + x1 * r1) * pow(s_sig, -1, ec.N) % ec.N
    log("eavesdrop", "X* = S^-1 (HMID_j P + X1 R1) from wire values; tau decrypted with X*_2; x = (HMID_j + X1 r1) S^-1", r1=r1, UID=uid, x_matches_X=ec.mul(x) == big_x)
    sk = None
    if long_term is not None:
        id_i, a_i, chi_i = long_term
        _, y_point, t2 = m2
        sk = h(id_i, h(server_id), a_i, chi_i, ec.encode(ec.mul(x, y_point)), t1, t2)
    return {"uid": uid, "x_recovered": ec.mul(x) == big_x, "sk": sk}


def evaluate(seed, sessions=10, faithful=False):
    rng = np.random.default_rng(seed)
    ra = RA()
    server = MecServer(seed, faithful, rng)
    user = User(rng)
    kmj = server.register(ra)
    user.register(ra, server, kmj)
    record = dec(kmj, next(iter(server.db.values())))
    long_term = (record[:16], record[48:], record[16:48])
    ok, uids, x_leaks, fs_broken, errors = 0, [], 0, 0, {}
    for _ in range(sessions):
        try:
            m1 = user.start()
            m2, sk_server = server.respond(m1)
            sk_user = user.finish(m2)
        except Exception as exc:
            errors[type(exc).__name__ + ":" + str(exc)[:40]] = errors.get(type(exc).__name__ + ":" + str(exc)[:40], 0) + 1
            continue
        ok += sk_user == sk_server
        spy = eavesdrop(m1, m2, server.id, long_term)
        log("session", "completed; passive observer result", keys_agree=sk_user == sk_server, x_recovered=spy["x_recovered"], UID=spy["uid"], SK_from_long_term=spy["sk"] == sk_user)
        uids.append(spy["uid"])
        x_leaks += spy["x_recovered"]
        fs_broken += spy["sk"] == sk_user
    for e, n in errors.items():
        log("session", "failed", reason=e, count=n)
    calc("summary", "success_rate", "completed sessions / attempted", ok / sessions, completed=ok, attempted=sessions)
    calc("summary", "passive_x_recovered_rate", "sessions with x recovered / completed", x_leaks / max(1, len(uids)), recovered=x_leaks, completed=len(uids))
    calc("summary", "forward_secrecy_broken_rate", "sessions with SK recovered / completed", fs_broken / max(1, len(uids)), recovered=fs_broken)
    return {"scheme": "PUF3FAka" + (" as published" if faithful else " with stored server helper"), "seed": seed,
            "success_rate": ok / sessions, "errors": errors,
            "passive_ephemeral_x_recovered_rate": x_leaks / max(1, len(uids)),
            "linkable_sessions": len(uids) > 1 and len(set(uids)) == 1,
            "forward_secrecy_broken_rate": fs_broken / max(1, len(uids)),
            "leaked_for_fs": "IDi, ai, chi_i (RA/server-side long-term) + public transcript only"}
