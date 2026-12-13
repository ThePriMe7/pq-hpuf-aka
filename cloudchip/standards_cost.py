# TLS 1.3, KEMTLS, EDHOC, PQAKA and PQ-HPUF-AKA handshakes in Python.
import hashlib
import hmac
import os
import time

import numpy as np
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cloudchip.kem_backend import make_kem
from cloudchip.progress import calc, log

NONCE = bytes(12)


def h(*parts):
    return hashlib.sha3_256(b"".join(parts)).digest()


def mac(key, *parts):
    return hmac.digest(key, b"".join(parts), "sha3_256")


def hkdf(ikm, salt, info, length=64):
    prk = hmac.digest(salt, ikm, "sha3_256")
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.digest(prk, block + info + bytes([i]), "sha3_256")
        out += block
        i += 1
    return out[:length]


def xor(a, b):
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def x_pub(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def x_shared(priv, pub):
    return priv.exchange(x25519.X25519PublicKey.from_public_bytes(pub))


class Timer:
    def __init__(self):
        self.t = {"client": 0.0, "server": 0.0, "offline": 0.0}
        self.bytes = 0

    def side(self, who, fn):
        t0 = time.perf_counter()
        out = fn()
        self.t[who] += time.perf_counter() - t0
        return out

    def send(self, *fields):
        self.bytes += sum(len(f) for f in fields)


def tls13_hybrid(kem, server_sign_key, server_cert_len=600, pre=False):
    t = Timer()
    ek_e, dk_e, x_c = t.side("offline" if pre else "client", lambda: (*kem.keygen(), x25519.X25519PrivateKey.generate()))
    x_c_pub = x_pub(x_c)
    t.send(ek_e, x_c_pub, os.urandom(32))
    transcript = h(ek_e, x_c_pub)

    def server_flight():
        ss, ct = kem.encaps(ek_e)
        x_s = x25519.X25519PrivateKey.generate()
        shared = ss + x_shared(x_s, x_c_pub)
        keys = hkdf(shared, os.urandom(32), transcript)
        cert = os.urandom(server_cert_len)
        sig = server_sign_key.sign(h(transcript, ct, x_pub(x_s), cert))
        fin = mac(keys[:32], b"server finished", transcript)
        return ct, x_pub(x_s), keys, cert, sig, fin

    ct, x_s_pub, keys_s, cert, sig, fin_s = t.side("server", server_flight)
    t.send(ct, x_s_pub, os.urandom(32), cert, sig, fin_s)

    def client_finish():
        shared = kem.decaps(dk_e, ct) + x_shared(x_c, x_s_pub)
        keys = hkdf(shared, os.urandom(32), transcript)
        server_sign_key.public_key().verify(sig, h(transcript, ct, x_s_pub, cert))
        return mac(keys[:32], b"client finished", transcript)

    fin_c = t.side("client", client_finish)
    t.send(fin_c)
    return t


def kemtls(kem, server_static_ek, server_static_dk, server_cert_len=1184, pre=False):
    t = Timer()
    ek_e, dk_e = t.side("offline" if pre else "client", kem.keygen)
    t.send(ek_e, os.urandom(32))
    transcript = h(ek_e)

    def server_flight():
        ss_e, ct_e = kem.encaps(ek_e)
        return ss_e, ct_e, server_static_ek

    ss_e_s, ct_e, cert = t.side("server", server_flight)
    t.send(ct_e, cert, os.urandom(32))

    def client_auth():
        ss_e = kem.decaps(dk_e, ct_e)
        ss_s, ct_s = kem.encaps(cert)
        keys = hkdf(ss_e + ss_s, os.urandom(32), transcript)
        return ct_s, keys, mac(keys[:32], b"client finished", transcript)

    ct_s, keys_c, fin_c = t.side("client", client_auth)
    t.send(ct_s, fin_c)

    def server_finish():
        ss_s = kem.decaps(server_static_dk, ct_s)
        keys = hkdf(ss_e_s + ss_s, os.urandom(32), transcript)
        return mac(keys[:32], b"server finished", transcript)

    fin_s = t.side("server", server_finish)
    t.send(fin_s)
    return t


def edhoc_pq(kem, initiator_sk, responder_sk, pre=False):
    t = Timer()
    ek_e, dk_e = t.side("offline" if pre else "client", kem.keygen)
    c_i = os.urandom(1)
    t.send(bytes([0]), bytes([6]), ek_e, c_i)
    th1 = h(ek_e, c_i)

    def responder_msg2():
        ss, ct = kem.encaps(ek_e)
        prk = hkdf(ss, th1, b"PRK_2e")
        sig = responder_sk.sign(h(th1, ct))
        return ct, prk, sig

    ct, prk_r, sig_r = t.side("server", responder_msg2)
    t.send(ct, os.urandom(1), sig_r)
    th2 = h(th1, ct)

    def initiator_msg3():
        ss = kem.decaps(dk_e, ct)
        prk = hkdf(ss, th1, b"PRK_2e")
        responder_sk.public_key().verify(sig_r, h(th1, ct))
        sig = initiator_sk.sign(h(th2))
        return AESGCM(prk[:32]).encrypt(NONCE, sig, th2)

    m3 = t.side("client", initiator_msg3)
    t.send(m3)

    def responder_finish():
        sig = AESGCM(prk_r[:32]).decrypt(NONCE, m3, th2)
        initiator_sk.public_key().verify(sig, h(th2))
        return hkdf(prk_r, th2, b"PRK_out")

    t.side("server", responder_finish)
    return t


def pqaka(kem, hn_ek, hn_dk, supi, k_long, pre=False):
    t = Timer()

    def av_attach():
        ek_av, dk_av = kem.keygen()
        ss, c_av = kem.encaps(hn_ek)
        k = hkdf(ss, b"", b"SUCI", 32)
        body = AESGCM(k).encrypt(NONCE, supi + ek_av, b"")
        return dk_av, ek_av, c_av, body, mac(k, c_av, body)

    dk_av, ek_av, c_av, body, tag = t.side("offline" if pre else "client", av_attach)
    t.send(c_av, body, tag)

    def hn_vector():
        ss = kem.decaps(hn_dk, c_av)
        k = hkdf(ss, b"", b"SUCI", 32)
        assert mac(k, c_av, body) == tag
        plain = AESGCM(k).decrypt(NONCE, body, b"")
        ek = plain[len(supi):]
        ss_hn, rand = kem.encaps(ek)
        keys = hkdf(ss_hn + k_long, rand, b"PQK|CK|IK|AK", 128)
        sqn = os.urandom(6)
        autn = xor(sqn, keys[96:102]) + mac(keys[64:96], sqn, rand)
        xres = mac(keys[32:64], rand, b"RES")
        return rand, autn, keys, xres

    rand, autn, keys_hn, xres = t.side("server", hn_vector)
    t.send(rand, autn)

    def av_response():
        ss_hn = kem.decaps(dk_av, rand)
        keys = hkdf(ss_hn + k_long, rand, b"PQK|CK|IK|AK", 128)
        sqn = xor(autn[:6], keys[96:102])
        assert mac(keys[64:96], sqn, rand) == autn[6:]
        return mac(keys[32:64], rand, b"RES")

    res = t.side("client", av_response)
    t.send(res)
    t.side("server", lambda: hkdf(keys_hn[:32], rand, b"KSEAF", 32) if res == xres else None)
    return t


def kim_smart_home(kem, gwn_ek, gwn_dk, psk, fe, bio_template, helper, rng, pre=False):
    t = Timer()
    hid = h(b"HID", os.urandom(16))
    sid = os.urandom(16)

    ss_u, ct = t.side("offline" if pre else "client", lambda: kem.encaps(gwn_ek))

    def user_login():
        delta = fe.rep(bio_template, helper)
        sk_ud = os.urandom(32)
        v1 = AESGCM(ss_u).encrypt(NONCE, hid + sid + sk_ud, b"")
        return delta, sk_ud, v1

    _, sk_ud, v1 = t.side("client", user_login)
    t.send(ct, v1)

    def gwn_forward():
        ss = kem.decaps(gwn_dk, ct)
        plain = AESGCM(ss).decrypt(NONCE, v1, b"")
        assert plain[:32] == hid
        m2 = AESGCM(psk).encrypt(NONCE, plain[48:] + hid, b"")
        v2 = mac(sk_ud, hid, sid, b"dev")
        return ss, m2, v2

    ss_g, m2, v2 = t.side("server", gwn_forward)
    t.send(m2, v2)
    t.side("server", lambda: AESGCM(psk).decrypt(NONCE, m2, b""))
    v2_enc = t.side("server", lambda: AESGCM(ss_g).encrypt(NONCE, v2, b""))
    t.send(v2_enc)
    t.side("client", lambda: AESGCM(ss_u).decrypt(NONCE, v2_enc, b"") == mac(sk_ud, hid, sid, b"dev"))
    return t


def ours_sig(kem, sig_name, server_ek, server_dk, uk, device_pk, pre=False):
    from cloudchip import mldsa_c

    t = Timer()
    tid, tid_next, c_next = os.urandom(16), os.urandom(16), os.urandom(32)

    def device_m1():
        pk, sk = mldsa_c.keygen_from_seed(sig_name, h(b"ML-DSA-SEED", uk))
        ek_e, dk_e = kem.keygen()
        k1, c1 = kem.encaps(server_ek)
        rd = os.urandom(32)
        body = tid + rd + ek_e + c1
        return dk_e, k1, rd, ek_e, c1, body, mldsa_c.sign(sig_name, sk, body, b"M1")

    dk_e, k1_d, rd, ek_e, c1, body, sig = t.side("offline" if pre else "client", device_m1)
    t.send(tid, rd, ek_e, c1, sig)

    def server_m2():
        if not mldsa_c.verify(sig_name, device_pk, body, sig, b"M1"):
            raise ValueError("device signature")
        k1 = kem.decaps(server_dk, c1)
        k2, c2 = kem.encaps(ek_e)
        rs = os.urandom(32)
        tr = h(body, rs, c2)
        keys = hkdf(k1 + k2, rd + rs, b"PQ-HPUF-AKA-SIG" + tr, 96)
        e_s = AESGCM(keys[:32]).encrypt(NONCE, c_next + tid_next, tr + b"S2D")
        return rs, c2, e_s, mac(keys[64:], b"M2", h(body), rs, c2, e_s), keys, tr

    rs, c2, e_s, t2, keys_s, tr_s = t.side("server", server_m2)
    t.send(rs, c2, e_s, t2)

    def device_m3():
        k2 = kem.decaps(dk_e, c2)
        tr = h(body, rs, c2)
        keys = hkdf(k1_d + k2, rd + rs, b"PQ-HPUF-AKA-SIG" + tr, 96)
        if not hmac.compare_digest(t2, mac(keys[64:], b"M2", h(body), rs, c2, e_s)):
            raise ValueError("server tag")
        AESGCM(keys[:32]).decrypt(NONCE, e_s, tr + b"S2D")
        return keys, tr, mac(keys[32:64], b"M3", tr)

    keys_d, tr_d, t3 = t.side("client", device_m3)
    t.send(t3)

    def server_m4():
        if not hmac.compare_digest(t3, mac(keys_s[32:64], b"M3", tr_s)):
            raise ValueError("device confirm")
        return mac(keys_s[32:64], b"M4", tr_s)

    t4 = t.side("server", server_m4)
    t.send(t4)
    t.side("client", lambda: hmac.compare_digest(t4, mac(keys_d[32:64], b"M4", tr_d)))
    return t


def ours_session(seed, kem_name, reps, stub=False, keyroot="bch"):
    from cloudchip.protocol_experiments import build_pair

    device, server = build_pair(700 + seed, kem_name, backend="c", keyroot=keyroot)
    if stub:
        _stub_puf(device)
    puf = {"s": 0.0}
    root_rep, spuf_key = device.keyroot.rep, device._spuf_key

    def timed_rep(*a, **k):
        t = time.perf_counter()
        out = root_rep(*a, **k)
        puf["s"] += time.perf_counter() - t
        return out

    def timed_spuf(*a, **k):
        t = time.perf_counter()
        out = spuf_key(*a, **k)
        puf["s"] += time.perf_counter() - t
        return out

    device.keyroot.rep, device._spuf_key = timed_rep, timed_spuf
    dev, srv, total = [], [], None
    for i in range(reps + 1):
        if i == 1:
            puf["s"] = 0.0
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
            dev.append((t1 - t0) + (t3 - t2) + (t5 - t4))
            srv.append((t2 - t1) + (t4 - t3))
        total = sum(len(v) for m in (m1, m2, m3, m4) for v in m.values())
    client_ms = 1e3 * float(np.mean(dev))
    puf_ms = 1e3 * puf["s"] / reps
    return {"client_ms": client_ms, "client_crypto_ms": client_ms - puf_ms, "simulated_puf_bch_ms": puf_ms,
            "server_ms": 1e3 * float(np.mean(srv)), "bytes": total, "messages": 4}


def run(seed=0, reps=200, kem_name="ML-KEM-768"):
    kem = make_kem(kem_name, "c")
    sign = ed25519.Ed25519PrivateKey.generate()
    sign2 = ed25519.Ed25519PrivateKey.generate()
    s_ek, s_dk = kem.keygen()
    out = {}
    for name, fn in (
        ("TLS 1.3 X25519MLKEM768 + Ed25519 cert", lambda: tls13_hybrid(kem, sign)),
        ("KEMTLS (ML-KEM-768 ephemeral + static)", lambda: kemtls(kem, s_ek, s_dk)),
        ("EDHOC-PQ (ML-KEM-768 + Ed25519 both sides)", lambda: edhoc_pq(kem, sign, sign2)),
    ):
        fn()
        ts = [fn() for _ in range(reps)]
        out[name] = {"client_ms": 1e3 * float(np.mean([x.t["client"] for x in ts])), "server_ms": 1e3 * float(np.mean([x.t["server"] for x in ts])),
                     "bytes": ts[0].bytes, "messages": {"TLS": 3, "KEMTLS": 4, "EDHOC": 3}[name.split()[0].split("-")[0]]}
    supi, k_long = os.urandom(15), os.urandom(32)
    from cloudchip.fuzzy import RepetitionFuzzyExtractor

    fe = RepetitionFuzzyExtractor(128, 5)
    rng = np.random.default_rng(seed)
    bio = rng.integers(0, 2, fe.response_bits, dtype=np.uint8)
    _, helper = fe.gen(bio, rng)
    psk = os.urandom(32)
    for name, fn in (
        ("PQAKA [A2] (ML-KEM SUCI + ML-KEM challenge)", lambda: pqaka(kem, s_ek, s_dk, supi, k_long)),
        ("Kim et al. [A3] (ML-KEM to gateway, PSK to device)", lambda: kim_smart_home(kem, s_ek, s_dk, psk, fe, bio, helper, rng)),
    ):
        fn()
        ts = [fn() for _ in range(reps)]
        out[name] = {"client_ms": 1e3 * float(np.mean([x.t["client"] for x in ts])), "server_ms": 1e3 * float(np.mean([x.t["server"] for x in ts])),
                     "bytes": ts[0].bytes, "messages": 3}
    out["PQ-HPUF-AKA (ours)"] = ours_session(seed, kem_name, reps)
    if kem_name == "ML-KEM-768":
        from cloudchip.cost_model import measured_ours

        out["PQ-HPUF-AKA (ours), cost_model reproduction"] = measured_ours(seeds=1, sessions=reps)
    return {"seed": seed, "kem": kem_name, "reps": reps, "schemes": out,
            "note": "all with the same ML-KEM C reference, SHA3 HKDF/HMAC, one core; classical signatures Ed25519 stand in for the standards' certificates; PUF and BCH of ours simulated in Python"}


def _stub_puf(device):
    challenge = device.state.challenge
    uk = device.keyroot.rep(challenge, device.state.helper, device.temp_c, device.rng)
    device.keyroot.rep = lambda *a, **k: uk
    device._spuf_key = lambda challenge, reconfigure=False: h(b"stub-spuf", challenge)


def ours_online(seed, kem_name, reps, stub=False, keyroot="bch"):
    from cloudchip.protocol_experiments import build_pair

    device, server = build_pair(700 + seed, kem_name, backend="c", keyroot=keyroot)
    if stub:
        _stub_puf(device)
    puf = {"s": 0.0}
    root_rep, spuf_key = device.keyroot.rep, device._spuf_key

    def timed(fn):
        def run(*a, **k):
            t = time.perf_counter()
            out = fn(*a, **k)
            puf["s"] += time.perf_counter() - t
            return out
        return run

    device.keyroot.rep, device._spuf_key = timed(root_rep), timed(spuf_key)
    off, dev, srv = [], [], []
    for i in range(reps + 1):
        if i == 1:
            puf["s"] = 0.0
        t0 = time.perf_counter()
        device.precompute()
        t1 = time.perf_counter()
        m1 = device.start()
        t2 = time.perf_counter()
        m2 = server.respond(m1)
        t3 = time.perf_counter()
        m3 = device.finish(m2)
        t4 = time.perf_counter()
        m4, _ = server.update(m1["tid"], m3)
        t5 = time.perf_counter()
        device.confirm(m4)
        t6 = time.perf_counter()
        if i:
            off.append(t1 - t0)
            dev.append((t2 - t1) + (t4 - t3) + (t6 - t5))
            srv.append((t3 - t2) + (t5 - t4))
    puf_ms = 1e3 * puf["s"] / reps
    online = 1e3 * float(np.mean(dev))
    return {"offline_ms": 1e3 * float(np.mean(off)), "online_client_ms": online, "online_client_crypto_ms": online - puf_ms,
            "simulated_puf_bch_ms": puf_ms, "server_ms": 1e3 * float(np.mean(srv))}


def run_online(seed=0, reps=200, kem_name="ML-KEM-768", include_puf=True, keyroot="bch"):
    from cloudchip.fuzzy import RepetitionFuzzyExtractor

    kem = make_kem(kem_name, "c")
    sign = ed25519.Ed25519PrivateKey.generate()
    sign2 = ed25519.Ed25519PrivateKey.generate()
    s_ek, s_dk = kem.keygen()
    supi, k_long = os.urandom(15), os.urandom(32)
    fe = RepetitionFuzzyExtractor(128, 5)
    rng = np.random.default_rng(seed)
    bio = rng.integers(0, 2, fe.response_bits, dtype=np.uint8)
    _, helper = fe.gen(bio, rng)
    psk = os.urandom(32)
    schemes = {"TLS 1.3 hybrid": lambda pre: tls13_hybrid(kem, sign, pre=pre), "KEMTLS": lambda pre: kemtls(kem, s_ek, s_dk, pre=pre),
               "EDHOC-PQ": lambda pre: edhoc_pq(kem, sign, sign2, pre=pre), "PQAKA [A2]": lambda pre: pqaka(kem, s_ek, s_dk, supi, k_long, pre=pre),
               "Kim et al. [A3]": lambda pre: kim_smart_home(kem, s_ek, s_dk, psk, fe, bio, helper, rng, pre=pre)}
    from cloudchip import mldsa_c

    uk = os.urandom(32)
    for sig_name in ("ML-DSA-44", "ML-DSA-65"):
        dev_pk, _ = mldsa_c.keygen_from_seed(sig_name, h(b"ML-DSA-SEED", uk))
        schemes[f"Ours, PUF-derived {sig_name} (variant)"] = (lambda sn, pk: lambda pre: ours_sig(kem, sn, s_ek, s_dk, uk, pk, pre=pre))(sig_name, dev_pk)
    out = {}
    for name, fn in schemes.items():
        row = {}
        for pre in (False, True):
            fn(pre)
            ts = [fn(pre) for _ in range(reps)]
            key = "online" if pre else "total"
            row[f"{key}_client_ms"] = 1e3 * float(np.mean([x.t["client"] for x in ts]))
            row[f"{key}_server_ms"] = 1e3 * float(np.mean([x.t["server"] for x in ts]))
            if pre:
                row["offline_ms"] = 1e3 * float(np.mean([x.t["offline"] for x in ts]))
            row["bytes"] = ts[0].bytes
            calc("handshake", f"{name} {key}", "mean over sessions of client / server time", row[f"{key}_client_ms"], server_ms=row[f"{key}_server_ms"], sessions=reps, bytes=row["bytes"])
        out[name] = row
    if include_puf:
        out["Ours"] = {**ours_session(seed, kem_name, reps), **ours_online(seed, kem_name, reps)}
        log("handshake", "Ours, simulated PUF and BCH included", **{k: v for k, v in out["Ours"].items() if isinstance(v, float)})
    out["Ours (PUF stubbed)"] = {**ours_session(seed, kem_name, reps, stub=True, keyroot=keyroot), **ours_online(seed, kem_name, reps, stub=True, keyroot=keyroot)}
    log("handshake", "Ours, PUF and BCH stubbed (crypto only)", **{k: v for k, v in out["Ours (PUF stubbed)"].items() if isinstance(v, float)})
    return {"seed": seed, "kem": kem_name, "reps": reps, "schemes": out,
            "rule": "offline = client work whose inputs are all known before the session (own ephemeral keygen, encapsulation to a pre-installed peer key); applied to every scheme"}
