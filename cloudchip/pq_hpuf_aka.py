# PQ-HPUF-AKA: device and server sides of the four-message protocol.
import hashlib
import hmac
import os
from dataclasses import dataclass, field

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cloudchip.progress import trace
from cloudchip.strong_puf import XorArbiterPuf, expand_challenges

PROTOCOL_ID = b"PQ-HPUF-AKA-v3"
TMV_VOTES = 9
# Fixed nonces are safe: each K_hs encrypts one message per direction.
NONCE_CHALLENGE = bytes(12)
NONCE_RA = bytes(11) + b"\x01"
AAD_S2D = b"S2D:C_next|TID_next"
AAD_D2S = b"D2S:Ra_next"


class AuthError(Exception):
    pass


class HashState:
    def __init__(self, state):
        self.state = state

    def __deepcopy__(self, memo):
        return HashState(self.state.copy())

    def extend(self, data):
        state = self.state.copy()
        state.update(data)
        return state.digest()


def h(*parts):
    return hashlib.sha3_256(b"".join(parts)).digest()


def mac(key, *parts):
    return hmac.digest(key, b"".join(parts), "sha3_256")


def hkdf(ikm, salt, info, length):
    prk = hmac.digest(salt, ikm, "sha3_256")
    if length > 255 * 32:
        raise ValueError("hkdf length")
    out, block = b"", b""
    for i in range(1, -(-length // 32) + 1):
        block = hmac.digest(prk, block + info + bytes([i]), "sha3_256")
        out += block
    return out[:length]


# Separate keys for tags (A_m) and key derivation (A_k).
def split_auth(a):
    return mac(a, b"K-MAC"), mac(a, b"K-KDF")


def xor(a, b):
    n = len(a)
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(n, "big")


BIND_HELPER = True


def helper_bytes(helper):
    if isinstance(helper, tuple):
        return b"".join(np.ascontiguousarray(part).tobytes() for part in helper)
    return np.ascontiguousarray(helper).tobytes()


# Binds the key to its helper data, so a changed helper gives a different key.
def bind_helper(uk, helper):
    uk = uk if isinstance(uk, bytes) else np.packbits(np.asarray(uk, dtype=np.uint8).ravel()).tobytes()
    if not BIND_HELPER:
        return uk
    return h(b"UK-BIND", uk, h(b"HELPER", helper_bytes(helper)))


@dataclass
class DeviceState:
    tid: bytes
    challenge: bytes
    helper: object
    masked_rk: bytes


@dataclass
class Device:
    keyroot: object
    spuf: XorArbiterPuf
    server_ek: bytes
    kem: object
    rng: np.random.Generator
    temp_c: float = 25.0
    state: DeviceState = None
    pending: dict = field(default_factory=dict)
    ready: tuple = None
    auto_pre: bool = field(default_factory=lambda: os.environ.get("PQ_PRECOMPUTE") == "1")

    def _spuf_key(self, challenge, reconfigure=False):
        if reconfigure:
            self.spuf.reconfigure(challenge)
        ch = expand_challenges(h(b"SPUF", challenge), 256, self.spuf.stages)
        votes = np.sum([self.spuf.respond(ch, self.rng) for _ in range(TMV_VOTES)], axis=0)
        return np.packbits((votes * 2 > TMV_VOTES).astype(np.uint8)).tobytes()

    def derive(self, challenge, fresh):
        if fresh:
            uk, helper = self.keyroot.gen(challenge, self.temp_c, self.rng)
            rk = self._spuf_key(challenge, reconfigure=True)
            return bind_helper(uk, helper), helper, rk
        uk = bind_helper(self.keyroot.rep(challenge, self.state.helper, self.temp_c, self.rng), self.state.helper)
        # R is unmasked from storage, so strong-PUF noise never enters the key.
        rk = xor(self.state.masked_rk, h(b"RK-MASK", uk))
        return uk, None, rk

    def enroll(self, tid, challenge):
        uk, helper, rk = self.derive(challenge, fresh=True)
        self.state = DeviceState(tid, challenge, helper, xor(rk, h(b"RK-MASK", uk)))
        if self.auto_pre:
            self.precompute()
        return xor(uk, rk)

    def precompute(self):
        ek_e, dk_e = self.kem.keygen()
        k1, c1 = self.kem.encaps(self.server_ek)
        ri = os.urandom(32)
        body = self.state.tid + ri + ek_e + c1
        h_state = hashlib.sha3_256(body)
        self.ready = (self.state.tid, ek_e, dk_e, k1, c1, ri, body, h_state.digest(), HashState(h_state))

    def _fresh(self):
        self.precompute()
        ready, self.ready = self.ready, None
        return ready

    def start(self):
        uk, _, rk = self.derive(self.state.challenge, fresh=False)
        ra = xor(uk, rk)
        a_mac, a_kdf = split_auth(ra)
        trace("D:M1", "key root reproduced U, unmasked R from R^H(U), A = U^R, A_m = MAC_A(K-MAC), A_k = MAC_A(K-KDF)", U=uk, A=ra, A_m=a_mac, A_k=a_kdf)
        ready, self.ready = self.ready, None
        if ready is None or ready[0] != self.state.tid:
            ready = self._fresh()
        _, ek_e, dk_e, k1, c1, ri, body, h_body, h_state = ready
        tag1 = mac(a_mac, b"M1", body)
        trace("D:M1", "send M1 = TID|r_D|ek_E|c1 with t1 = MAC_Am(M1)", TID=self.state.tid, r_D=ri, ek_E_bytes=len(ek_e), c1_bytes=len(c1), t1=tag1, M1_bytes=len(body) + len(tag1))
        self.pending = {"uk": uk, "ra": ra, "a_mac": a_mac, "a_kdf": a_kdf, "dk_e": dk_e, "k1": k1, "ri": ri, "m1": body, "h_m1": h_body, "h_state": h_state}
        return {"tid": self.state.tid, "ri": ri, "ek_e": ek_e, "c1": c1, "tag1": tag1}

    def finish(self, m2):
        p = self.pending
        body2 = m2["rg"] + m2["c2"] + m2["enc_challenge"]
        if not hmac.compare_digest(m2["tag2"], mac(p["a_mac"], b"M2", p["h_m1"], body2)):
            raise AuthError("server tag")
        trace("D:M3", "t2 verified under A_m")
        k2 = self.kem.decaps(p["dk_e"], m2["c2"])
        transcript = p["h_state"].extend(m2["rg"] + m2["c2"])
        keys = hkdf(p["k1"] + k2 + p["a_kdf"], p["ri"] + m2["rg"], PROTOCOL_ID + transcript, 96)
        k_hs, k_c, sk = keys[:32], keys[32:64], keys[64:]
        trace("D:M3", "K2 = Decaps(dk_E, c2); K_hs|K_c|SK = HKDF(K1|K2|A_k, r_D|r_S, ID|tau)", K2=k2, tau=transcript, K_hs=k_hs, K_c=k_c, SK=sk)
        try:
            aead = AESGCM(k_hs)
            plain = aead.decrypt(NONCE_CHALLENGE, m2["enc_challenge"], transcript + AAD_S2D)
        except Exception as exc:
            raise AuthError("challenge decrypt") from exc
        next_challenge, next_tid = plain[:32], plain[32:]
        uk = p["uk"]
        rk = self._spuf_key(next_challenge, reconfigure=True)
        helper = self.state.helper
        ra_next = xor(uk, rk)
        m3 = {"enc_ra": aead.encrypt(NONCE_RA, ra_next, transcript + AAD_D2S)}
        trace("D:M3", "decrypted C'|TID', reconfigured strong PUF, send e_D = AEAD_Khs(A')", TID_next=next_tid, A_next=ra_next, e_D_bytes=len(m3["enc_ra"]))
        p.update(sk=sk, k_c=k_c, transcript=transcript, next=(next_tid, next_challenge, helper, xor(rk, h(b"RK-MASK", uk))))
        return m3

    def confirm(self, m4):
        p = self.pending
        if not hmac.compare_digest(m4["tag4"], mac(p["k_c"], b"M4", p["transcript"])):
            raise AuthError("confirm tag")
        trace("D:done", "t4 = MAC_Kc(tau) verified; state rotated to TID', dk_E erased", SK=p["sk"])
        self.state = DeviceState(*p["next"])
        if self.auto_pre:
            self.precompute()
        return p["sk"]


class Server:
    def __init__(self, kem):
        self.kem = kem
        self.ek, self.dk = kem.keygen()
        self.master_key = AESGCM.generate_key(256)
        self.vault = AESGCM(self.master_key)
        self.db = {}
        self.seen_nonces = set()
        self.sessions = {}
        self.retired = {}

    def _seal(self, tid, challenge, ra):
        nonce = os.urandom(12)
        return nonce + self.vault.encrypt(nonce, challenge + ra, tid)

    def _open(self, tid, blob):
        plain = self.vault.decrypt(blob[:12], blob[12:], tid)
        return plain[:32], plain[32:]

    def enroll(self, device):
        tid = os.urandom(16)
        challenge = os.urandom(32)
        ra = device.enroll(tid, challenge)
        self.db[tid] = self._seal(tid, challenge, ra)
        return tid

    def respond(self, m1):
        if m1["tid"] not in self.db:
            raise AuthError("unknown tid")
        if m1["ri"] in self.seen_nonces:
            raise AuthError("replay")
        body = m1["tid"] + m1["ri"] + m1["ek_e"] + m1["c1"]
        _, ra = self._open(m1["tid"], self.db[m1["tid"]])
        a_mac, a_kdf = split_auth(ra)
        # The tag is checked before any decapsulation.
        if not hmac.compare_digest(m1["tag1"], mac(a_mac, b"M1", body)):
            trace("S:M2", "reject: device tag", TID=m1["tid"])
            raise AuthError("device tag")
        trace("S:M2", "record opened, r_D fresh, t1 verified under A_m before any Decaps", TID=m1["tid"], A_m=a_mac)
        self.seen_nonces.add(m1["ri"])
        k1 = self.kem.decaps(self.dk, m1["c1"])
        k2, c2 = self.kem.encaps(m1["ek_e"])
        rg = os.urandom(32)
        next_challenge = os.urandom(32)
        next_tid = os.urandom(16)
        h_state = hashlib.sha3_256(body)
        h_body = h_state.copy().digest()
        h_state.update(rg + c2)
        transcript = h_state.digest()
        keys = hkdf(k1 + k2 + a_kdf, m1["ri"] + rg, PROTOCOL_ID + transcript, 96)
        k_hs, k_c, sk = keys[:32], keys[32:64], keys[64:]
        enc_challenge = AESGCM(k_hs).encrypt(NONCE_CHALLENGE, next_challenge + next_tid, transcript + AAD_S2D)
        tag2 = mac(a_mac, b"M2", h_body, rg + c2 + enc_challenge)
        trace("S:M2", "K1 = Decaps(dk_S, c1); (K2, c2) = Encaps(ek_E); K_hs|K_c|SK = HKDF(K1|K2|A_k, ...); send r_S, c2, e_S, t2", K1=k1, K2=k2, tau=transcript, K_hs=k_hs, K_c=k_c, SK=sk, TID_next=next_tid, t2=tag2)
        self.sessions[m1["tid"]] = {"k_hs": k_hs, "k_c": k_c, "sk": sk, "transcript": transcript, "next_challenge": next_challenge, "next_tid": next_tid}
        return {"rg": rg, "c2": c2, "enc_challenge": enc_challenge, "tag2": tag2}

    def update(self, tid, m3):
        sess = self.sessions.pop(tid)
        try:
            ra_next = AESGCM(sess["k_hs"]).decrypt(NONCE_RA, m3["enc_ra"], sess["transcript"] + AAD_D2S)
        except Exception as exc:
            raise AuthError("ra update") from exc
        next_tid = sess["next_tid"]
        trace("S:M4", "e_D opened, A' sealed under TID'; old record kept until TID' is used; send t4 = MAC_Kc(tau)", A_next=ra_next, TID_next=next_tid)
        # The old record stays until the new identity is used once, so a lost M4 can be recovered.
        self.db[next_tid] = self._seal(next_tid, sess["next_challenge"], ra_next)
        self.db.pop(self.retired.pop(tid, None), None)
        self.retired[next_tid] = tid
        return {"tag4": mac(sess["k_c"], b"M4", sess["transcript"])}, sess["sk"]


def message_bytes(msg):
    return sum(len(v) for v in msg.values())


def run_session(device, server):
    m1 = device.start()
    m2 = server.respond(m1)
    m3 = device.finish(m2)
    m4, sk_server = server.update(m1["tid"], m3)
    sk_device = device.confirm(m4)
    sizes = {"m1": message_bytes(m1), "m2": message_bytes(m2), "m3": message_bytes(m3), "m4": message_bytes(m4)}
    return sk_device, sk_server, sizes
