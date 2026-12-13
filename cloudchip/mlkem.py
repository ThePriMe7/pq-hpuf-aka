# ML-KEM (FIPS 203) in Python.
import hashlib
import hmac
import os
from dataclasses import dataclass

from cloudchip.kyber_math import N, Q, intt, multiply_ntts, ntt


@dataclass(frozen=True)
class MlKemParams:
    name: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int


ML_KEM_512 = MlKemParams("ML-KEM-512", 2, 3, 2, 10, 4)
ML_KEM_768 = MlKemParams("ML-KEM-768", 3, 2, 2, 10, 4)
ML_KEM_1024 = MlKemParams("ML-KEM-1024", 4, 2, 2, 11, 5)
PARAMS = {p.name: p for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}


def hash_h(data):
    return hashlib.sha3_256(data).digest()


def hash_g(data):
    d = hashlib.sha3_512(data).digest()
    return d[:32], d[32:]


def hash_j(data):
    return hashlib.shake_256(data).digest(32)


def prf(eta, seed, nonce):
    return hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)


def byte_encode(coeffs, d):
    bits = 0
    nbits = 0
    out = bytearray()
    for c in coeffs:
        bits |= (c & ((1 << d) - 1)) << nbits
        nbits += d
        while nbits >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8
    return bytes(out)


def byte_decode(data, d):
    modulus = (1 << d) if d < 12 else Q
    value = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    return [((value >> (d * i)) & mask) % modulus for i in range(N)]


def compress(x, d):
    return ((x << d) + Q // 2) // Q & ((1 << d) - 1)


def decompress(y, d):
    return (Q * y + (1 << (d - 1))) >> d


def sample_ntt(seed):
    length = 840
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        a = []
        pos = 0
        while len(a) < N and pos + 3 <= length:
            c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
            pos += 3
            d1 = c0 + 256 * (c1 & 0x0F)
            d2 = (c1 >> 4) + 16 * c2
            if d1 < Q:
                a.append(d1)
            if d2 < Q and len(a) < N:
                a.append(d2)
        if len(a) == N:
            return a
        length *= 2


def sample_cbd(data, eta):
    bits = int.from_bytes(data, "little")
    f = []
    for i in range(N):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def generate_matrix(rho, k):
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


def dot_ntt(row, vec):
    acc = [0] * N
    for a, b in zip(row, vec):
        acc = poly_add(acc, multiply_ntts(a, b))
    return acc


def kpke_keygen(p, d):
    rho, sigma = hash_g(d + bytes([p.k]))
    a_hat = generate_matrix(rho, p.k)
    nonce = 0
    s = []
    for _ in range(p.k):
        s.append(sample_cbd(prf(p.eta1, sigma, nonce), p.eta1))
        nonce += 1
    e = []
    for _ in range(p.k):
        e.append(sample_cbd(prf(p.eta1, sigma, nonce), p.eta1))
        nonce += 1
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = [poly_add(dot_ntt(a_hat[i], s_hat), e_hat[i]) for i in range(p.k)]
    ek = b"".join(byte_encode(t, 12) for t in t_hat) + rho
    dk = b"".join(byte_encode(x, 12) for x in s_hat)
    return ek, dk


def kpke_encrypt(p, ek, m, r, trace=None):
    t_hat = [byte_decode(ek[384 * i: 384 * (i + 1)], 12) for i in range(p.k)]
    rho = ek[384 * p.k:]
    a_hat = generate_matrix(rho, p.k)
    nonce = 0
    y = []
    for _ in range(p.k):
        y.append(sample_cbd(prf(p.eta1, r, nonce), p.eta1))
        nonce += 1
    e1 = []
    for _ in range(p.k):
        e1.append(sample_cbd(prf(p.eta2, r, nonce), p.eta2))
        nonce += 1
    e2 = sample_cbd(prf(p.eta2, r, nonce), p.eta2)
    y_hat = [ntt(x) for x in y]
    a_t = [[a_hat[j][i] for j in range(p.k)] for i in range(p.k)]
    u = [poly_add(intt(dot_ntt(a_t[i], y_hat)), e1[i]) for i in range(p.k)]
    mu = [decompress(b, 1) for b in byte_decode(m, 1)]
    v = poly_add(poly_add(intt(dot_ntt(t_hat, y_hat)), e2), mu)
    if trace is not None:
        trace["encrypt_u"] = u
        trace["encrypt_v"] = v
    c1 = b"".join(byte_encode([compress(x, p.du) for x in poly], p.du) for poly in u)
    c2 = byte_encode([compress(x, p.dv) for x in v], p.dv)
    return c1 + c2


def kpke_decrypt(p, dk, c, trace=None):
    c1_len = 32 * p.du * p.k
    u = [[decompress(x, p.du) for x in byte_decode(c[32 * p.du * i: 32 * p.du * (i + 1)], p.du)] for i in range(p.k)]
    v = [decompress(x, p.dv) for x in byte_decode(c[c1_len:], p.dv)]
    s_hat = [byte_decode(dk[384 * i: 384 * (i + 1)], 12) for i in range(p.k)]
    w = poly_sub(v, intt(dot_ntt(s_hat, [ntt(x) for x in u])))
    if trace is not None:
        trace["decrypt_w"] = w
    return byte_encode([compress(x, 1) for x in w], 1)


def keygen_internal(p, d, z):
    ek, dk_pke = kpke_keygen(p, d)
    return ek, dk_pke + ek + hash_h(ek) + z


def encaps_internal(p, ek, m):
    key, r = hash_g(m + hash_h(ek))
    return key, kpke_encrypt(p, ek, m, r)


def decaps_internal(p, dk, c, trace=None):
    dk_pke = dk[: 384 * p.k]
    ek_pke = dk[384 * p.k: 768 * p.k + 32]
    h = dk[768 * p.k + 32: 768 * p.k + 64]
    z = dk[768 * p.k + 64:]
    m_prime = kpke_decrypt(p, dk_pke, c, trace)
    key_prime, r_prime = hash_g(m_prime + h)
    key_reject = hash_j(z + c)
    c_prime = kpke_encrypt(p, ek_pke, m_prime, r_prime, trace)
    if trace is not None:
        trace["m_prime"] = m_prime
        trace["reencrypt_match"] = hmac.compare_digest(c, c_prime)
    return key_prime if hmac.compare_digest(c, c_prime) else key_reject


def keygen(p):
    return keygen_internal(p, os.urandom(32), os.urandom(32))


def encaps(p, ek):
    return encaps_internal(p, ek, os.urandom(32))


def decaps(p, dk, c):
    return decaps_internal(p, dk, c)
