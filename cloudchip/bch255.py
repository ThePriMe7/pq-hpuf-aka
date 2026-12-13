# BCH(255, k) encoder and decoder, in Python and through native/bch255.c.
import numpy as np

PRIM = 0x11D
N = 255


def _tables():
    exp = np.zeros(512, dtype=np.int64)
    log = np.zeros(256, dtype=np.int64)
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= PRIM
    exp[255:510] = exp[:255]
    return exp, log


EXP, LOG = _tables()


def gmul(a, b):
    if a == 0 or b == 0:
        return 0
    return int(EXP[LOG[a] + LOG[b]])


def ginv(a):
    return int(EXP[255 - LOG[a]])


def _poly_mul_gf2(a, b):
    out = np.zeros(len(a) + len(b) - 1, dtype=np.uint8)
    for i, ai in enumerate(a):
        if ai:
            out[i:i + len(b)] ^= b
    return out


def _min_poly(i):
    coset, j = [], i
    while j not in coset:
        coset.append(j)
        j = (2 * j) % N
    p = [1]
    for c in coset:
        root = int(EXP[c])
        q = [0] * (len(p) + 1)
        for k, pk in enumerate(p):
            q[k] ^= pk
            q[k + 1] ^= gmul(pk, root)
        p = q
    return np.array(p, dtype=np.uint8), coset


class Bch255:
    def __init__(self, k):
        g = np.array([1], dtype=np.uint8)
        done = set()
        i = 1
        while N - (len(g) - 1) > k:
            if i not in done:
                m, coset = _min_poly(i)
                g = _poly_mul_gf2(g, m)
                done.update(coset)
            i += 1
        if N - (len(g) - 1) != k:
            raise ValueError(f"no narrow-sense BCH(255, {k})")
        self.g, self.k, self.n = g, k, N
        self.t = self._design_distance() // 2

    def _design_distance(self):
        roots = set()
        for i in range(1, N):
            m, coset = _min_poly(i)
            if len(_divide(self.g, m)[1].nonzero()[0]) == 0:
                roots.update(coset)
        d = 1
        while d in roots:
            d += 1
        return d

    def encode(self, msg):
        msg = np.asarray(msg, dtype=np.uint8)
        buf = np.concatenate([msg, np.zeros(self.n - self.k, dtype=np.uint8)])
        rem = _divide(buf, self.g)[1]
        return np.concatenate([msg, rem[-(self.n - self.k):]])

    def decode(self, word):
        r = np.asarray(word, dtype=np.uint8)
        two_t = 2 * self.t
        pos = np.nonzero(r)[0]
        powers = (self.n - 1 - pos)
        syn = [0] * two_t
        for j in range(two_t):
            s = 0
            for p in powers:
                s ^= int(EXP[(p * (j + 1)) % N])
            syn[j] = s
        if not any(syn):
            return r[:self.k].copy()
        sigma = _berlekamp_massey(syn)
        errs = []
        for p in range(self.n):
            v = 0
            for d, c in enumerate(sigma):
                if c:
                    v ^= gmul(c, int(EXP[(-p * d) % N]))
            if v == 0:
                errs.append(self.n - 1 - p)
        if len(errs) != len(sigma) - 1:
            return r[:self.k].copy()
        out = r.copy()
        out[errs] ^= 1
        return out[:self.k]


def _divide(a, b):
    a = np.array(a, dtype=np.uint8)
    q = np.zeros(max(len(a) - len(b) + 1, 1), dtype=np.uint8)
    for i in range(len(a) - len(b) + 1):
        if a[i]:
            q[i] = 1
            a[i:i + len(b)] ^= b
    return q, a


def _berlekamp_massey(s):
    c, b = [1], [1]
    length, m, bb = 0, 1, 1
    for n in range(len(s)):
        d = s[n]
        for i in range(1, length + 1):
            if i < len(c):
                d ^= gmul(c[i], s[n - i])
        if d == 0:
            m += 1
            continue
        coef = gmul(d, ginv(bb))
        t = c[:]
        shifted = [0] * m + b
        c = c + [0] * max(0, len(shifted) - len(c))
        for i, v in enumerate(shifted):
            c[i] ^= gmul(coef, v)
        if 2 * length <= n:
            length, b, bb, m = n + 1 - length, t, d, 1
        else:
            m += 1
    while len(c) > 1 and c[-1] == 0:
        c.pop()
    return c


class Bch255C(Bch255):
    def __init__(self, k, lib_path):
        import ctypes

        super().__init__(k)
        self._lib = ctypes.CDLL(lib_path)
        self._lib.bch255_decode.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
        self._lib.bch255_decode.restype = ctypes.c_int
        self._out = ctypes.create_string_buffer(k)

    def decode(self, word):
        w = np.ascontiguousarray(word, dtype=np.uint8)
        self._lib.bch255_decode(w.tobytes(), self.k, self.t, self._out)
        return np.frombuffer(self._out.raw, dtype=np.uint8).copy()
