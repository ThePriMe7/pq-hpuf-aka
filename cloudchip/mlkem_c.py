# ctypes wrapper for the pq-crystals ML-KEM reference code.
import ctypes
import os

LIB_DIR = os.environ.get("CC_KYBER_LIB", "third_party/kyber/ref/lib")
SIZES = {"ML-KEM-512": (2, 800, 1632, 768), "ML-KEM-768": (3, 1184, 2400, 1088), "ML-KEM-1024": (4, 1568, 3168, 1568)}
_fips = None
_libs = {}


def _lib(name, variant="ref"):
    global _fips
    if (name, variant) in _libs:
        return _libs[(name, variant)]
    if _fips is None:
        ctypes.CDLL(os.path.join(LIB_DIR, f"libpqcrystals_randombytes_{variant}.so"), mode=ctypes.RTLD_GLOBAL)
        _fips = ctypes.CDLL(os.path.join(LIB_DIR, f"libpqcrystals_fips202_{variant}.so"), mode=ctypes.RTLD_GLOBAL)
    bits = {"ML-KEM-512": 512, "ML-KEM-768": 768, "ML-KEM-1024": 1024}[name]
    lib = ctypes.CDLL(os.path.join(LIB_DIR, f"libpqcrystals_kyber{bits}_{variant}.so"))
    prefix = f"pqcrystals_kyber{bits}_{variant}_"
    _libs[(name, variant)] = (lib, prefix)
    return lib, prefix


def keygen_internal(name, d, z):
    lib, pre = _lib(name)
    _, pk_len, sk_len, _ = SIZES[name]
    pk, sk = ctypes.create_string_buffer(pk_len), ctypes.create_string_buffer(sk_len)
    getattr(lib, pre + "keypair_derand")(pk, sk, ctypes.c_char_p(d + z))
    return pk.raw, sk.raw


def encaps_internal(name, ek, m):
    lib, pre = _lib(name)
    ct, ss = ctypes.create_string_buffer(SIZES[name][3]), ctypes.create_string_buffer(32)
    getattr(lib, pre + "enc_derand")(ct, ss, ctypes.c_char_p(ek), ctypes.c_char_p(m))
    return ss.raw, ct.raw


def decaps(name, dk, ct):
    lib, pre = _lib(name)
    ss = ctypes.create_string_buffer(32)
    getattr(lib, pre + "dec")(ss, ctypes.c_char_p(ct), ctypes.c_char_p(dk))
    return ss.raw


def keygen(name):
    return keygen_internal(name, os.urandom(32), os.urandom(32))


def encaps(name, ek):
    return encaps_internal(name, ek, os.urandom(32))


def crosscheck(param_name, trials, seed):
    import time

    import numpy as np

    from cloudchip import mlkem

    p = mlkem.PARAMS[param_name]
    rng = np.random.default_rng(seed)
    mism = {"ek": 0, "dk": 0, "ct": 0, "key": 0, "decaps": 0, "reject": 0}
    t = {"keygen": 0.0, "encaps": 0.0, "decaps": 0.0}
    for _ in range(trials):
        d, z, m = (rng.bytes(32) for _ in range(3))
        t0 = time.perf_counter(); ek, dk = keygen_internal(param_name, d, z)
        t1 = time.perf_counter(); key, ct = encaps_internal(param_name, ek, m)
        t2 = time.perf_counter(); kd = decaps(param_name, dk, ct)
        t3 = time.perf_counter()
        t["keygen"] += t1 - t0; t["encaps"] += t2 - t1; t["decaps"] += t3 - t2
        ek_p, dk_p = mlkem.keygen_internal(p, d, z)
        key_p, ct_p = mlkem.encaps_internal(p, ek_p, m)
        mism["ek"] += ek != ek_p; mism["dk"] += dk != dk_p; mism["ct"] += ct != ct_p
        mism["key"] += key != key_p; mism["decaps"] += kd != key
        bad = bytearray(ct); bad[int(rng.integers(len(bad)))] ^= 1
        mism["reject"] += decaps(param_name, dk, bytes(bad)) != mlkem.decaps_internal(p, dk_p, bytes(bad))
    return {"param": param_name, "trials": trials, "mismatch": mism, "pass": not any(mism.values()),
            "us_per_op_c_ref": {k: 1e6 * v / trials for k, v in t.items()}}
