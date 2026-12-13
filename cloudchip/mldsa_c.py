# ctypes wrapper for ML-DSA with keys derived from a seed.
import ctypes
import os

LIB_DIR = os.environ.get("CC_MLDSA_LIB", "third_party/dilithium/ref/lib_seeded")
PARAMS = {"ML-DSA-44": (2, 1312, 2560, 2420), "ML-DSA-65": (3, 1952, 4032, 3309)}
_libs = {}


def _lib(name):
    if name not in _libs:
        mode = PARAMS[name][0]
        path = os.path.join(LIB_DIR, f"libmldsa_mode{mode}_seeded.so")
        if not os.path.exists(path):
            raise FileNotFoundError(f"ML-DSA library missing: {path} (run native/build.sh)")
        _libs[name] = (ctypes.CDLL(path), f"pqcrystals_dilithium{mode}_ref_")
    return _libs[name]


def keygen_from_seed(name, xi):
    lib, pre = _lib(name)
    _, pk_len, sk_len, _ = PARAMS[name]
    pk, sk = ctypes.create_string_buffer(pk_len), ctypes.create_string_buffer(sk_len)
    lib.mldsa_set_seed(ctypes.c_char_p(xi), ctypes.c_size_t(len(xi)))
    getattr(lib, pre + "keypair")(pk, sk)
    return pk.raw, sk.raw


def sign(name, sk, msg, ctx=b""):
    lib, pre = _lib(name)
    sig, n = ctypes.create_string_buffer(PARAMS[name][3]), ctypes.c_size_t()
    rc = getattr(lib, pre + "signature")(sig, ctypes.byref(n), ctypes.c_char_p(msg), ctypes.c_size_t(len(msg)),
                                          ctypes.c_char_p(ctx), ctypes.c_size_t(len(ctx)), ctypes.c_char_p(sk))
    if rc != 0:
        raise RuntimeError("ML-DSA sign failed")
    return sig.raw[:n.value]


def verify(name, pk, msg, sig, ctx=b""):
    lib, pre = _lib(name)
    return getattr(lib, pre + "verify")(ctypes.c_char_p(sig), ctypes.c_size_t(len(sig)), ctypes.c_char_p(msg), ctypes.c_size_t(len(msg)),
                                        ctypes.c_char_p(ctx), ctypes.c_size_t(len(ctx)), ctypes.c_char_p(pk)) == 0


def crosscheck(trials=200, seed=0):
    import random
    import time

    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65

    ref = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65}
    rnd = random.Random(seed)
    out = {}
    for name, py in ref.items():
        pk_same = sk_same = c_to_py = py_to_c = tamper_rejected = 0
        n_py = min(trials, 40)
        for i in range(trials):
            xi = bytes(rnd.getrandbits(8) for _ in range(32))
            msg = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(1, 3000)))
            pk, sk = keygen_from_seed(name, xi)
            sig = sign(name, sk, msg)
            bad = bytearray(sig)
            bad[rnd.randrange(len(bad))] ^= 1 << rnd.randrange(8)
            tamper_rejected += not verify(name, pk, msg, bytes(bad))
            if i < n_py:
                pk_py, sk_py = py.key_derive(xi)
                pk_same += pk_py == pk
                sk_same += sk_py == sk
                c_to_py += py.verify(pk, msg, sig)
                py_to_c += verify(name, pk, msg, py.sign(sk_py, msg))
        xi = os.urandom(32)
        pk, sk = keygen_from_seed(name, xi)
        msg = os.urandom(2400)

        def bench(fn, reps=500):
            fn()
            t = time.perf_counter()
            for _ in range(reps):
                fn()
            return 1e6 * (time.perf_counter() - t) / reps

        sig = sign(name, sk, msg)
        from cloudchip.progress import log
        log("crosscheck", name, trials=trials, python_checked=n_py, pk_equal=pk_same, sk_equal=sk_same, c_sig_ok_in_python=c_to_py, python_sig_ok_in_c=py_to_c, tampered_rejected=tamper_rejected)
        out[name] = {"trials": trials, "python_checked": n_py, "pk_equal": pk_same, "sk_equal": sk_same,
                     "c_sig_verified_by_python": c_to_py, "python_sig_verified_by_c": py_to_c, "tampered_rejected": tamper_rejected,
                     "keygen_from_seed_us": bench(lambda: keygen_from_seed(name, xi)), "sign_us": bench(lambda: sign(name, sk, msg)),
                     "verify_us": bench(lambda: verify(name, pk, msg, sig)), "sig_bytes": len(sig), "pk_bytes": len(pk)}
        log("timing", name, **{k: v for k, v in out[name].items() if k.endswith("_us") or k.endswith("_bytes")})
    return out
