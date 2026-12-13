# Cross-check of the BCH decoder against the galois package.
import numpy as np

from cloudchip.bch255 import Bch255


def against_galois(trials=2000, seed=0, k=131):
    import galois

    ref = galois.BCH(255, k)
    own = Bch255(k)
    gf = galois.GF(2)
    rng = np.random.default_rng(seed)
    enc_same = dec_same = 0
    for _ in range(trials):
        m = rng.integers(0, 2, k).astype(np.uint8)
        a = np.array(ref.encode(gf(m)), dtype=np.uint8)
        b = own.encode(m)
        enc_same += int((a == b).all())
        w = b.copy()
        e = rng.choice(255, int(rng.integers(0, 2 * own.t + 4)), replace=False)
        w[e] ^= 1
        dec_same += int((np.array(ref.decode(gf(w)), dtype=np.uint8) == own.decode(w)).all())
    return {"k": k, "trials": trials, "t_galois": int(ref.t), "t_own": int(own.t), "encode_equal": enc_same, "decode_equal": dec_same}
