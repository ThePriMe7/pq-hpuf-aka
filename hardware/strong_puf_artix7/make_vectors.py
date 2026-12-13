import sys

import numpy as np

n_chal, n_cfg, seed, out = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
rng = np.random.default_rng(seed)
chal = rng.integers(0, 2, (n_chal, 64)).astype(np.uint8)
cfgs = rng.integers(0, 2, (n_cfg, 512)).astype(np.uint8)
with open(out, "w") as f:
    for c in cfgs:
        words = np.packbits(c.reshape(-1, 32)[:, ::-1], axis=1).view(">u4").reshape(-1)
        f.write("cfg " + " ".join(f"{int(w):08x}" for w in words) + "\n")
    for c in chal:
        v = int("".join(str(int(b)) for b in c[::-1]), 2)
        f.write(f"chal {v & 0xFFFFFFFF:08x} {v >> 32:08x}\n")
np.savez_compressed(out.replace(".txt", ".npz"), chal=chal, cfgs=cfgs)
