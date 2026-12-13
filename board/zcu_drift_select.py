# Pair selection and decoding of the 24-hour reads.
import json
import sys
from pathlib import Path

import numpy as np


def rounds(root, window):
    out = []
    r = 0
    while (Path(root) / f"r{r}_w{window}.npy").exists():
        out.append(np.load(Path(root) / f"r{r}_w{window}.npy"))
        r += 1
    return out


def bits(reads, centre):
    return (reads - centre) > 0


def select(enroll, group):
    g = np.abs(enroll).reshape(-1, group)
    return np.arange(0, enroll.size, group) + g.argmax(axis=1)


def evaluate(root, window, group, enroll_reads=5, n=255):
    data = rounds(root, window)
    first = data[0]
    centre = np.median(first[:enroll_reads].mean(axis=0))
    enroll = first[:enroll_reads].mean(axis=0) - centre
    idx = select(enroll, group)
    ref = enroll[idx] > 0
    blocks = idx.size // n
    tests = np.concatenate([first[enroll_reads:]] + data[1:])[:, idx]
    err = bits(tests, centre) != ref
    per_block = err[:, :blocks * n].reshape(len(tests), blocks, n).sum(axis=2)
    return {"window": window, "group": group, "reads": int(len(tests)), "blocks": int(blocks), "max_errors_per_block": int(per_block.max()),
            "ber": float(err[:, :blocks * n].mean())}


if __name__ == "__main__":
    root = sys.argv[1]
    for w in (60000, 3750):
        for g in (2, 4):
            print(json.dumps(evaluate(root, w, g)))
