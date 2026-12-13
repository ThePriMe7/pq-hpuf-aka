# Uniqueness and cross-chip decoding of the three XCZU7EV chips.
import itertools
import json
import sys
from pathlib import Path

import numpy as np

from board.zcu_drift_select import select

ENROLL = 5
N = 255
T = 10


def chip(root, window, group):
    reads = np.load(Path(root) / f"keyroot_w{window}.npy")
    mean = reads[:ENROLL].mean(axis=0)
    centre = np.median(mean)
    enroll = mean - centre
    idx = select(enroll, group)
    blocks = idx.size // N
    use = idx[:blocks * N]
    return {"reads": reads, "centre": centre, "raw": enroll > 0, "idx": use, "ref": enroll[use] > 0, "blocks": blocks}


def block_errors(test_reads, centre, idx, ref, blocks):
    err = (test_reads[:, idx] - centre > 0) != ref
    return err, err.reshape(len(test_reads), blocks, N).sum(axis=2)


def own(c):
    err, per = block_errors(c["reads"][ENROLL:], c["centre"], c["idx"], c["ref"], c["blocks"])
    return {"reads": int(len(per)), "ber": float(err.mean()), "max_errors_per_block": int(per.max()),
            "decoded": int((per.max(axis=1) <= T).sum())}


def clone(owner, attacker):
    best = None
    for centre in (attacker["centre"], owner["centre"]):
        err, per = block_errors(attacker["reads"], centre, owner["idx"], owner["ref"], owner["blocks"])
        row = {"reads": int(len(per)), "decoded": int((per.max(axis=1) <= T).sum()),
               "fewest_errors_in_a_block": int(per.min()), "closest_read_bits_differing": int(err.sum(axis=1).min()),
               "selected_bits": int(err.shape[1])}
        if best is None or row["fewest_errors_in_a_block"] < best["fewest_errors_in_a_block"]:
            best = row
    return best


def spuf(roots):
    data = {Path(r).name: np.load(Path(r) / "spuf_seed31.npz") for r in roots}
    names = list(data)
    same_chal = all(np.array_equal(data[names[0]][k], data[n][k]) for n in names[1:] for k in ("chal", "cfgs"))
    out = {"same_challenges_and_configs": bool(same_chal), "per_chip": {}, "inter_device": {}}
    for n, z in data.items():
        out["per_chip"][n] = {"uniformity": float(z["resp"].mean()), "reproducibility": float((z["resp"] == z["again"]).mean())}
    for a, b in itertools.combinations(names, 2):
        out["inter_device"][f"{a}-{b}"] = [float((data[a]["resp"][i] != data[b]["resp"][i]).mean()) for i in range(len(data[a]["resp"]))]
    return out


def run(roots, out_path):
    names = [Path(r).name for r in roots]
    result = {"chips": names, "bch": f"BCH({N},179,t={T}) blocks", "enroll_reads": ENROLL, "windows": {}}
    windows = sorted({int(f.stem.split("_w")[1]) for f in Path(roots[0]).glob("keyroot_w*.npy")}, reverse=True)
    for window in windows:
        wres = {}
        for group in (2, 4):
            chips = {n: chip(r, window, group) for n, r in zip(names, roots)}
            g = {"own": {n: own(c) for n, c in chips.items()},
                 "uniformity_raw": {n: float(c["raw"].mean()) for n, c in chips.items()},
                 "inter_chip_raw": {f"{a}-{b}": float((chips[a]["raw"] != chips[b]["raw"]).mean()) for a, b in itertools.combinations(names, 2)},
                 "clone": {f"{b} reads with {a} helper": clone(chips[a], chips[b]) for a, b in itertools.permutations(names, 2)}}
            wres[f"1-of-{group}"] = g
        result["windows"][str(window)] = wres
    if all((Path(r) / "spuf_seed31.npz").exists() for r in roots):
        result["strong_puf"] = spuf(roots)
    Path(out_path).write_text(json.dumps(result, indent=1))
    return result


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[2:], sys.argv[1]), indent=1))
