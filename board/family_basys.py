# Uniqueness and decoding of the Basys 3 boards.
import csv
import glob
import json
import os
import sys

import numpy as np
from scipy.stats import binom

from board.uniqueness import _enrol

PAIRS = 486
T_CODE = 18
ENROLL = 5


def load(path, pairs=PAIRS):
    rows = list(csv.DictReader(open(path)))
    n = max(int(r["read"]) for r in rows) + 1
    m = np.full((n, pairs), np.nan)
    for r in rows:
        m[int(r["read"]), int(r["pair"])] = int(r["diff"])
    if np.isnan(m).any():
        raise ValueError(f"{path}: incomplete reads")
    return m


def labels(map_csv):
    return {r["serial"]: r["label"] for r in csv.DictReader(open(map_csv))}


def analyse(reads_dir, map_csv, out_path):
    names = labels(map_csv)
    boards = {}
    for path in sorted(glob.glob(os.path.join(reads_dir, "B*_*.csv"))):
        serial = os.path.basename(path).split("_")[1].split(".")[0]
        boards[names[serial]] = {"serial": serial, "reads": load(path)}
    if len(boards) < 2:
        raise ValueError("need at least two boards")
    for b in boards.values():
        ref, keep, trend = _enrol(b["reads"], "median", ENROLL)
        later = ((b["reads"][ENROLL:] - trend) > 0).astype(np.uint8)
        b.update(ref=ref, keep=keep, trend=trend, later=later)
        b["uniformity"] = float(ref.mean())
        b["ber_all"] = float((later != ref).mean())
        b["ber_per_read"] = (later != ref).mean(axis=1)
        b["sel_err"] = (later[:, keep] != ref[keep]).sum(axis=1)
    keys = sorted(boards)
    pairs = []
    for i, a in enumerate(keys):
        for c in keys[i + 1:]:
            pairs.append({"a": a, "b": c, "hd": float((boards[a]["ref"] != boards[c]["ref"]).mean())})
    clone = []
    for a in keys:
        A = boards[a]
        for c in keys:
            if c == a:
                continue
            B = boards[c]
            bits = ((B["reads"] - B["trend"]) > 0).astype(np.uint8)[:, A["keep"]]
            err = (bits != A["ref"][A["keep"]]).sum(axis=1)
            clone.append({"enrolled": a, "reader": c, "min_errors": int(err.min()), "mean_errors": float(err.mean()), "decoded": int((err <= T_CODE).sum()), "reads": int(err.size)})
    n_sel = int(boards[keys[0]]["keep"].size)
    worst = min(c["min_errors"] for c in clone)
    p = worst / n_sel
    far = float(binom.cdf(T_CODE, n_sel, p))
    fleet = float(np.sqrt(2 * 1e-6 / far)) if far > 0 else float("inf")
    hd = np.array([q["hd"] for q in pairs])
    out = {
        "family": "Basys 3 (XC7A35T)", "boards": len(keys), "pairs_per_board": PAIRS, "selected_bits": n_sel, "t_code": T_CODE, "enroll_reads": ENROLL,
        "per_board": {k: {"serial": boards[k]["serial"], "reads": int(boards[k]["reads"].shape[0]), "uniformity": boards[k]["uniformity"],
                          "ber_all": boards[k]["ber_all"], "ber_read_min": float(boards[k]["ber_per_read"].min()), "ber_read_max": float(boards[k]["ber_per_read"].max()),
                          "selected_errors_total": int(boards[k]["sel_err"].sum()), "selected_errors_max_per_read": int(boards[k]["sel_err"].max()),
                          "decoded": int((boards[k]["sel_err"] <= T_CODE).sum()), "decode_reads": int(boards[k]["sel_err"].size)} for k in keys},
        "inter_hd": {"pairs": len(pairs), "min": float(hd.min()), "max": float(hd.max()), "mean": float(hd.mean()), "sd": float(hd.std(ddof=1)), "all": pairs},
        "clone": {"ordered_pairs": len(clone), "decoded_total": int(sum(c["decoded"] for c in clone)), "reads_total": int(sum(c["reads"] for c in clone)),
                  "min_errors": worst, "all": clone},
        "fleet": {"p_worst": p, "far_binomial": far, "devices_for_1e-6": fleet, "model": "P(Bin(n_sel, p_worst) <= t), union bound N^2/2 * FAR < 1e-6"},
    }
    json.dump(out, open(out_path, "w"), indent=1)
    return out


if __name__ == "__main__":
    r = analyse(sys.argv[1], sys.argv[2], sys.argv[3])
    print(json.dumps({k: v for k, v in r.items() if k not in ("inter_hd", "clone")}, indent=1))
    print(json.dumps({"inter_hd": {k: v for k, v in r["inter_hd"].items() if k != "all"}, "clone": {k: v for k, v in r["clone"].items() if k != "all"}}, indent=1))
