# Enrollment shared by the board analyses.
import json
import re
import sys

import numpy as np


def _strip(line):
    head = line.split(" ", 1)
    return head[1] if len(head) == 2 and head[0][:4].isdigit() and "T" in head[0] else line


def zybo_reads(path, pairs=510):
    rows, cur = [], []
    for line in open(path):
        line = _strip(line)
        if not line.startswith("READ"):
            continue
        m = re.match(r"READ target=\S+ rep=\d+ first=(\d+) .* diffs=(.*)", line)
        if int(m.group(1)) == 0:
            cur = []
        cur += [int(v) for v in m.group(2).split()]
        if len(cur) == pairs:
            rows.append(cur)
    return np.array(rows, dtype=float)


def distill(d, deg=3):
    idx = np.arange(d.shape[-1])
    coef = np.polyfit(idx, d.mean(axis=0), deg)
    return d - np.polyval(coef, idx)


def board(reads, enroll=5):
    r = distill(reads)
    ref = r[:enroll].mean(axis=0)
    bits = (r > 0).astype(np.uint8)
    ref_bits = (ref > 0).astype(np.uint8)
    keep = np.abs(ref).reshape(-1, 2).argmax(axis=1) + np.arange(0, len(ref), 2)
    return {"ref": ref_bits, "sel": keep, "ber_all": float((bits[enroll:] != ref_bits).mean()),
            "ber_sel_errors": int((bits[enroll:, keep] != ref_bits[keep]).sum()), "reads_after_enroll": int(len(r) - enroll),
            "uniformity": float(ref_bits.mean())}


def run(zybo_log, pynq_npy, out_path):
    from cloudchip.progress import calc, log

    za = zybo_reads(zybo_log)
    log("load", "Zybo reads parsed and PYNQ-Z2 counts loaded", zybo_reads=len(za), pairs=za.shape[1])
    a = board(za)
    b = board(np.load(pynq_npy).astype(float))
    for name, x in (("zybo", a), ("pynqz2", b)):
        calc("board", f"{name} uniformity", "ones in distilled reference / 510", x["uniformity"], ones=int(x["ref"].sum()))
        calc("board", f"{name} BER", "flipped distilled bits / (510 x reads after enrollment)", x["ber_all"], reads=x["reads_after_enroll"])
        log("board", f"{name} selected-bit errors", errors=x["ber_sel_errors"], selected=int(x["sel"].size), reads=x["reads_after_enroll"])
    hd_all = float((a["ref"] != b["ref"]).mean())
    calc("uniqueness", "inter-board distance", "positions where the two references differ / 510", hd_all, differing=int((a["ref"] != b["ref"]).sum()))
    calc("uniqueness", "95% half-width", "1.96 sqrt(p (1-p) / 510)", 1.96 * np.sqrt(hd_all * (1 - hd_all) / 510))
    both = np.intersect1d(a["sel"], b["sel"])
    out = {"zybo": {k: v for k, v in a.items() if k not in ("ref", "sel")},
           "pynqz2": {k: v for k, v in b.items() if k not in ("ref", "sel")},
           "inter_hd_510": hd_all, "inter_hd_510_ci95": 1.96 * np.sqrt(hd_all * (1 - hd_all) / 510),
           "inter_hd_selected_zybo_positions": float((a["ref"][a["sel"]] != b["ref"][a["sel"]]).mean()),
           "selected_positions_shared": int(len(both)),
           "inter_hd_shared_selected": float((a["ref"][both] != b["ref"][both]).mean())}
    json.dump(out, open(out_path, "w"), indent=1)
    return out


def _enrol(reads, distiller, enroll):
    m = reads[:enroll].mean(axis=0)
    if distiller == "median":
        trend = np.full_like(m, np.median(m))
    else:
        idx = np.arange(m.size)
        trend = np.polyval(np.polyfit(idx, m, 3), idx)
    ref = m - trend
    keep = np.abs(ref).reshape(-1, 2).argmax(axis=1) + np.arange(0, m.size, 2)
    return (ref > 0).astype(np.uint8), keep, trend


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1], sys.argv[2], sys.argv[3]), indent=1))
