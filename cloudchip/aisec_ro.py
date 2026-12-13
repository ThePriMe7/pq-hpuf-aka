# Key-root pipeline on the public 217-chip ring-oscillator data set.
import json
import sys
from pathlib import Path

import h5py
import numpy as np

ENROLL_READS = 5
BITSTREAMS = ("LEFT-LOWER", "LEFT-UPPER", "RIGHT-LOWER", "RIGHT-UPPER")
TYPES = (b"SLICEL", b"SLICEM")
EXCLUDE = True


def load(path, eval_index=None, temp_index=None):
    with h5py.File(path, "r") as f:
        counts = f["data/ro_counts"]
        times = f["axis/evaluation_times"][:]
        temps = f["axis/temperatures"][:]
        boards = f["axis/board_serialnumbers"][:]
        sl = [slice(None)] * counts.ndim
        if eval_index is not None:
            sl[0] = slice(eval_index, eval_index + 1)
        data = counts[tuple(sl)].astype(np.float64)
    return data, times, temps, boards


def pairs(path, stype, exclude=EXCLUDE):
    with h5py.File(path, "r") as f:
        ids = np.array([int.from_bytes(b.rjust(4, b"\0"), "big") for b in f["axis/ro_ids"][:]])
        st = f["placement/slice_types"][:][ids]
        x = f["placement/x_coordinates"][:][ids]
        y = f["placement/y_coordinates"][:][ids]
    sel = np.nonzero(st == stype)[0]
    order = sel[np.lexsort((y[sel], x[sel]))]
    a, b = order[0::2], order[1::2]
    n = min(len(a), len(b))
    a, b = a[:n], b[:n]
    keep = (x[a] == x[b]) & (np.abs(y[a] - y[b]) <= 2)
    if exclude:
        ymax = y.max()
        def unsafe(v):
            return (np.abs((v % 50) - 24.5) <= 1.5) | (v <= 2) | (v >= ymax - 2)
        keep &= ~unsafe(y[a]) & ~unsafe(y[b])
    return a[keep], b[keep]


def pair_diffs(c, a, b):
    return c[..., a, :] - c[..., b, :]


def enroll(d, group):
    ref = d[..., :ENROLL_READS].mean(axis=-1)
    centred = ref - np.median(ref, axis=-1, keepdims=True)
    n_bits = centred.shape[-1] // group
    g = np.abs(centred[..., : n_bits * group]).reshape(centred.shape[:-1] + (n_bits, group))
    choice = g.argmax(axis=-1)
    idx = np.arange(n_bits) * group + choice
    med = np.median(ref, axis=-1, keepdims=True)
    bits = np.take_along_axis(centred, idx, axis=-1) > 0
    return idx, med, bits


def readout(d, idx, med):
    v = d[..., ENROLL_READS:] - med[..., None]
    sel = np.take_along_axis(v, idx[..., None].repeat(v.shape[-1], axis=-1), axis=-2)
    return sel > 0


def min_entropy_per_bit(bits):
    p = bits.mean(axis=0)
    return float(np.mean(-np.log2(np.maximum(p, 1 - p))))


def population(bits):
    n = len(bits)
    hd = np.array([np.mean(bits[i] != bits[j]) for i in range(n) for j in range(i + 1, n)])
    return {"chips": int(n), "bits_per_chip": int(bits.shape[1]), "uniformity_mean": float(bits.mean()),
            "uniformity_min": float(bits.mean(axis=1).min()), "uniformity_max": float(bits.mean(axis=1).max()),
            "inter_hd_mean": float(hd.mean()), "inter_hd_std": float(hd.std()), "inter_hd_min": float(hd.min()),
            "inter_hd_max": float(hd.max()), "bit_aliasing_min": float(bits.mean(axis=0).min()),
            "bit_aliasing_max": float(bits.mean(axis=0).max()), "min_entropy_per_bit": min_entropy_per_bit(bits)}


def eval_time_study(path, stype, eval_cycles=(7071,), groups=(1, 2, 4)):
    with h5py.File(path, "r") as f:
        times = f["axis/evaluation_times"][:]
    a, b = pairs(path, stype)
    out = {"slice_type": stype.decode(), "pairs": int(len(a)), "per_time": []}
    for e in [int(np.nonzero(times == c)[0][0]) for c in eval_cycles]:
        data, _, _, _ = load(path, eval_index=e)
        d = pair_diffs(data[0, :, 0].reshape(data.shape[1], data.shape[3], data.shape[4]), a, b)
        row = {"eval_cycles": int(times[e])}
        for g in groups:
            idx, med, bits = enroll(d, g)
            rd = readout(d, idx, med)
            ber = float((rd != bits[..., None]).mean())
            row[f"1of{g}"] = {**population(bits), "ber_reread": ber}
        out["per_time"].append(row)
    return out


def temperature_study(path, stype, groups=(1, 2, 4), ref_temp=25.0, n=255, t=10):
    data, times, temps, boards = load(path)
    a, b = pairs(path, stype)
    d = pair_diffs(data[0], a, b)
    ti = int(np.argmin(np.abs(temps - ref_temp)))
    out = {"slice_type": stype.decode(), "pairs": int(len(a)), "evaluation_cycles": int(times[0]), "temperatures_c": temps.tolist(), "chips": int(len(boards)), "per_group": {}}
    for g in groups:
        idx, med, bits = enroll(d[:, ti], g)
        res = {"bits_per_chip": int(bits.shape[1]), "population_at_ref": population(bits), "per_temp": []}
        for k, temp in enumerate(temps):
            v = d[:, k] - med[:, None]
            sel = np.take_along_axis(v, idx[..., None].repeat(v.shape[-1], axis=-1), axis=-2) > 0
            err = sel != bits[..., None]
            ber = float(err.mean())
            worst = None
            if bits.shape[1] >= n:
                worst = int(err[:, :n].sum(axis=1).max())
            res["per_temp"].append({"temp_c": float(temp), "ber": ber, "worst_errors_first_block": worst,
                                    "reads_over_t": int((err[:, :n].sum(axis=1) > t).sum()) if worst is not None else None})
        out["per_group"][f"1of{g}"] = res
    return out


def main(root, out):
    root = Path(root)
    combos = [(b, s) for b in BITSTREAMS for s in TYPES if len(pairs(root / "ro_frequency_evaluation_time" / f"{b}.hdf5", s)[0]) >= 200]
    res = {"source": "Hesselbarth et al., HOST 2018, 217 XC7A35T-1CPG236C",
           "eval_time": {f"{b}/{s.decode()}": eval_time_study(root / "ro_frequency_evaluation_time" / f"{b}.hdf5", s) for b, s in combos},
           "temperature": {f"{b}/{s.decode()}": temperature_study(root / "ro_frequency_temperature" / f"{b}.hdf5", s) for b, s in combos}}
    Path(out).write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
