# Graded-spike network in Loihi 2 fixed point.
import time
from pathlib import Path

import numpy as np

from cloudchip.neuro_port import BETA, DV_INT, READ, THR, align_trace, decay_int, metrics, quantize

GMAX = 4.0
IN_STEP = 0.5
KEYS = ("W1", "b1", "W2", "b2", "W3", "b3")


def golden(p, n, levels):
    b, t_steps, _ = n.shape
    h = p["W1"].shape[0]
    v1, v2, v3 = np.zeros((b, h)), np.zeros((b, h)), np.zeros((b, 1))
    c1, c2, read = np.zeros(b), np.zeros(b), []
    for t in range(t_steps):
        v1 = BETA * v1 + n[:, t].astype(np.float64) @ p["W1"].T + p["b1"]
        s1 = v1 > THR
        o1 = np.where(s1, np.maximum(1.0, np.round(np.clip(v1, 0.0, GMAX) / GMAX * levels)), 0.0)
        v1 = np.where(s1, 0.0, v1)
        v2 = BETA * v2 + o1 @ p["W2"].T + p["b2"]
        s2 = v2 > THR
        o2 = np.where(s2, np.maximum(1.0, np.round(np.clip(v2, 0.0, GMAX) / GMAX * levels)), 0.0)
        v2 = np.where(s2, 0.0, v2)
        v3 = BETA * v3 + o2 @ p["W3"].T + p["b3"]
        read.append(v3[:, 0].copy())
        c1 += s1.sum(axis=1)
        c2 += s2.sum(axis=1)
    return np.mean(read[-READ:], axis=0), c1, c2


def quantize_graded(p, bits):
    q = quantize(p, bits)
    for k in (1, 2, 3):
        q[f"g{k}"] = int(round(GMAX * 254.0 / np.max(np.abs(p[f"W{k}"]))))
    return q


def golden_fixed(q, n, levels):
    b, t_steps, _ = n.shape
    h = q["W1"].shape[0]
    v1 = np.zeros((b, h), dtype=np.int64)
    v2 = np.zeros((b, h), dtype=np.int64)
    v3 = np.zeros((b, 1), dtype=np.int64)
    c1, c2, read, peak = np.zeros(b), np.zeros(b), [], 0
    ni = n.astype(np.int64)

    def fire(v, k):
        g = q[f"g{k}"] << 6
        s = v > (q[f"vth{k}"] << 6)
        level = np.maximum(1, (2 * np.clip(v, 0, g) * levels + g) // (2 * g))
        return s, np.where(s, level, 0), np.where(s, 0, v)

    for t in range(t_steps):
        v1 = decay_int(v1) + ((ni[:, t] @ q["W1"].T) << 6) + (q["b1"] << 6)
        peak = max(peak, int(np.abs(v1).max()))
        s1, o1, v1 = fire(v1, 1)
        v2 = decay_int(v2) + ((o1 @ q["W2"].T) << 6) + (q["b2"] << 6)
        peak = max(peak, int(np.abs(v2).max()))
        s2, o2, v2 = fire(v2, 2)
        v3 = decay_int(v3) + ((o2 @ q["W3"].T) << 6) + (q["b3"] << 6)
        peak = max(peak, int(np.abs(v3).max()))
        read.append(v3[:, 0].astype(np.float64))
        c1 += s1.sum(axis=1)
        c2 += s2.sum(axis=1)
    return np.mean(read[-READ:], axis=0), c1, c2, peak


def train_export(seed, out_dir, bits=4, hidden=64, epochs=30, n_val=3000, n_test=3000):
    import snntorch as snn
    import torch
    from torch import nn

    from cloudchip import sentinel as sen

    torch.manual_seed(seed)
    torch.set_num_threads(8)
    levels = 2 ** bits - 1
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = sen.stream(60000, rng)
    xva_s, yva_s, kva_s = sen.stream(30000, rng)
    xte_s, yte_s, kte_s = sen.stream(60000, rng)
    xtr, ytr, _, _ = sen.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, _ = sen.windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, _ = sen.windows(xte_s, yte_s, kte_s, 1)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xtr, xva, xte = (sen.graded_events((a - mu) / sd, step=IN_STEP) for a in (xtr, xva, xte))
    n_in = xtr.shape[2]
    grad = snn.surrogate.fast_sigmoid(slope=25)

    def fire(v):
        s = grad(v - THR)
        level = torch.clamp(v, 0.0, GMAX) / GMAX * levels
        level = level + (torch.round(level) - level).detach()
        return s * torch.clamp(level, min=1.0) * GMAX / levels, v * (1 - s.detach())

    class Net(nn.Module):
        def __init__(self):
            super().__init__()
            self.fc1, self.fc2, self.fc3 = nn.Linear(n_in, hidden), nn.Linear(hidden, hidden), nn.Linear(hidden, 1)

        def forward(self, x):
            b = x.shape[0]
            v1, v2, v3, read = torch.zeros(b, hidden), torch.zeros(b, hidden), torch.zeros(b, 1), []
            for t in range(x.shape[1]):
                o1, v1 = fire(BETA * v1 + self.fc1(x[:, t]))
                o2, v2 = fire(BETA * v2 + self.fc2(o1))
                v3 = BETA * v3 + self.fc3(o2)
                read.append(v3)
            return torch.stack(read[-READ:]).mean(dim=0).squeeze(-1)

    model = sen._train(Net(), xtr, ytr, epochs, seed)
    unit = GMAX / levels
    p = {"W1": model.fc1.weight * IN_STEP, "b1": model.fc1.bias, "W2": model.fc2.weight * unit, "b2": model.fc2.bias,
         "W3": model.fc3.weight * unit, "b3": model.fc3.bias}
    p = {k: v.detach().numpy().astype(np.float64) for k, v in p.items()}
    pick_va = np.sort(rng.choice(len(xva), n_val, replace=False))
    pick_te = np.sort(rng.choice(len(xte), n_test, replace=False))
    as_int = lambda a: np.round(a / IN_STEP).astype(np.uint8)
    data = {"x_val": as_int(xva[pick_va]), "y_val": yva[pick_va], "x_test": as_int(xte[pick_te]), "y_test": yte[pick_te], "k_test": kte[pick_te]}
    ref_val, _, _ = golden(p, data["x_val"], levels)
    ref_test, c1, c2 = golden(p, data["x_test"], levels)
    with torch.no_grad():
        torch_test = model(torch.from_numpy(xte[pick_te])).numpy()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"sentinel_graded_b{bits}_s{seed}.npz"
    np.savez_compressed(path, **p, **data, ref_val=ref_val, ref_test=ref_test, levels=levels)
    res = metrics(ref_val, data["y_val"], ref_test, data["y_test"], data["k_test"], ref_test, c1, c2, data["x_test"] != 0, hidden)
    return {"seed": seed, "bits": bits, "file": str(path), "n_in": int(n_in), "hidden": hidden, "input_payload_max": int(data["x_test"].max()),
            "golden_vs_training_max_abs": float(np.max(np.abs(torch_test - ref_test))),
            "golden_vs_training_pearson": float(np.corrcoef(torch_test, ref_test)[0, 1]), "golden": res}


def run_lava(p, n, levels, fixed, n_windows=300, batch=100):
    import scipy.sparse as sp
    from lava.magma.core.run_conditions import RunSteps
    from lava.magma.core.run_configs import Loihi2SimCfg
    from lava.proc.io.sink import RingBuffer as Sink
    from lava.proc.io.source import RingBuffer as Source
    from lava.proc.monitor.process import Monitor
    from lava.proc.sparse.process import Sparse

    from cloudchip.lava_graded.process import GradedLIF

    n_win = min(n_windows, len(n))
    t_steps, n_in = n.shape[1], n.shape[2]
    h = p["W1"].shape[0]
    total = t_steps + 6
    kind = np.int64 if fixed else np.float64
    traces, c1_all, c2_all = [], [], []
    for start in range(0, n_win, batch):
        xb = n[start:min(start + batch, n_win)]
        nb = len(xb)
        eye = sp.identity(nb, format="csr", dtype=kind)
        data = np.zeros((nb * n_in, total), dtype=kind)
        data[:, :t_steps] = xb.transpose(0, 2, 1).reshape(nb * n_in, t_steps)
        src = Source(data=data)
        syn = [Sparse(weights=sp.kron(eye, sp.csr_matrix(p[f"W{k}"].astype(kind)), format="csr"), num_message_bits=8) for k in (1, 2, 3)]
        layers = []
        for k, width in ((1, h), (2, h), (3, 1)):
            if fixed:
                par = dict(decay=DV_INT, vth=p[f"vth{k}"] if k < 3 else 2 ** 40, gmax=p[f"g{k}"], bias=np.tile(p[f"b{k}"], nb).astype(np.int64))
            else:
                par = dict(decay=BETA, vth=THR if k < 3 else 1e18, gmax=GMAX, bias=np.tile(p[f"b{k}"], nb))
            layers.append(GradedLIF(shape=(nb * width,), levels=levels, first=k, steps=t_steps, **par))
        k1, k2 = Sink(shape=(nb * h,), buffer=total), Sink(shape=(nb * h,), buffer=total)
        src.s_out.connect(syn[0].s_in)
        syn[0].a_out.connect(layers[0].a_in)
        layers[0].s_out.connect(syn[1].s_in)
        syn[1].a_out.connect(layers[1].a_in)
        layers[1].s_out.connect(syn[2].s_in)
        syn[2].a_out.connect(layers[2].a_in)
        layers[0].s_out.connect(k1.a_in)
        layers[1].s_out.connect(k2.a_in)
        mon = Monitor()
        mon.probe(layers[2].v, total)
        layers[2].run(condition=RunSteps(num_steps=total), run_cfg=Loihi2SimCfg(select_tag="fixed_pt" if fixed else "floating_pt"))
        v = np.asarray(mon.get_data()[layers[2].name]["v"]).astype(np.float64)
        e1, e2 = np.asarray(k1.data.get()), np.asarray(k2.data.get())
        layers[2].stop()
        traces.append(v.T)
        c1_all.append((e1.reshape(nb, h, total) != 0).sum(axis=(1, 2)))
        c2_all.append((e2.reshape(nb, h, total) != 0).sum(axis=(1, 2)))
    return np.concatenate(traces, axis=0), np.concatenate(c1_all), np.concatenate(c2_all)


def _compare(val_tr, test_tr, c1, c2, ref_v, ref_t, g1, g2, z, n, h, t0):
    t_steps = z["x_test"].shape[1]
    val, _ = align_trace(val_tr, ref_v, t_steps)
    test, shift = align_trace(test_tr, ref_t, t_steps)
    res = metrics(val, z["y_val"][:n], test, z["y_test"][:n], z["k_test"][:n], ref_t, c1, c2, z["x_test"][:n] != 0, h, ref_val=ref_v)
    res.update(pipeline_delay_steps=int(shift), windows=int(n), wall_s=round(time.time() - t0, 1),
               event_count_match={"layer1": bool(np.array_equal(c1, g1)), "layer2": bool(np.array_equal(c2, g2)),
                                  "layer1_mean_abs_diff": float(np.mean(np.abs(c1 - g1))), "layer2_mean_abs_diff": float(np.mean(np.abs(c2 - g2)))})
    return res


def port(seed, in_dir, bits=4, n_lava=300, weight_bits=(8, 7, 6, 5, 4, 3)):
    z = np.load(Path(in_dir) / f"sentinel_graded_b{bits}_s{seed}.npz")
    p = {k: z[k] for k in KEYS}
    levels = int(z["levels"])
    h = p["W1"].shape[0]
    live = z["x_test"] != 0
    out = {"seed": seed, "payload_bits": bits, "levels": levels}
    ref_test, g1, g2 = golden(p, z["x_test"], levels)
    out["float_golden"] = metrics(z["ref_val"], z["y_val"], ref_test, z["y_test"], z["k_test"], ref_test, g1, g2, live, h)
    for wb in weight_bits:
        q = quantize_graded(p, wb)
        val, _, _, _ = golden_fixed(q, z["x_val"], levels)
        test, c1, c2, peak = golden_fixed(q, z["x_test"], levels)
        scale = 64.0 * 254.0 / np.max(np.abs(p["W3"]))
        res = metrics(val / scale, z["y_val"], test / scale, z["y_test"], z["k_test"], ref_test, c1, c2, live, h, ref_val=z["ref_val"])
        res["peak_membrane_bits"] = int(np.ceil(np.log2(peak + 1))) + 1
        out[f"fixed_{wb}bit"] = res
    n = n_lava
    for name, fixed in (("lava_loihi2_floating_pt", False), ("lava_loihi2_fixed_pt_8bit", True)):
        t0 = time.time()
        try:
            if fixed:
                par = quantize_graded(p, 8)
                ref_v = golden_fixed(par, z["x_val"][:n], levels)[0]
                ref_t, r1, r2, _ = golden_fixed(par, z["x_test"][:n], levels)
            else:
                par = p
                ref_v = golden(p, z["x_val"][:n], levels)[0]
                ref_t, r1, r2 = golden(p, z["x_test"][:n], levels)
            val_tr, _, _ = run_lava(par, z["x_val"][:n], levels, fixed, n)
            test_tr, c1, c2 = run_lava(par, z["x_test"][:n], levels, fixed, n)
            out[name] = _compare(val_tr, test_tr, c1, c2, ref_v, ref_t, r1, r2, z, n, h, t0)
            out[name]["reference"] = "integer golden model, 8-bit weights" if fixed else "float64 golden model"
            if fixed:
                scale = 64.0 * 254.0 / np.max(np.abs(p["W3"]))
                fl_v = golden(p, z["x_val"][:n], levels)[0]
                fl_t = golden(p, z["x_test"][:n], levels)[0]
                vs = metrics(align_trace(val_tr, ref_v, z["x_test"].shape[1])[0] / scale, z["y_val"][:n],
                             align_trace(test_tr, ref_t, z["x_test"].shape[1])[0] / scale, z["y_test"][:n], z["k_test"][:n], fl_t, c1, c2,
                             z["x_test"][:n] != 0, h, ref_val=fl_v)
                out[name]["vs_float"] = {k: vs[k] for k in ("pearson_vs_golden", "decision_agreement_vs_golden", "auroc")}
        except Exception as exc:
            import traceback

            out[name] = {"error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc()[-900:]}
    return out


def train_and_port(seed, out_dir, bits=4):
    return {"seed": seed, "trained": train_export(seed, out_dir, bits), "ported": port(seed, out_dir, bits)}
