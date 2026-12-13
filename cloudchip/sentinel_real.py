# Sentinel on the rejection telemetry of the ZCU104.
import json
from pathlib import Path

import numpy as np

from cloudchip import sentinel as S
from cloudchip import sentinel_diag as D
from cloudchip.progress import log

CHANS = [1, 2, 3, 4]
KAPPA = 2.0


def load_stream(root):
    root = Path(root)
    sched = json.loads((root / "schedule.json").read_text())
    t0 = float((root / "t0.txt").read_text())
    n = sched["duration_s"]
    counts = np.zeros((n, len(S.CHANNELS)))
    for line in (root / "run.events.jsonl").open():
        e = json.loads(line)
        b = int(e["t"] - t0)
        if 0 <= b < n:
            counts[b, S.CHANNELS.index(e["ch"])] += 1
    label = np.zeros(n, dtype=np.int64)
    kinds = np.full(n, -1, dtype=np.int64)
    names = list(S.ATTACKS)
    for c in sched["campaigns"]:
        label[c["start"]:c["end"]] = 1
        kinds[c["start"]:c["end"]] = names.index(c["kind"])
    return counts, label, kinds, sched["benign_head_s"]


def _win(c, idx):
    return np.stack([c[i - S.W + 1:i + 1] for i in idx])


def _model_path(models_dir, name, seed):
    return Path(models_dir) / f"{name.replace(' ', '_')}_s{seed}.pt"


def _fit(name, enc_tr, ytr, hidden, epochs, read, seed, models_dir):
    import torch

    model = S._torch_models(enc_tr.shape[2], hidden, read)[name]().to(S.DEVICE)
    path = _model_path(models_dir, name, seed) if models_dir else None
    if path and path.exists():
        model.load_state_dict(torch.load(path, map_location=S.DEVICE))
        log("train", name, loaded=str(path))
        return model
    log("train", name, windows=len(ytr), epochs=epochs, hidden=hidden, device=str(S.DEVICE))
    model = S._train(model, enc_tr, ytr, epochs, seed)
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save(model.state_dict(), path)
    return model


def _sim(seed):
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = S.stream(60000, rng)
    xva_s, yva_s, kva_s = S.stream(30000, rng)
    return xtr_s, ytr_s, ktr_s, xva_s, yva_s, kva_s


def train_only(seed, models_dir, hidden=128, epochs=40, read=1, learned=("MLP", "LSTM", "Graded SNN b8")):
    import torch

    torch.set_num_threads(4)
    S.DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    xtr_s, ytr_s, ktr_s, _, _, _ = _sim(seed)
    xtr, ytr, _, _ = S.windows(xtr_s, ytr_s, ktr_s, 4)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    x = (xtr - mu) / sd
    enc = {"thermo": S.thermometer(x), "graded": S.graded_events(x)}
    for name in learned:
        _fit(name, enc["graded" if name.startswith("Graded") else "thermo"], ytr, hidden, epochs, read, seed, models_dir)
    return {"seed": seed, "trained": list(learned), "models_dir": str(models_dir)}


def real(seed, root, hidden=128, epochs=40, read=1, learned=("MLP", "LSTM", "Graded SNN b8"), models_dir=None):
    import torch

    torch.set_num_threads(4)
    S.DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    xtr_s, ytr_s, ktr_s, xva_s, yva_s, kva_s = _sim(seed)
    ctr_s, cva_s = (np.rint(np.expm1(a)).astype(np.float64) for a in (xtr_s, xva_s))
    c_real, y_real, k_real, head = load_stream(root)
    x_real = np.log1p(c_real).astype(np.float32)
    lam0_sim, lam1_sim, _ = D._llr_params(ctr_s[ytr_s == 0])
    lam0_real, lam1_real, _ = D._llr_params(c_real[:head])
    xtr, ytr, ktr, itr = S.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, iva = S.windows(xva_s, yva_s, kva_s, 1)
    i_head = np.arange(S.W - 1, head)
    i_test = np.arange(head + S.W - 1, len(y_real))
    yte, kte = y_real[i_test], k_real[i_test]
    yhd = np.zeros(len(i_head), dtype=np.int64)
    mtr, mva, mte = D._mixed(ytr_s, itr), D._mixed(yva_s, iva), D._mixed(y_real, i_test)
    mhd = np.zeros(len(i_head), dtype=bool)
    out = {"seed": seed, "test_bins": int(len(i_test)), "attack_share_test": float(yte.mean()),
           "lam0_sim": lam0_sim.tolist(), "lam0_real": lam0_real.tolist(),
           "real_event_totals": dict(zip(S.CHANNELS, c_real.sum(axis=0).astype(int).tolist()))}
    log("data", "board telemetry", bins=len(y_real), head=head, test_windows=len(i_test), attack_share=float(yte.mean()))
    cw = {"va": _win(cva_s, iva), "hd": _win(c_real, i_head), "te": _win(c_real, i_test)}
    modes = {"transfer": (lam0_sim, lam1_sim, "va"), "calibrated": (lam0_real, lam1_real, "hd")}
    ref = {"va": (yva, mva), "hd": (yhd, mhd)}
    scores = {}
    for mode, (l0, l1, vk) in modes.items():
        ev = {k: D._cusum_windows(cw[k], l0, l1, CHANS).max(axis=(1, 2)) for k in (vk, "te")}
        rc = {k: D._silence(cw[k], l0, l1, CHANS, KAPPA) for k in (vk, "te")}
        scores[(mode, "Evidence neurons, window max")] = (ev[vk], ev["te"])
        scores[(mode, "Evidence neurons, recency readout")] = (rc[vk], rc["te"])
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xs = {"tr": (xtr - mu) / sd, "va": (xva - mu) / sd, "hd": (_win(x_real, i_head) - mu) / sd, "te": (_win(x_real, i_test) - mu) / sd}
    enc = {"thermo": {k: S.thermometer(v) for k, v in xs.items()}, "graded": {k: S.graded_events(v) for k, v in xs.items()}}
    for name in learned:
        e = "graded" if name.startswith("Graded") else "thermo"
        model = _fit(name, enc[e]["tr"], ytr, hidden, epochs, read, seed, models_dir)
        s = {k: S._scores(model, enc[e][k]) for k in ("va", "hd", "te")}
        for mode, (_, _, vk) in modes.items():
            scores[(mode, name)] = (s[vk], s["te"])

    def rank(r, x):
        b = np.sort(r)
        return np.searchsorted(b, x) / len(b)

    for mode, (_, _, vk) in modes.items():
        yv, mv = ref[vk]
        sel = (yv == 0) & ~mv
        e_v, e_t = scores[(mode, "Evidence neurons, window max")]
        r_v, r_t = scores[(mode, "Evidence neurons, recency readout")]
        if (mode, "Graded SNN b8") in scores:
            g_v, g_t = scores[(mode, "Graded SNN b8")]
            scores[(mode, "Sentinel (learned + evidence)")] = (np.maximum(rank(g_v[sel], g_v), rank(e_v[sel], e_v)),
                                                              np.maximum(rank(g_v[sel], g_t), rank(e_v[sel], e_t)))
        scores[(mode, "Evidence neurons, larger of window and recency")] = (np.maximum(rank(e_v[sel], e_v), rank(r_v[sel], r_v)),
                                                                           np.maximum(rank(e_v[sel], e_t), rank(r_v[sel], r_t)))
    for (mode, name), (sv, st) in scores.items():
        yv, mv = ref[modes[mode][2]]
        out[f"{mode} | {name}"] = D._both(sv, yv, mv, st, yte, kte, i_test, mte)
    return D._report(out)
