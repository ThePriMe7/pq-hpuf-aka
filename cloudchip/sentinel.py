# Telemetry generator, trained detectors and scoring.
import time

import numpy as np

CHANNELS = ("ok", "unknown_tid", "replay", "device_tag_fail", "ra_update_fail", "timeout", "old_tid_use")
ATTACKS = {
    "replay_flood": {"replay": (1.0, 50.0)},
    "cca_probe": {"device_tag_fail": (0.05, 2.0)},
    "tid_scan": {"unknown_tid": (0.2, 20.0)},
    "desync_mitm": {"ra_update_fail": (0.1, 1.0), "timeout": (0.1, 1.0)},
    "low_and_slow": {"device_tag_fail": (0.02, 0.2), "unknown_tid": (0.02, 0.2), "replay": (0.02, 0.2)},
}
W = 32


def stream(n_bins, rng, devices=500, mean_interval_s=60.0, drop=0.01, fe_fail=1e-4, attack_share=0.2, outage_every=4000, rare_benign=0.0,
           load_scale=1.0, burst_shape=0.0, burst_len=300, attack_scale=1.0):
    t = np.arange(n_bins)
    load = load_scale * devices / mean_interval_s * (1.0 + 0.5 * np.sin(2 * np.pi * t / 3600.0 + rng.uniform(0, 2 * np.pi)))
    if burst_shape > 0:
        load = load * np.repeat(rng.gamma(burst_shape, 1.0 / burst_shape, size=n_bins // burst_len + 1), burst_len)[:n_bins]
    ok = rng.poisson(load)
    lost = rng.binomial(ok, drop)
    rates = {c: np.zeros(n_bins) for c in CHANNELS}
    counts = {"ok": ok - lost, "timeout": lost, "device_tag_fail": rng.binomial(ok, fe_fail)}
    old = np.zeros(n_bins, dtype=np.int64)
    delay = rng.integers(20, 120, size=n_bins)
    for i in np.nonzero(lost)[0]:
        j = i + delay[i]
        if j < n_bins:
            old[j] += lost[i]
    counts["old_tid_use"] = old
    for start in range(rng.integers(0, outage_every), n_bins, outage_every):
        length = rng.integers(30, 120)
        stop = min(n_bins, start + length)
        counts["ok"][start:stop] = 0
        counts["timeout"][start:stop] += rng.poisson(load[start:stop] * 0.3)
        after = slice(stop, min(n_bins, stop + 60))
        counts["ok"][after] += rng.poisson(load[after] * 1.5)
        counts["old_tid_use"][after] += rng.poisson(load[after] * 0.2)
    if rare_benign > 0:
        for c in ("unknown_tid", "replay", "ra_update_fail"):
            counts[c] = rng.poisson(rare_benign, n_bins)
    label = np.zeros(n_bins, dtype=np.int64)
    kinds = np.full(n_bins, -1, dtype=np.int64)
    names = list(ATTACKS)
    covered = 0
    while covered < attack_share * n_bins:
        k = int(rng.integers(len(names)))
        length = int(rng.integers(30, 300))
        start = int(rng.integers(0, n_bins - length))
        if label[start:start + length].any():
            continue
        for ch, (lo, hi) in ATTACKS[names[k]].items():
            rates[ch][start:start + length] += attack_scale * np.exp(rng.uniform(np.log(lo), np.log(hi)))
        label[start:start + length] = 1
        kinds[start:start + length] = k
        covered += length
    x = np.stack([counts.get(c, np.zeros(n_bins, dtype=np.int64)) + rng.poisson(rates[c]) for c in CHANNELS], axis=1)
    return np.log1p(x).astype(np.float32), label, kinds


def windows(x, label, kinds, stride):
    idx = np.arange(W, len(x), stride)
    return np.stack([x[i - W:i] for i in idx]), label[idx - 1], kinds[idx - 1], idx - 1


def _torch_models(n_in, hidden, read=8):
    import snntorch as snn
    import torch
    from torch import nn

    class Snn(nn.Module):
        def __init__(self, recurrent=False, learn=True):
            super().__init__()
            grad = snn.surrogate.fast_sigmoid(slope=25)
            beta = torch.full((hidden,), 0.9)
            self.recurrent = recurrent
            self.fc1 = nn.Linear(n_in, hidden)
            self.lif1 = snn.RLeaky(beta=beta, linear_features=hidden, spike_grad=grad, learn_beta=learn, learn_threshold=learn, all_to_all=True) if recurrent \
                else snn.Leaky(beta=beta, spike_grad=grad, learn_beta=learn, learn_threshold=learn)
            self.fc2, self.lif2 = nn.Linear(hidden, hidden), snn.Leaky(beta=beta.clone(), spike_grad=grad, learn_beta=learn, learn_threshold=learn)
            self.fc3, self.lif3 = nn.Linear(hidden, 1), snn.Leaky(beta=0.9, spike_grad=grad, reset_mechanism="none", learn_beta=learn)
            self.spikes = None

        def forward(self, x):
            if self.recurrent:
                s1, m1 = self.lif1.init_rleaky()
            else:
                m1 = self.lif1.init_leaky()
            m2, m3 = self.lif2.init_leaky(), self.lif3.init_leaky()
            s1_total, s2_total, readout = 0.0, 0.0, []
            for step in range(x.shape[1]):
                if self.recurrent:
                    s1, m1 = self.lif1(self.fc1(x[:, step]), s1, m1)
                else:
                    s1, m1 = self.lif1(self.fc1(x[:, step]), m1)
                s2, m2 = self.lif2(self.fc2(s1), m2)
                _, m3 = self.lif3(self.fc3(s2), m3)
                readout.append(m3)
                s1_total, s2_total = s1_total + s1.sum(), s2_total + s2.sum()
            self.spikes = (float(s1_total) / x.shape[0], float(s2_total) / x.shape[0])
            return torch.stack(readout[-8:]).mean(dim=0).squeeze(-1)

    class Lstm(nn.Module):
        def __init__(self):
            super().__init__()
            self.rnn = nn.LSTM(n_in, hidden, batch_first=True)
            self.out = nn.Linear(hidden, 1)

        def forward(self, x):
            return self.out(self.rnn(x)[0][:, -1]).squeeze(-1)

    class Mlp(nn.Module):
        def __init__(self):
            super().__init__()
            self.net = nn.Sequential(nn.Flatten(), nn.Linear(W * n_in, hidden), nn.ReLU(), nn.Linear(hidden, hidden), nn.ReLU(), nn.Linear(hidden, 1))

        def forward(self, x):
            return self.net(x).squeeze(-1)

    class GradedLeaky(nn.Module):
        def __init__(self, width, bits, gmax=4.0, recurrent=False, reset="zero", adapt=False, escalate=False, leak="mul"):
            super().__init__()
            self.beta = nn.Parameter(torch.full((width,), 2.2))
            self.thr = nn.Parameter(torch.ones(width))
            self.levels = 2 ** bits - 1
            self.gmax = gmax
            self.reset = reset
            self.adapt = adapt
            self.a = None
            self.escalate = escalate
            self.c = None
            self.leak = leak
            if leak == "sub":
                self.drift = nn.Parameter(torch.full((width,), -2.0))
            if escalate:
                self.lam = nn.Parameter(torch.full((width,), 3.0))
                self.gamma = nn.Parameter(torch.zeros(width))
            if adapt:
                self.rho = nn.Parameter(torch.full((width,), 3.0))
                self.kappa = nn.Parameter(torch.zeros(width))
            self.rec = nn.Linear(width, width, bias=False) if recurrent else None
            self.spike_fn = snn.surrogate.fast_sigmoid(slope=25)

        def forward(self, x, mem, out):
            if self.rec is not None and out is not None:
                x = x + self.rec(out)
            if self.leak == "sub":
                mem = torch.relu(mem - torch.nn.functional.softplus(self.drift) + x)
            else:
                mem = torch.sigmoid(self.beta) * mem + x
            thr = self.thr
            if self.adapt:
                if self.a is None:
                    self.a = torch.zeros_like(mem)
                thr = thr + self.a
            spike = self.spike_fn(mem - thr)
            drive = mem
            if self.escalate:
                if self.c is None:
                    self.c = torch.zeros_like(mem)
                drive = mem + torch.nn.functional.softplus(self.gamma) * self.c
            level = torch.clamp(drive, 0.0, self.gmax) / self.gmax * self.levels
            level = level + (torch.round(level) - level).detach()
            payload = torch.clamp(level, min=1.0) * self.gmax / self.levels
            out = spike * payload
            if self.reset == "subtract":
                mem = mem - spike.detach() * thr.detach()
            elif self.reset == "none":
                mem = torch.clamp(mem, max=2.0 * self.gmax)
            else:
                mem = mem * (1.0 - spike.detach())
            if self.adapt:
                self.a = torch.sigmoid(self.rho) * self.a + torch.nn.functional.softplus(self.kappa) * spike
            if self.escalate:
                self.c = torch.sigmoid(self.lam) * self.c + spike
            return out, mem

    class Facilitation(nn.Module):
        def __init__(self, width):
            super().__init__()
            self.base = nn.Parameter(torch.full((width,), -1.5))
            self.decay = nn.Parameter(torch.full((width,), 1.5))
            self.u = None

        def forward(self, x):
            if self.u is None:
                self.u = torch.zeros_like(x)
            base = torch.sigmoid(self.base)
            gain = base + (1.0 - base) * self.u
            self.u = torch.sigmoid(self.decay) * self.u + base * (1.0 - self.u) * torch.clamp(x.abs(), max=1.0)
            return x * gain

    class GradedSnn(nn.Module):
        def __init__(self, bits, recurrent=False, reset="zero", adapt=False, gmax=4.0, readout="last", escalate=False, leak="mul", synapse="static"):
            super().__init__()
            self.syn_in = Facilitation(n_in) if synapse in ("facil", "facil-in") else None
            self.syn_hid = Facilitation(hidden) if synapse in ("facil", "facil-hid") else None
            self.fc1, self.n1 = nn.Linear(n_in, hidden), GradedLeaky(hidden, bits, gmax=gmax, recurrent=recurrent, reset=reset, adapt=adapt, escalate=escalate, leak=leak)
            self.fc2, self.n2 = nn.Linear(hidden, hidden), GradedLeaky(hidden, bits, gmax=gmax, reset=reset, adapt=adapt, escalate=escalate, leak=leak)
            self.readout = readout
            self.drift_out = nn.Parameter(torch.tensor(-2.0))
            self.fc3 = nn.Linear(hidden, 1)
            self.beta_out = nn.Parameter(torch.tensor(2.2))
            self.spikes = None

        def forward(self, x):
            b = x.shape[0]
            m1 = torch.zeros(b, hidden, device=x.device)
            m2 = torch.zeros(b, hidden, device=x.device)
            m3 = torch.zeros(b, 1, device=x.device)
            o1 = None
            self.n1.a = self.n2.a = None
            self.n1.c = self.n2.c = None
            for syn in (self.syn_in, self.syn_hid):
                if syn is not None:
                    syn.u = None
            ev1, ev2, readout = 0.0, 0.0, []
            for step in range(x.shape[1]):
                xin = x[:, step] if self.syn_in is None else self.syn_in(x[:, step])
                o1, m1 = self.n1(self.fc1(xin), m1, o1)
                hin = o1 if self.syn_hid is None else self.syn_hid(o1)
                o2, m2 = self.n2(self.fc2(hin), m2, None)
                if self.readout == "cusum":
                    pre = m3 + self.fc3(o2) - torch.nn.functional.softplus(self.drift_out)
                    m3 = torch.relu(pre)
                    readout.append(pre)
                else:
                    m3 = torch.sigmoid(self.beta_out) * m3 + self.fc3(o2)
                    readout.append(m3)
                ev1, ev2 = ev1 + (o1 != 0).sum(), ev2 + (o2 != 0).sum()
            self.spikes = (float(ev1) / b, float(ev2) / b)
            if self.readout == "max":
                return torch.stack(readout[-8:]).max(dim=0).values.squeeze(-1)
            return torch.stack(readout[-read:]).mean(dim=0).squeeze(-1)

    models = {"SNN (LIF, fixed beta)": lambda: Snn(learn=False), "SNN (LIF, learned beta/threshold)": Snn,
              "RSNN (recurrent LIF)": lambda: Snn(recurrent=True), "LSTM": Lstm, "MLP": Mlp}
    for bits in (2, 4, 8):
        models[f"Graded SNN b{bits}"] = lambda bits=bits: GradedSnn(bits)
        models[f"Graded RSNN b{bits}"] = lambda bits=bits: GradedSnn(bits, recurrent=True)
    variants = {"soft": {"reset": "subtract"}, "adapt": {"adapt": True}, "soft+adapt": {"reset": "subtract", "adapt": True}, "gmax8": {"gmax": 8.0},
                "max8": {"readout": "max"}, "soft+adapt+max8": {"reset": "subtract", "adapt": True, "readout": "max"},
                "sec": {"reset": "subtract", "escalate": True, "gmax": 8.0}, "sec+max8": {"reset": "subtract", "escalate": True, "gmax": 8.0, "readout": "max"},
                "sec-zero": {"escalate": True, "gmax": 8.0},
                "cusum": {"leak": "sub", "reset": "none", "readout": "cusum"}, "cusum-out": {"readout": "cusum"},
                "cusum-hidden": {"leak": "sub", "reset": "none"},
                "facil": {"synapse": "facil"}, "facil-in": {"synapse": "facil-in"}, "facil-hid": {"synapse": "facil-hid"}}
    for tag, kw in variants.items():
        models[f"Graded SNN b8 {tag}"] = lambda kw=kw: GradedSnn(8, **kw)
    return models


LEVELS = np.linspace(-1.0, 6.0, 8, dtype=np.float32)


def graded_events(x, step=0.5, cap=7.5):
    pos, neg = np.clip(x, 0, cap), np.clip(-x, 0, cap)
    q = np.round(np.concatenate([pos, neg], axis=-1) / step) * step
    return np.where(q >= 2 * step, q, 0.0).astype(np.float32)


def thermometer(x):
    return (x[..., None] > LEVELS).reshape(*x.shape[:-1], x.shape[-1] * len(LEVELS)).astype(np.float32)


def _train(model, xtr, ytr, epochs, seed, lr=2e-3, batch=256):
    import torch

    torch.manual_seed(seed)
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    pos = float(ytr.mean())
    loss_fn = torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor((1 - pos) / max(pos, 1e-6)))
    dev = next(model.parameters()).device
    x, y = torch.from_numpy(xtr).to(dev), torch.from_numpy(ytr.astype(np.float32)).to(dev)
    loss_fn = loss_fn.to(dev)
    from cloudchip.progress import log

    for ep in range(epochs):
        perm = torch.randperm(len(x))
        total, nb = 0.0, 0
        for i in range(0, len(x), batch):
            b = perm[i:i + batch]
            opt.zero_grad()
            loss = loss_fn(model(x[b]), y[b])
            loss.backward()
            opt.step()
            total += float(loss.detach())
            nb += 1
        sched.step()
        log("train", f"epoch {ep + 1}/{epochs}", mean_loss=total / max(nb, 1), lr=sched.get_last_lr()[0])
    return model


def _scores(model, x):
    import torch

    with torch.no_grad():
        dev = next(model.parameters()).device
        return np.concatenate([model(torch.from_numpy(x[i:i + 4096]).to(dev)).double().cpu().numpy() for i in range(0, len(x), 4096)])


DEVICE = None


def _hdc_features(x):
    return np.concatenate([x[:, -1], x[:, -4:].mean(axis=1), x[:, -8:].mean(axis=1), x.mean(axis=1), x.max(axis=1), x[:, -8:].std(axis=1)], axis=1)


def hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed, dim=10000, levels=64, epochs=15, benign_protos=8, kind_names=tuple(ATTACKS)):
    t0 = time.time()
    rng = np.random.default_rng(seed + 77)
    ftr, fva, fte = _hdc_features(xtr), _hdc_features(xva), _hdc_features(xte)
    lo, hi = np.quantile(ftr, 0.005, axis=0), np.quantile(ftr, 0.999, axis=0) + 1e-6
    n_f = ftr.shape[1]
    order = rng.permutation(dim)
    level_hv = np.zeros((levels, dim), dtype=np.uint8)
    for i in range(1, levels):
        level_hv[i] = level_hv[i - 1]
        level_hv[i, order[(i - 1) * dim // (levels - 1): i * dim // (levels - 1)]] ^= 1
    feat_hv = rng.integers(0, 2, (n_f, dim), dtype=np.uint8)

    def encode(f):
        q = np.clip(((f - lo) / (hi - lo) * (levels - 1)).round().astype(int), 0, levels - 1)
        out = np.zeros((len(f), dim), dtype=np.uint8)
        for a in range(0, len(f), 4096):
            acc = np.zeros((min(4096, len(f) - a), dim), dtype=np.int16)
            for j in range(n_f):
                acc += level_hv[q[a:a + 4096, j]] ^ feat_hv[j]
            out[a:a + 4096] = (acc * 2 > n_f).astype(np.uint8)
        return out

    htr, hva, hte = encode(ftr), encode(fva), encode(fte)
    bip = lambda h: h.astype(np.float32) * 2 - 1
    ben = np.nonzero(ytr == 0)[0]
    groups = [("b", i) for i in range(benign_protos)] + [("a", k) for k in range(len(kind_names))]
    assign = np.empty(len(ytr), dtype=int)
    assign[ben] = rng.integers(0, benign_protos, len(ben))
    for k in range(len(kind_names)):
        assign[ktr == k] = benign_protos + k
    b_tr = bip(htr)
    for _ in range(3):
        protos = np.stack([b_tr[assign == g].sum(axis=0) if (assign == g).any() else np.zeros(dim, np.float32) for g in range(len(groups))])
        sims = b_tr[ben] @ protos[:benign_protos].T
        assign[ben] = sims.argmax(axis=1)
    protos = np.stack([b_tr[assign == g].sum(axis=0) if (assign == g).any() else np.zeros(dim, np.float32) for g in range(len(groups))])
    is_attack = np.array([g[0] == "a" for g in groups])
    w_pos = (ytr == 0).sum() / max(1, (ytr == 1).sum())
    for ep in range(epochs):
        lr = 1.0 / (1 + ep)
        norm = protos / (np.linalg.norm(protos, axis=1, keepdims=True) + 1e-9)
        sims = b_tr @ norm.T
        pred_attack = sims[:, is_attack].max(axis=1) > sims[:, ~is_attack].max(axis=1)
        wrong = np.nonzero(pred_attack != (ytr == 1))[0]
        for i in wrong:
            true_g = assign[i]
            wrong_g = np.where(is_attack if ytr[i] == 0 else ~is_attack)[0][sims[i, is_attack if ytr[i] == 0 else ~is_attack].argmax()]
            w = lr * (w_pos if ytr[i] == 1 else 1.0)
            protos[true_g] += w * b_tr[i]
            protos[wrong_g] -= w * b_tr[i]
    binary = (protos > 0).astype(np.uint8)

    def score(h):
        ham = np.stack([(h ^ binary[g]).sum(axis=1) for g in range(len(groups))], axis=1).astype(np.float64)
        return ham[:, ~is_attack].min(axis=1) - ham[:, is_attack].min(axis=1)

    res = _metrics(score(hte), yte, kte, ite, score(hva), yva, kind_names=kind_names)
    res["_scores"] = (score(hva), score(hte))
    res["train_s"] = round(time.time() - t0, 1)
    res["ops_per_window"] = {"XOR_popcount_bits": len(groups) * dim, "encode_XOR_bits": n_f * dim}
    res["model_bits"] = len(groups) * dim + levels * dim + n_f * dim
    return res


def _threshold_scores(xtr, ytr, x):
    base = xtr[ytr == 0][:, -8:].mean(axis=1)
    mu, sd = base.mean(axis=0), base.std(axis=0) + 1e-6
    z = (x[:, -8:].mean(axis=1) - mu) / sd
    return z[:, 1:].max(axis=1)


def _metrics(scores, y, kinds, idx, val_scores, val_y, fpr_target=1e-3, kind_names=tuple(ATTACKS)):
    from sklearn.metrics import roc_auc_score

    thr = np.quantile(val_scores[val_y == 0], 1 - fpr_target)
    alarm = scores > thr
    from cloudchip.progress import calc

    calc("score", "threshold", f"{1 - fpr_target:g} quantile of benign validation scores", float(thr), benign_val=int((val_y == 0).sum()))
    calc("score", "TPR", "attack windows above threshold / attack windows", float(alarm[y == 1].mean()), attack_windows=int((y == 1).sum()))
    starts = np.nonzero(np.diff(np.concatenate([[0], y])) == 1)[0]
    latencies, missed = [], 0
    for s in starts:
        seg = np.nonzero(alarm[s:] & (y[s:] == 1))[0]
        end = s + np.argmax(y[s:] == 0) if (y[s:] == 0).any() else len(y)
        if len(seg) and s + seg[0] < end:
            latencies.append(int(idx[s + seg[0]] - idx[s]))
        else:
            missed += 1
    per_kind = {name: float(alarm[kinds == k].mean()) for k, name in enumerate(kind_names) if (kinds == k).any()}
    return {"auroc": float(roc_auc_score(y, scores)), "tpr_at_fpr": float(alarm[y == 1].mean()), "fpr": float(alarm[y == 0].mean()),
            "episodes_detected": f"{len(starts) - missed}/{len(starts)}", "latency_bins_median": float(np.median(latencies)) if latencies else None,
            "tpr_by_attack": per_kind}


def evaluate(seed, train_bins=60000, test_bins=60000, hidden=64, epochs=20, only=None, encodings=("raw",), read=8):
    import torch
    from sklearn.linear_model import LogisticRegression

    global DEVICE
    torch.set_num_threads(4)
    DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    out_hdc = only is None or "HDC" in only
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = stream(train_bins, rng)
    xva_s, yva_s, kva_s = stream(test_bins // 2, rng)
    xte_s, yte_s, kte_s = stream(test_bins, rng)
    xtr, ytr, ktr, _ = windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, _ = windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, ite = windows(xte_s, yte_s, kte_s, 1)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xtr, xva, xte = ((a - mu) / sd for a in (xtr, xva, xte))
    out = {"seed": seed, "train_windows": len(xtr), "test_windows": len(xte), "attack_share_test": float(yte.mean())}
    encoded = {"raw": (xtr, xva, xte), "thermo": tuple(thermometer(a) for a in (xtr, xva, xte)),
               "graded": tuple(graded_events(a) for a in (xtr, xva, xte))}
    n_in = xtr.shape[2]
    out["Threshold (z-score)"] = _metrics(_threshold_scores(xtr, ytr, xte), yte, kte, ite, _threshold_scores(xtr, ytr, xva), yva)
    lr = LogisticRegression(max_iter=2000).fit(xtr.reshape(len(xtr), -1), ytr)
    out["LR"] = _metrics(lr.decision_function(xte.reshape(len(xte), -1)), yte, kte, ite, lr.decision_function(xva.reshape(len(xva), -1)), yva)
    if out_hdc:
        out["HDC v2 (binary, D=10000, multi-prototype)"] = hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed)
        out["HDC centroid (binary, D=10000, one prototype per class)"] = hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed, epochs=0, benign_protos=1)
    jobs = [(enc, name, cls) for enc in encodings for name, cls in _torch_models(encoded[enc][0].shape[2], hidden, read).items() if only is None or name in only]
    for enc, base_name, cls in jobs:
        name = base_name if enc == "raw" else f"{base_name} [{enc} spikes]"
        a_tr, a_va, a_te = encoded[enc]
        t0 = time.time()
        model = _train(cls().to(DEVICE), a_tr, ytr, epochs, seed)
        s_va, s_te = _scores(model, a_va), _scores(model, a_te)
        res = _metrics(s_te, yte, kte, ite, s_va, yva)
        res["_scores"] = (s_va, s_te)
        res["train_s"] = round(time.time() - t0, 1)
        res["params"] = sum(p.numel() for p in model.parameters())
        if name.startswith("Graded"):
            _scores(model, a_te[:4096])
            e1, e2 = model.spikes
            in_events = float((a_te[:4096] != 0).sum() / min(4096, len(a_te)))
            rec = e1 * hidden if "RSNN" in base_name else 0.0
            res["events_per_window"] = {"input": in_events, "layer1": e1, "layer2": e2,
                                        "input_density": in_events / (W * a_te.shape[2])}
            res["ops_per_window"] = {"graded_SOP": in_events * hidden + e1 * hidden + rec + e2, "MAC_equiv_dense": W * (a_te.shape[2] * hidden + hidden * hidden + hidden)}
        elif "SNN" in name:
            _scores(model, a_te[:4096])
            s1, s2 = model.spikes
            d_in = a_te.shape[2]
            in_events = float(a_te[:4096].sum() / min(4096, len(a_te))) if enc != "raw" else None
            rec = s1 * hidden if "RSNN" in base_name else 0.0
            res["spikes_per_window"] = {"input": in_events, "layer1": s1, "layer2": s2}
            res["ops_per_window"] = {"MAC_input": 0 if enc != "raw" else W * d_in * hidden, "AC_input": in_events * hidden if in_events else 0,
                                     "AC_synaptic": s1 * hidden + rec + s2 * 1, "MAC_equiv_dense": W * (d_in * hidden + hidden * hidden + hidden)}
        elif name == "LSTM":
            res["ops_per_window"] = {"MAC": W * 4 * (a_te.shape[2] + hidden) * hidden + hidden}
        else:
            res["ops_per_window"] = {"MAC": W * a_te.shape[2] * hidden + hidden * hidden + hidden}
        out[name] = res
    scored = {k: v.pop("_scores") for k, v in out.items() if isinstance(v, dict) and "_scores" in v}
    hdc = [k for k in scored if k.startswith("HDC")]
    snn = [k for k in scored if k.startswith("Graded SNN")]
    for h in hdc:
        for g in snn:
            parts = []
            for k in (h, g):
                va, te = scored[k]
                ben = np.sort(va[yva == 0])
                parts.append((np.searchsorted(ben, va) / len(ben), np.searchsorted(ben, te) / len(ben)))
            hva = np.maximum(parts[0][0], parts[1][0])
            hte = np.maximum(parts[0][1], parts[1][1])
            res = _metrics(hte + np.maximum(scored[h][1], scored[g][1]) * 1e-12, yte, kte, ite, hva + np.maximum(scored[h][0], scored[g][0]) * 1e-12, yva)
            res["combination"] = "alarm = max of benign-percentile ranks of the two detectors"
            out[f"Hybrid [{h.split(' (')[0]} + {g}]"] = res
    return out
