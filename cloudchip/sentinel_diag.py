# Evidence neurons, recency readout and the sentinel experiments.
import numpy as np

from cloudchip.progress import calc, log

from cloudchip import sentinel as S


def _outage_mask(ok_log, after=60, min_run=5):
    zero = ok_log == 0
    mask = np.zeros(len(zero), dtype=np.int64)
    i = 0
    while i < len(zero):
        if zero[i]:
            j = i
            while j < len(zero) and zero[j]:
                j += 1
            if j - i >= min_run:
                mask[i:j] = 1
                mask[j:min(len(zero), j + after)] = 2
            i = j
        else:
            i += 1
    return mask


def _tpr(s_te, yte, thr):
    return float((s_te[yte == 1] > thr).mean())


def _profile(s_va, yva, bva, s_te, yte, kte, bte, fpr=1e-3):
    ben = s_va[yva == 0]
    thr = np.quantile(ben, 1 - fpr)
    top = (s_va > thr) & (yva == 0)
    kinds = bva[top]
    normal_only = np.quantile(s_va[(yva == 0) & (bva == 0)], 1 - fpr)
    out = {"tpr": _tpr(s_te, yte, thr), "tpr_if_outages_ignored": _tpr(s_te, yte, normal_only),
           "false_alarms_val": int(top.sum()), "false_alarm_share": {"normal": float((kinds == 0).mean()) if top.any() else 0.0,
                                                                      "outage": float((kinds == 1).mean()) if top.any() else 0.0,
                                                                      "post_outage": float((kinds == 2).mean()) if top.any() else 0.0},
           "test_fpr_by_type": {n: float((s_te[(yte == 0) & (bte == t)] > thr).mean()) for t, n in enumerate(("normal", "outage", "post_outage"))},
           "tpr_by_attack": {n: float((s_te[kte == k] > thr).mean()) for k, n in enumerate(S.ATTACKS)}}
    for f in (1e-2, 3e-3, 5e-4):
        out[f"tpr_at_{f:g}"] = _tpr(s_te, yte, np.quantile(ben, 1 - f))
    return out


def run(seed, hidden=128, epochs=40, read=1):
    import torch
    from sklearn.linear_model import LogisticRegression

    torch.set_num_threads(4)
    S.DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = S.stream(60000, rng)
    xva_s, yva_s, kva_s = S.stream(30000, rng)
    xte_s, yte_s, kte_s = S.stream(60000, rng)
    xtr, ytr, ktr, itr = S.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, iva = S.windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    btr, bva, bte = _outage_mask(xtr_s[:, 0])[itr], _outage_mask(xva_s[:, 0])[iva], _outage_mask(xte_s[:, 0])[ite]
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xtr, xva, xte = ((a - mu) / sd for a in (xtr, xva, xte))
    out = {"seed": seed, "benign_share_val": {n: float((bva[yva == 0] == t).mean()) for t, n in enumerate(("normal", "outage", "post_outage"))},
           "channel_sd": sd.tolist()}
    enc = {"thermo": tuple(S.thermometer(a) for a in (xtr, xva, xte)), "graded": tuple(S.graded_events(a) for a in (xtr, xva, xte))}
    scores = {}
    for name, e in (("Graded SNN b8", "graded"), ("MLP", "thermo"), ("LSTM", "thermo")):
        a_tr, a_va, a_te = enc[e]
        cls = S._torch_models(a_tr.shape[2], hidden, read)[name]
        model = S._train(cls().to(S.DEVICE), a_tr, ytr, epochs, seed)
        scores[name] = (S._scores(model, a_tr), S._scores(model, a_va), S._scores(model, a_te))
        out[name] = _profile(scores[name][1], yva, bva, scores[name][2], yte, kte, bte)
    hd = S.hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed, epochs=0, benign_protos=1)
    h_va, h_te = hd["_scores"]
    out["HDC centroid"] = _profile(h_va, yva, bva, h_te, yte, kte, bte)
    g_tr, g_va, g_te = scores["Graded SNN b8"]

    def rank(ref, s):
        ben = np.sort(ref)
        return np.searchsorted(ben, s) / len(ben)

    rg_va, rg_te = rank(g_va[yva == 0], g_va), rank(g_va[yva == 0], g_te)
    rh_va, rh_te = rank(h_va[yva == 0], h_va), rank(h_va[yva == 0], h_te)
    fus = {"max_rank": (np.maximum(rg_va, rh_va) + 1e-12 * np.maximum(g_va, h_va), np.maximum(rg_te, rh_te) + 1e-12 * np.maximum(g_te, h_te)),
           "mean_rank": ((rg_va + rh_va) / 2, (rg_te + rh_te) / 2),
           "min_rank": (np.minimum(rg_va, rh_va), np.minimum(rg_te, rh_te))}
    half = len(yva) // 2
    z = lambda ref, s: (s - ref.mean()) / (ref.std() + 1e-9)
    f_va = np.stack([z(g_va[yva == 0], g_va), z(h_va[yva == 0], h_va)], axis=1)
    f_te = np.stack([z(g_va[yva == 0], g_te), z(h_va[yva == 0], h_te)], axis=1)
    lr = LogisticRegression(max_iter=2000, class_weight="balanced").fit(f_va[:half], yva[:half])
    out["fusion"] = {k: _profile(v[0], yva, bva, v[1], yte, kte, bte) for k, v in fus.items()}
    out["fusion"]["logistic_fit_on_val_first_half_thr_on_second"] = _profile(lr.decision_function(f_va[half:]), yva[half:], bva[half:], lr.decision_function(f_te), yte, kte, bte)
    return out


def _finetune(model, xtr, ytr, seed, epochs=10, lr=5e-4, batch=256, top=0.02, weight=20.0, mine=True):
    import torch

    torch.manual_seed(seed + 1)
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    dev = next(model.parameters()).device
    pos = float(ytr.mean())
    pw = torch.tensor((1 - pos) / max(pos, 1e-6)).to(dev)
    x, y = torch.from_numpy(xtr).to(dev), torch.from_numpy(ytr.astype(np.float32)).to(dev)
    for _ in range(epochs):
        w = np.ones(len(ytr), dtype=np.float32)
        if mine:
            s = S._scores(model, xtr)
            cut = np.quantile(s[ytr == 0], 1 - top)
            w[(ytr == 0) & (s >= cut)] = weight
        wt = torch.from_numpy(w).to(dev)
        perm = torch.randperm(len(x))
        for i in range(0, len(x), batch):
            b = perm[i:i + batch]
            opt.zero_grad()
            loss = torch.nn.functional.binary_cross_entropy_with_logits(model(x[b]), y[b], weight=wt[b], pos_weight=pw)
            loss.backward()
            opt.step()
    return model


def _persist(s, n=3):
    out = s.copy()
    for k in range(1, n):
        out[k:] = np.minimum(out[k:], s[:-k])
    return out


def _row(s_va, yva, s_te, yte, kte, ite):
    m = S._metrics(s_te, yte, kte, ite, s_va, yva)
    a, b = m["episodes_detected"].split("/")
    thr2 = np.quantile(s_va[yva == 0], 0.99)
    return {"auroc": m["auroc"], "tpr": m["tpr_at_fpr"], "tpr_at_0.01": float((s_te[yte == 1] > thr2).mean()), "episodes": float(a) / float(b),
            "latency": m["latency_bins_median"], "by_attack": m["tpr_by_attack"]}


def variants(seed, hidden=128, epochs=40, read=1, tags=("soft", "adapt", "soft+adapt", "gmax8", "max8", "soft+adapt+max8"), refs=True):
    import torch

    torch.set_num_threads(4)
    S.DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = S.stream(60000, rng)
    xva_s, yva_s, kva_s = S.stream(30000, rng)
    xte_s, yte_s, kte_s = S.stream(60000, rng)
    xtr, ytr, ktr, _ = S.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, _ = S.windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xtr, xva, xte = ((a - mu) / sd for a in (xtr, xva, xte))
    enc = {"thermo": tuple(S.thermometer(a) for a in (xtr, xva, xte)), "graded": tuple(S.graded_events(a) for a in (xtr, xva, xte))}
    hd = S.hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed, epochs=0, benign_protos=1)
    h_va, h_te = hd["_scores"]

    def rank(ref, s):
        ben = np.sort(ref)
        return np.searchsorted(ben, s) / len(ben)

    out = {"seed": seed, "HDC centroid": _row(h_va, yva, h_te, yte, kte, ite)}
    names = ([("MLP", "thermo"), ("LSTM", "thermo"), ("Graded SNN b8", "graded")] if refs else []) + [(f"Graded SNN b8 {t}", "graded") for t in tags]
    for name, e in names:
        a_tr, a_va, a_te = enc[e]
        cls = S._torch_models(a_tr.shape[2], hidden, read)[name]
        model = S._train(cls().to(S.DEVICE), a_tr, ytr, epochs, seed)
        s_va, s_te = S._scores(model, a_va), S._scores(model, a_te)
        out[name] = _row(s_va, yva, s_te, yte, kte, ite)
        out[name + " | persist3"] = _row(_persist(s_va), yva, _persist(s_te), yte, kte, ite)
        if e == "graded":
            f_va = np.maximum(rank(s_va[yva == 0], s_va), rank(h_va[yva == 0], h_va)) + 1e-12 * np.maximum(s_va, h_va)
            f_te = np.maximum(rank(s_va[yva == 0], s_te), rank(h_va[yva == 0], h_te)) + 1e-12 * np.maximum(s_te, h_te)
            out[name + " | hybrid"] = _row(f_va, yva, f_te, yte, kte, ite)
            out[name + " | hybrid persist3"] = _row(_persist(f_va), yva, _persist(f_te), yte, kte, ite)
    return out


def _pauc_finetune(model, xtr, ytr, seed, epochs=10, lr=5e-4, batch=2048, top=0.02, margin=1.0, bce=0.5):
    import torch

    torch.manual_seed(seed + 2)
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    dev = next(model.parameters()).device
    pos = float(ytr.mean())
    pw = torch.tensor((1 - pos) / max(pos, 1e-6)).to(dev)
    x, y = torch.from_numpy(xtr).to(dev), torch.from_numpy(ytr.astype(np.float32)).to(dev)
    for _ in range(epochs):
        perm = torch.randperm(len(x))
        for i in range(0, len(x), batch):
            b = perm[i:i + batch]
            s, t = model(x[b]), y[b]
            sp, sn = s[t == 1], s[t == 0]
            loss = bce * torch.nn.functional.binary_cross_entropy_with_logits(s, t, pos_weight=pw)
            if len(sp) and len(sn):
                k = max(4, int(top * len(sn)))
                hard = torch.topk(sn, min(k, len(sn))).values
                loss = loss + torch.relu(margin - (sp[:, None] - hard[None, :])).pow(2).mean()
            opt.zero_grad()
            loss.backward()
            opt.step()
    return model


def tail(seed, hidden=128, epochs=40, read=1):
    import torch

    torch.set_num_threads(4)
    S.DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = S.stream(60000, rng)
    xva_s, yva_s, kva_s = S.stream(30000, rng)
    xte_s, yte_s, kte_s = S.stream(60000, rng)
    xtr, ytr, ktr, _ = S.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, _ = S.windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xtr, xva, xte = ((a - mu) / sd for a in (xtr, xva, xte))
    enc = {"thermo": tuple(S.thermometer(a) for a in (xtr, xva, xte)), "graded": tuple(S.graded_events(a) for a in (xtr, xva, xte))}
    hd = S.hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed, epochs=0, benign_protos=1)
    h_va, h_te = hd["_scores"]

    def rank(ref, s):
        ben = np.sort(ref)
        return np.searchsorted(ben, s) / len(ben)

    def record(tag, model, a_va, a_te, graded):
        s_va, s_te = S._scores(model, a_va), S._scores(model, a_te)
        out[tag] = _row(s_va, yva, s_te, yte, kte, ite)
        if graded:
            f_va = np.maximum(rank(s_va[yva == 0], s_va), rank(h_va[yva == 0], h_va)) + 1e-12 * np.maximum(s_va, h_va)
            f_te = np.maximum(rank(s_va[yva == 0], s_te), rank(h_va[yva == 0], h_te)) + 1e-12 * np.maximum(s_te, h_te)
            out[tag + " | hybrid"] = _row(f_va, yva, f_te, yte, kte, ite)

    out = {"seed": seed}
    for name, e in (("MLP", "thermo"), ("LSTM", "thermo"), ("Graded SNN b8", "graded"), ("Graded SNN b8 sec-zero", "graded"), ("Graded SNN b8 soft+adapt", "graded")):
        a_tr, a_va, a_te = enc[e]
        cls = S._torch_models(a_tr.shape[2], hidden, read)[name]
        model = S._train(cls().to(S.DEVICE), a_tr, ytr, epochs, seed)
        state = {k: v.clone() for k, v in model.state_dict().items()}
        _pauc_finetune(model, a_tr, ytr, seed)
        record(name + " + tail loss", model, a_va, a_te, e == "graded")
        model.load_state_dict(state)
        _finetune(model, a_tr, ytr, seed, mine=True)
        _pauc_finetune(model, a_tr, ytr, seed, epochs=5)
        record(name + " + hard-neg + tail loss", model, a_va, a_te, e == "graded")
    return out


def _thermo(x, levels):
    return (x[..., None] > levels).reshape(*x.shape[:-1], x.shape[-1] * len(levels)).astype(np.float32)


def v2(seed, hidden=128, epochs=40, read=1, floor=0.3, cap=15.0, step=1.0, hi=13.0, tag="[mag]", names=("MLP", "LSTM", "Graded SNN b8", "Graded SNN b8 sec-zero")):
    import torch

    torch.set_num_threads(4)
    S.DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = S.stream(60000, rng)
    xva_s, yva_s, kva_s = S.stream(30000, rng)
    xte_s, yte_s, kte_s = S.stream(60000, rng)
    xtr, ytr, ktr, _ = S.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, _ = S.windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + floor
    xtr, xva, xte = ((a - mu) / sd for a in (xtr, xva, xte))
    levels = np.linspace(-1.0, hi, 8, dtype=np.float32)
    enc = {"thermo": tuple(_thermo(a, levels) for a in (xtr, xva, xte)), "graded": tuple(S.graded_events(a, step=step, cap=cap) for a in (xtr, xva, xte))}
    hd = S.hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed, epochs=0, benign_protos=1)
    h_va, h_te = hd["_scores"]
    out = {"seed": seed, "channel_sd": sd.tolist(), "HDC centroid (new scale)": _row(h_va, yva, h_te, yte, kte, ite),
           "input_events_per_window": float((enc["graded"][2][:4096] != 0).sum() / 4096)}

    def rank(ref, s):
        ben = np.sort(ref)
        return np.searchsorted(ben, s) / len(ben)

    def record(tag, model, a_va, a_te, graded):
        s_va, s_te = S._scores(model, a_va), S._scores(model, a_te)
        out[tag] = _row(s_va, yva, s_te, yte, kte, ite)
        if graded:
            f_va = np.maximum(rank(s_va[yva == 0], s_va), rank(h_va[yva == 0], h_va)) + 1e-12 * np.maximum(s_va, h_va)
            f_te = np.maximum(rank(s_va[yva == 0], s_te), rank(h_va[yva == 0], h_te)) + 1e-12 * np.maximum(s_te, h_te)
            out[tag + " | hybrid"] = _row(f_va, yva, f_te, yte, kte, ite)

    for name in names:
        e = "graded" if name.startswith("Graded") else "thermo"
        a_tr, a_va, a_te = enc[e]
        cls = S._torch_models(a_tr.shape[2], hidden, read)[name]
        model = S._train(cls().to(S.DEVICE), a_tr, ytr, epochs, seed)
        record(f"{name} {tag}", model, a_va, a_te, e == "graded")
        _pauc_finetune(model, a_tr, ytr, seed)
        record(f"{name} {tag} + tail loss", model, a_va, a_te, e == "graded")
    return out


RATES = (0.03, 0.3, 3.0)


def _llr_params(counts_benign, rates=RATES, mult=(4.0, 16.0)):
    n = len(counts_benign)
    lam0 = np.maximum(counts_benign.mean(axis=0), 0.5 / n)
    disp = counts_benign.var(axis=0) / np.maximum(counts_benign.mean(axis=0), 1e-12)
    lam1 = np.stack([np.maximum(r, lam0 * mult[0]) for r in rates] + [lam0 * mult[1]], axis=1)
    return lam0, lam1, disp


def _cusum_windows(cw, lam0, lam1, chans):
    n, w, _ = cw.shape
    gain = np.log(lam1[chans] / lam0[chans, None])
    drift = lam1[chans] - lam0[chans, None]
    s = np.zeros((n, len(chans), lam1.shape[1]))
    for t in range(w):
        s = np.maximum(0.0, s + cw[:, t, chans, None] * gain[None] - drift[None])
    return s


def _cusum_stream(c, lam0, lam1, chans):
    gain = np.log(lam1[chans] / lam0[chans, None])
    drift = lam1[chans] - lam0[chans, None]
    s = np.zeros((len(chans), lam1.shape[1]))
    out = np.zeros((len(c),) + s.shape)
    for t in range(len(c)):
        s = np.maximum(0.0, s + c[t, chans, None] * gain - drift)
        out[t] = s
    return out


def _mixed(label_stream, idx):
    c = np.concatenate([[0], np.cumsum(label_stream)])
    any_attack = (c[idx + 1] - c[idx + 1 - S.W]) > 0
    return any_attack & (label_stream[idx] == 0)


def _both(s_va, yva, mva, s_te, yte, kte, ite, mte):
    strict = _row(s_va, yva, s_te, yte, kte, ite)
    clean = _row(s_va[~mva], yva[~mva], s_te, yte, kte, ite)
    thr = np.quantile(s_va[(yva == 0) & ~mva], 0.999)
    clean["fpr_clean_test"] = float((s_te[(yte == 0) & ~mte] > thr).mean())
    clean["alarm_rate_trailing_test"] = float((s_te[mte] > thr).mean())
    calc("score", "threshold", "99.9th percentile of attack-free validation scores", float(thr), benign_val_windows=int(((yva == 0) & ~mva).sum()))
    calc("score", "TPR clean", "attack test windows above threshold / attack test windows", clean["tpr"], above=int((s_te[yte == 1] > thr).sum()), attack_windows=int((yte == 1).sum()))
    calc("score", "FPR clean", "attack-free test windows above threshold / attack-free test windows", clean["fpr_clean_test"], benign_windows=int(((yte == 0) & ~mte).sum()))
    return {"strict": strict, "clean": clean}


def _report(out):
    for name, v in out.items():
        if isinstance(v, dict) and "clean" in v:
            log("detector", name, auroc=v["strict"].get("auroc"), tpr_strict=v["strict"].get("tpr"), tpr_clean=v["clean"].get("tpr"),
                fpr_clean=v["clean"].get("fpr_clean_test"), latency_clean=v["clean"].get("latency"), episodes=v["clean"].get("episodes"))
    return out


def guard(seed, hidden=128, epochs=40, read=1, rare_benign=0.0, learned=("MLP", "LSTM", "Graded SNN b8", "Graded SNN b8 max8", "Graded SNN b8 cusum-out")):
    import torch
    from sklearn.linear_model import LogisticRegression

    torch.set_num_threads(4)
    S.DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = S.stream(60000, rng, rare_benign=rare_benign)
    xva_s, yva_s, kva_s = S.stream(30000, rng, rare_benign=rare_benign)
    xte_s, yte_s, kte_s = S.stream(60000, rng, rare_benign=rare_benign)
    ctr_s, cva_s, cte_s = (np.rint(np.expm1(a)).astype(np.float64) for a in (xtr_s, xva_s, xte_s))
    lam0, lam1, _ = _llr_params(ctr_s[ytr_s == 0])
    xtr, ytr, ktr, itr = S.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, iva = S.windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    mtr, mva, mte = _mixed(ytr_s, itr), _mixed(yva_s, iva), _mixed(yte_s, ite)
    out = {"seed": seed, "rare_benign": rare_benign, "lam0": lam0.tolist(), "trailing_share_of_benign_val": float(mva[yva == 0].mean())}
    log("data", "streams generated", train_bins=len(ytr_s), val_bins=len(yva_s), test_bins=len(yte_s), attack_share_test=float(yte_s.mean()), rare_benign=rare_benign)
    log("data", "windows of W bins", W=S.W, train=len(ytr), val=len(yva), test=len(yte), trailing_share_val=float(mva[yva == 0].mean()))
    for c in range(len(lam0)):
        calc("evidence", f"lambda0[{S.CHANNELS[c]}]", "benign event count / benign training bins", float(lam0[c]))
    chans = [1, 2, 3, 4]
    cw = {k: np.stack([c[i - S.W + 1:i + 1] for i in idx]) for k, c, idx in (("tr", ctr_s, itr), ("va", cva_s, iva), ("te", cte_s, ite))}
    f = {k: _cusum_windows(v, lam0, lam1, chans) for k, v in cw.items()}
    c_va, c_te = f["va"].max(axis=(1, 2)), f["te"].max(axis=(1, 2))
    log("evidence", "16 evidence neurons run on every window; score = max state", weights=np.round(np.log(lam1[chans] / lam0[chans, None]), 3).tolist())
    out["Evidence neurons (LLR-CUSUM), max"] = _both(c_va, yva, mva, c_te, yte, kte, ite, mte)
    flat = {k: np.log1p(v.reshape(len(v), -1)) for k, v in f.items()}
    keep = ~mtr
    lr = LogisticRegression(max_iter=3000, class_weight="balanced").fit(flat["tr"][keep], ytr[keep])
    out["Evidence neurons + linear readout"] = _both(lr.decision_function(flat["va"]), yva, mva, lr.decision_function(flat["te"]), yte, kte, ite, mte)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xtr, xva, xte = ((a - mu) / sd for a in (xtr, xva, xte))
    enc = {"thermo": tuple(S.thermometer(a) for a in (xtr, xva, xte)), "graded": tuple(S.graded_events(a) for a in (xtr, xva, xte))}
    hd = S.hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed, epochs=0, benign_protos=1)
    h_va, h_te = hd["_scores"]
    out["HDC centroid"] = _both(h_va, yva, mva, h_te, yte, kte, ite, mte)

    def rank(ref, s):
        ben = np.sort(ref)
        return np.searchsorted(ben, s) / len(ben)

    def fuse(a_va, a_te, b_va, b_te):
        ref = (yva == 0) & ~mva
        return (np.maximum(rank(a_va[ref], a_va), rank(b_va[ref], b_va)) + 1e-12 * np.maximum(a_va, b_va),
                np.maximum(rank(a_va[ref], a_te), rank(b_va[ref], b_te)) + 1e-12 * np.maximum(a_te, b_te))

    for name, e in ((n, "graded" if n.startswith("Graded") else "thermo") for n in learned):
        a_tr, a_va, a_te = enc[e]
        for tag, sel in (("", np.ones(len(ytr), dtype=bool)), (" (trained without trailing windows)", keep)):
            if tag == "" and name in ("Graded SNN b8 max8", "Graded SNN b8 cusum-out"):
                continue
            log("train", name + tag, windows=int(sel.sum()), epochs=epochs, hidden=hidden, device=str(S.DEVICE))
            model = S._train(S._torch_models(a_tr.shape[2], hidden, read)[name]().to(S.DEVICE), a_tr[sel], ytr[sel], epochs, seed)
            s_va, s_te = S._scores(model, a_va), S._scores(model, a_te)
            out[name + tag] = _both(s_va, yva, mva, s_te, yte, kte, ite, mte)
            if e == "graded":
                out[name + tag + " | hybrid HDC"] = _both(*[x for pair in zip(fuse(s_va, s_te, h_va, h_te)[:1], [yva]) for x in pair], mva, fuse(s_va, s_te, h_va, h_te)[1], yte, kte, ite, mte)
                fv, ft = fuse(s_va, s_te, c_va, c_te)
                out[name + tag + " | hybrid evidence neurons"] = _both(fv, yva, mva, ft, yte, kte, ite, mte)
    return _report(out)


def _leaky_windows(cw, lam0, lam1, chans, keep):
    n, w, _ = cw.shape
    gain = np.log(lam1[chans] / lam0[chans, None])
    drift = lam1[chans] - lam0[chans, None]
    s = np.zeros((n, len(chans), lam1.shape[1]))
    for t in range(w):
        s = np.maximum(0.0, keep * s + cw[:, t, chans, None] * gain[None] - drift[None])
    return s.max(axis=(1, 2))


def recency(seed, rare_benign=0.0):
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = S.stream(60000, rng, rare_benign=rare_benign)
    xva_s, yva_s, kva_s = S.stream(30000, rng, rare_benign=rare_benign)
    xte_s, yte_s, kte_s = S.stream(60000, rng, rare_benign=rare_benign)
    ctr_s, cva_s, cte_s = (np.rint(np.expm1(a)).astype(np.float64) for a in (xtr_s, xva_s, xte_s))
    lam0, lam1, _ = _llr_params(ctr_s[ytr_s == 0])
    _, yva, _, iva = S.windows(xva_s, yva_s, kva_s, 1)
    _, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    mva, mte = _mixed(yva_s, iva), _mixed(yte_s, ite)
    chans = [1, 2, 3, 4]
    cw = {k: np.stack([c[i - S.W + 1:i + 1] for i in idx]) for k, c, idx in (("va", cva_s, iva), ("te", cte_s, ite))}
    out = {"seed": seed, "rare_benign": rare_benign}

    def put(name, f):
        out[name] = _both(f(cw["va"]), yva, mva, f(cw["te"]), yte, kte, ite, mte)

    full = lambda c: _cusum_windows(c, lam0, lam1, chans).max(axis=(1, 2))
    put("full window", full)
    for k in (1, 2, 4, 8):
        put(f"last {k} bins", lambda c, k=k: _cusum_windows(c[:, -k:], lam0, lam1, chans).max(axis=(1, 2)))
        put(f"full gated by activity in last {k} bins", lambda c, k=k: full(c) * (c[:, -k:, chans].sum(axis=(1, 2)) > 0))
        put(f"full times last {k} bins", lambda c, k=k: np.log1p(full(c)) * np.log1p(_cusum_windows(c[:, -k:], lam0, lam1, chans).max(axis=(1, 2))))
    for keep in (0.25, 0.5, 0.75, 0.9):
        put(f"leaky keep {keep}", lambda c, keep=keep: _leaky_windows(c, lam0, lam1, chans, keep))
    return _report(out)


def _silence(cw, lam0, lam1, chans, kappa, floor=0.0, hard=None):
    c = cw[:, :, chans]
    n, w, _ = c.shape
    ev = _cusum_windows(cw, lam0, lam1, chans).max(axis=2)
    active = c > 0
    any_active = active.any(axis=1)
    first = np.where(any_active, active.argmax(axis=1), w)
    last = np.where(any_active, w - 1 - active[:, ::-1].argmax(axis=1), -1)
    span = np.maximum(w - first, 1)
    rate = np.maximum(c.sum(axis=1) / span, floor)
    gap = w - 1 - last
    if hard is not None:
        alive = (gap <= np.ceil(hard / np.maximum(rate, 1e-9))) & any_active
        return (ev * alive).max(axis=1)
    return (np.log1p(ev) - kappa * rate * gap).max(axis=1) * any_active.any(axis=1) + 0.0


def silence(seed, rare_benign=0.0, kappas=(0.25, 0.5, 1.0, 2.0, 4.0, 8.0), hards=(0.25, 0.5, 1.0, 1.5, 2.0, 3.0)):
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = S.stream(60000, rng, rare_benign=rare_benign)
    xva_s, yva_s, kva_s = S.stream(30000, rng, rare_benign=rare_benign)
    xte_s, yte_s, kte_s = S.stream(60000, rng, rare_benign=rare_benign)
    ctr_s, cva_s, cte_s = (np.rint(np.expm1(a)).astype(np.float64) for a in (xtr_s, xva_s, xte_s))
    lam0, lam1, _ = _llr_params(ctr_s[ytr_s == 0])
    _, yva, _, iva = S.windows(xva_s, yva_s, kva_s, 1)
    _, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    mva, mte = _mixed(yva_s, iva), _mixed(yte_s, ite)
    chans = [1, 2, 3, 4]
    cw = {k: np.stack([c[i - S.W + 1:i + 1] for i in idx]) for k, c, idx in (("va", cva_s, iva), ("te", cte_s, ite))}
    out = {"seed": seed, "rare_benign": rare_benign}
    for kappa in kappas:
        f = lambda c, kappa=kappa: _silence(c, lam0, lam1, chans, kappa)
        out[f"silence soft kappa {kappa}"] = _both(f(cw["va"]), yva, mva, f(cw["te"]), yte, kte, ite, mte)
    for hard in hards:
        f = lambda c, hard=hard: _silence(c, lam0, lam1, chans, 0.0, hard=hard)
        out[f"silence hard q {hard}"] = _both(f(cw["va"]), yva, mva, f(cw["te"]), yte, kte, ite, mte)
    return _report(out)


def unmodelled(seed, rate=(0.3, 3.0), learned=None):
    base = dict(S.ATTACKS)
    S.ATTACKS = {**base, "selective_drop": {"timeout": rate}}
    try:
        return guard(seed) if learned is None else guard(seed, learned=tuple(learned))
    finally:
        S.ATTACKS = base


def evidence_trace(seed, out_path, attack="low_and_slow"):
    import json
    from pathlib import Path

    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, _ = S.stream(60000, rng)
    xva_s, yva_s, kva_s = S.stream(30000, rng)
    xte_s, yte_s, kte_s = S.stream(60000, rng)
    ctr_s, cva_s, cte_s = (np.rint(np.expm1(a)).astype(np.float64) for a in (xtr_s, xva_s, xte_s))
    lam0, lam1, _ = _llr_params(ctr_s[ytr_s == 0])
    chans = [1, 2, 3, 4]
    _, yva, _, iva = S.windows(xva_s, yva_s, kva_s, 1)
    _, yte, kte, ite = S.windows(xte_s, yte_s, kte_s, 1)
    mva, mte = _mixed(yva_s, iva), _mixed(yte_s, ite)
    win = lambda c, i: c[i - S.W + 1:i + 1]
    score = lambda c, idx: _cusum_windows(np.stack([win(c, i) for i in idx]), lam0, lam1, chans).max(axis=(1, 2))
    s_va, s_te = score(cva_s, iva), score(cte_s, ite)
    thr = float(np.quantile(s_va[(yva == 0) & ~mva], 0.999))
    kind = list(S.ATTACKS).index(attack)
    att = np.nonzero((yte == 1) & (kte == kind) & (s_te > thr))[0]
    ia = int(att[np.argsort(s_te[att])[len(att) // 2]])
    events = np.array([win(cte_s, i)[:, chans].sum() for i in ite])
    ben = np.nonzero((yte == 0) & ~mte & (s_te <= thr) & (events > 0))[0]
    ib = int(ben[np.argmax(s_te[ben])])

    def trace(j):
        c = win(cte_s, ite[j])
        states = _cusum_stream(c, lam0, lam1, chans).reshape(S.W, -1)
        return {"counts": c[:, chans].astype(int).tolist(), "states": states.tolist(), "score": float(s_te[j])}

    out = {"seed": seed, "threshold": thr, "attack_kind": attack, "channels": [S.CHANNELS[c] for c in chans],
           "lam0": lam0[chans].tolist(), "attack": trace(ia), "benign": trace(ib)}
    for tag in ("attack", "benign"):
        st = np.array(out[tag]["states"])
        for t in range(S.W):
            log("trace", f"{tag} window bin {t}", events=out[tag]["counts"][t], largest_state=float(st[t].max()), threshold=thr, above=bool(st[t].max() > thr))
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(json.dumps(out))
    return {"seed": seed, "threshold": thr, "attack_score": out["attack"]["score"], "benign_score": out["benign"]["score"]}
