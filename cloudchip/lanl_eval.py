# Detectors on the LANL authentication logs.
import os
import time

import numpy as np

from cloudchip import sentinel as S
from cloudchip.progress import log

CHANNELS = ("logon_ok", "logon_fail", "ntlm", "kerberos", "interactive", "new_destination", "new_source")
HOURS = 58 * 24
CAMPAIGNS = {
    "password_spray": {1: (5.0, 50.0)},
    "lateral_movement": {5: (2.0, 20.0), 2: (2.0, 20.0)},
    "credential_reuse": {6: (1.0, 10.0), 4: (1.0, 5.0)},
    "low_and_slow": {1: (0.2, 2.0), 5: (0.2, 2.0), 6: (0.2, 2.0)},
}
EVIDENCE_CHANNELS = [1, 2, 5, 6]
EVIDENCE_MULT = np.array([2.0, 4.0, 8.0, 16.0])
HISTORY_HOURS = 168
USER_SD_FLOOR = 0.25
USER_LAMBDA_FLOOR = 0.25
DATA = os.environ.get("LANL_DIR", "data/lanl")


def build(sparse_path=f"{DATA}/user_hour.txt", redteam_path=f"{DATA}/redteam.txt.gz", out_path=f"{DATA}/user_hour.npz"):
    import gzip

    import pandas as pd

    for p in (sparse_path, redteam_path):
        if not os.path.exists(p):
            raise FileNotFoundError(f"LANL input missing: {p}")
    t = pd.read_csv(sparse_path, sep=" ", header=None, dtype={0: str})
    users = np.unique(t[0].to_numpy())
    ui = np.searchsorted(users, t[0].to_numpy())
    v = t.iloc[:, 1:].to_numpy(dtype=np.int64)
    if v[:, 0].max() >= HOURS:
        raise ValueError(f"hour {v[:, 0].max()} beyond {HOURS}")
    x = np.zeros((len(users), HOURS, len(CHANNELS)), dtype=np.uint16)
    x[ui, v[:, 0]] = np.minimum(v[:, 1:], 65535)
    red = []
    with gzip.open(redteam_path, "rt") as f:
        for line in f:
            sec, user = line.split(",")[:2]
            k = np.searchsorted(users, user)
            if k >= len(users) or users[k] != user:
                raise ValueError(f"red-team user {user} has no LogOn record")
            red.append((k, int(sec) // 3600))
    red = np.unique(np.array(red), axis=0)
    if not x[red[:, 0], red[:, 1]].any(axis=1).all():
        raise ValueError("a red-team user-hour has no LogOn count")
    np.savez_compressed(out_path, x=x, users=users.astype("U"), red=red)
    log("lanl", "built", users=len(users), hours=HOURS, active_user_hours=int(x.any(axis=2).sum()), redteam_events=int(red.shape[0]),
        redteam_users=int(len(np.unique(red[:, 0]))))
    return {"users": int(len(users)), "active_user_hours": int(x.any(axis=2).sum()), "redteam_user_hours": int(red.shape[0]),
            "redteam_users": int(len(np.unique(red[:, 0])))}


def _split(n_users, red_users, rng):
    is_red = np.zeros(n_users, dtype=bool)
    is_red[red_users] = True
    part = np.empty(n_users, dtype=np.int64)
    for grp in (np.nonzero(is_red)[0], np.nonzero(~is_red)[0]):
        p = rng.permutation(grp)
        a, b = int(0.6 * len(p)), int(0.8 * len(p))
        part[p[:a]], part[p[a:b]], part[p[b:]] = 0, 1, 2
    return part


def _cells(x, users, red_set, cap, rng, hours=None):
    act = x[users].any(axis=2)
    act[:, :S.W - 1] = False
    if hours is not None:
        act[:, ~hours] = False
    uu, hh = np.nonzero(act)
    uu = users[uu]
    y = np.array([(u, h) in red_set for u, h in zip(uu.tolist(), hh.tolist())], dtype=np.int64)
    ben = np.nonzero(y == 0)[0]
    keep = np.concatenate([np.nonzero(y == 1)[0], rng.choice(ben, min(cap, len(ben)), replace=False)])
    keep.sort()
    _cells.benign_fraction = min(cap, len(ben)) / max(len(ben), 1)
    return uu[keep], hh[keep], y[keep]


def _windows(x, uu, hh):
    off = np.arange(-S.W + 1, 1)
    return x[uu[:, None], hh[:, None] + off[None]].astype(np.float64)


def _inject(c, rng, share):
    y = np.zeros(len(c), dtype=np.int64)
    kinds = np.full(len(c), -1, dtype=np.int64)
    pick = rng.choice(len(c), int(share * len(c)), replace=False)
    names = list(CAMPAIGNS)
    for i in pick:
        k = int(rng.integers(len(names)))
        length = int(rng.integers(1, 9))
        for ch, (lo, hi) in CAMPAIGNS[names[k]].items():
            c[i, S.W - length:, ch] += rng.poisson(np.exp(rng.uniform(np.log(lo), np.log(hi))), length)
        y[i], kinds[i] = 1, k
    return y, kinds


def _history(x, uu, hh):
    lg = np.log1p(x.astype(np.float32))
    z = np.zeros((x.shape[0], 1, x.shape[2]), dtype=np.float64)
    s1 = np.concatenate([z, np.cumsum(lg, axis=1, dtype=np.float64)], axis=1)
    s2 = np.concatenate([z, np.cumsum(lg.astype(np.float64) ** 2, axis=1)], axis=1)
    sr = np.concatenate([z, np.cumsum(x, axis=1, dtype=np.float64)], axis=1)
    del lg
    out = {}
    for name in uu:
        u, h = uu[name], hh[name]
        b = h - S.W + 1
        a = np.maximum(0, b - HISTORY_HOURS)
        n = (b - a)[:, None].astype(np.float64)
        safe = np.maximum(n, 1.0)
        m = (s1[u, b] - s1[u, a]) / safe
        v = np.maximum((s2[u, b] - s2[u, a]) / safe - m ** 2, 0.0)
        r = (sr[u, b] - sr[u, a]) / safe
        out[name] = (m.astype(np.float32), np.sqrt(v).astype(np.float32), r, (n[:, 0] > 0))
    return out


def _cusum_user(cw, lam0w):
    lam1 = lam0w[:, :, None] * EVIDENCE_MULT[None, None]
    gain = np.log(lam1 / lam0w[:, :, None])
    drift = lam1 - lam0w[:, :, None]
    s = np.zeros(lam1.shape)
    for t in range(cw.shape[1]):
        s = np.maximum(0.0, s + cw[:, t, :, None] * gain - drift)
    return s.max(axis=(1, 2))


def _rank_fuse(a_va, a_te, b_va, b_te, yva):
    ref_a, ref_b = np.sort(a_va[yva == 0]), np.sort(b_va[yva == 0])
    r = lambda ref, s: np.searchsorted(ref, s) / len(ref)
    return (np.maximum(r(ref_a, a_va), r(ref_b, b_va)) + 1e-12 * np.maximum(a_va, b_va),
            np.maximum(r(ref_a, a_te), r(ref_b, b_te)) + 1e-12 * np.maximum(a_te, b_te))


def _train_select(model, xtr, ytr, xva, yva, epochs, seed, lr=2e-3, batch=256):
    import copy

    import torch
    from sklearn.metrics import roc_auc_score

    torch.manual_seed(seed)
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    pos = float(ytr.mean())
    dev = next(model.parameters()).device
    loss_fn = torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor((1 - pos) / max(pos, 1e-6))).to(dev)
    x, y = torch.from_numpy(xtr).to(dev), torch.from_numpy(ytr.astype(np.float32)).to(dev)
    best, best_ep, best_state = -1.0, 0, None
    for ep in range(epochs):
        model.train()
        perm = torch.randperm(len(x))
        for i in range(0, len(x), batch):
            b = perm[i:i + batch]
            opt.zero_grad()
            loss_fn(model(x[b]), y[b]).backward()
            opt.step()
        sched.step()
        model.eval()
        auc = roc_auc_score(yva, S._scores(model, xva))
        if auc > best:
            best, best_ep, best_state = auc, ep + 1, copy.deepcopy(model.state_dict())
        log("train", f"epoch {ep + 1}/{epochs}", val_auroc=auc)
    model.load_state_dict(best_state)
    return model, best_ep, best


def _extra(res, s_te, yte, s_va, yva, benign_fraction, test_days, fpr=1e-3):
    from sklearn.metrics import average_precision_score

    thr = np.quantile(s_va[yva == 0], 1 - fpr)
    res["pr_auc"] = float(average_precision_score(yte, s_te))
    res["alerts_per_day"] = float(((s_te > thr) & (yte == 0)).sum() / benign_fraction / test_days + ((s_te > thr) & (yte == 1)).sum() / test_days)
    res["false_alerts_per_day"] = float(((s_te > thr) & (yte == 0)).sum() / benign_fraction / test_days)
    hit = (s_te > thr) & (yte == 1)
    res["precision_at_threshold"] = float(hit.sum() / max(hit.sum() + ((s_te > thr) & (yte == 0)).sum() / benign_fraction, 1e-12))
    return res


def evaluate(seed, mode="redteam", cap_train=150000, cap_val=150000, cap_test=250000, hidden=128, epochs=40, inject_share=0.1, npz=f"{DATA}/user_hour.npz", only=None, select_epoch=False,
             split="user", time_cuts=(0.6, 0.8)):
    import torch
    from sklearn.linear_model import LogisticRegression

    if mode not in ("redteam", "inject"):
        raise ValueError(f"mode {mode}")
    if not os.path.exists(npz):
        raise FileNotFoundError(f"LANL matrix missing: {npz} (run cloudchip.lanl_eval:build first)")
    torch.set_num_threads(4)
    S.DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    d = np.load(npz)
    x, red = d["x"], d["red"]
    rng = np.random.default_rng(seed)
    red_users = np.unique(red[:, 0])
    if split not in ("user", "time"):
        raise ValueError(f"split {split}")
    part = _split(len(x), red_users, rng) if split == "user" else np.zeros(len(x), dtype=np.int64)
    red_set = set(map(tuple, red.tolist())) if mode == "redteam" else set()
    if mode == "inject":
        part[red_users] = -1
    hour = np.arange(x.shape[1])
    cut = [int(c) for c in np.quantile(red[:, 1], time_cuts)]
    span = {0: hour < cut[0], 1: (hour >= cut[0]) & (hour < cut[1]), 2: hour >= cut[1]}
    data, users_of, frac = {}, {}, {}
    test_days = (x.shape[1] - cut[1]) / 24 if split == "time" else x.shape[1] / 24
    for k, name, cap in ((0, "tr", cap_train), (1, "va", cap_val), (2, "te", cap_test)):
        if split == "user":
            uu, hh, y = _cells(x, np.nonzero(part == k)[0], red_set, cap, rng)
        else:
            uu, hh, y = _cells(x, np.nonzero(part == 0)[0], red_set, cap, rng, hours=span[k])
        frac[name] = _cells.benign_fraction
        c = _windows(x, uu, hh)
        kinds = np.where(y == 1, 0, -1)
        if mode == "inject":
            y, kinds = _inject(c, rng, inject_share)
        data[name] = (c, y, kinds, hh)
        users_of[name] = uu
        log("data", name, windows=len(y), positives=int(y.sum()), users=int(len(np.unique(uu))))
    kind_names = ("redteam",) if mode == "redteam" else tuple(CAMPAIGNS)
    (ctr, ytr, ktr, _), (cva, yva, _, _), (cte, yte, kte, ite) = data["tr"], data["va"], data["te"]
    out = {"seed": seed, "mode": mode, "split": split, "time_cuts_red_quantiles": list(time_cuts) if split == "time" else None, "time_cut_hours": cut if split == "time" else None, "test_days": test_days, "channels": CHANNELS, "W_hours": S.W,
           "windows": {k: int(len(v[1])) for k, v in data.items()}, "positives": {k: int(v[1].sum()) for k, v in data.items()}}
    hist = _history(x, users_of, {k: v[3] for k, v in data.items()})
    out["history_hours"] = HISTORY_HOURS
    out["windows_with_history"] = {k: float(v[3].mean()) for k, v in hist.items()}
    ben = ctr[ytr == 0][:, -1]
    lam0 = np.maximum(ben.mean(axis=0), 0.5 / len(ben))
    ch = EVIDENCE_CHANNELS
    ev = {}
    for k, c in (("va", cva), ("te", cte)):
        r, has = hist[k][2], hist[k][3]
        lam0w = np.where(has[:, None], np.maximum(r, USER_LAMBDA_FLOOR * lam0[None]), lam0[None])
        ev[k] = _cusum_user(c[:, :, ch], lam0w[:, ch])
    out["select_epoch"] = select_epoch
    scores = {"Evidence neurons (per-user rates)": (ev["va"], ev["te"])}
    out["Evidence neurons (per-user rates)"] = S._metrics(ev["te"], yte, kte, ite, ev["va"], yva, kind_names=kind_names)
    ltr, lva, lte = (np.log1p(a).astype(np.float32) for a in (ctr, cva, cte))
    flat = ltr[ytr == 0].reshape(-1, len(CHANNELS))
    mu, sd = flat.mean(axis=0), flat.std(axis=0) + 0.05

    def features(l, k):
        m, s, _, has = hist[k]
        zp = (l - mu) / sd
        zu = np.where(has[:, None, None], (l - m[:, None]) / (s[:, None] + USER_SD_FLOOR), zp)
        return np.concatenate([zp, zu], axis=2).astype(np.float32)

    ztr, zva, zte = features(ltr, "tr"), features(lva, "va"), features(lte, "te")
    if only is None or "Threshold (z-score)" in only:
        scores["Threshold (z-score)"] = (S._threshold_scores(ztr, ytr, zva), S._threshold_scores(ztr, ytr, zte))
        out["Threshold (z-score)"] = S._metrics(scores["Threshold (z-score)"][1], yte, kte, ite, scores["Threshold (z-score)"][0], yva, kind_names=kind_names)
    if only is None or "LR" in only:
        lr = LogisticRegression(max_iter=3000, class_weight="balanced").fit(ztr.reshape(len(ztr), -1), ytr)
        scores["LR"] = (lr.decision_function(zva.reshape(len(zva), -1)), lr.decision_function(zte.reshape(len(zte), -1)))
        out["LR"] = S._metrics(scores["LR"][1], yte, kte, ite, scores["LR"][0], yva, kind_names=kind_names)
    hd = S.hdc_detector(ztr, ytr, ktr, zva, yva, zte, yte, kte, ite, seed, epochs=0, benign_protos=1, kind_names=kind_names)
    h_va, h_te = hd.pop("_scores")
    out["HDC centroid"] = hd
    scores["HDC centroid"] = (h_va, h_te)
    enc = {"thermo": lambda a: S.thermometer(a), "graded": lambda a: S.graded_events(a)}
    for name, e in (("MLP", "thermo"), ("LSTM", "thermo"), ("Graded SNN b8", "graded"), ("Graded SNN b8 max8", "graded")):
        if only is not None and name not in only:
            continue
        a_tr, a_va, a_te = (enc[e](a) for a in (ztr, zva, zte))
        t0 = time.time()
        model = S._torch_models(a_tr.shape[2], hidden)[name]().to(S.DEVICE)
        if select_epoch:
            model, best_ep, best_auc = _train_select(model, a_tr, ytr, a_va, yva, epochs, seed)
        else:
            model, best_ep, best_auc = S._train(model, a_tr, ytr, epochs, seed), epochs, None
        s_va, s_te = S._scores(model, a_va), S._scores(model, a_te)
        res = S._metrics(s_te, yte, kte, ite, s_va, yva, kind_names=kind_names)
        res["train_s"] = round(time.time() - t0, 1)
        res["epoch_used"], res["val_auroc_at_epoch"] = best_ep, best_auc
        out[name] = res
        scores[name] = (s_va, s_te)
        log("detector", name, auroc=res["auroc"], tpr=res["tpr_at_fpr"])
        if name.startswith("Graded SNN"):
            for other, (o_va, o_te) in (("HDC centroid", (h_va, h_te)), ("Evidence neurons (per-user rates)", (ev["va"], ev["te"]))):
                f_va, f_te = _rank_fuse(s_va, s_te, o_va, o_te, yva)
                fused = S._metrics(f_te, yte, kte, ite, f_va, yva, kind_names=kind_names)
                fused["combination"] = "alarm = max of benign-percentile ranks on validation"
                out[f"Hybrid [{name} + {other}]"] = fused
                scores[f"Hybrid [{name} + {other}]"] = (f_va, f_te)
                log("detector", f"hybrid {other}", auroc=fused["auroc"], tpr=fused["tpr_at_fpr"])
    for name, v in out.items():
        if isinstance(v, dict) and "auroc" in v and name in scores:
            _extra(v, scores[name][1], yte, scores[name][0], yva, frac["te"], test_days)
    return out
