# Machine-learning attacks on the PUF models (Table 4).
import time

import numpy as np

from cloudchip.puf_oracles import crps
from cloudchip.strong_puf import XorArbiterPuf

SVM_MAX_TRAIN = 20000
KNN_MAX_TRAIN = 50000


def features(challenges, ch_int, kind):
    x = np.asarray(challenges, dtype=np.float64)
    if kind == "raw":
        return 1.0 - 2.0 * x
    if kind == "phi":
        return XorArbiterPuf.features(challenges)
    if kind == "onehot":
        onehot = np.zeros((len(ch_int), 64))
        onehot[np.arange(len(ch_int)), ch_int & 31] = 1.0
        onehot[np.arange(len(ch_int)), 32 + (ch_int >> 5)] = 1.0
        return onehot
    raise KeyError(kind)


def _sk_model(name, seed):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.naive_bayes import GaussianNB
    from sklearn.neighbors import KNeighborsClassifier
    from sklearn.neural_network import MLPClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import PolynomialFeatures, StandardScaler
    from sklearn.svm import SVC
    from sklearn.tree import DecisionTreeClassifier

    if name == "LR":
        return LogisticRegression(max_iter=3000)
    if name == "SVM":
        return SVC(kernel="rbf", C=10.0, gamma="scale")
    if name == "RF":
        return RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=1)
    if name == "DT":
        return DecisionTreeClassifier(random_state=seed)
    if name == "NB":
        return GaussianNB()
    if name == "KNN":
        return KNeighborsClassifier(n_neighbors=5)
    if name == "PR":
        return make_pipeline(PolynomialFeatures(2, include_bias=False), StandardScaler(), LogisticRegression(max_iter=3000, C=0.5))
    if name == "ANN":
        return MLPClassifier((64,), max_iter=400, early_stopping=True, random_state=seed)
    if name == "DNN":
        return MLPClassifier((128, 128, 64), max_iter=400, early_stopping=True, random_state=seed)
    if name == "XGB":
        from xgboost import XGBClassifier

        return XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, n_jobs=1, random_state=seed)
    raise KeyError(name)


def _torch_fit(name, x_tr, y_tr, x_te, seed, epochs=40):
    import torch
    from torch import nn

    torch.set_num_threads(1)
    torch.manual_seed(seed)
    d = x_tr.shape[1]
    if name == "CNN":
        net = nn.Sequential(nn.Unflatten(1, (1, d)), nn.Conv1d(1, 16, 5, padding=2), nn.ReLU(), nn.Conv1d(16, 32, 5, padding=2), nn.ReLU(),
                            nn.AdaptiveAvgPool1d(8), nn.Flatten(), nn.Linear(256, 64), nn.ReLU(), nn.Linear(64, 1))
    elif name == "RNN":
        class Lstm(nn.Module):
            def __init__(self):
                super().__init__()
                self.rnn = nn.LSTM(1, 64, batch_first=True)
                self.head = nn.Linear(64, 1)

            def forward(self, x):
                out, _ = self.rnn(x.unsqueeze(-1))
                return self.head(out[:, -1])

        net = Lstm()
    else:
        raise KeyError(name)
    xt = torch.tensor(x_tr, dtype=torch.float32)
    yt = torch.tensor(y_tr, dtype=torch.float32).unsqueeze(1)
    n_val = max(1, len(xt) // 10)
    x_val, y_val, x_fit, y_fit = xt[:n_val], yt[:n_val], xt[n_val:], yt[n_val:]
    opt = torch.optim.Adam(net.parameters(), lr=2e-3)
    loss_fn = nn.BCEWithLogitsLoss()
    best, best_state, patience = -1.0, None, 0
    for _ in range(epochs):
        net.train()
        perm = torch.randperm(len(x_fit))
        for i in range(0, len(x_fit), 256):
            idx = perm[i: i + 256]
            opt.zero_grad()
            loss_fn(net(x_fit[idx]), y_fit[idx]).backward()
            opt.step()
        net.eval()
        with torch.no_grad():
            acc = ((net(x_val) > 0).float() == y_val).float().mean().item()
        if acc > best:
            best, best_state, patience = acc, {k: v.clone() for k, v in net.state_dict().items()}, 0
        else:
            patience += 1
            if patience >= 6:
                break
    net.load_state_dict(best_state)
    net.eval()
    with torch.no_grad():
        return (net(torch.tensor(x_te, dtype=torch.float32)) > 0).squeeze(1).numpy().astype(np.uint8)


def attack(puf, n_crps, model, feature, seed, train_frac=0.7):
    t0 = time.time()
    challenges, y, ch_int = crps(puf, seed, n_crps)
    if feature == "onehot" and ch_int is None:
        return {"skipped": "onehot only for RO PUFs"}
    x = features(challenges, ch_int, feature)
    n_tr = int(train_frac * len(y))
    from cloudchip.progress import calc, log
    log("data", "challenge-response pairs generated and featurized", puf=puf, crps=len(y), feature=feature, dims=x.shape[1], train=n_tr, test=len(y) - n_tr, ones_fraction=float(y.mean()))
    x_tr, y_tr, x_te, y_te = x[:n_tr], y[:n_tr], x[n_tr:], y[n_tr:]
    if len(np.unique(y_tr)) < 2:
        pred = np.full_like(y_te, y_tr[0])
    elif model in ("CNN", "RNN"):
        pred = _torch_fit(model, x_tr, y_tr, x_te, seed)
    else:
        cap = SVM_MAX_TRAIN if model == "SVM" else KNN_MAX_TRAIN if model == "KNN" else len(y_tr)
        clf = _sk_model(model, seed)
        clf.fit(x_tr[:cap], y_tr[:cap])
        pred = clf.predict(x_te)
    acc = float(np.mean(pred == y_te))
    calc("result", "test_acc", "correct predictions / test pairs", acc, model=model, correct=int(np.sum(pred == y_te)), test=len(y_te), majority_baseline=float(max(y_te.mean(), 1 - y_te.mean())))
    return {"puf": puf, "crps": int(len(y)), "model": model, "feature": feature, "seed": seed,
            "test_acc": acc, "majority_baseline": float(max(y_te.mean(), 1 - y_te.mean())), "fit_s": round(time.time() - t0, 2)}


def _hybrid_address(challenges, sram_bits=12):
    c = np.asarray(challenges, dtype=np.uint8)
    shifted = np.hstack([np.zeros((c.shape[0], 2), dtype=np.uint8), c[:, :-2]])
    return shifted[:, -sram_bits:] @ (1 << np.arange(sram_bits))


def attack_structured(puf, n_crps, seed, train_frac=0.7, restarts=8, rounds=40):
    from sklearn.linear_model import LogisticRegression

    from cloudchip.progress import log

    if puf != "p2_hybrid":
        raise ValueError("the structure-aware attack targets p2_hybrid (arbiter PUF XOR a challenge-addressed table)")
    challenges, y, ch_int = crps(puf, seed, n_crps)
    phi = features(challenges, ch_int, "phi")
    addr = _hybrid_address(challenges)
    split = int(train_frac * len(y))
    tr, te = slice(0, split), slice(split, None)
    rng = np.random.default_rng(seed + 9)
    best = None
    for r in range(restarts):
        table = rng.integers(0, 2, size=4096, dtype=np.uint8) if r else np.zeros(4096, dtype=np.uint8)
        model = None
        for _ in range(rounds):
            target = y[tr] ^ table[addr[tr]]
            if target.min() == target.max():
                break
            model = LogisticRegression(max_iter=2000, C=10.0).fit(phi[tr], target)
            arb = model.predict(phi[tr]).astype(np.uint8)
            votes = np.bincount(addr[tr], weights=(y[tr] ^ arb).astype(float), minlength=4096)
            counts = np.bincount(addr[tr], minlength=4096)
            new = (votes * 2 > counts).astype(np.uint8)
            if np.array_equal(new, table):
                break
            table = new
        if model is None:
            continue
        train_acc = float(np.mean((model.predict(phi[tr]).astype(np.uint8) ^ table[addr[tr]]) == y[tr]))
        if best is None or train_acc > best[0]:
            best = (train_acc, model, table.copy())
    train_acc, model, table = best
    pred = model.predict(phi[te]).astype(np.uint8) ^ table[addr[te]]
    acc = float(np.mean(pred == y[te]))
    seen = np.isin(addr[te], np.unique(addr[tr]))
    log("result", "structure-aware attack", crps=n_crps, test_acc=acc, train_acc=train_acc, addresses_seen=float(seen.mean()))
    return {"puf": puf, "crps": n_crps, "model": "structured_EM", "seed": seed, "test_acc": acc, "train_acc": train_acc,
            "test_addresses_seen": float(seen.mean()), "majority_baseline": float(max(y[te].mean(), 1 - y[te].mean()))}
