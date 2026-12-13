# Product-of-delays attack on simulated and measured XOR arbiter PUFs.
import time

import numpy as np

from cloudchip.strong_puf import XorArbiterPuf


def _phi(packed):
    c = np.unpackbits(packed, axis=1)[:, :64]
    return XorArbiterPuf.features(c).astype(np.float32)


def lr_rprop(x_tr, y_tr, x_te, y_te, k, seed, restarts=10, epochs=600, device="cuda"):
    import torch

    torch.manual_seed(seed)
    dev = torch.device(device if torch.cuda.is_available() else "cpu")
    xt, yt = torch.tensor(x_tr, device=dev), torch.tensor(2.0 * y_tr - 1.0, device=dev)
    xe = torch.tensor(x_te, device=dev)
    best = {"train_acc": -1.0}
    for r in range(restarts):
        w = torch.randn(k, x_tr.shape[1], device=dev, requires_grad=True)
        opt = torch.optim.Rprop([w])
        for _ in range(epochs):
            opt.zero_grad()
            prod = torch.prod(xt @ w.T, dim=1)
            loss = torch.nn.functional.softplus(-yt * prod).mean()
            loss.backward()
            opt.step()
        with torch.no_grad():
            tr = float(((torch.prod(xt @ w.T, dim=1) > 0).float() == (yt > 0).float()).float().mean())
            te = float(((torch.prod(xe @ w.T, dim=1) > 0).cpu().numpy().astype(np.uint8) == y_te).mean())
        if tr > best["train_acc"]:
            best = {"train_acc": tr, "test_acc": te, "restart": r}
    return best


def silicon(path, n_train, k=4, seed=0, restarts=10, epochs=600, n_test=50_000):
    t0 = time.time()
    d = np.load(path)
    x = _phi(d["challenges"])
    y = d["responses"].astype(np.uint8)
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(y))
    te, tr = idx[:n_test], idx[n_test:n_test + n_train]
    out = lr_rprop(x[tr], y[tr], x[te], y[te], k, seed, restarts, epochs)
    return {"file": path.split("/")[-1], "k": k, "n_train": int(len(tr)), "n_test": int(len(te)),
            "majority_baseline": float(max(y[te].mean(), 1 - y[te].mean())), **out, "seconds": round(time.time() - t0, 1)}


def simulated(k, n_train, seed=0, restarts=10, epochs=600, n_test=50_000, sigma_noise=0.0):
    t0 = time.time()
    puf = XorArbiterPuf(seed, xors=k, sigma_noise=sigma_noise)
    rng = np.random.default_rng(seed + 1)
    c = rng.integers(0, 2, (n_train + n_test, 64)).astype(np.uint8)
    y = puf.respond(c, rng)
    x = XorArbiterPuf.features(c).astype(np.float32)
    out = lr_rprop(x[n_test:], y[n_test:], x[:n_test], y[:n_test], k, seed, restarts, epochs)
    return {"simulated": True, "k": k, "n_train": n_train, "sigma_noise": sigma_noise, **out, "seconds": round(time.time() - t0, 1)}
