# Binary-spike network on the neuromorphic emulators.
import time
from pathlib import Path

import numpy as np

BETA = 0.9
THR = 1.0
READ = 8
E_SYNOP_PJ = 23.6
E_NEURON_PJ = 52.0


def golden(p, x):
    b, t_steps, _ = x.shape
    h = p["W1"].shape[0]
    v1 = np.zeros((b, h))
    v2 = np.zeros((b, h))
    v3 = np.zeros((b, 1))
    s1_count = np.zeros(b)
    s2_count = np.zeros(b)
    read = []
    for t in range(t_steps):
        v1 = BETA * v1 + x[:, t].astype(np.float64) @ p["W1"].T + p["b1"]
        s1 = (v1 > THR).astype(np.float64)
        v1 = v1 * (1 - s1)
        v2 = BETA * v2 + s1 @ p["W2"].T + p["b2"]
        s2 = (v2 > THR).astype(np.float64)
        v2 = v2 * (1 - s2)
        v3 = BETA * v3 + s2 @ p["W3"].T + p["b3"]
        read.append(v3[:, 0].copy())
        s1_count += s1.sum(axis=1)
        s2_count += s2.sum(axis=1)
    return np.mean(read[-READ:], axis=0), s1_count, s2_count


def train_export(seed, out_dir, hidden=64, epochs=30, n_val=3000, n_test=3000):
    import torch
    from torch import nn
    import snntorch as snn

    from cloudchip import sentinel as sen

    torch.manual_seed(seed)
    torch.set_num_threads(8)
    rng = np.random.default_rng(seed)
    xtr_s, ytr_s, ktr_s = sen.stream(60000, rng)
    xva_s, yva_s, kva_s = sen.stream(30000, rng)
    xte_s, yte_s, kte_s = sen.stream(60000, rng)
    xtr, ytr, _, _ = sen.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, _ = sen.windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, _ = sen.windows(xte_s, yte_s, kte_s, 1)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xtr, xva, xte = (sen.thermometer((a - mu) / sd) for a in (xtr, xva, xte))
    n_in = xtr.shape[2]
    grad = snn.surrogate.fast_sigmoid(slope=25)

    class Net(nn.Module):
        def __init__(self):
            super().__init__()
            self.fc1, self.fc2, self.fc3 = nn.Linear(n_in, hidden), nn.Linear(hidden, hidden), nn.Linear(hidden, 1)

        def forward(self, x):
            b = x.shape[0]
            v1 = torch.zeros(b, hidden)
            v2 = torch.zeros(b, hidden)
            v3 = torch.zeros(b, 1)
            read = []
            for t in range(x.shape[1]):
                v1 = BETA * v1 + self.fc1(x[:, t])
                s1 = grad(v1 - THR)
                v1 = v1 * (1 - s1.detach())
                v2 = BETA * v2 + self.fc2(s1)
                s2 = grad(v2 - THR)
                v2 = v2 * (1 - s2.detach())
                v3 = BETA * v3 + self.fc3(s2)
                read.append(v3)
            return torch.stack(read[-READ:]).mean(dim=0).squeeze(-1)

    model = sen._train(Net(), xtr, ytr, epochs, seed)
    p = {"W1": model.fc1.weight, "b1": model.fc1.bias, "W2": model.fc2.weight, "b2": model.fc2.bias, "W3": model.fc3.weight, "b3": model.fc3.bias}
    p = {k: v.detach().numpy().astype(np.float64) for k, v in p.items()}
    pick_va = np.sort(rng.choice(len(xva), n_val, replace=False))
    pick_te = np.sort(rng.choice(len(xte), n_test, replace=False))
    data = {"x_val": xva[pick_va].astype(np.uint8), "y_val": yva[pick_va], "x_test": xte[pick_te].astype(np.uint8), "y_test": yte[pick_te], "k_test": kte[pick_te]}
    ref_val, _, _ = golden(p, data["x_val"])
    ref_test, s1, s2 = golden(p, data["x_test"])
    with torch.no_grad():
        torch_test = model(torch.from_numpy(data["x_test"].astype(np.float32))).numpy()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out / f"sentinel_lif_s{seed}.npz", **p, **data, ref_val=ref_val, ref_test=ref_test)
    return {"seed": seed, "file": str(out / f"sentinel_lif_s{seed}.npz"), "n_in": int(n_in), "hidden": hidden,
            "golden_vs_training_max_abs": float(np.max(np.abs(torch_test - ref_test))),
            "golden": metrics(ref_val, data["y_val"], ref_test, data["y_test"], data["k_test"], ref_test, s1, s2, data["x_test"], hidden)}


def metrics(val, y_val, test, y_test, k_test, ref_test, s1, s2, x_test, hidden, fpr=1e-2, ref_val=None):
    from sklearn.metrics import roc_auc_score

    from cloudchip.sentinel import ATTACKS

    thr = np.quantile(val[y_val == 0], 1 - fpr)
    alarm = test > thr
    ref_val = val if ref_val is None else ref_val
    ref_thr_alarm = ref_test > np.quantile(ref_val[y_val == 0], 1 - fpr)
    in_events = x_test.reshape(len(x_test), -1).sum(axis=1).astype(np.float64)
    synops = in_events * hidden + s1 * hidden + s2 * 1
    updates = x_test.shape[1] * (2 * hidden + 1)
    energy_nj = (synops.mean() * E_SYNOP_PJ + updates * E_NEURON_PJ) * 1e-3
    from cloudchip.progress import calc

    calc("port", "decision_agreement_vs_golden", "windows with the same alarm decision as the golden model / windows", float(np.mean(alarm == ref_thr_alarm)), windows=len(test))
    calc("port", "pearson_vs_golden", "correlation of readout scores with the golden model", float(np.corrcoef(test, ref_test)[0, 1]), max_abs_diff=float(np.max(np.abs(test - ref_test))))
    calc("energy", "energy_nj_per_window", "(SOP x e_SOP + updates x e_upd) x 1e-3", float(energy_nj), SOP=float(synops.mean()), e_SOP_pJ=E_SYNOP_PJ, updates=int(updates), e_upd_pJ=E_NEURON_PJ)
    return {"auroc": float(roc_auc_score(y_test, test)), "tpr_at_fpr1e-2": float(alarm[y_test == 1].mean()), "fpr": float(alarm[y_test == 0].mean()),
            "tpr_by_attack": {n: float(alarm[k_test == i].mean()) for i, n in enumerate(ATTACKS) if (k_test == i).any()},
            "max_abs_diff_vs_golden": float(np.max(np.abs(test - ref_test))), "pearson_vs_golden": float(np.corrcoef(test, ref_test)[0, 1]),
            "decision_agreement_vs_golden": float(np.mean(alarm == ref_thr_alarm)),
            "spikes_per_window": {"input": float(in_events.mean()), "layer1": float(s1.mean()), "layer2": float(s2.mean())},
            "synops_per_window": float(synops.mean()), "neuron_updates_per_window": int(updates), "energy_nj_per_window_loihi_model": float(energy_nj)}


def run_snntorch(p, x):
    import torch
    import snntorch as snn

    l1 = snn.Leaky(beta=BETA, threshold=THR, reset_mechanism="zero", reset_delay=False)
    l2 = snn.Leaky(beta=BETA, threshold=THR, reset_mechanism="zero", reset_delay=False)
    l3 = snn.Leaky(beta=BETA, threshold=1e9, reset_mechanism="none")
    w = {k: torch.from_numpy(v).float() for k, v in p.items()}
    xt = torch.from_numpy(x.astype(np.float32))
    m1, m2, m3 = l1.init_leaky(), l2.init_leaky(), l3.init_leaky()
    read, c1, c2 = [], 0, 0
    with torch.no_grad():
        for t in range(x.shape[1]):
            s1, m1 = l1(xt[:, t] @ w["W1"].T + w["b1"], m1)
            s2, m2 = l2(s1 @ w["W2"].T + w["b2"], m2)
            _, m3 = l3(s2 @ w["W3"].T + w["b3"], m3)
            read.append(m3[:, 0])
            c1, c2 = c1 + s1.sum(dim=1), c2 + s2.sum(dim=1)
    return torch.stack(read[-READ:]).mean(dim=0).numpy().astype(np.float64), c1.numpy(), c2.numpy()


def run_norse(p, x):
    import torch
    from norse.torch.functional.lif_box import LIFBoxParameters, LIFBoxFeedForwardState, lif_box_feed_forward_step

    dt = 1.0
    rate = 1.0 - BETA
    par = LIFBoxParameters(tau_mem_inv=torch.as_tensor(rate, dtype=torch.float64), v_leak=torch.as_tensor(0.0, dtype=torch.float64),
                           v_th=torch.as_tensor(THR, dtype=torch.float64), v_reset=torch.as_tensor(0.0, dtype=torch.float64), method="heaviside",
                           alpha=torch.as_tensor(100.0, dtype=torch.float64))
    w = {k: torch.from_numpy(v) for k, v in p.items()}
    xt = torch.from_numpy(x.astype(np.float64))
    b, h = x.shape[0], p["W1"].shape[0]
    st1 = LIFBoxFeedForwardState(v=torch.zeros(b, h, dtype=torch.float64))
    st2 = LIFBoxFeedForwardState(v=torch.zeros(b, h, dtype=torch.float64))
    v3 = torch.zeros(b, 1, dtype=torch.float64)
    read, c1, c2 = [], 0, 0
    with torch.no_grad():
        for t in range(x.shape[1]):
            s1, st1 = lif_box_feed_forward_step((xt[:, t] @ w["W1"].T + w["b1"]) / rate, st1, par, dt)
            s2, st2 = lif_box_feed_forward_step((s1 @ w["W2"].T + w["b2"]) / rate, st2, par, dt)
            v3 = BETA * v3 + s2 @ w["W3"].T + w["b3"]
            read.append(v3[:, 0])
            c1, c2 = c1 + s1.sum(dim=1), c2 + s2.sum(dim=1)
    return torch.stack(read[-READ:]).mean(dim=0).numpy(), c1.numpy(), c2.numpy()


def run_brian2(p, x, batch=400):
    import brian2 as b2

    b2.prefs.codegen.target = "numpy"
    n_win, t_steps, n_in = x.shape
    h = p["W1"].shape[0]
    delay_steps = 3
    scores, c1_all, c2_all = [], [], []
    for start in range(0, n_win, batch):
        xb = x[start:start + batch]
        nb = len(xb)
        b2.start_scope()
        b2.defaultclock.dt = 1 * b2.ms
        win, step, ch = np.nonzero(xb)
        inp = b2.SpikeGeneratorGroup(nb * n_in, win * n_in + ch, step * b2.ms)
        eqs = "v : 1\nbias : 1"
        g1 = b2.NeuronGroup(nb * h, eqs, threshold="v > 1.0", reset="v = 0", method="exact")
        g2 = b2.NeuronGroup(nb * h, eqs, threshold="v > 1.0", reset="v = 0", method="exact")
        g3 = b2.NeuronGroup(nb, eqs, method="exact")
        for g, bias in ((g1, p["b1"]), (g2, p["b2"])):
            g.bias = np.tile(bias, nb)
            g.run_regularly("v = 0.9 * v + bias", when="start")
            g.thresholder["spike"].when = "after_synapses"
            g.resetter["spike"].when = "after_synapses"
            g.resetter["spike"].order = 1
        g3.bias = float(p["b3"][0])
        g3.run_regularly("v = 0.9 * v + bias", when="start")
        g2.v = np.tile(-p["b2"] / BETA, nb)
        g3.v = -float(p["b3"][0]) * (1 + BETA) / BETA ** 2

        def connect(src, dst, weight, n_pre, n_post):
            syn = b2.Synapses(src, dst, "w : 1", on_pre="v_post += w")
            pre = np.repeat(np.arange(n_pre), n_post)
            post = np.tile(np.arange(n_post), n_pre)
            offs = np.arange(nb)[:, None]
            syn.connect(i=(offs * n_pre + pre[None, :]).ravel(), j=(offs * n_post + post[None, :]).ravel())
            syn.w = np.tile(weight.T.ravel(), nb)
            return syn

        sy1 = connect(inp, g1, p["W1"], n_in, h)
        sy2 = connect(g1, g2, p["W2"], h, h)
        sy3 = connect(g2, g3, p["W3"], h, 1)
        m1, m2 = b2.SpikeMonitor(g1), b2.SpikeMonitor(g2)
        mon = b2.StateMonitor(g3, "v", record=True, when="end")
        net = b2.Network(inp, g1, g2, g3, sy1, sy2, sy3, m1, m2, mon)
        net.run((t_steps + delay_steps) * b2.ms)
        v = np.asarray(mon.v)
        scores.append(v)
        for mon_k, lag, store in ((m1, 0, c1_all), (m2, 1, c2_all)):
            steps = np.round(np.asarray(mon_k.t / b2.ms)).astype(int)
            keep = (steps >= lag) & (steps < t_steps + lag)
            store.append(np.bincount(np.asarray(mon_k.i)[keep] // h, minlength=nb).astype(np.float64))
    v = np.concatenate(scores, axis=0)
    return v, np.concatenate(c1_all), np.concatenate(c2_all)


def align_trace(trace, ref, t_steps):
    best = None
    for shift in range(0, trace.shape[1] - t_steps + 1):
        s = trace[:, shift + t_steps - READ: shift + t_steps].mean(axis=1)
        err = float(np.max(np.abs(s - ref)))
        if best is None or err < best[0]:
            best = (err, shift, s)
    return best[2], best[1]


def run_nengo(p, x, batch=200):
    import nengo
    from nengo.neurons import NeuronType
    from nengo.params import NumberParam
    import scipy.sparse as sp

    class DiscreteLIF(NeuronType):
        state = {"voltage": nengo.dists.Choice([0.0])}
        spiking = True
        beta = NumberParam("beta")
        thr = NumberParam("thr")

        def __init__(self, beta=BETA, thr=THR, fire=True):
            super().__init__()
            self.beta, self.thr, self.fire = beta, thr, fire

        def gain_bias(self, max_rates, intercepts):
            return np.ones_like(max_rates), np.zeros_like(max_rates)

        def max_rates_intercepts(self, gain, bias):
            return np.ones_like(gain), np.zeros_like(gain)

        def step(self, dt, J, output, voltage):
            voltage[:] = self.beta * voltage + J
            if self.fire:
                spiked = voltage > self.thr
                output[:] = spiked / dt
                voltage[spiked] = 0.0
            else:
                output[:] = voltage

    n_win, t_steps, n_in = x.shape
    h = p["W1"].shape[0]
    scores, c1_all, c2_all = [], [], []
    for start in range(0, n_win, batch):
        xb = x[start:start + batch].astype(np.float64)
        nb = len(xb)
        dt = 1.0
        eye = sp.identity(nb, format="csr")

        def block(w):
            m = sp.kron(eye, sp.csr_matrix(w), format="coo")
            return nengo.transforms.Sparse(m.shape, indices=np.stack([m.row, m.col], axis=1), init=m.data)

        with nengo.Network() as net:
            stim = nengo.Node(lambda t: xb[:, min(t_steps - 1, int(round(t / dt)) - 1)].ravel() if t <= t_steps * dt + 1e-9 else np.zeros(nb * n_in))
            b1 = nengo.Node(np.tile(p["b1"], nb))
            b2_ = nengo.Node(np.tile(p["b2"], nb))
            b3 = nengo.Node(np.tile(p["b3"], nb))
            e1 = nengo.Ensemble(nb * h, 1, neuron_type=DiscreteLIF(), gain=np.ones(nb * h), bias=np.zeros(nb * h))
            e2 = nengo.Ensemble(nb * h, 1, neuron_type=DiscreteLIF(), gain=np.ones(nb * h), bias=np.zeros(nb * h))
            e3 = nengo.Ensemble(nb, 1, neuron_type=DiscreteLIF(fire=False), gain=np.ones(nb), bias=np.zeros(nb))
            nengo.Connection(stim, e1.neurons, transform=block(p["W1"]), synapse=None)
            nengo.Connection(b1, e1.neurons, synapse=None)
            nengo.Connection(e1.neurons, e2.neurons, transform=block(p["W2"] * dt), synapse=None)
            nengo.Connection(b2_, e2.neurons, synapse=None)
            nengo.Connection(e2.neurons, e3.neurons, transform=block(p["W3"] * dt), synapse=None)
            nengo.Connection(b3, e3.neurons, synapse=None)
            p1 = nengo.Probe(e1.neurons, synapse=None)
            p2 = nengo.Probe(e2.neurons, synapse=None)
            p3 = nengo.Probe(e3.neurons, synapse=None)
        with nengo.Simulator(net, dt=dt, progress_bar=False, optimize=True) as sim:
            sim.run_steps(t_steps + 3)
        scores.append(sim.data[p3].T)
        c1_all.append((sim.data[p1][:t_steps] * dt).sum(axis=0).reshape(nb, h).sum(axis=1))
        c2_all.append((sim.data[p2][:t_steps] * dt).sum(axis=0).reshape(nb, h).sum(axis=1))
    return np.concatenate(scores, axis=0), np.concatenate(c1_all), np.concatenate(c2_all)


def run_sinabs(p, x):
    import torch
    import sinabs.layers as sl
    from sinabs.activation import MembraneReset, SingleSpike

    tau = -1.0 / np.log(BETA)
    h = p["W1"].shape[0]

    def lif():
        return sl.LIF(tau_mem=tau, spike_threshold=THR, spike_fn=SingleSpike, reset_fn=MembraneReset(), min_v_mem=None, norm_input=False)

    l1, l2 = lif(), lif()
    w = {k: torch.from_numpy(v).float() for k, v in p.items()}
    xt = torch.from_numpy(x.astype(np.float32))
    with torch.no_grad():
        s1 = l1(xt @ w["W1"].T + w["b1"])
        s2 = l2(s1 @ w["W2"].T + w["b2"])
        i3 = (s2 @ w["W3"].T + w["b3"])[:, :, 0]
        v3 = torch.zeros(x.shape[0])
        read = []
        for t in range(x.shape[1]):
            v3 = BETA * v3 + i3[:, t]
            read.append(v3)
    return torch.stack(read[-READ:]).mean(dim=0).numpy().astype(np.float64), s1.sum(dim=(1, 2)).numpy(), s2.sum(dim=(1, 2)).numpy()


def run_rockpool(p, x):
    import torch
    from rockpool.nn.modules import LIFTorch

    dt = 1e-3
    tau = -dt / np.log(BETA)
    syn_decay = 1e-3
    tau_syn = -dt / np.log(syn_decay)
    h = p["W1"].shape[0]

    def lif():
        return LIFTorch(shape=(h,), tau_mem=float(tau), tau_syn=float(tau_syn), threshold=THR, bias=0.0, dt=dt, noise_std=0.0, leak_mode="taus",
                        max_spikes_per_dt=1)

    l1, l2 = lif(), lif()
    w = {k: torch.from_numpy(v).float() for k, v in p.items()}
    xt = torch.from_numpy(x.astype(np.float32))
    with torch.no_grad():
        s1, _, _ = l1((xt @ w["W1"].T + w["b1"]) / syn_decay)
        s2, _, _ = l2((s1 @ w["W2"].T + w["b2"]) / syn_decay)
        i3 = (s2 @ w["W3"].T + w["b3"])[:, :, 0]
        v3 = torch.zeros(x.shape[0])
        read = []
        for t in range(x.shape[1]):
            v3 = BETA * v3 + i3[:, t]
            read.append(v3)
    return torch.stack(read[-READ:]).mean(dim=0).numpy().astype(np.float64), s1.sum(dim=(1, 2)).numpy(), s2.sum(dim=(1, 2)).numpy()


def run_nir_roundtrip(p, x, path):
    import nir

    h = p["W1"].shape[0]
    tau = np.full(h, 1.0 / (1.0 - BETA))

    def lif():
        return nir.LIF(tau=tau, r=np.full(h, 1.0 / (1.0 - BETA)), v_leak=np.zeros(h), v_threshold=np.full(h, THR))

    nodes = {"input": nir.Input(input_type=np.array([p["W1"].shape[1]])), "fc1": nir.Affine(weight=p["W1"], bias=p["b1"]), "lif1": lif(),
             "fc2": nir.Affine(weight=p["W2"], bias=p["b2"]), "lif2": lif(), "fc3": nir.Affine(weight=p["W3"], bias=p["b3"]),
             "readout": nir.LI(tau=np.array([1.0 / (1.0 - BETA)]), r=np.array([1.0 / (1.0 - BETA)]), v_leak=np.zeros(1)),
             "output": nir.Output(output_type=np.array([1]))}
    order = list(nodes)
    graph = nir.NIRGraph(nodes=nodes, edges=[(a, b) for a, b in zip(order[:-1], order[1:])])
    nir.write(path, graph)
    back = nir.read(path)
    q = {"W1": np.asarray(back.nodes["fc1"].weight), "b1": np.asarray(back.nodes["fc1"].bias), "W2": np.asarray(back.nodes["fc2"].weight),
         "b2": np.asarray(back.nodes["fc2"].bias), "W3": np.asarray(back.nodes["fc3"].weight), "b3": np.asarray(back.nodes["fc3"].bias)}
    return golden(q, x)


def run_lava(p, x, n_windows=300, batch=100):
    import scipy.sparse as sp
    from lava.magma.core.run_conditions import RunSteps
    from lava.magma.core.run_configs import Loihi2SimCfg
    from lava.proc.io.sink import RingBuffer as Sink
    from lava.proc.io.source import RingBuffer as Source
    from lava.proc.lif.process import LIF
    from lava.proc.monitor.process import Monitor
    from lava.proc.sparse.process import Sparse

    n_win = min(n_windows, len(x))
    t_steps, n_in = x.shape[1], x.shape[2]
    h = p["W1"].shape[0]
    extra = 6
    total = t_steps + extra
    traces, c1_all, c2_all = [], [], []
    geo = lambda k: sum(BETA ** i for i in range(k)) / BETA ** k
    for start in range(0, n_win, batch):
        xb = x[start:min(start + batch, n_win)]
        nb = len(xb)
        eye = sp.identity(nb, format="csr")
        data = np.zeros((nb * n_in, total))
        data[:, :t_steps] = xb.transpose(0, 2, 1).reshape(nb * n_in, t_steps)
        src = Source(data=data)
        d1 = Sparse(weights=sp.kron(eye, sp.csr_matrix(p["W1"]), format="csr"))
        d2 = Sparse(weights=sp.kron(eye, sp.csr_matrix(p["W2"]), format="csr"))
        d3 = Sparse(weights=sp.kron(eye, sp.csr_matrix(p["W3"]), format="csr"))
        b1, b2, b3 = np.tile(p["b1"], nb), np.tile(p["b2"], nb), np.tile(p["b3"], nb)
        l1 = LIF(shape=(nb * h,), du=1.0, dv=1.0 - BETA, bias_mant=b1, vth=THR, v=-b1 * geo(1))
        l2 = LIF(shape=(nb * h,), du=1.0, dv=1.0 - BETA, bias_mant=b2, vth=THR, v=-b2 * geo(2))
        l3 = LIF(shape=(nb,), du=1.0, dv=1.0 - BETA, bias_mant=b3, vth=1e9, v=-b3 * geo(3))
        k1, k2 = Sink(shape=(nb * h,), buffer=total), Sink(shape=(nb * h,), buffer=total)
        src.s_out.connect(d1.s_in)
        d1.a_out.connect(l1.a_in)
        l1.s_out.connect(d2.s_in)
        d2.a_out.connect(l2.a_in)
        l2.s_out.connect(d3.s_in)
        d3.a_out.connect(l3.a_in)
        l1.s_out.connect(k1.a_in)
        l2.s_out.connect(k2.a_in)
        mon = Monitor()
        mon.probe(l3.v, total)
        l3.run(condition=RunSteps(num_steps=total), run_cfg=Loihi2SimCfg(select_tag="floating_pt"))
        v = np.asarray(mon.get_data()[l3.name]["v"])
        sp1, sp2 = np.asarray(k1.data.get()), np.asarray(k2.data.get())
        l3.stop()
        traces.append(v.T)
        c1_all.append(sp1.reshape(nb, h, total).sum(axis=(1, 2)))
        c2_all.append(sp2.reshape(nb, h, total).sum(axis=(1, 2)))
    return np.concatenate(traces, axis=0), np.concatenate(c1_all), np.concatenate(c2_all)


def hdc_torchhd(seed, dim=10000, levels=64):
    import torch
    import torchhd

    from cloudchip import sentinel as sen

    rng = np.random.default_rng(seed)
    torch.manual_seed(seed)
    xtr_s, ytr_s, ktr_s = sen.stream(60000, rng)
    xva_s, yva_s, kva_s = sen.stream(30000, rng)
    xte_s, yte_s, kte_s = sen.stream(60000, rng)
    xtr, ytr, ktr, _ = sen.windows(xtr_s, ytr_s, ktr_s, 4)
    xva, yva, _, _ = sen.windows(xva_s, yva_s, kva_s, 1)
    xte, yte, kte, ite = sen.windows(xte_s, yte_s, kte_s, 1)
    benign = xtr_s[ytr_s == 0]
    mu, sd = benign.mean(axis=0), benign.std(axis=0) + 0.05
    xtr, xva, xte = ((a - mu) / sd for a in (xtr, xva, xte))
    ours = sen.hdc_detector(xtr, ytr, ktr, xva, yva, xte, yte, kte, ite, seed, dim=dim, levels=levels)
    ours.pop("_scores", None)
    ftr, fva, fte = (sen._hdc_features(a) for a in (xtr, xva, xte))
    lo, hi = np.quantile(ftr, 0.005, axis=0), np.quantile(ftr, 0.999, axis=0) + 1e-6
    n_f = ftr.shape[1]
    keys = torchhd.random(n_f, dim, "BSC")
    level_hv = torchhd.level(levels, dim, "BSC")

    def encode(f):
        q = torch.from_numpy(np.clip(((f - lo) / (hi - lo) * (levels - 1)).round().astype(np.int64), 0, levels - 1))
        out = []
        for a in range(0, len(f), 2048):
            bound = torchhd.bind(keys.unsqueeze(0), level_hv[q[a:a + 2048]])
            out.append(torchhd.multiset(bound))
        return torch.cat(out).bool()

    htr, hva, hte = encode(ftr), encode(fva), encode(fte)
    labels = np.where(ytr == 1, 1 + np.maximum(ktr, 0), 0)
    classes = np.unique(labels)
    proto = torch.stack([(htr[torch.from_numpy(labels == c)].float().mean(dim=0) > 0.5) for c in classes])
    is_attack = torch.from_numpy(classes > 0)

    def score(hv):
        ham = torch.stack([(hv ^ proto[i]).sum(dim=1) for i in range(len(classes))], dim=1).double()
        return (ham[:, ~is_attack].min(dim=1).values - ham[:, is_attack].min(dim=1).values).numpy()

    lib = sen._metrics(score(hte), yte, kte, ite, score(hva), yva)
    return {"seed": seed, "ours_numpy": ours, "torchhd_bsc_centroid": lib,
            "note": "torchhd uses library BSC random/level hypervectors, bind=XOR, bundle=majority, one centroid per class, no retraining"}


def port(seed, in_dir, backends=("snntorch", "norse", "sinabs", "rockpool", "nir", "brian2", "nengo", "lava"), n_heavy=600):
    z = np.load(Path(in_dir) / f"sentinel_lif_s{seed}.npz")
    p = {k: z[k] for k in ("W1", "b1", "W2", "b2", "W3", "b3")}
    h = p["W1"].shape[0]
    t_steps = z["x_test"].shape[1]
    out = {"seed": seed}
    for name in backends:
        t0 = time.time()
        try:
            heavy = name in ("brian2", "nengo", "lava")
            n_v, n_t = (n_heavy, n_heavy) if heavy else (len(z["x_val"]), len(z["x_test"]))
            xv, xt = z["x_val"][:n_v], z["x_test"][:n_t]
            info = {}
            if name == "snntorch":
                fn = lambda x: run_snntorch(p, x)
            elif name == "norse":
                fn = lambda x: run_norse(p, x)
            elif name == "sinabs":
                fn = lambda x: run_sinabs(p, x)
            elif name == "rockpool":
                fn = lambda x: run_rockpool(p, x)
            elif name == "nir":
                fn = lambda x: run_nir_roundtrip(p, x, str(Path(in_dir) / f"sentinel_lif_s{seed}.nir"))
            elif name == "brian2":
                fn = lambda x: run_brian2(p, x)
            elif name == "nengo":
                fn = lambda x: run_nengo(p, x)
            else:
                fn = lambda x: run_lava(p, x, n_heavy)
            val, _, _ = fn(xv)
            test, s1, s2 = fn(xt)
            n_t = len(test)
            n_v = len(val)
            if val.ndim == 2:
                val, _ = align_trace(val, z["ref_val"][:n_v], t_steps)
                test, shift = align_trace(test, z["ref_test"][:n_t], t_steps)
                info["pipeline_delay_steps"] = int(shift)
            res = metrics(val, z["y_val"][:n_v], test, z["y_test"][:n_t], z["k_test"][:n_t], z["ref_test"][:n_t], s1, s2, z["x_test"][:n_t], h,
                          ref_val=z["ref_val"][:n_v])
            g1, g2 = golden(p, z["x_test"][:n_t])[1:]
            res["spike_count_match"] = {"layer1": bool(np.array_equal(np.round(s1), g1)), "layer2": bool(np.array_equal(np.round(s2), g2)),
                                        "layer1_mean_abs_diff": float(np.mean(np.abs(s1 - g1))), "layer2_mean_abs_diff": float(np.mean(np.abs(s2 - g2)))}
            res.update(info, windows=int(n_t), wall_s=round(time.time() - t0, 1))
            out[name] = res
        except Exception as exc:
            import traceback

            out[name] = {"error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc()[-600:]}
    return out


def train_and_port(seed, out_dir, backends=("snntorch", "norse", "sinabs", "rockpool", "nir", "brian2", "nengo")):
    trained = train_export(seed, out_dir)
    ported = port(seed, out_dir, backends)
    return {"seed": seed, "trained": trained, "ported": ported}


DV_INT = int(round((1.0 - BETA) * 4096))


def quantize(p, bits):
    step = 2 ** (9 - bits)
    q = {}
    for k in (1, 2, 3):
        w, b = p[f"W{k}"], p[f"b{k}"]
        scale = 254.0 / np.max(np.abs(w))
        wq = np.clip(step * np.round(w * scale / step), -256, 254).astype(np.int64)
        q[f"W{k}"], q[f"b{k}"], q[f"vth{k}"] = wq, np.round(b * scale).astype(np.int64), int(round(THR * scale))
    return q


def decay_int(v):
    d = v * (4096 - DV_INT)
    return np.sign(d) * (np.abs(d) >> 12)


def golden_fixed(q, x):
    b, t_steps, _ = x.shape
    h = q["W1"].shape[0]
    v1 = np.zeros((b, h), dtype=np.int64)
    v2 = np.zeros((b, h), dtype=np.int64)
    v3 = np.zeros((b, 1), dtype=np.int64)
    c1, c2, read = np.zeros(b), np.zeros(b), []
    xi = x.astype(np.int64)
    for t in range(t_steps):
        v1 = decay_int(v1) + ((xi[:, t] @ q["W1"].T) << 6) + (q["b1"] << 6)
        s1 = (v1 > (q["vth1"] << 6)).astype(np.int64)
        v1 = v1 * (1 - s1)
        v2 = decay_int(v2) + ((s1 @ q["W2"].T) << 6) + (q["b2"] << 6)
        s2 = (v2 > (q["vth2"] << 6)).astype(np.int64)
        v2 = v2 * (1 - s2)
        v3 = decay_int(v3) + ((s2 @ q["W3"].T) << 6) + (q["b3"] << 6)
        read.append(v3[:, 0].astype(np.float64))
        c1 += s1.sum(axis=1)
        c2 += s2.sum(axis=1)
    return np.mean(read[-READ:], axis=0), c1, c2


def run_lava_fixed(q, x, n_windows=300, batch=100):
    import scipy.sparse as sp
    from lava.magma.core.run_conditions import RunSteps
    from lava.magma.core.run_configs import Loihi2SimCfg
    from lava.proc.io.sink import RingBuffer as Sink
    from lava.proc.io.source import RingBuffer as Source
    from lava.proc.lif.process import LIF
    from lava.proc.monitor.process import Monitor
    from lava.proc.sparse.process import Sparse

    n_win = min(n_windows, len(x))
    t_steps, n_in = x.shape[1], x.shape[2]
    h = q["W1"].shape[0]
    lead = 3
    total = t_steps + lead + 3
    traces, c1_all, c2_all = [], [], []
    for start in range(0, n_win, batch):
        xb = x[start:min(start + batch, n_win)]
        nb = len(xb)
        eye = sp.identity(nb, format="csr", dtype=np.int64)
        data = np.zeros((nb * n_in, total), dtype=np.int64)
        data[:, :t_steps] = xb.transpose(0, 2, 1).reshape(nb * n_in, t_steps)
        src = Source(data=data)
        dense = [Sparse(weights=sp.kron(eye, sp.csr_matrix(q[f"W{k}"]), format="csr"), num_message_bits=0) for k in (1, 2, 3)]
        zeros = lambda n: np.zeros(n, dtype=np.int64)
        l1 = LIF(shape=(nb * h,), du=4095, dv=DV_INT, bias_mant=zeros(nb * h), bias_exp=6, vth=q["vth1"])
        l2 = LIF(shape=(nb * h,), du=4095, dv=DV_INT, bias_mant=zeros(nb * h), bias_exp=6, vth=q["vth2"])
        l3 = LIF(shape=(nb,), du=4095, dv=DV_INT, bias_mant=zeros(nb), bias_exp=6, vth=2 ** 17 - 1)
        bias_src = []
        for layer, key, delay, n in ((l1, "b1", 1, nb * h), (l2, "b2", 2, nb * h), (l3, "b3", 3, nb)):
            bias_data = np.zeros((n, total), dtype=np.int64)
            bias_data[:, delay:delay + t_steps] = 1
            gate = Source(data=bias_data)
            inject = Sparse(weights=sp.diags(np.tile(q[key], n // len(q[key]))).tocsr().astype(np.int64), num_message_bits=0)
            gate.s_out.connect(inject.s_in)
            inject.a_out.connect(layer.a_in)
            bias_src.append((gate, inject))
        k1, k2 = Sink(shape=(nb * h,), buffer=total), Sink(shape=(nb * h,), buffer=total)
        src.s_out.connect(dense[0].s_in)
        dense[0].a_out.connect(l1.a_in)
        l1.s_out.connect(dense[1].s_in)
        dense[1].a_out.connect(l2.a_in)
        l2.s_out.connect(dense[2].s_in)
        dense[2].a_out.connect(l3.a_in)
        l1.s_out.connect(k1.a_in)
        l2.s_out.connect(k2.a_in)
        mon = Monitor()
        mon.probe(l3.v, total)
        l3.run(condition=RunSteps(num_steps=total), run_cfg=Loihi2SimCfg(select_tag="fixed_pt"))
        v = np.asarray(mon.get_data()[l3.name]["v"]).astype(np.float64)
        sp1, sp2 = np.asarray(k1.data.get()), np.asarray(k2.data.get())
        l3.stop()
        traces.append(v.T)
        c1_all.append(sp1.reshape(nb, h, total).sum(axis=(1, 2)))
        c2_all.append(sp2.reshape(nb, h, total).sum(axis=(1, 2)))
    return np.concatenate(traces, axis=0), np.concatenate(c1_all), np.concatenate(c2_all)


def fixed_point(seed, in_dir, bits_list=(8, 7, 6, 5, 4, 3), n_lava=300):
    z = np.load(Path(in_dir) / f"sentinel_lif_s{seed}.npz")
    p = {k: z[k] for k in ("W1", "b1", "W2", "b2", "W3", "b3")}
    h = p["W1"].shape[0]
    t_steps = z["x_test"].shape[1]
    out = {"seed": seed, "float_golden": metrics(z["ref_val"], z["y_val"], z["ref_test"], z["y_test"], z["k_test"], z["ref_test"],
                                                *golden(p, z["x_test"])[1:], z["x_test"], h)}
    for bits in bits_list:
        q = quantize(p, bits)
        val, _, _ = golden_fixed(q, z["x_val"])
        test, s1, s2 = golden_fixed(q, z["x_test"])
        scale = 64.0 * 254.0 / np.max(np.abs(p["W3"]))
        res = metrics(val / scale, z["y_val"], test / scale, z["y_test"], z["k_test"], z["ref_test"], s1, s2, z["x_test"], h, ref_val=z["ref_val"])
        res["weight_levels"] = int(len(np.unique(np.concatenate([q["W1"].ravel(), q["W2"].ravel(), q["W3"].ravel()]))))
        out[f"fixed_{bits}bit"] = res
    try:
        t0 = time.time()
        q = quantize(p, 8)
        n = n_lava
        ref_v, _, _ = golden_fixed(q, z["x_val"][:n])
        ref_t, g1, g2 = golden_fixed(q, z["x_test"][:n])
        val_tr, _, _ = run_lava_fixed(q, z["x_val"][:n], n)
        test_tr, s1, s2 = run_lava_fixed(q, z["x_test"][:n], n)
        val, _ = align_trace(val_tr, ref_v, t_steps)
        test, shift = align_trace(test_tr, ref_t, t_steps)
        res = metrics(val, z["y_val"][:n], test, z["y_test"][:n], z["k_test"][:n], ref_t, s1, s2, z["x_test"][:n], h, ref_val=ref_v)
        res.update(pipeline_delay_steps=int(shift), windows=n, wall_s=round(time.time() - t0, 1),
                   spike_count_match={"layer1": bool(np.array_equal(s1, g1)), "layer2": bool(np.array_equal(s2, g2)),
                                      "layer1_mean_abs_diff": float(np.mean(np.abs(s1 - g1))), "layer2_mean_abs_diff": float(np.mean(np.abs(s2 - g2)))},
                   reference="integer golden model, 8-bit")
        out["lava_loihi2_fixed_pt_8bit"] = res
    except Exception as exc:
        import traceback

        out["lava_loihi2_fixed_pt_8bit"] = {"error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc()[-900:]}
    return out
