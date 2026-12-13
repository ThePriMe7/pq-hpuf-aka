# Key-root failure rate over temperature, codes and selection.
import hashlib

import numpy as np

from cloudchip import puf_metrics as pm
from cloudchip.progress import calc, log
from cloudchip.fuzzy import RepetitionFuzzyExtractor
from cloudchip.ropuf import INVERTER, TOFFOLI, RoPufDevice, fingerprint, pair_margins

TEMPS_C = (25, 30, 40, 50, 60, 70)
KINDS = {"inverter": INVERTER, "toffoli": TOFFOLI}


def _select(device, method, n_bits, rng):
    if method == "all":
        return np.arange(n_bits)
    margins = np.abs(pair_margins(device, 25.0, rng))
    return np.sort(np.argsort(margins)[::-1][:n_bits])


def compare(kind, method, repetition, secret_bits, devices, repeats, seed):
    rng = np.random.default_rng(seed)
    fe = RepetitionFuzzyExtractor(secret_bits, repetition)
    n_bits = fe.response_bits
    if n_bits > 1024:
        return {"skipped": "needs more than 1024 response bits"}
    devs = [RoPufDevice(KINDS[kind], seed * 101 + d) for d in range(devices)]
    selections = [_select(dev, method, n_bits, rng) for dev in devs]
    enrolled = [fingerprint(dev, 25.0, rng)[0][sel] for dev, sel in zip(devs, selections)]
    helpers = [fe.gen(e, rng) for e in enrolled]
    log("enroll", "devices enrolled at 25 C", kind=kind, method=method, devices=devices, response_bits=n_bits, repetition=repetition, secret_bits=secret_bits)
    raw_keys = np.array([np.unpackbits(np.frombuffer(hashlib.sha3_256(e.tobytes()).digest(), dtype=np.uint8)) for e in enrolled])
    ker, ber = {}, {}
    for temp in TEMPS_C:
        fails, bers = [], []
        for d, dev in enumerate(devs):
            noisy = fingerprint(dev, temp, rng, repeats)[:, selections[d]]
            bers.append(pm.ber(enrolled[d], noisy))
            key, helper = helpers[d]
            fails.append(np.mean([fe.rep(noisy[t], helper) != key for t in range(repeats)]))
        ker[str(temp)] = float(np.mean(fails))
        ber[str(temp)] = float(np.mean(bers))
        calc("read", f"KER@{temp}C", "mean over devices of failed reproductions / reads", ker[str(temp)], reads_per_device=repeats, devices=devices)
        calc("read", f"BER@{temp}C", "mean over devices of flipped bits / (bits x reads)", ber[str(temp)])
    sel_bits = np.array(enrolled)
    idx_a, idx_b = np.arange(1024) & 31, 32 + (np.arange(1024) >> 5)
    distinct = [len(set(idx_a[sel]) | set(idx_b[sel])) for sel in selections]
    entropy_bound = float(np.mean([min(n_bits, sum(np.log2(np.arange(1, k + 1)))) for k in distinct]))
    return {"kind": kind, "method": method, "repetition": repetition, "secret_bits": secret_bits, "response_bits_used": n_bits,
            "ker": ker, "ber_selected": ber, "uniformity": float(sel_bits.mean()), "uniqueness_selected": pm.uniqueness(sel_bits),
            "key_uniqueness": pm.uniqueness(raw_keys), "distinct_ros": float(np.mean(distinct)), "entropy_upper_bound_bits": entropy_bound}


def disjoint_groups(kind, secret_bits, group, devices, repeats, seed, enroll_reads=5):
    rng = np.random.default_rng(seed)
    n_pairs = secret_bits * group
    n_ro = 2 * n_pairs
    ker, ber = {}, {}
    refs, sels, devs = [], [], []
    for d in range(devices):
        dev = RoPufDevice(KINDS[kind], seed * 131 + d, n_ro=n_ro)
        counts = dev.counts(25.0, rng, enroll_reads).mean(axis=0)
        diff = (counts[0::2] - counts[1::2]).reshape(secret_bits, group)
        choice = np.argmax(np.abs(diff), axis=1)
        pair_idx = np.arange(secret_bits) * group + choice
        refs.append((diff[np.arange(secret_bits), choice] > 0).astype(np.uint8))
        sels.append(pair_idx)
        devs.append(dev)
    log("enroll", "1-of-g pair selection at 25 C", kind=kind, group=group, devices=devices, pairs=n_pairs, key_bits=secret_bits, enroll_reads=enroll_reads)
    for temp in TEMPS_C:
        fails, bers = [], []
        for dev, ref, sel in zip(devs, refs, sels):
            c = dev.counts(temp, rng, repeats)
            bits = (c[:, 2 * sel] > c[:, 2 * sel + 1]).astype(np.uint8)
            bers.append(float(np.mean(bits != ref[None, :])))
            fails.append(float(np.mean(np.any(bits != ref[None, :], axis=1))))
        ker[str(temp)] = float(np.mean(fails))
        ber[str(temp)] = float(np.mean(bers))
        calc("read", f"KER@{temp}C", "mean over devices of reads with any flipped bit / reads", ker[str(temp)], reads_per_device=repeats)
        calc("read", f"BER@{temp}C", "flipped selected bits / (bits x reads)", ber[str(temp)])
    refs = np.array(refs)
    return {"kind": kind, "method": f"disjoint_1of{group}", "secret_bits": secret_bits, "n_ro": n_ro, "ker": ker, "ber_selected": ber,
            "uniformity": float(refs.mean()), "uniqueness_selected": pm.uniqueness(refs), "bit_aliasing": float(pm.bit_aliasing(refs).mean()),
            "entropy_upper_bound_bits": float(secret_bits), "helper_leak": f"choice index, {np.log2(group):.2f} bits per key bit, independent of bit value"}


def disjoint_bch(kind, group, n, k, blocks, devices, repeats, seed, enroll_reads=5, temps=TEMPS_C, enroll_temp=25.0):
    from cloudchip.fuzzy import BchFuzzyExtractor

    fe = BchFuzzyExtractor(n, k, blocks)
    rng = np.random.default_rng(seed)
    n_bits = fe.response_bits
    n_pairs = n_bits * group
    n_ro = 2 * n_pairs
    devs, sels, refs, helpers = [], [], [], []
    for d in range(devices):
        dev = RoPufDevice(KINDS[kind], seed * 137 + d, n_ro=n_ro)
        counts = dev.counts(enroll_temp, rng, enroll_reads).mean(axis=0)
        diff = (counts[0::2] - counts[1::2]).reshape(n_bits, group)
        choice = np.argmax(np.abs(diff), axis=1)
        sel = np.arange(n_bits) * group + choice
        ref = (diff[np.arange(n_bits), choice] > 0).astype(np.uint8)
        devs.append(dev)
        sels.append(sel)
        refs.append(ref)
        helpers.append(fe.gen(ref, rng))
        if d < 3:
            log("enroll", f"device {d}", pairs=n_pairs, selected_bits=n_bits, ones=int(ref.sum()), min_margin=float(np.abs(diff[np.arange(n_bits), choice]).min()))
    log("enroll", "code offset generated", code=f"BCH({n},{k})", t=fe.t, blocks=blocks, devices=devices, helper_bits=n - k, key_bits=fe.secret_bits)
    ker, ber, max_err = {}, {}, {}
    for temp in temps:
        fails, bers, worst = [], [], 0
        for dev, sel, ref, (key, helper) in zip(devs, sels, refs, helpers):
            c = dev.counts(temp, rng, repeats)
            bits = (c[:, 2 * sel] > c[:, 2 * sel + 1]).astype(np.uint8)
            errs = (bits != ref[None, :]).reshape(repeats, blocks, n).sum(axis=2).max(axis=1)
            worst = max(worst, int(errs.max()))
            bers.append(float(np.mean(bits != ref[None, :])))
            fails.append(float(np.mean(errs > fe.t)))
        ker[str(temp)] = float(np.mean(fails))
        ber[str(temp)] = float(np.mean(bers))
        max_err[str(temp)] = worst
        calc("read", f"KER@{temp}C", "reads whose worst block has > t errors / reads", ker[str(temp)], t=fe.t, reads=devices * repeats, failed_reads=int(round(ker[str(temp)] * devices * repeats)))
        calc("read", f"BER@{temp}C", "flipped selected bits / (bits x reads)", ber[str(temp)], worst_block_errors=worst)
    refs = np.array(refs)
    return {"kind": kind, "method": f"disjoint_1of{group}+BCH({n},{k},t={fe.t})x{blocks}", "group": group, "n_ro": n_ro,
            "secret_bits": fe.secret_bits, "entropy_after_helper_bits": blocks * (n - (n - k)) if False else blocks * k,
            "ker": ker, "ber": ber, "max_block_errors": max_err, "t": fe.t, "trials_per_temp": devices * repeats,
            "uniformity": float(refs.mean()), "uniqueness": pm.uniqueness(refs)}
