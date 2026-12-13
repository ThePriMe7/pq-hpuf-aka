# Experiment plans; the README maps them to the tables and figures.
import itertools
import os

ATTACK_MODELS = ["LR", "SVM", "RF", "DT", "NB", "KNN", "PR", "ANN", "DNN", "XGB", "CNN", "RNN"]
SCALE_CRPS = [100000, 500000, 1000000]
SCALE_MODELS = ["LR", "ANN", "DNN", "XGB", "CNN"]


def attacks_scale():
    return [
        {"id": f"atk_p2_hybrid_n{n}_{model}_{feat}_s{seed}", "fn": "cloudchip.modeling_attack:attack",
         "kwargs": {"puf": "p2_hybrid", "n_crps": n, "model": model, "feature": feat, "seed": 11 + seed}}
        for n, model, feat, seed in itertools.product(SCALE_CRPS, SCALE_MODELS, ["raw", "phi"], [0, 1])
    ]


def attacks_structured():
    return [{"id": f"satk_p2_hybrid_n{n}_s{seed}", "fn": "cloudchip.modeling_attack:attack_structured",
             "kwargs": {"puf": "p2_hybrid", "n_crps": n, "seed": 11 + seed}}
            for n in (5000, 10000, 50000, 100000, 1000000) for seed in range(5)]


def puf_iwsn_analysis():
    tasks = [{"id": f"p2_s{s}", "fn": "cloudchip.baseline_puf_iwsn:evaluate", "kwargs": {"seed": s, "sessions": 20}} for s in range(10)]
    tasks += [{"id": f"p2faithful_s{s}", "fn": "cloudchip.baseline_puf_iwsn:evaluate", "kwargs": {"seed": s, "sessions": 5, "faithful": True}} for s in range(10)]
    tasks += [{"id": f"ours_fs_s{s}", "fn": "cloudchip.protocol_experiments:forward_secrecy", "kwargs": {"seed": 50 + s}} for s in range(10)]
    return tasks


def fe_compare():
    tasks = []
    for kind, method, rep, sb, seed in itertools.product(("inverter", "toffoli"), ("all", "margin"), (1, 3, 5, 7), (64, 128), range(3)):
        tasks.append({"id": f"fe_{kind}_{method}_r{rep}_k{sb}_s{seed}", "fn": "cloudchip.fe_experiments:compare",
                      "kwargs": {"kind": kind, "method": method, "repetition": rep, "secret_bits": sb, "devices": 30, "repeats": 100, "seed": 400 + seed}})
    return tasks


def fe_bch():
    tasks = []
    codes = [(255, 131, 1), (127, 64, 2), (255, 139, 1), (255, 123, 1), (511, 259, 1)]
    for kind, group, (n, k, b), seed in itertools.product(("inverter", "toffoli"), (1, 2, 3, 4), codes, range(3)):
        tasks.append({"id": f"febch_{kind}_g{group}_n{n}k{k}b{b}_s{seed}", "fn": "cloudchip.fe_experiments:disjoint_bch",
                      "kwargs": {"kind": kind, "group": group, "n": n, "k": k, "blocks": b, "devices": 30, "repeats": 300, "seed": 600 + seed}})
    return tasks


def protocol_v2():
    tasks = []
    for temp, dev in itertools.product((25, 30, 40, 50, 60, 70), range(10)):
        tasks.append({"id": f"v2_aka_T{temp}_d{dev}", "fn": "cloudchip.protocol_experiments:sessions_at_temperature",
                      "kwargs": {"temp_c": temp, "device_seed": 400 + dev, "sessions": 20, "kem_name": "ML-KEM-768", "backend": "c"}})
    for seed in range(10):
        tasks.append({"id": f"v2_attack_s{seed}", "fn": "cloudchip.protocol_experiments:attack_suite", "kwargs": {"seed": 900 + seed, "backend": "c"}})
        tasks.append({"id": f"v2_fs_s{seed}", "fn": "cloudchip.protocol_experiments:forward_secrecy", "kwargs": {"seed": 50 + seed, "backend": "c", "sessions": 10}})
    for seed in range(3):
        for kem in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            tasks.append({"id": f"v2_profile_{kem}_s{seed}", "fn": "cloudchip.protocol_experiments:session_profile",
                          "kwargs": {"seed": 10 + seed, "backend": "c", "kem_name": kem, "reps": 50}})
    return tasks


def puf3faka_analysis():
    tasks = [{"id": f"puf3faka_s{s}", "fn": "cloudchip.baseline_puf3faka:evaluate", "kwargs": {"seed": s, "sessions": 10}} for s in range(10)]
    tasks += [{"id": f"puf3faka_faithful_s{s}", "fn": "cloudchip.baseline_puf3faka:evaluate", "kwargs": {"seed": s, "sessions": 5, "faithful": True}} for s in range(10)]
    return tasks


MODELS = os.environ.get("PQ_MODELS", "models")


def neuro_port():
    return [{"id": f"nport_s{s}", "fn": "cloudchip.neuro_port:train_and_port", "kwargs": {"seed": s, "out_dir": MODELS}} for s in range(3)]


def neuro_port_emulators():
    return [{"id": f"nport2_s{s}", "fn": "cloudchip.neuro_port:port",
             "kwargs": {"seed": s, "in_dir": MODELS, "backends": ["snntorch", "norse", "sinabs", "rockpool", "nir", "brian2", "nengo"], "n_heavy": 3000}} for s in range(3)]


def neuro_port_lava():
    return [{"id": f"lava_s{s}", "fn": "cloudchip.neuro_port:port", "kwargs": {"seed": s, "in_dir": MODELS, "backends": ["lava"], "n_heavy": 300}} for s in range(3)] + \
        [{"id": f"torchhd_s{s}", "fn": "cloudchip.neuro_port:hdc_torchhd", "kwargs": {"seed": s}} for s in range(3)]


def neuro_fixed():
    return [{"id": f"fixed_s{s}", "fn": "cloudchip.neuro_port:fixed_point", "kwargs": {"seed": s, "in_dir": MODELS}} for s in range(3)]


def neuro_graded_train():
    return [{"id": f"ngtrain_b4_s{s}", "fn": "cloudchip.neuro_graded:train_export", "kwargs": {"seed": s, "out_dir": MODELS, "bits": 4}} for s in range(3)]


def neuro_graded_port():
    return [{"id": f"ngport_b4_s{s}", "fn": "cloudchip.neuro_graded:port", "kwargs": {"seed": s, "in_dir": MODELS, "bits": 4}} for s in range(3)]


def trace():
    out = os.environ.get("PQ_TRACE_OUT", "results/trace/session_s400_70C.json")
    return [{"id": "trace_s400_70C", "fn": "cloudchip.trace_session:run", "kwargs": {"device_seed": 400, "temp_c": 70.0, "out_path": out}}]


def sentinel_final():
    return [{"id": f"sentfinal_s{s}", "fn": "cloudchip.sentinel_diag:guard", "kwargs": {"seed": s}} for s in range(10)]


def sentinel_final_noisy():
    return [{"id": f"sentnoisy_s{s}", "fn": "cloudchip.sentinel_diag:guard", "kwargs": {"seed": s, "rare_benign": 0.002}} for s in range(10)]


def sentinel_silence():
    return [{"id": f"sentsil_s{s}", "fn": "cloudchip.sentinel_diag:silence", "kwargs": {"seed": s}} for s in (100, 101, 102)]


def sentinel_strict_final():
    return [{"id": f"sentstrict_s{s}_n{int(nb > 0)}", "fn": "cloudchip.sentinel_diag:silence", "kwargs": {"seed": s, "rare_benign": nb, "kappas": (2.0,), "hards": ()}}
            for s in range(10) for nb in (0.0, 0.002)]


WIDE_TEMPS = (-20, -10, 0, 10, 25, 40, 55, 70, 85)


def fe_wide():
    return [{"id": f"fewide_g{g}_s{seed}", "fn": "cloudchip.fe_experiments:disjoint_bch",
             "kwargs": {"kind": "toffoli", "group": g, "n": 255, "k": 131, "blocks": 1, "devices": 100, "repeats": 1000, "seed": 900 + seed, "temps": WIDE_TEMPS}}
            for g in (1, 2) for seed in range(5)]


def sentinel_unmodelled():
    return [{"id": f"sentunmod_s{s}", "fn": "cloudchip.sentinel_diag:unmodelled", "kwargs": {"seed": s}} for s in range(10)]


def evidence_trace():
    out = os.path.join(os.environ.get("PQ_RESULTS", "results"), "trace", "evidence_s0.json")
    return [{"id": "evtrace_s0", "fn": "cloudchip.sentinel_diag:evidence_trace", "kwargs": {"seed": 0, "out_path": out}}]


def protocol_suite():
    return protocol_v2() + [{"id": f"cost_s{s}", "fn": "cloudchip.cost_model:run", "kwargs": {"seed": s}} for s in range(3)]


def mldsa_crosscheck():
    return [{"id": "mldsa_crosscheck_s0", "fn": "cloudchip.mldsa_c:crosscheck", "kwargs": {"trials": 200, "seed": 0}}]


def online_cost():
    return [{"id": f"online_v3_s{s}", "fn": "cloudchip.standards_cost:run_online", "kwargs": {"seed": s}} for s in range(3)]


def fe_bch_ladder():
    codes = [(255, 147), (255, 155), (255, 163), (255, 171), (255, 179), (255, 187), (255, 191), (255, 199), (255, 207), (255, 215), (255, 223)]
    return [{"id": f"febch_ladder_n{n}k{k}_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
             "kwargs": {"kind": "toffoli", "group": 2, "n": n, "k": k, "blocks": 1, "devices": 30, "repeats": 300, "seed": 600 + s}}
            for (n, k), s in itertools.product(codes, range(3))]


def puf_modeling():
    def task(tid, puf, count, model, feature, seed):
        return {"id": tid, "fn": "cloudchip.modeling_attack:attack",
                "kwargs": {"puf": puf, "n_crps": count, "model": model, "feature": feature, "seed": seed}}

    tasks = [task(f"atk_{puf}_{m}", puf, 2000, m, f, 1) for puf, f in (("apuf", "phi"), ("ro_toffoli", "onehot")) for m in ATTACK_MODELS]
    tasks += [task(f"atk_p2_hybrid_n50000_{m}_{f}_s{s}", "p2_hybrid", 50000, m, f, 11 + s)
              for m, f, s in itertools.product(ATTACK_MODELS, ("raw", "phi"), (0, 1)) if (m, f) != ("PR", "phi")]
    tasks += [task(f"xatk2_n{n}_{m}", "xor6", n, m, "phi", 21) for n in (100000, 200000) for m in ("LR", "DNN", "XGB", "CNN", "ANN")]
    return tasks + [{"id": f"nist_{src}_s{s}", "fn": "cloudchip.nist_experiments:nist_battery", "kwargs": {"source": src, "n_bits": 1_000_000, "seed": s}}
                    for src in ("ro_toffoli", "disjoint_toffoli", "apuf", "xor6", "p2_hybrid") for s in range(3)]


def lanl_build():
    return [{"id": "lanl_build", "fn": "cloudchip.lanl_eval:build", "kwargs": {}}]


def lanl_graded():
    only = ["Graded SNN b8", "Graded SNN b8 max8"]
    return [{"id": f"lanl3_{m}_s{s}", "fn": "cloudchip.lanl_eval:evaluate", "kwargs": {"seed": s, "mode": m, "only": only, "select_epoch": True}}
            for m in ("redteam", "inject") for s in range(5)]


def lanl_trained():
    return [{"id": f"lanl4_{m}_s{s}", "fn": "cloudchip.lanl_eval:evaluate", "kwargs": {"seed": s, "mode": m, "only": ["MLP", "LSTM"], "select_epoch": True}}
            for m in ("redteam", "inject") for s in range(5)]


def sentinel_cusum():
    return [{"id": f"cusum_s{s}", "fn": "cloudchip.sentinel_comparisons:cusum_compare", "kwargs": {"seed": s}} for s in range(10)]


def sentinel_shift():
    from cloudchip.sentinel_comparisons import SHIFTS

    return [{"id": f"shift_{i:02d}_s{s}", "fn": "cloudchip.sentinel_comparisons:guard_shift", "kwargs": {"seed": s, "case": name, **kw}}
            for i, (name, kw) in enumerate(SHIFTS.items()) for s in (100, 101, 102)]


def helper_and_state_tests():
    return ([{"id": f"attack_s{s}", "fn": "cloudchip.protocol_experiments:attack_suite", "kwargs": {"seed": s}} for s in range(3)]
            + [{"id": f"helper_s{s}", "fn": "cloudchip.protocol_experiments:helper_manipulation", "kwargs": {"seed": s, "trials": 400}} for s in range(3)]
            + [{"id": f"fs_s{s}", "fn": "cloudchip.protocol_experiments:forward_secrecy", "kwargs": {"seed": s}} for s in range(3)]
            + [{"id": f"fuzz_s{s}", "fn": "cloudchip.protocol_experiments:state_fuzz", "kwargs": {"seed": s, "rounds": 300}} for s in range(5)])


def lanl_splits():
    return ([{"id": f"lanl_time_s{s}", "fn": "cloudchip.lanl_eval:evaluate", "kwargs": {"seed": s, "mode": "redteam", "split": "time"}} for s in range(5)]
            + [{"id": f"lanl_user_s{s}", "fn": "cloudchip.lanl_eval:evaluate", "kwargs": {"seed": s, "mode": "redteam", "split": "user"}} for s in range(5)])


def state_fuzzing():
    return [{"id": f"fuzz_s{s}", "fn": "cloudchip.protocol_experiments:state_fuzz", "kwargs": {"seed": s, "rounds": 1000}} for s in range(10)]


def bch_check_k131():
    return [{"id": "bch_check", "fn": "cloudchip.bch_check:against_galois", "kwargs": {"trials": 300}}]


def sentinel_benign_noise():
    from cloudchip.sentinel_comparisons import BENIGN

    return [{"id": f"benign_{i:02d}_s{s}", "fn": "cloudchip.sentinel_comparisons:guard_shift", "kwargs": {"seed": s, "case": name, **kw}}
            for i, (name, kw) in enumerate(BENIGN.items()) for s in (100, 101, 102)]


def sentinel_benign_trained():
    return [{"id": f"btrain_r{r}_s{s}", "fn": "cloudchip.sentinel_diag:guard", "kwargs": {"seed": s, "rare_benign": r}}
            for r in (0.05, 0.2, 0.5) for s in (100, 101, 102)]


def trng_ablation():
    return [{"id": f"trng_s{s}", "fn": "cloudchip.protocol_experiments:trng_ablation", "kwargs": {"seed": s, "devices": 40}} for s in range(3)]


def bch_check_k179():
    return [{"id": "bch_check_k179", "fn": "cloudchip.bch_check:against_galois", "kwargs": {"trials": 300, "k": 179}}]


def xor_attack():
    sil = [{"id": f"xor_sil_{f}_{n}", "fn": "cloudchip.xor_attack:silicon",
            "kwargs": {"path": f"data/evidence/zcu104/strong_puf_crps/{f}.npz", "n_train": n, "k": 4}}
           for f in ("spuf_r1_1M", "spuf_r11_200k") for n in (10_000, 50_000, 140_000)]
    sil += [{"id": f"xor_sil_spuf_r1_1M_{n}", "fn": "cloudchip.xor_attack:silicon",
             "kwargs": {"path": "data/evidence/zcu104/strong_puf_crps/spuf_r1_1M.npz", "n_train": n, "k": 4}} for n in (500_000, 900_000)]
    sim = [{"id": f"xor_sim_k{k}_{n}", "fn": "cloudchip.xor_attack:simulated", "kwargs": {"k": k, "n_train": n}}
           for k, n in ((4, 12_000), (4, 50_000), (5, 80_000), (6, 200_000), (6, 1_000_000))]
    return sil + sim


def xor_attack_restarts():
    return [{"id": f"xor_restart_sim_k{k}_{n}_s{s}", "fn": "cloudchip.xor_attack:simulated",
             "kwargs": {"k": k, "n_train": n, "restarts": 40, "epochs": 1500, "seed": s}}
            for k, ns in ((5, (80_000, 200_000, 500_000)), (6, (200_000, 500_000, 1_000_000))) for n in ns for s in (0, 1, 2)]


KEYROOT_TEMPS = (-20, -10, 0, 10, 25, 30, 40, 50, 55, 60, 65, 70, 85)


def keyroot_1of2():
    tasks = []
    for k in (179, 131):
        for s in range(3):
            tasks.append({"id": f"kr_n255k{k}b4_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
                          "kwargs": {"kind": "toffoli", "group": 2, "n": 255, "k": k, "blocks": 4, "devices": 30, "repeats": 300,
                                     "seed": 600 + s, "temps": KEYROOT_TEMPS}})
        for s in range(5):
            tasks.append({"id": f"kr_wide_n255k{k}b4_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
                          "kwargs": {"kind": "toffoli", "group": 2, "n": 255, "k": k, "blocks": 4, "devices": 100, "repeats": 1000,
                                     "seed": 900 + s, "temps": KEYROOT_TEMPS}})
    return tasks


def keyroot_enroll_temp():
    tasks = []
    for et in (30, 35, 40, 45):
        for s in range(3):
            tasks.append({"id": f"kre_e{et}_n255k179b4_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
                          "kwargs": {"kind": "toffoli", "group": 2, "n": 255, "k": 179, "blocks": 4, "devices": 30, "repeats": 300,
                                     "seed": 600 + s, "temps": KEYROOT_TEMPS, "enroll_temp": float(et)}})
        for s in range(5):
            tasks.append({"id": f"kre_wide_e{et}_n255k179b4_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
                          "kwargs": {"kind": "toffoli", "group": 2, "n": 255, "k": 179, "blocks": 4, "devices": 100, "repeats": 1000,
                                     "seed": 900 + s, "temps": KEYROOT_TEMPS, "enroll_temp": float(et)}})
    return tasks


def keyroot_1of4():
    tasks = []
    for g, et in itertools.product((3, 4), (25, 40)):
        for s in range(3):
            tasks.append({"id": f"krg_g{g}_e{et}_n255k179b4_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
                          "kwargs": {"kind": "toffoli", "group": g, "n": 255, "k": 179, "blocks": 4, "devices": 30, "repeats": 300,
                                     "seed": 600 + s, "temps": KEYROOT_TEMPS, "enroll_temp": float(et)}})
        for s in range(5):
            tasks.append({"id": f"krg_wide_g{g}_e{et}_n255k179b4_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
                          "kwargs": {"kind": "toffoli", "group": g, "n": 255, "k": 179, "blocks": 4, "devices": 100, "repeats": 1000,
                                     "seed": 900 + s, "temps": KEYROOT_TEMPS, "enroll_temp": float(et)}})
    return tasks


def fe_bch_ladder_1of4():
    codes = [(255, 223), (255, 207), (255, 191), (255, 179), (255, 163), (255, 147), (255, 139), (255, 131), (255, 123)]
    return [{"id": f"bch_g4_n{n}k{k}_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
             "kwargs": {"kind": "toffoli", "group": 4, "n": n, "k": k, "blocks": 1, "devices": 30, "repeats": 300, "seed": 600 + s, "temps": (70,)}}
            for (n, k), s in itertools.product(codes, range(3))]


def keyroot_ablation():
    out = []
    for s in range(3):
        for g in (4, 2, 1):
            out.append({"id": f"kra_g{g}_bch179_s{s}", "fn": "cloudchip.fe_experiments:disjoint_bch",
                        "kwargs": {"kind": "toffoli", "group": g, "n": 255, "k": 179, "blocks": 1, "devices": 30, "repeats": 300, "seed": 600 + s, "temps": (60, 70)}})
        out.append({"id": f"kra_g4_nobch_s{s}", "fn": "cloudchip.fe_experiments:disjoint_groups",
                    "kwargs": {"kind": "toffoli", "secret_bits": 255, "group": 4, "devices": 30, "repeats": 300, "seed": 600 + s}})
    return out


STP_NETS = ("Graded SNN b8", "Graded SNN b8 facil", "Graded SNN b8 facil-in", "Graded SNN b8 facil-hid")


def sentinel_facilitation():
    return [{"id": f"sentstp_{kind}_s{s}", "fn": f"cloudchip.sentinel_diag:{kind}", "kwargs": {"seed": s, "learned": list(STP_NETS)}}
            for kind in ("guard", "unmodelled") for s in (100, 101, 102)]


def online_cost_kem_levels():
    return [{"id": f"online_{k}_s{s}", "fn": "cloudchip.standards_cost:run_online", "kwargs": {"seed": s, "kem_name": k}}
            for s in range(3) for k in ("ML-KEM-512", "ML-KEM-768")]


def sentinel_board_fleet():
    return [{"id": f"sentreal_s{s}", "fn": "cloudchip.sentinel_real:real", "kwargs": {"seed": s, "root": "data/evidence/zcu104/fleet_telemetry/main", "models_dir": "results/board_models"}}
            for s in range(10)]


def sentinel_board_train():
    return [{"id": f"sentrealtrain_s{s}", "fn": "cloudchip.sentinel_real:train_only", "kwargs": {"seed": s, "models_dir": "results/board_models"}}
            for s in range(10)]
