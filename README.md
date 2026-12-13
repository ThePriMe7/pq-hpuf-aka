# PQ-HPUF-AKA

Code for **"Post-Quantum Hybrid-PUF Key Agreement for Cloud-Connected Chips With a Neuromorphic Attack Sentinel"**, *IEEE Access*, 2026.

Measurement data and logs: [10.5281/zenodo.24561557](https://doi.org/10.5281/zenodo.24561557)

```mermaid
flowchart LR
    subgraph Chip
        RO[Ring-oscillator PUF] --> FE[Pair selection + BCH] --> U[Key root U]
        U --> D[Device]
        SP[Strong PUF] --> D
    end
    subgraph Server
        S[Verifier] -->|accept| SK[Session key]
        S -->|reject| R[Rejection events] --> N[Spiking sentinel] --> A[Alarm]
    end
    D -->|M1: identity, ephemeral key, MAC| S
    S -->|M2: encapsulation, MAC| D
    D -->|M3: next credential| S
    S -->|M4: key confirmation| D
```

## Folders

| Folder | Content |
|---|---|
| `cloudchip/` | protocol, PUF models, baselines, attacks, sentinel |
| `board/` | ZCU104 programs and board analysis |
| `hardware/` | Verilog and Vivado scripts |
| `formal/` | ProVerif models |
| `native/` | C code and build script |
| `models/` | trained sentinel networks |
| `test_vectors/` | protocol test vectors |
| `tests/` | tests |

## Setup and test

Python 3.11:

```bash
pip install -r requirements.txt
python -m pytest
```

## Run an experiment

```bash
pip install -r requirements-experiments.txt
native/build.sh          # needs cc, make, git and OpenSSL 3 headers
python -m cloudchip.sweep --plan cloudchip.plans:<plan> --out results/<plan>
```

| Paper | Plan |
|---|---|
| Table 3 | `puf_iwsn_analysis`, `puf3faka_analysis` |
| Table 4 | `puf_modeling`, `attacks_scale`, `attacks_structured`, `xor_attack` (1), `xor_attack_restarts` |
| Table 5, Fig. 2 | `fe_bch`, `fe_bch_ladder`, `fe_bch_ladder_1of4`, `fe_wide`, `keyroot_1of2`, `keyroot_1of4`, `keyroot_enroll_temp` |
| Fig. 5 | `trace`, `evidence_trace` |
| Table 8 | `protocol_suite`, `helper_and_state_tests`, `state_fuzzing` |
| Table 10, Fig. 7 | `sentinel_final`, `sentinel_strict_final`, `sentinel_final_noisy`, `sentinel_unmodelled` |
| Table 11 | `sentinel_board_train`, then `sentinel_board_fleet` (1) |
| LANL logs | `lanl_build`, `lanl_splits`, `lanl_graded`, `lanl_trained` (2) |
| Emulators | `neuro_port_emulators`, `neuro_port_lava` (3), `neuro_fixed`, `neuro_graded_port` (3) |
| Tables 12, 13 | `online_cost`, `mldsa_crosscheck`, `build/handshakes 200 <helper_bytes> third_party/dilithium/ref/lib_seeded` |
| Table 14 | `fe_compare`, `keyroot_ablation`, `trng_ablation`, `sentinel_cusum`, `sentinel_shift`, `sentinel_benign_noise`, `online_cost_kem_levels` |

1. Unpack the Zenodo archive so that its top folder becomes `data/evidence/`.
2. Put `auth.txt.gz` and `redteam.txt.gz` from [LANL](https://csr.lanl.gov/data/cyber1/) in `data/lanl/`, then run `zcat data/lanl/auth.txt.gz | awk -f native/aggregate.awk > data/lanl/user_hour.txt`.
3. Needs `lava-nc` 0.10 in a separate environment.

## ProVerif and hardware

```bash
proverif formal/pq_hpuf_aka_multi.pv
vivado -mode batch -source hardware/zcu104/build_zcu104.tcl -tclargs build/zcu104
```

Board and register details: [`hardware/README.md`](hardware/README.md). The Nexys 4 DDR build shares its design with separate work and is not included; its measurements are on Zenodo.

Research code: not constant-time and not for production use.

## Copyright

Copyright (C) 2026 Mohan Reddy D, Ambati Rami Reddy, G Lakshminarayanan, B Shameedha Begum and Venkatesan C.

- Mohan Reddy D, G Lakshminarayanan: Department of Electronics and Communication Engineering, National Institute of Technology, Tiruchirappalli, India
- Ambati Rami Reddy, B Shameedha Begum: Department of Computer Science and Engineering, National Institute of Technology, Tiruchirappalli, India
- Venkatesan C: Vellore Institute of Technology, Chennai, India

## License and citation

GPL-3.0 ([`LICENSE`](LICENSE), [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)). Please cite the article ([`CITATION.cff`](CITATION.cff)).
