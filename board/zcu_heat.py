# Key-root and strong-PUF reads under the on-chip heater.
import argparse
import glob
import json
import time

import numpy as np

LIMIT_C = 85.0


def pl_temp():
    d = glob.glob("/sys/bus/iio/devices/iio:device*/")
    for p in d:
        if open(p + "name").read().strip() == "xilinx-ams":
            raw = float(open(p + "in_temp20_raw").read())
            off = float(open(p + "in_temp20_offset").read())
            sc = float(open(p + "in_temp20_scale").read())
            return (raw + off) * sc / 1000.0
    raise RuntimeError("xilinx-ams sensor not found")


def run(bit, out, settle_s, reads):
    from pynq import MMIO

    from board.zcu_puf_read import ZcuPuf
    from board.zcu_spuf_read import ZcuStrongPuf

    puf = ZcuPuf(bit)
    spuf = ZcuStrongPuf(overlay=puf.overlay)
    heat = MMIO(0xA0020000, 0x1000)
    if heat.read(0x00) != 0x4EA7C0DE:
        raise RuntimeError("heater ID mismatch")
    rng = np.random.default_rng(31)
    spuf.configure(rng.integers(0, 2, 512))
    chal = rng.integers(0, 2, (1024, 64)).astype(np.uint8)
    rows = []
    try:
        for level in range(0, 9):
            heat.write(0x04, (1 << level) - 1)
            t0 = time.time()
            peak = pl_temp()
            while time.time() - t0 < settle_s:
                peak = max(peak, pl_temp())
                if peak > LIMIT_C:
                    break
                time.sleep(1)
            if peak > LIMIT_C:
                rows.append({"level": level, "stopped": f"PL {peak:.1f} C above {LIMIT_C}"})
                break
            t_before = pl_temp()
            puf.set_window(3750)
            ro = [puf.read_all() for _ in range(reads)]
            sp = [np.concatenate([spuf.burst(chal[i:i + 256], 1) for i in range(0, 1024, 256)]) for _ in range(reads)]
            rows.append({"level": level, "banks": level, "pl_c_before": t_before, "pl_c_after": pl_temp(), "ro": np.array(ro).tolist(), "spuf": np.array(sp).tolist()})
            print(json.dumps({"level": level, "pl_c": round(t_before, 1)}), flush=True)
    finally:
        heat.write(0x04, 0)
    json.dump({"limit_c": LIMIT_C, "settle_s": settle_s, "rows": rows}, open(out, "w"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bit", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--settle", type=int, default=60)
    ap.add_argument("--reads", type=int, default=5)
    a = ap.parse_args()
    run(a.bit, a.out, a.settle, a.reads)
