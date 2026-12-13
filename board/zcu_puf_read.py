# Reads the ring-oscillator array of the ZCU104 over AXI.
import argparse
import json
import time

import numpy as np

ID = 0xC10DC0DE
REG_PAIRS, REG_STATUS, REG_START, REG_DIFF, REG_WINDOW, REG_ID, REG_READS = 0x00, 0x04, 0x10, 0x14, 0x18, 0x1C, 0x20


class ZcuPuf:
    def __init__(self, bit_path, base=0xA0000000):
        from pynq import MMIO, Overlay

        self.overlay = Overlay(bit_path)
        self.mmio = MMIO(base, 0x1000)
        got = self.mmio.read(REG_ID)
        if got != ID:
            raise RuntimeError(f"PUF ID {got:#x}, expected {ID:#x}")
        self.pairs = self.mmio.read(REG_PAIRS)

    def set_window(self, cycles):
        self.mmio.write(REG_WINDOW, int(cycles))
        return self.mmio.read(REG_WINDOW)

    def read_pair(self, idx):
        self.mmio.write(REG_START, int(idx))
        while not (self.mmio.read(REG_STATUS) & 0x4):
            pass
        v = self.mmio.read(REG_DIFF)
        return v - (1 << 32) if v & 0x80000000 else v

    def read_all(self, pairs=None):
        n = pairs or self.pairs
        return np.array([self.read_pair(i) for i in range(n)], dtype=np.int64)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("bit")
    p.add_argument("--reads", type=int, default=25)
    p.add_argument("--window", type=int, default=60000)
    p.add_argument("--out", required=True)
    p.add_argument("--discard", type=int, default=0)
    a = p.parse_args()
    puf = ZcuPuf(a.bit)
    win = puf.set_window(a.window)
    for _ in range(a.discard):
        puf.read_all()
    temps = []
    rows = []
    t0 = time.time()
    for r in range(a.reads):
        t = time.perf_counter()
        before = puf.mmio.read(REG_WINDOW)
        row = puf.read_all()
        after = puf.mmio.read(REG_WINDOW)
        if before != win or after != win:
            raise RuntimeError(f"window register changed during read {r}: {before}, {after}, expected {win}")
        rows.append(row)
        temps.append(time.perf_counter() - t)
    np.save(a.out + ".npy", np.stack(rows))
    meta = {"pairs": int(puf.pairs), "reads": a.reads, "discarded": a.discard, "window_cycles": int(win), "window_checked_every_read": True, "clock_hz": 100e6,
            "seconds_per_full_read_median": float(np.median(temps)), "elapsed_s": time.time() - t0}
    with open(a.out + ".json", "w") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta))


if __name__ == "__main__":
    main()
