# NIST SP 800-22 tests on PUF bit streams.
import numpy as np

from cloudchip.progress import calc, log
from cloudchip.puf_oracles import make_puf
from cloudchip.ropuf import INVERTER, TOFFOLI, RoPufDevice, fingerprint


def _stream(source, n_bits, seed):
    rng = np.random.default_rng(seed)
    if source in ("ro_inverter", "ro_toffoli"):
        params = INVERTER if source == "ro_inverter" else TOFFOLI
        chunks, d = [], 0
        while sum(c.size for c in chunks) < n_bits:
            chunks.append(fingerprint(RoPufDevice(params, seed * 10007 + d), 25.0, rng)[0])
            d += 1
        return np.concatenate(chunks)[:n_bits]
    if source.startswith("disjoint_"):
        params = INVERTER if "inverter" in source else TOFFOLI
        chunks, d = [], 0
        while sum(c.size for c in chunks) < n_bits:
            dev = RoPufDevice(params, seed * 10009 + d, n_ro=2048)
            c = dev.counts(25.0, rng, 1)[0]
            chunks.append((c[0::2] > c[1::2]).astype(np.uint8))
            d += 1
        return np.concatenate(chunks)[:n_bits]
    chunks, d = [], 0
    while sum(c.size for c in chunks) < n_bits:
        puf, _ = make_puf(source, seed * 10013 + d)
        ch = rng.integers(0, 2, size=(20000, 64), dtype=np.uint8)
        chunks.append(puf.respond(ch))
        d += 1
    return np.concatenate(chunks)[:n_bits]


def nist_battery(source, n_bits, seed):
    import nistrng

    bits = _stream(source, n_bits, seed).astype(np.int8)
    ones = float(bits.mean())
    log("stream", "bit stream generated", source=source, bits=int(bits.size), ones_fraction=ones)
    tests = {}
    for name, test in nistrng.SP800_22R1A_BATTERY.items():
        try:
            res, _ = nistrng.run_by_name_battery(name, bits.copy(), nistrng.SP800_22R1A_BATTERY, check_eligibility=False)
            tests[name] = {"p": float(res.score), "pass": bool(res.passed)}
        except Exception as exc:
            tests[name] = {"p": None, "pass": False, "error": f"{type(exc).__name__}: {exc}"[:200]}
        log("test", name, p_value=tests[name]["p"], passed=tests[name]["pass"], error=tests[name].get("error"))
    calc("summary", "passed", "count of tests with p >= 0.01", sum(t["pass"] for t in tests.values()), total=len(tests))
    return {"source": source, "bits": int(bits.size), "ones_fraction": ones, "tests": tests,
            "passed": sum(t["pass"] for t in tests.values()), "total": len(tests)}
