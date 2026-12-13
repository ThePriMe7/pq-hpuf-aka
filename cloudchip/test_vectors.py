# Generates test_vectors/test_vectors.json from a fixed seed.
import hashlib
import json
import os
import secrets
import sys


class Drbg:
    def __init__(self, seed):
        self.seed, self.n = seed, 0

    def __call__(self, k):
        self.n += 1
        return hashlib.shake_256(self.seed + self.n.to_bytes(8, "big")).digest(k)


def hexify(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, dict):
        return {k: hexify(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [hexify(x) for x in v]
    if hasattr(v, "item"):
        return v.item()
    return v


def generate(seed=b"PQ-HPUF-AKA test vectors v1", sessions=3, device_seed=4242):
    # Load libraries first: some draw random bytes on import and would shift the stream.
    import multiprocessing.process  # noqa: F401

    import galois  # noqa: F401

    import cloudchip.pq_hpuf_aka as P
    from cloudchip import progress
    from cloudchip.protocol_experiments import build_pair

    drbg = Drbg(seed)
    os.urandom = drbg
    secrets.token_bytes = drbg
    rows = []
    progress.trace = lambda stage, msg="", **kv: rows.append({"stage": stage, "step": msg, **hexify(kv)})
    P.trace = progress.trace

    device, server = build_pair(device_seed, "ML-KEM-768", backend="python")
    out = {"protocol_id": P.PROTOCOL_ID.decode() if isinstance(P.PROTOCOL_ID, bytes) else P.PROTOCOL_ID,
           "kem": "ML-KEM-768 (FIPS 203)", "hash": "SHA3-256", "kdf": "HKDF-SHA3-256 (RFC 5869), 96-byte output = K_hs | K_c | SK",
           "aead": "AES-256-GCM", "randomness": "SHAKE-256 stream from the seed below replaces every call to os.urandom",
           "seed": seed.decode(), "key_root": "simulated ring-oscillator key root (seed 4242), not a silicon device",
           "server_ek": server.ek.hex(), "sessions": []}
    for i in range(sessions):
        rows.clear()
        m1 = device.start()
        m2 = server.respond(m1)
        m3 = device.finish(m2)
        m4, sk_s = server.update(m1["tid"], m3)
        sk_d = device.confirm(m4)
        out["sessions"].append({"session": i + 1, "messages": hexify({"M1": m1, "M2": m2, "M3": m3, "M4": m4}),
                                "intermediates": list(rows), "SK_device": sk_d.hex(), "SK_server": sk_s.hex(), "keys_equal": sk_d == sk_s})
    return out


if __name__ == "__main__":
    os.environ["PQ_TRACE"] = "1"
    v = generate()
    blob = json.dumps(v, indent=1, sort_keys=True)
    open(sys.argv[1], "w").write(blob)
    print(hashlib.sha256(blob.encode()).hexdigest(), all(s["keys_equal"] for s in v["sessions"]), len(v["sessions"]))
