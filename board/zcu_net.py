# Protocol sessions between the board and a server over TCP.
import argparse
import json
import os
import socket
import struct
import time

import numpy as np

from cloudchip.kem_backend import make_kem
from cloudchip.pq_hpuf_aka import AuthError, Device, Server


def send(sock, obj):
    data = json.dumps({k: v.hex() if isinstance(v, bytes) else v for k, v in obj.items()}).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv(sock, binary=True):
    head = _exact(sock, 4)
    obj = json.loads(_exact(sock, struct.unpack(">I", head)[0]))
    if not binary:
        return obj
    return {k: bytes.fromhex(v) if isinstance(v, str) and k not in ("op", "error") else v for k, v in obj.items()}


def _exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def serve(port, kem_backend, connections=1):
    server = Server(make_kem("ML-KEM-768", kem_backend))
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(1)
    print(f"server on {port}", flush=True)
    for _ in range(connections):
        _serve_one(server, srv)
    srv.close()


def _serve_one(server, srv):
    conn, addr = srv.accept()
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    print(f"device {addr}", flush=True)
    stats = {"sessions": 0, "rejected": 0, "server_s": []}
    pending = None
    try:
        while True:
            msg = recv(conn)
            op = msg.pop("op")
            t0 = time.perf_counter()
            try:
                if op == "hello":
                    reply = {"ek": server.ek, "tid": os.urandom(16), "challenge": os.urandom(32)}
                    pending = reply
                elif op == "enroll":
                    server.db[pending["tid"]] = server._seal(pending["tid"], pending["challenge"], msg["ra"])
                    reply = {"ok": 1}
                elif op == "m1":
                    reply = server.respond(msg)
                elif op == "m3":
                    tid = msg.pop("tid")
                    m4, sk = server.update(tid, msg)
                    reply = {**m4, "sk_hash": __import__("hashlib").sha3_256(sk).digest()}
                    stats["sessions"] += 1
                elif op == "bye":
                    send(conn, {"ok": 1})
                    break
                else:
                    reply = {"error": f"op {op}"}
            except AuthError as exc:
                reply = {"error": str(exc)}
                stats["rejected"] += 1
            stats["server_s"].append(time.perf_counter() - t0)
            send(conn, reply)
    finally:
        conn.close()
    print(json.dumps({"sessions": stats["sessions"], "rejected": stats["rejected"], "server_ms_median_per_message": float(np.median(stats["server_s"]) * 1e3)}), flush=True)


def _tolerant_session(sock, device, i):
    import hashlib

    m1 = device.start()
    send(sock, {"op": "m1", **m1})
    m2 = recv(sock)
    if "error" in m2:
        return {"session": i, "outcome": "server rejected M1", "keys_match": False}
    try:
        m3 = device.finish(m2)
    except AuthError as exc:
        return {"session": i, "outcome": f"device rejected M2: {exc}", "keys_match": False}
    send(sock, {"op": "m3", "tid": m1["tid"], **m3})
    m4 = recv(sock)
    if "error" in m4:
        return {"session": i, "outcome": "server rejected M3", "keys_match": False}
    try:
        sk = device.confirm({"tag4": m4["tag4"]})
    except AuthError as exc:
        return {"session": i, "outcome": f"device rejected M4: {exc}", "keys_match": False}
    return {"session": i, "outcome": "ok", "keys_match": hashlib.sha3_256(sk).digest() == m4["sk_hash"]}


def device_run(host, port, sessions, kem_backend, out_path, seed, bit=None, window=7500, blocks=4, silicon_spuf=False, bch_k=131, tolerate=False, group=2):
    import hashlib

    from cloudchip.keyroot import make_keyroot
    from cloudchip.ropuf import TOFFOLI
    from cloudchip.strong_puf import XorArbiterPuf

    sock = socket.create_connection((host, port))
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    send(sock, {"op": "hello"})
    hello = recv(sock)
    kem = make_kem("ML-KEM-768", kem_backend)
    if bit:
        from board.zcu_keyroot import ZcuKeyRoot
        from board.zcu_puf_read import ZcuPuf

        from board.zcu_spuf_read import ZcuStrongPuf, ZcuStrongPufDevice

        weak = ZcuPuf(bit)
        keyroot = ZcuKeyRoot(weak, blocks=blocks, window=window, bch_k=bch_k, group=group)
        spuf = ZcuStrongPufDevice(ZcuStrongPuf(overlay=weak.overlay)) if silicon_spuf else XorArbiterPuf(seed + 10_000)
    else:
        keyroot = make_keyroot("bch", seed, params=TOFFOLI)
        spuf = XorArbiterPuf(seed + 10_000)
    device = Device(keyroot=keyroot, spuf=spuf, server_ek=hello["ek"],
                    kem=kem, rng=np.random.default_rng(seed + 20_000))
    send(sock, {"op": "enroll", "ra": device.enroll(hello["tid"], hello["challenge"])})
    recv(sock)
    rows = []
    for i in range(sessions):
        if tolerate:
            t0 = time.perf_counter()
            row = _tolerant_session(sock, device, i)
            row["total_ms"] = (time.perf_counter() - t0) * 1e3
            rows.append(row)
            continue
        t0 = time.perf_counter()
        m1 = device.start()
        t1 = time.perf_counter()
        send(sock, {"op": "m1", **m1})
        m2 = recv(sock)
        t2 = time.perf_counter()
        m3 = device.finish(m2)
        t3 = time.perf_counter()
        send(sock, {"op": "m3", "tid": m1["tid"], **m3})
        m4 = recv(sock)
        t4 = time.perf_counter()
        sk = device.confirm({"tag4": m4["tag4"]})
        t5 = time.perf_counter()
        rows.append({"device_ms": (t1 - t0 + t3 - t2 + t5 - t4) * 1e3, "network_and_server_ms": (t2 - t1 + t4 - t3) * 1e3,
                     "total_ms": (t5 - t0) * 1e3, "keys_match": hashlib.sha3_256(sk).digest() == m4["sk_hash"]})
    send(sock, {"op": "bye"})
    recv(sock)
    sock.close()
    out = {"sessions": sessions, "kem_backend": kem_backend, "bch_backend": os.environ.get("PQ_BCH", "galois"),
           "keys_match": sum(r["keys_match"] for r in rows),
           "selection": f"1-of-{group}" if bit else None,
           "puf": (f"ZCU104 RO key root on silicon ({keyroot.fe.blocks} BCH(255,{keyroot.fe.k}) blocks, t = {keyroot.fe.t}, window {keyroot.window} cycles), " + ("4-XOR 64-stage arbiter strong PUF on silicon" if silicon_spuf else "strong PUF simulated on the ARM") if bit
                   else "simulated RO key root and strong PUF on the ARM"),
           "outcomes": {o: sum(r.get("outcome") == o for r in rows) for o in sorted({r.get("outcome") for r in rows})} if tolerate else None,
           "keyroot_read_ms_median": float(np.median(keyroot.read_times[1:]) * 1e3) if bit and len(keyroot.read_times) > 1 else None,
           **({"total_ms_median": float(np.median([r["total_ms"] for r in rows]))} if tolerate else {f"{k}_median": float(np.median([r[k] for r in rows])) for k in ("device_ms", "network_and_server_ms", "total_ms")}),
           **({} if tolerate else {f"{k}_p95": float(np.percentile([r[k] for r in rows], 95)) for k in ("device_ms", "total_ms")}), "rows": rows}
    with open(out_path, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({k: v for k, v in out.items() if k != "rows"}), flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["server", "device"])
    p.add_argument("--host", default="")
    p.add_argument("--port", type=int, default=47011)
    p.add_argument("--sessions", type=int, default=100)
    p.add_argument("--kem", default="c")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", default="zcu_sessions.json")
    p.add_argument("--bit", default="")
    p.add_argument("--window", type=int, default=7500)
    p.add_argument("--blocks", type=int, default=4)
    p.add_argument("--silicon-spuf", action="store_true")
    p.add_argument("--bch-k", type=int, default=131)
    p.add_argument("--tolerate", action="store_true")
    p.add_argument("--group", type=int, default=2)
    p.add_argument("--connections", type=int, default=1)
    a = p.parse_args()
    if a.role == "server":
        serve(a.port, a.kem, a.connections)
    else:
        device_run(a.host, a.port, a.sessions, a.kem, a.out, a.seed, a.bit or None, a.window, a.blocks, a.silicon_spuf, a.bch_k, a.tolerate, a.group)


if __name__ == "__main__":
    main()
