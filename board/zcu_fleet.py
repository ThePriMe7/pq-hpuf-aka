# Device fleet, server and labeled attack campaigns for the board telemetry.
import argparse
import collections
import hashlib
import json
import os
import random
import socket
import struct
import threading
import time

import numpy as np

from board.zcu_net import _exact
from cloudchip.kem_backend import make_kem
from cloudchip.pq_hpuf_aka import AuthError, Device, Server
from cloudchip.sentinel import ATTACKS

SESSION_TIMEOUT_S = 5.0
BENIGN_M3_LOSS = 0.005
BENIGN_M4_LOSS = 0.005


def send(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv(sock):
    head = _exact(sock, 4)
    return json.loads(_exact(sock, struct.unpack(">I", head)[0]))


def to_hex(obj):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in obj.items()}


def from_hex(obj):
    return {k: bytes.fromhex(v) if isinstance(v, str) and k not in ("op", "error") else v for k, v in obj.items()}


def plan(seed, duration_s, benign_head_s, attack_share=0.2, outage_every=4000):
    rng = np.random.default_rng(seed)
    names = list(ATTACKS)
    campaigns, busy, covered = [], np.zeros(duration_s, dtype=bool), 0
    target = attack_share * (duration_s - benign_head_s)
    order = [int(i) for i in rng.permutation(len(names))]
    while covered < target or len(campaigns) < len(names):
        k = order[len(campaigns) % len(names)]
        length = int(rng.integers(30, min(300, (duration_s - benign_head_s) // 3)))
        start = int(rng.integers(benign_head_s, duration_s - length))
        if busy[max(0, start - 30):start + length + 30].any():
            continue
        rates = {ch: float(np.exp(rng.uniform(np.log(lo), np.log(hi)))) for ch, (lo, hi) in ATTACKS[names[k]].items()}
        campaigns.append({"start": start, "end": start + length, "kind": names[k], "rates": rates})
        busy[start:start + length] = True
        covered += length
    outages = []
    for start in range(int(rng.integers(0, outage_every)), duration_s, outage_every):
        outages.append({"start": start, "end": start + int(rng.integers(30, 120))})
    return {"seed": seed, "duration_s": duration_s, "benign_head_s": benign_head_s,
            "campaigns": sorted(campaigns, key=lambda c: c["start"]), "outages": outages}


class Schedule:
    def __init__(self, sched, t0, offset=0.0):
        self.s, self.t0, self.offset = sched, t0, offset

    def now(self):
        return time.time() + self.offset - self.t0

    def rate(self, channel):
        t = self.now()
        return sum(c["rates"].get(channel, 0.0) for c in self.s["campaigns"] if c["start"] <= t < c["end"])

    def outage(self):
        t = self.now()
        return any(o["start"] <= t < o["end"] for o in self.s["outages"])

    def over(self):
        return self.now() >= self.s["duration_s"]


class EventLog:
    def __init__(self, path):
        self.f = open(path, "a", buffering=1)
        self.lock = threading.Lock()

    def put(self, channel, tid=b""):
        with self.lock:
            self.f.write(json.dumps({"t": time.time(), "ch": channel, "tid": tid.hex()[:8]}) + "\n")


def serve(port, kem_backend, log_path):
    server = Server(make_kem("ML-KEM-768", kem_backend))
    events = EventLog(log_path)
    lock = threading.Lock()
    started = {}
    old_tid_session = set()

    def sweep():
        while True:
            time.sleep(0.5)
            now = time.time()
            with lock:
                for tid in [t for t, s in started.items() if now - s > SESSION_TIMEOUT_S]:
                    started.pop(tid)
                    server.sessions.pop(tid, None)
                    old_tid_session.discard(tid)
                    events.put("timeout", tid)

    def handle(conn):
        pending = None
        try:
            while True:
                msg = from_hex(recv(conn))
                op = msg.pop("op")
                with lock:
                    try:
                        if op == "hello":
                            reply = {"ek": server.ek, "tid": os.urandom(16), "challenge": os.urandom(32)}
                            pending = reply
                        elif op == "enroll":
                            server.db[pending["tid"]] = server._seal(pending["tid"], pending["challenge"], msg["ra"])
                            reply = {"ok": 1}
                        elif op == "m1":
                            old = msg["tid"] in server.retired.values()
                            try:
                                reply = server.respond(msg)
                            except AuthError as exc:
                                events.put({"unknown tid": "unknown_tid", "replay": "replay", "device tag": "device_tag_fail"}[str(exc)], msg["tid"])
                                raise
                            if msg["tid"] in started:
                                events.put("timeout", msg["tid"])
                            started[msg["tid"]] = time.time()
                            if old:
                                events.put("old_tid_use", msg["tid"])
                                old_tid_session.add(msg["tid"])
                        elif op == "m3":
                            tid = msg.pop("tid")
                            if tid not in started:
                                raise AuthError("late m3")
                            started.pop(tid)
                            try:
                                m4, sk = server.update(tid, msg)
                            except AuthError:
                                old_tid_session.discard(tid)
                                events.put("ra_update_fail", tid)
                                raise
                            if tid in old_tid_session:
                                old_tid_session.discard(tid)
                            else:
                                events.put("ok", tid)
                            reply = {**m4, "sk_hash": hashlib.sha3_256(sk).digest()}
                        elif op == "clock":
                            reply = {"t": time.time()}
                        elif op == "bye":
                            reply = {"ok": 1}
                        else:
                            reply = {"error": f"op {op}"}
                    except AuthError as exc:
                        reply = {"error": str(exc)}
                send(conn, to_hex(reply))
                if op == "bye":
                    break
        except (ConnectionError, OSError):
            pass
        finally:
            conn.close()

    threading.Thread(target=sweep, daemon=True).start()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(8)
    print(f"server on {port}", flush=True)
    while True:
        conn, _ = srv.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def _flip(hexstr):
    b = bytearray(bytes.fromhex(hexstr))
    b[len(b) // 2] ^= 0x01
    return b.hex()


class Bucket:
    def __init__(self):
        self.tokens = 0.0
        self.last = time.time()

    def take(self, rate):
        now = time.time()
        self.tokens = min(self.tokens + rate * (now - self.last), 5.0)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


def attacker(listen_port, server_host, server_port, sched, t0, log_path, seed):
    sch = Schedule(sched, t0)
    captured = collections.deque(maxlen=500)
    log = open(log_path, "a", buffering=1)
    rng = random.Random(seed)

    def note(kind, **kw):
        log.write(json.dumps({"t": time.time(), "act": kind, **kw}) + "\n")

    def inject():
        up = socket.create_connection((server_host, server_port))
        buckets = {ch: Bucket() for ch in ("replay", "device_tag_fail", "unknown_tid")}
        while not sch.over():
            sent = False
            for ch, b in buckets.items():
                if not b.take(sch.rate(ch)):
                    continue
                if ch == "unknown_tid":
                    m1 = {"op": "m1", "tid": os.urandom(16).hex(), "ri": os.urandom(32).hex(),
                          "ek_e": os.urandom(1184).hex(), "c1": os.urandom(1088).hex(), "tag1": os.urandom(32).hex()}
                elif not captured:
                    continue
                elif ch == "replay":
                    m1 = dict(captured[-1 - rng.randrange(min(5, len(captured)))])
                else:
                    m1 = dict(captured[-1 - rng.randrange(min(5, len(captured)))])
                    m1["ri"] = os.urandom(32).hex()
                    m1["c1"] = os.urandom(len(bytes.fromhex(m1["c1"]))).hex()
                send(up, m1)
                reply = recv(up)
                note(ch, server_error=reply.get("error"))
                sent = True
            if not sent:
                time.sleep(0.005)
        send(up, {"op": "bye"})
        recv(up)
        up.close()

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", listen_port))
    srv.listen(1)
    print(f"attacker proxy on {listen_port}", flush=True)
    dev, _ = srv.accept()
    dev.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    up = socket.create_connection((server_host, server_port))
    up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    threading.Thread(target=inject, daemon=True).start()
    tamper, drop = Bucket(), Bucket()
    try:
        while True:
            msg = recv(dev)
            op = msg.get("op")
            if op in ("m1", "m3") and sch.outage():
                send(dev, {"error": "outage"})
                note("outage_drop", op=op)
                continue
            if op == "m3" and drop.take(sch.rate("timeout")):
                send(dev, {"error": "dropped"})
                note("timeout")
                continue
            if op == "m3" and tamper.take(sch.rate("ra_update_fail")):
                msg["enc_ra"] = _flip(msg["enc_ra"])
                note("ra_update_fail")
            send(up, msg)
            reply = recv(up)
            if op == "m1" and "error" not in reply:
                captured.append({k: v for k, v in msg.items()})
            send(dev, reply)
            if op == "bye":
                break
    finally:
        dev.close()
        up.close()
        srv.close()


def _device_session(sock, device, rng):
    m1 = device.start()
    send(sock, {"op": "m1", **to_hex(m1)})
    m2 = from_hex(recv(sock))
    if "error" in m2:
        return "outage" if m2["error"] == "outage" else "m1 rejected"
    try:
        m3 = device.finish(m2)
    except AuthError:
        return "m2 rejected"
    if rng.random() < BENIGN_M3_LOSS:
        return "benign m3 loss"
    send(sock, {"op": "m3", "tid": m1["tid"].hex(), **to_hex(m3)})
    m4 = from_hex(recv(sock))
    if "error" in m4:
        return "outage" if m4["error"] == "outage" else "m3 failed"
    if rng.random() < BENIGN_M4_LOSS:
        return "benign m4 loss"
    try:
        sk = device.confirm({"tag4": m4["tag4"]})
    except AuthError:
        return "m4 rejected"
    return "ok" if hashlib.sha3_256(sk).digest() == m4["sk_hash"] else "key mismatch"


def devices(host, port, n_devices, mean_interval_s, sched, t0, out_path, seed, bit, kem_backend):
    from cloudchip.keyroot import DisjointBchKeyRoot
    from cloudchip.strong_puf import XorArbiterPuf

    rng = random.Random(seed)
    sock = socket.create_connection((host, port))
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sent_at = time.time()
    send(sock, {"op": "clock"})
    remote = recv(sock)["t"]
    offset = remote - (sent_at + time.time()) / 2
    sch = Schedule(sched, t0, offset)
    kem = make_kem("ML-KEM-768", kem_backend)
    fleet = []
    for i in range(n_devices):
        send(sock, {"op": "hello"})
        hello = from_hex(recv(sock))
        if i == 0 and bit:
            from board.zcu_keyroot import ZcuKeyRoot
            from board.zcu_puf_read import ZcuPuf
            from board.zcu_spuf_read import ZcuStrongPuf, ZcuStrongPufDevice

            weak = ZcuPuf(bit)
            keyroot = ZcuKeyRoot(weak, blocks=4, window=3750, group=2, bch_k=179)
            spuf = ZcuStrongPufDevice(ZcuStrongPuf(overlay=weak.overlay))
        else:
            keyroot = DisjointBchKeyRoot(seed * 100_000 + i, group=4, k=179, blocks=4)
            spuf = XorArbiterPuf(seed * 100_000 + i + 50_000)
        dev = Device(keyroot=keyroot, spuf=spuf, server_ek=hello["ek"], kem=kem,
                     rng=np.random.default_rng(seed * 100_000 + i + 70_000))
        send(sock, {"op": "enroll", "ra": dev.enroll(hello["tid"], hello["challenge"]).hex()})
        recv(sock)
        fleet.append(dev)
    print(json.dumps({"enrolled": n_devices, "t_rel": sch.now()}), flush=True)
    while sch.now() < 0:
        time.sleep(0.05)
    queue = sorted((sch.now() + rng.expovariate(1.0 / mean_interval_s), i) for i in range(n_devices))
    counts = collections.Counter()
    silicon_ok = 0
    log = open(out_path + ".sessions.jsonl", "a", buffering=1)
    while queue and not sch.over():
        due, i = queue.pop(0)
        wait = due - sch.now()
        if wait > 0:
            time.sleep(wait)
        load = 1.0 + 0.5 * np.sin(2 * np.pi * sch.now() / 3600.0)
        outcome = _device_session(sock, fleet[i], rng)
        counts[outcome] += 1
        silicon_ok += int(i == 0 and outcome == "ok")
        log.write(json.dumps({"t": time.time() + offset, "dev": i, "outcome": outcome}) + "\n")
        nxt = sch.now() + (rng.uniform(1, 60) if outcome == "outage" else rng.expovariate(load / mean_interval_s))
        queue.append((nxt, i))
        queue.sort()
    send(sock, {"op": "bye"})
    recv(sock)
    sock.close()
    summary = {"clock_offset_s": offset, "devices": n_devices, "silicon_device": bool(bit), "outcomes": dict(counts), "silicon_ok": silicon_ok}
    json.dump(summary, open(out_path, "w"), indent=1)
    print(json.dumps(summary), flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["plan", "server", "attacker", "devices"])
    p.add_argument("--port", type=int, default=47031)
    p.add_argument("--listen", type=int, default=47032)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--schedule", default="schedule.json")
    p.add_argument("--t0", type=float, default=0.0)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--duration", type=int, default=10800)
    p.add_argument("--benign-head", type=int, default=3600)
    p.add_argument("--devices", type=int, default=500)
    p.add_argument("--interval", type=float, default=60.0)
    p.add_argument("--kem", default="c")
    p.add_argument("--bit", default="")
    p.add_argument("--out", default="fleet")
    a = p.parse_args()
    if a.role == "plan":
        json.dump(plan(a.seed, a.duration, a.benign_head), open(a.schedule, "w"), indent=1)
        return
    if a.role == "server":
        serve(a.port, a.kem, a.out + ".events.jsonl")
        return
    sched = json.load(open(a.schedule))
    if a.role == "attacker":
        attacker(a.listen, a.host, a.port, sched, a.t0, a.out + ".attacks.jsonl", a.seed)
    else:
        devices(a.host, a.listen, a.devices, a.interval, sched, a.t0, a.out + ".json", a.seed, a.bit or None, a.kem)


if __name__ == "__main__":
    main()
