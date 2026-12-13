# Copies the stored state of one chip to another and tries to connect.
import argparse
import json
import os
import socket

import numpy as np

from board.zcu_net import _tolerant_session, recv, send
from cloudchip.kem_backend import make_kem
from cloudchip.pq_hpuf_aka import Device, DeviceState


def _connect(host, port):
    sock = socket.create_connection((host, port))
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    send(sock, {"op": "hello"})
    return sock, recv(sock)


def _device(bit, window, blocks, group, server_ek, seed):
    from board.zcu_keyroot import ZcuKeyRoot
    from board.zcu_puf_read import ZcuPuf
    from board.zcu_spuf_read import ZcuStrongPuf, ZcuStrongPufDevice

    weak = ZcuPuf(bit)
    keyroot = ZcuKeyRoot(weak, blocks=blocks, window=window, bch_k=179, group=group)
    spuf = ZcuStrongPufDevice(ZcuStrongPuf(overlay=weak.overlay))
    return Device(keyroot=keyroot, spuf=spuf, server_ek=server_ek, kem=make_kem("ML-KEM-768", "c"), rng=np.random.default_rng(seed))


def _sessions(sock, device, n):
    rows = []
    for i in range(n):
        try:
            rows.append(_tolerant_session(sock, device, i))
        except Exception as exc:
            rows.append({"session": i, "outcome": f"device error: {type(exc).__name__}", "keys_match": False})
            break
    send(sock, {"op": "bye"})
    recv(sock)
    sock.close()
    return {"sessions": n, "keys_match": sum(r["keys_match"] for r in rows),
            "outcomes": {o: sum(r["outcome"] == o for r in rows) for o in sorted({r["outcome"] for r in rows})}}


def _save_state(path, state):
    selected, offset = state.helper
    np.savez(path, tid=np.frombuffer(state.tid, np.uint8), challenge=np.frombuffer(state.challenge, np.uint8),
             masked_rk=np.frombuffer(state.masked_rk, np.uint8), selected=selected, offset=offset)


def _load_state(path):
    z = np.load(path)
    return DeviceState(z["tid"].tobytes(), z["challenge"].tobytes(), (z["selected"], z["offset"]), z["masked_rk"].tobytes())


def victim(a):
    sock, hello = _connect(a.host, a.port)
    device = _device(a.bit, a.window, a.blocks, a.group, hello["ek"], a.seed)
    send(sock, {"op": "enroll", "ra": device.enroll(hello["tid"], hello["challenge"])})
    recv(sock)
    result = _sessions(sock, device, a.sessions)
    _save_state(a.state, device.state)
    return {"role": "victim", "host": os.uname().nodename, **result, "state_file": a.state}


def attacker(a):
    sock, hello = _connect(a.host, a.port)
    device = _device(a.bit, a.window, a.blocks, a.group, hello["ek"], a.seed)
    device.state = _load_state(a.state)
    device.keyroot.helper = device.state.helper
    result = _sessions(sock, device, a.sessions)
    return {"role": "attacker", "host": os.uname().nodename, "copied_state_from": a.state, **result}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["victim", "attacker"])
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--bit", required=True)
    p.add_argument("--state", required=True)
    p.add_argument("--sessions", type=int, default=100)
    p.add_argument("--window", type=int, default=3750)
    p.add_argument("--blocks", type=int, default=4)
    p.add_argument("--group", type=int, default=2)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    out = victim(a) if a.role == "victim" else attacker(a)
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
