# Man in the middle that alters or replays messages.
import argparse
import json
import socket
import struct

from board.zcu_net import _exact

CASES = [None, ("m1", "tag1"), ("m1", "c1"), ("m1", "ek_e"), ("m1", "ri"), ("m2", "tag2"), ("m2", "c2"), ("m2", "enc_challenge"),
         ("m3", "enc_ra"), ("m4", "tag4"), ("replay", "m1")]


def _frame(sock):
    head = _exact(sock, 4)
    return json.loads(_exact(sock, struct.unpack(">I", head)[0]))


def _send(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def _flip(hexstr):
    b = bytearray(bytes.fromhex(hexstr))
    b[len(b) // 2] ^= 0x01
    return b.hex()


def proxy(listen_port, server_host, server_port, log_path):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", listen_port))
    srv.listen(1)
    dev, _ = srv.accept()
    up = socket.create_connection((server_host, server_port))
    session, last_m1, log = -1, None, []
    try:
        while True:
            msg = _frame(dev)
            op = msg.get("op")
            if op == "m1":
                session += 1
            case = CASES[session % len(CASES)] if session >= 0 else None
            if op == "m1":
                if case == ("replay", "m1") and last_m1 is not None:
                    sent = dict(last_m1)
                else:
                    sent = dict(msg)
                    if case and case[0] == "m1":
                        sent[case[1]] = _flip(sent[case[1]])
                last_m1 = dict(msg)
                msg = sent
            if op == "m3" and case == ("m3", "enc_ra"):
                msg["enc_ra"] = _flip(msg["enc_ra"])
            _send(up, msg)
            reply = _frame(up)
            if op == "m1" and case and case[0] == "m2" and "error" not in reply:
                reply[case[1]] = _flip(reply[case[1]])
            if op == "m3" and case == ("m4", "tag4") and "error" not in reply:
                reply["tag4"] = _flip(reply["tag4"])
            if op in ("m1", "m3"):
                log.append({"session": session, "case": None if case is None else ":".join(case), "op": op, "server_error": reply.get("error")})
            _send(dev, reply)
            if op == "bye":
                break
    finally:
        json.dump(log, open(log_path, "w"), indent=1)
        dev.close()
        up.close()
        srv.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=47020)
    ap.add_argument("--server-host", default="127.0.0.1")
    ap.add_argument("--server-port", type=int, default=47021)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    proxy(a.listen, a.server_host, a.server_port, a.log)
