import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from cloudchip.bch255 import Bch255
from cloudchip.pq_hpuf_aka import AuthError
from cloudchip.protocol_experiments import attack_suite, build_pair

ROOT = Path(__file__).resolve().parent.parent
KEM = "ML-KEM-768"


def session(device, server):
    m1 = device.start()
    m3 = device.finish(server.respond(m1))
    m4, sk_server = server.update(m1["tid"], m3)
    return device.confirm(m4), sk_server


def test_sessions_agree_and_keys_are_fresh():
    device, server = build_pair(7, KEM, backend="python")
    keys = []
    for _ in range(3):
        sk_device, sk_server = session(device, server)
        assert sk_device == sk_server
        keys.append(sk_device)
    assert len(set(keys)) == len(keys)


def test_forged_first_message_is_rejected():
    device, server = build_pair(8, KEM, backend="python")
    m1 = dict(device.start())
    m1["c1"] = bytes([m1["c1"][0] ^ 1]) + m1["c1"][1:]
    with pytest.raises(AuthError):
        server.respond(m1)


def test_attack_suite():
    result = attack_suite(0, backend="python")
    assert result["all_pass"] is True


@pytest.mark.parametrize("k", [131, 179])
def test_bch_corrects_up_to_t_errors(k):
    code, rng = Bch255(k), np.random.default_rng(0)
    for _ in range(20):
        message = rng.integers(0, 2, k, dtype=np.uint8)
        word = np.array(code.encode(message), dtype=np.uint8)
        word[rng.choice(255, code.t, replace=False)] ^= 1
        assert np.array_equal(np.asarray(code.decode(word))[:k], message)


def test_published_vectors_are_reproduced(tmp_path):
    out = tmp_path / "vectors.json"
    subprocess.run([sys.executable, "-m", "cloudchip.test_vectors", str(out)], cwd=ROOT, check=True, capture_output=True)
    assert json.loads(out.read_text()) == json.loads((ROOT / "test_vectors/test_vectors.json").read_text())
