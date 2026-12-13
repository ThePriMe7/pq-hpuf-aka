# Reconfigurable XOR arbiter PUF model.
import hashlib

import numpy as np


class XorArbiterPuf:
    def __init__(self, seed, stages=64, xors=4, sigma_noise=0.05):
        rng = np.random.default_rng(seed)
        self.stages = stages
        self.xors = xors
        self.sigma_noise = sigma_noise
        self.weights = rng.normal(0.0, 1.0, size=(xors, stages + 1))
        self.epoch = 0

    def reconfigure(self, epoch_seed):
        rng = np.random.default_rng(int.from_bytes(hashlib.sha3_256(epoch_seed).digest()[:8], "little"))
        self.weights = self.weights + rng.normal(0.0, 0.3, size=self.weights.shape)
        self.epoch += 1

    @staticmethod
    def features(challenges):
        c = 1 - 2 * np.asarray(challenges, dtype=np.float64)
        # Standard linear delay features of an arbiter PUF.
        phi = np.cumprod(c[:, ::-1], axis=1)[:, ::-1]
        return np.hstack([phi, np.ones((c.shape[0], 1))])

    def respond(self, challenges, rng=None):
        phi = self.features(challenges)
        delay = phi @ self.weights.T
        if rng is not None and self.sigma_noise > 0:
            delay = delay + rng.normal(0.0, self.sigma_noise, size=delay.shape)
        return (np.prod(np.sign(delay), axis=1) > 0).astype(np.uint8)


def expand_challenges(seed_bytes, count, stages=64):
    stream = hashlib.shake_256(seed_bytes).digest(count * stages // 8)
    bits = np.unpackbits(np.frombuffer(stream, dtype=np.uint8))
    return bits.reshape(count, stages)
