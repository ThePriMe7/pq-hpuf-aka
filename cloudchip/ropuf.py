# Ring-oscillator PUF model calibrated to published error rates.
from dataclasses import dataclass

import numpy as np

N_RO = 64
N_STAGES = 5
CHALLENGE_BITS = 10
N_CHALLENGES = 1 << CHALLENGE_BITS


@dataclass(frozen=True)
class RoPufParams:
    kind: str
    stage_delay_ps: float
    sigma_process: float
    sigma_systematic: float
    temp_coeff: float
    sigma_temp_coeff: float
    jitter_ps: float
    window_ns: float
    t_ref_c: float = 25.0
    sigma_temp_quad: float = 0.0


INVERTER = RoPufParams("inverter", 180.0, 0.035, 0.015, 1.2e-3, 2.0e-4, 1.0, 20000.0, 25.0, 5.0e-6)
TOFFOLI = RoPufParams("toffoli", 420.0, 0.050, 0.004, 1.0e-3, 2.0e-6, 2.0, 20000.0, 25.0, 4.0e-6)


# 10-bit challenge: one oscillator from each half of 64.
def challenge_to_pair(challenge):
    challenge = np.asarray(challenge)
    return challenge & 0x1F, 32 + (challenge >> 5)


class RoPufDevice:
    def __init__(self, params, seed, n_ro=N_RO):
        self.params = params
        self.n_ro = n_ro
        rng = np.random.default_rng(seed)
        p = params
        position = np.linspace(-1.0, 1.0, n_ro)
        gradient = rng.normal(0.0, p.sigma_systematic) * position
        stage_var = rng.normal(0.0, p.sigma_process, size=(n_ro, N_STAGES))
        self.stage_delay = p.stage_delay_ps * (1.0 + stage_var + gradient[:, None])
        self.temp_coeff = rng.normal(p.temp_coeff, p.sigma_temp_coeff, size=n_ro)
        self.temp_quad = rng.normal(0.0, p.sigma_temp_quad, size=n_ro)

    def ring_period_ps(self, temp_c):
        loop_delay = self.stage_delay.sum(axis=1)
        dt = temp_c - self.params.t_ref_c
        return 2.0 * loop_delay * (1.0 + self.temp_coeff * dt + self.temp_quad * dt * dt)

    def counts(self, temp_c, rng, repeats=1):
        period = self.ring_period_ps(temp_c)
        cycles = self.params.window_ns * 1e3 / period
        jitter_cycles = self.params.jitter_ps * np.sqrt(cycles) / period
        noise = rng.normal(0.0, 1.0, size=(repeats, self.n_ro)) * jitter_cycles
        return np.floor(cycles + noise).astype(np.int64)

    def respond(self, challenges, temp_c, rng, repeats=1):
        idx_a, idx_b = challenge_to_pair(challenges)
        c = self.counts(temp_c, rng, repeats)
        count_a, count_b = c[:, idx_a], c[:, idx_b]
        bits = (count_a > count_b).astype(np.uint8)
        words = np.where(count_a > count_b, count_a, count_b).astype(np.uint32)
        return bits, words


def fingerprint(device, temp_c, rng, repeats=1):
    bits, _ = device.respond(np.arange(N_CHALLENGES), temp_c, rng, repeats)
    return bits


def pair_margins(device, temp_c, rng, reads=5):
    idx_a, idx_b = challenge_to_pair(np.arange(N_CHALLENGES))
    counts = device.counts(temp_c, rng, reads).mean(axis=0)
    return counts[idx_a] - counts[idx_b]
