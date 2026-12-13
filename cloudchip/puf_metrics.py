# Uniformity, reliability and uniqueness metrics.
import numpy as np


def uniformity(responses):
    return float(np.mean(responses))


def uniqueness(device_responses):
    r = np.asarray(device_responses, dtype=np.uint8)
    k, n = r.shape
    total = 0.0
    pairs = 0
    for i in range(k - 1):
        hd = np.count_nonzero(r[i + 1:] != r[i], axis=1) / n
        total += hd.sum()
        pairs += hd.size
    return float(total / pairs)


def bit_aliasing(device_responses):
    return np.mean(np.asarray(device_responses, dtype=np.float64), axis=0)


def ber(reference, repeated):
    reference = np.asarray(reference, dtype=np.uint8)
    repeated = np.asarray(repeated, dtype=np.uint8)
    return float(np.mean(repeated != reference[None, :]))
