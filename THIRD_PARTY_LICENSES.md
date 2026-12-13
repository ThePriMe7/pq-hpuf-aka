# Third-party components

The code in this repository is released under GPL-3.0. The components below are not copied into it, keep their own licenses, and are downloaded by `native/build.sh` or `pip`.

| Component | Used for | License |
|---|---|---|
| [pq-crystals/kyber](https://github.com/pq-crystals/kyber), commit 3edd5af | ML-KEM | CC0 or Apache-2.0 |
| [pq-crystals/dilithium](https://github.com/pq-crystals/dilithium), commit d35ba3f | ML-DSA | CC0 or Apache-2.0 |
| OpenSSL 3 | X25519, Ed25519, AES-GCM in the handshake benchmark | Apache-2.0 |
| numpy, scipy, scikit-learn, torch, nir, nistrng, h5py, pandas, pynq | numerics, training, board access | BSD-3-Clause |
| cryptography | AES-GCM, X25519, Ed25519 | Apache-2.0 or BSD-3-Clause |
| galois, snntorch, torch-hd, dilithium-py | BCH, spiking networks, cross-checks | MIT (dilithium-py: MIT or Apache-2.0) |
| xgboost, sinabs | modeling attacks, emulator port | Apache-2.0 |
| norse | emulator port | LGPL-3.0 |
| brian2 | emulator port | CeCILL-2.1 |
| rockpool | emulator port | AGPL-3.0-or-later |
| nengo | emulator port | GPL-2.0 |
| lava-nc | Loihi 2 simulation | BSD-3-Clause, parts LGPL-2.1 |

PUF-IWSN and PUF3FAka are re-implemented from the published papers; no code of their authors is included.
