// Replaces randombytes() so that ML-DSA keys are derived from a seed.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

static uint8_t seed_buf[64];
static size_t seed_len = 0;

void mldsa_set_seed(const uint8_t *s, size_t n) {
  if (n > sizeof(seed_buf)) n = sizeof(seed_buf);
  memcpy(seed_buf, s, n);
  seed_len = n;
}

void randombytes(uint8_t *out, size_t outlen) {
  if (seed_len) {
    size_t k = outlen < seed_len ? outlen : seed_len;
    memcpy(out, seed_buf, k);
    if (k < outlen) memset(out + k, 0, outlen - k);
    memset(seed_buf, 0, sizeof(seed_buf));
    seed_len = 0;
    return;
  }
  static FILE *f = NULL;
  if (!f) f = fopen("/dev/urandom", "rb");
  size_t got = 0;
  while (got < outlen) got += fread(out + got, 1, outlen - got, f);
}
