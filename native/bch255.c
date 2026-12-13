// BCH(255, k) decoder called from cloudchip/bch255.py.
#include <stdint.h>
#include <string.h>

#define N 255
#define MAXT 32

static int gexp[512];
static int glog[256];
static int ready = 0;

static void init_tables(void) {
    int x = 1;
    for (int i = 0; i < 255; i++) {
        gexp[i] = x;
        glog[x] = i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11D;
    }
    for (int i = 255; i < 512; i++) gexp[i] = gexp[i - 255];
    ready = 1;
}

static int gmul(int a, int b) {
    if (!a || !b) return 0;
    return gexp[glog[a] + glog[b]];
}

static int ginv(int a) { return gexp[255 - glog[a]]; }

int bch255_decode(const uint8_t *word, int k, int t, uint8_t *msg_out) {
    if (!ready) init_tables();
    if (t > MAXT || t < 1) return -2;
    int syn[2 * MAXT];
    int any = 0;
    for (int j = 0; j < 2 * t; j++) {
        int s = 0;
        for (int i = 0; i < N; i++)
            if (word[i]) s ^= gexp[((N - 1 - i) * (j + 1)) % N];
        syn[j] = s;
        any |= s;
    }
    uint8_t w[N];
    memcpy(w, word, N);
    if (!any) {
        memcpy(msg_out, w, k);
        return 0;
    }
    int c[2 * MAXT + 2] = {1}, b[2 * MAXT + 2] = {1}, tmp[2 * MAXT + 2];
    int len = 0, m = 1, bb = 1;
    for (int n = 0; n < 2 * t; n++) {
        int d = syn[n];
        for (int i = 1; i <= len; i++) d ^= gmul(c[i], syn[n - i]);
        if (!d) {
            m++;
            continue;
        }
        int coef = gmul(d, ginv(bb));
        memcpy(tmp, c, sizeof(c));
        for (int i = 0; i + m < 2 * MAXT + 2; i++) c[i + m] ^= gmul(coef, b[i]);
        if (2 * len <= n) {
            len = n + 1 - len;
            memcpy(b, tmp, sizeof(b));
            bb = d;
            m = 1;
        } else {
            m++;
        }
    }
    int found = 0;
    for (int p = 0; p < N; p++) {
        int v = 0;
        for (int d = 0; d <= len; d++)
            if (c[d]) v ^= gmul(c[d], gexp[((N - p) * d) % N]);
        if (!v) {
            w[N - 1 - p] ^= 1;
            found++;
        }
    }
    if (found != len) {
        memcpy(msg_out, word, k);
        return -1;
    }
    memcpy(msg_out, w, k);
    return found;
}
