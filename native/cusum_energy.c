// Integer evidence-neuron update loop for the RAPL energy measurement.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define W 32
#define N 16

static uint64_t rapl(void) {
    FILE *f = fopen("/sys/class/powercap/intel-rapl:0/energy_uj", "r");
    unsigned long long v = 0;
    if (!f || fscanf(f, "%llu", &v) != 1) {
        fprintf(stderr, "rapl read failed\n");
        exit(2);
    }
    fclose(f);
    return v;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + 1e-9 * t.tv_nsec;
}

static void idle(double seconds) {
    struct timespec t = {(time_t)seconds, (long)((seconds - (time_t)seconds) * 1e9)};
    nanosleep(&t, NULL);
}

int main(int argc, char **argv) {
    long windows = argc > 1 ? atol(argv[1]) : 20000000L;
    int32_t gain[N], drift[N], x[W][4];
    volatile int32_t sink = 0;
    srand(7);
    for (int i = 0; i < N; i++) {
        gain[i] = 1 + rand() % 127;
        drift[i] = rand() % 31;
    }
    for (int t = 0; t < W; t++)
        for (int c = 0; c < 4; c++)
            x[t][c] = rand() % 3;
    int busy_only = argc > 2;
    double idle_w = 0.0;
    if (!busy_only) {
        double t0 = now();
        uint64_t e0 = rapl();
        idle(10.0);
        uint64_t e1 = rapl();
        double t1 = now();
        idle_w = (e1 - e0) * 1e-6 / (t1 - t0);
    }
    uint64_t e2 = rapl();
    double t2 = now();
    for (long w = 0; w < windows; w++) {
        int32_t s[N] = {0};
        x[w % W][w % 4] ^= 1;
        for (int t = 0; t < W; t++)
            for (int i = 0; i < N; i++) {
                int32_t v = s[i] + x[t][i / 4] * gain[i] - drift[i];
                s[i] = v > 0 ? v : 0;
            }
        int32_t m = 0;
        for (int i = 0; i < N; i++)
            m = s[i] > m ? s[i] : m;
        sink += m;
    }
    uint64_t e3 = rapl();
    double t3 = now();
    double busy_j = (e3 - e2) * 1e-6;
    double secs = t3 - t2;
    double net_j = busy_j - idle_w * secs;
    printf("{\"windows\": %ld, \"updates_per_window\": %d, \"seconds\": %.4f, \"package_j\": %.4f, \"idle_w\": %.4f, \"net_j\": %.4f, \"net_nj_per_window\": %.4f, \"ns_per_window\": %.3f, \"sink\": %d}\n",
           windows, W * N, secs, busy_j, idle_w, net_j, net_j / windows * 1e9, secs / windows * 1e9, sink);
    return 0;
}
