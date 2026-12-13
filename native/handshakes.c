// Times the handshakes of Table 13 on one core.
#include <dlfcn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EK 1184
#define DK 2400
#define CT 1088
#define SS 32

int pqcrystals_kyber768_ref_keypair(uint8_t *pk, uint8_t *sk);
int pqcrystals_kyber768_ref_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int pqcrystals_kyber768_ref_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

typedef struct { double client, server, offline; size_t bytes; } Timer;
typedef struct { const uint8_t *p; size_t n; } Part;

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + 1e-9 * ts.tv_nsec;
}

static void rnd(uint8_t *b, size_t n) { RAND_bytes(b, (int)n); }

static void sha3(uint8_t out[32], const Part *ps, int k) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_sha3_256(), NULL);
    for (int i = 0; i < k; i++) EVP_DigestUpdate(c, ps[i].p, ps[i].n);
    unsigned int n;
    EVP_DigestFinal_ex(c, out, &n);
    EVP_MD_CTX_free(c);
}

static void hmac3(uint8_t out[32], const uint8_t *key, size_t kn, const Part *ps, int k) {
    size_t tot = 0;
    for (int i = 0; i < k; i++) tot += ps[i].n;
    uint8_t *buf = malloc(tot ? tot : 1), *q = buf;
    for (int i = 0; i < k; i++) { memcpy(q, ps[i].p, ps[i].n); q += ps[i].n; }
    unsigned int n;
    HMAC(EVP_sha3_256(), key, (int)kn, buf, tot, out, &n);
    free(buf);
}

static void hkdf(uint8_t *out, size_t len, const uint8_t *ikm, size_t in, const uint8_t *salt, size_t sn, const uint8_t *info, size_t fn) {
    uint8_t prk[32], block[32];
    Part p1[1] = {{ikm, in}};
    hmac3(prk, salt, sn, p1, 1);
    size_t got = 0, bl = 0;
    for (uint8_t i = 1; got < len; i++) {
        Part p[3] = {{block, bl}, {info, fn}, {&i, 1}};
        hmac3(block, prk, 32, p, 3);
        bl = 32;
        size_t take = len - got < 32 ? len - got : 32;
        memcpy(out + got, block, take);
        got += take;
    }
}

static size_t gcm(int enc, uint8_t *out, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t n, const uint8_t *aad, size_t an) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l = 0, ok = 1;
    size_t body = enc ? n : n - 16;
    EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce, enc);
    if (an) EVP_CipherUpdate(c, NULL, &l, aad, (int)an);
    EVP_CipherUpdate(c, out, &l, in, (int)body);
    if (enc) {
        EVP_CipherFinal_ex(c, out + l, &l);
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + body);
    } else {
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + body));
        ok = EVP_CipherFinal_ex(c, out + l, &l) > 0;
    }
    EVP_CIPHER_CTX_free(c);
    if (!ok) { fprintf(stderr, "gcm tag\n"); exit(2); }
    return enc ? n + 16 : body;
}

static EVP_PKEY *x_gen(uint8_t pub[32]) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY_keygen_init(c);
    EVP_PKEY_keygen(c, &k);
    EVP_PKEY_CTX_free(c);
    size_t n = 32;
    EVP_PKEY_get_raw_public_key(k, pub, &n);
    return k;
}

static void x_shared(uint8_t out[32], EVP_PKEY *priv, const uint8_t pub[32]) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, 32);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(priv, NULL);
    size_t n = 32;
    EVP_PKEY_derive_init(c);
    EVP_PKEY_derive_set_peer(c, peer);
    EVP_PKEY_derive(c, out, &n);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(peer);
}

static EVP_PKEY *ed_gen(void) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY_keygen_init(c);
    EVP_PKEY_keygen(c, &k);
    EVP_PKEY_CTX_free(c);
    return k;
}

static void ed_sign(uint8_t sig[64], EVP_PKEY *k, const uint8_t m[32]) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t n = 64;
    EVP_DigestSignInit(c, NULL, NULL, NULL, k);
    EVP_DigestSign(c, sig, &n, m, 32);
    EVP_MD_CTX_free(c);
}

static void ed_verify(EVP_PKEY *pub, const uint8_t sig[64], const uint8_t m[32]) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestVerifyInit(c, NULL, NULL, NULL, pub);
    int ok = EVP_DigestVerify(c, sig, 64, m, 32);
    EVP_MD_CTX_free(c);
    if (ok != 1) { fprintf(stderr, "ed25519 verify\n"); exit(2); }
}

static EVP_PKEY *ed_public(EVP_PKEY *k) {
    uint8_t p[32];
    size_t n = 32;
    EVP_PKEY_get_raw_public_key(k, p, &n);
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, p, 32);
}

#define SIDE(t, who, ...) do { double t0_ = now(); __VA_ARGS__; (t)->who += now() - t0_; } while (0)

static const uint8_t ZERO12[12] = {0};

static void tls13_hybrid(Timer *t, EVP_PKEY *sign_key, int pre) {
    uint8_t ek[EK], dk[DK], xc_pub[32], rnd32[32], tr[32];
    EVP_PKEY *xc = NULL;
    if (pre) SIDE(t, offline, { pqcrystals_kyber768_ref_keypair(ek, dk); xc = x_gen(xc_pub); });
    else SIDE(t, client, { pqcrystals_kyber768_ref_keypair(ek, dk); xc = x_gen(xc_pub); });
    rnd(rnd32, 32);
    t->bytes += EK + 32 + 32;
    Part p0[2] = {{ek, EK}, {xc_pub, 32}};
    sha3(tr, p0, 2);
    uint8_t ct[CT], xs_pub[32], keys_s[64], cert[600], sig[64], fin_s[32];
    SIDE(t, server, {
        uint8_t shared[64], salt[32], m[32];
        pqcrystals_kyber768_ref_enc(ct, shared, ek);
        EVP_PKEY *xs = x_gen(xs_pub);
        x_shared(shared + 32, xs, xc_pub);
        rnd(salt, 32);
        hkdf(keys_s, 64, shared, 64, salt, 32, tr, 32);
        rnd(cert, 600);
        Part ps[4] = {{tr, 32}, {ct, CT}, {xs_pub, 32}, {cert, 600}};
        sha3(m, ps, 4);
        ed_sign(sig, sign_key, m);
        Part pf[2] = {{(const uint8_t *)"server finished", 15}, {tr, 32}};
        hmac3(fin_s, keys_s, 32, pf, 2);
        EVP_PKEY_free(xs);
    });
    t->bytes += CT + 32 + 32 + 600 + 64 + 32;
    uint8_t fin_c[32];
    EVP_PKEY *vk = NULL;
    SIDE(t, client, {
        uint8_t shared[64], salt[32], keys[64], m[32];
        vk = ed_public(sign_key);
        pqcrystals_kyber768_ref_dec(shared, ct, dk);
        x_shared(shared + 32, xc, xs_pub);
        rnd(salt, 32);
        hkdf(keys, 64, shared, 64, salt, 32, tr, 32);
        Part ps[4] = {{tr, 32}, {ct, CT}, {xs_pub, 32}, {cert, 600}};
        sha3(m, ps, 4);
        ed_verify(vk, sig, m);
        Part pf[2] = {{(const uint8_t *)"client finished", 15}, {tr, 32}};
        hmac3(fin_c, keys, 32, pf, 2);
    });
    t->bytes += 32;
    EVP_PKEY_free(vk);
    EVP_PKEY_free(xc);
}

static void kemtls(Timer *t, const uint8_t *s_ek, const uint8_t *s_dk, int pre) {
    uint8_t ek[EK], dk[DK], r32[32], tr[32];
    if (pre) SIDE(t, offline, pqcrystals_kyber768_ref_keypair(ek, dk));
    else SIDE(t, client, pqcrystals_kyber768_ref_keypair(ek, dk));
    rnd(r32, 32);
    t->bytes += EK + 32;
    Part p0[1] = {{ek, EK}};
    sha3(tr, p0, 1);
    uint8_t ss_e_s[SS], ct_e[CT];
    SIDE(t, server, pqcrystals_kyber768_ref_enc(ct_e, ss_e_s, ek));
    t->bytes += CT + EK + 32;
    uint8_t ct_s[CT], fin_c[32];
    SIDE(t, client, {
        uint8_t ss[64], salt[32], keys[64];
        pqcrystals_kyber768_ref_dec(ss, ct_e, dk);
        pqcrystals_kyber768_ref_enc(ct_s, ss + 32, s_ek);
        rnd(salt, 32);
        hkdf(keys, 64, ss, 64, salt, 32, tr, 32);
        Part pf[2] = {{(const uint8_t *)"client finished", 15}, {tr, 32}};
        hmac3(fin_c, keys, 32, pf, 2);
    });
    t->bytes += CT + 32;
    uint8_t fin_s[32];
    SIDE(t, server, {
        uint8_t ss[64], salt[32], keys[64];
        memcpy(ss, ss_e_s, 32);
        pqcrystals_kyber768_ref_dec(ss + 32, ct_s, s_dk);
        rnd(salt, 32);
        hkdf(keys, 64, ss, 64, salt, 32, tr, 32);
        Part pf[2] = {{(const uint8_t *)"server finished", 15}, {tr, 32}};
        hmac3(fin_s, keys, 32, pf, 2);
    });
    t->bytes += 32;
}

static void edhoc_pq(Timer *t, EVP_PKEY *isk, EVP_PKEY *rsk, int pre) {
    uint8_t ek[EK], dk[DK], ci, th1[32], th2[32];
    if (pre) SIDE(t, offline, pqcrystals_kyber768_ref_keypair(ek, dk));
    else SIDE(t, client, pqcrystals_kyber768_ref_keypair(ek, dk));
    rnd(&ci, 1);
    t->bytes += 1 + 1 + EK + 1;
    Part p0[2] = {{ek, EK}, {&ci, 1}};
    sha3(th1, p0, 2);
    uint8_t ct[CT], prk_r[64], sig_r[64];
    SIDE(t, server, {
        uint8_t ss[SS], m[32];
        pqcrystals_kyber768_ref_enc(ct, ss, ek);
        hkdf(prk_r, 64, ss, SS, th1, 32, (const uint8_t *)"PRK_2e", 6);
        Part ps[2] = {{th1, 32}, {ct, CT}};
        sha3(m, ps, 2);
        ed_sign(sig_r, rsk, m);
    });
    t->bytes += CT + 1 + 64;
    Part p2[2] = {{th1, 32}, {ct, CT}};
    sha3(th2, p2, 2);
    EVP_PKEY *rvk = NULL, *ivk = NULL;
    uint8_t m3[80];
    SIDE(t, client, {
        uint8_t ss[SS], prk[64], m[32], sig[64];
        rvk = ed_public(rsk);
        pqcrystals_kyber768_ref_dec(ss, ct, dk);
        hkdf(prk, 64, ss, SS, th1, 32, (const uint8_t *)"PRK_2e", 6);
        Part ps[2] = {{th1, 32}, {ct, CT}};
        sha3(m, ps, 2);
        ed_verify(rvk, sig_r, m);
        Part pt[1] = {{th2, 32}};
        sha3(m, pt, 1);
        ed_sign(sig, isk, m);
        gcm(1, m3, prk, ZERO12, sig, 64, th2, 32);
    });
    t->bytes += 80;
    SIDE(t, server, {
        uint8_t sig[64], m[32], out[64];
        ivk = ed_public(isk);
        gcm(0, sig, prk_r, ZERO12, m3, 80, th2, 32);
        Part pt[1] = {{th2, 32}};
        sha3(m, pt, 1);
        ed_verify(ivk, sig, m);
        hkdf(out, 64, prk_r, 64, th2, 32, (const uint8_t *)"PRK_out", 7);
    });
    EVP_PKEY_free(rvk);
    EVP_PKEY_free(ivk);
}

static void pqaka(Timer *t, const uint8_t *hn_ek, const uint8_t *hn_dk, const uint8_t supi[15], const uint8_t k_long[32], int pre) {
    uint8_t dk_av[DK], ek_av[EK], c_av[CT], body[15 + EK + 16], tag[32];
    double *side = pre ? &t->offline : &t->client;
    double t0 = now();
    {
        uint8_t ss[SS], k[32], plain[15 + EK];
        pqcrystals_kyber768_ref_keypair(ek_av, dk_av);
        pqcrystals_kyber768_ref_enc(c_av, ss, hn_ek);
        hkdf(k, 32, ss, SS, (const uint8_t *)"", 0, (const uint8_t *)"SUCI", 4);
        memcpy(plain, supi, 15);
        memcpy(plain + 15, ek_av, EK);
        gcm(1, body, k, ZERO12, plain, 15 + EK, NULL, 0);
        Part pm[2] = {{c_av, CT}, {body, sizeof body}};
        hmac3(tag, k, 32, pm, 2);
    }
    *side += now() - t0;
    t->bytes += CT + sizeof body + 32;
    uint8_t rand_ct[CT], autn[6 + 32], keys_hn[128], xres[32];
    SIDE(t, server, {
        uint8_t ss[SS], k[32], chk[32], plain[15 + EK], ikm[64], sqn[6], ak[6];
        pqcrystals_kyber768_ref_dec(ss, c_av, hn_dk);
        hkdf(k, 32, ss, SS, (const uint8_t *)"", 0, (const uint8_t *)"SUCI", 4);
        Part pm[2] = {{c_av, CT}, {body, sizeof body}};
        hmac3(chk, k, 32, pm, 2);
        if (memcmp(chk, tag, 32)) { fprintf(stderr, "pqaka tag\n"); exit(2); }
        gcm(0, plain, k, ZERO12, body, sizeof body, NULL, 0);
        pqcrystals_kyber768_ref_enc(rand_ct, ikm, plain + 15);
        memcpy(ikm + 32, k_long, 32);
        hkdf(keys_hn, 128, ikm, 64, rand_ct, CT, (const uint8_t *)"PQK|CK|IK|AK", 12);
        rnd(sqn, 6);
        for (int i = 0; i < 6; i++) ak[i] = sqn[i] ^ keys_hn[96 + i];
        memcpy(autn, ak, 6);
        Part pa[2] = {{sqn, 6}, {rand_ct, CT}};
        hmac3(autn + 6, keys_hn + 64, 32, pa, 2);
        Part pr[2] = {{rand_ct, CT}, {(const uint8_t *)"RES", 3}};
        hmac3(xres, keys_hn + 32, 32, pr, 2);
    });
    t->bytes += CT + 38;
    uint8_t res[32];
    SIDE(t, client, {
        uint8_t ikm[64], keys[128], sqn[6], chk[32];
        pqcrystals_kyber768_ref_dec(ikm, rand_ct, dk_av);
        memcpy(ikm + 32, k_long, 32);
        hkdf(keys, 128, ikm, 64, rand_ct, CT, (const uint8_t *)"PQK|CK|IK|AK", 12);
        for (int i = 0; i < 6; i++) sqn[i] = autn[i] ^ keys[96 + i];
        Part pa[2] = {{sqn, 6}, {rand_ct, CT}};
        hmac3(chk, keys + 64, 32, pa, 2);
        if (memcmp(chk, autn + 6, 32)) { fprintf(stderr, "pqaka autn\n"); exit(2); }
        Part pr[2] = {{rand_ct, CT}, {(const uint8_t *)"RES", 3}};
        hmac3(res, keys + 32, 32, pr, 2);
    });
    t->bytes += 32;
    SIDE(t, server, {
        uint8_t kseaf[32];
        if (!memcmp(res, xres, 32)) hkdf(kseaf, 32, keys_hn, 32, rand_ct, CT, (const uint8_t *)"KSEAF", 5);
    });
}

static const uint8_t PID[] = "PQ-HPUF-AKA-v3";
static const uint8_t NONCE_RA[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t AAD_S2D[] = "S2D:C_next|TID_next";
static const uint8_t AAD_D2S[] = "D2S:Ra_next";

typedef struct {
    uint8_t tid[16], challenge[32], masked_rk[32], uk_raw[32];
    uint8_t *helper;
    size_t helper_n;
} DevState;

typedef struct {
    uint8_t ek[EK], dk[DK], master[32];
    uint8_t rec_tid[16], rec[12 + 64 + 16];
    uint8_t seen[64][32];
    int nseen;
} Server;

typedef struct {
    int ready;
    uint8_t ek_e[EK], dk_e[DK], k1[SS], c1[CT], ri[32], body[16 + 32 + EK + CT];
    EVP_MD_CTX *hs;
} Pre;

static void xor32(uint8_t *o, const uint8_t *a, const uint8_t *b) { for (int i = 0; i < 32; i++) o[i] = a[i] ^ b[i]; }

static void bind_uk(uint8_t out[32], const DevState *d) {
    uint8_t hh[32];
    Part p1[2] = {{(const uint8_t *)"HELPER", 6}, {d->helper, d->helper_n}};
    sha3(hh, p1, 2);
    Part p2[3] = {{(const uint8_t *)"UK-BIND", 7}, {d->uk_raw, 32}, {hh, 32}};
    sha3(out, p2, 3);
}

static void split_auth(uint8_t am[32], uint8_t ak[32], const uint8_t a[32]) {
    Part m[1] = {{(const uint8_t *)"K-MAC", 5}}, k[1] = {{(const uint8_t *)"K-KDF", 5}};
    hmac3(am, a, 32, m, 1);
    hmac3(ak, a, 32, k, 1);
}

static void seal(Server *s, const uint8_t tid[16], const uint8_t ch[32], const uint8_t ra[32]) {
    uint8_t plain[64];
    memcpy(plain, ch, 32);
    memcpy(plain + 32, ra, 32);
    rnd(s->rec, 12);
    gcm(1, s->rec + 12, s->master, s->rec, plain, 64, tid, 16);
    memcpy(s->rec_tid, tid, 16);
}

static void precompute(Pre *p, const DevState *d, const uint8_t *s_ek) {
    pqcrystals_kyber768_ref_keypair(p->ek_e, p->dk_e);
    pqcrystals_kyber768_ref_enc(p->c1, p->k1, s_ek);
    rnd(p->ri, 32);
    memcpy(p->body, d->tid, 16);
    memcpy(p->body + 16, p->ri, 32);
    memcpy(p->body + 48, p->ek_e, EK);
    memcpy(p->body + 48 + EK, p->c1, CT);
    if (p->hs) EVP_MD_CTX_free(p->hs);
    p->hs = EVP_MD_CTX_new();
    EVP_DigestInit_ex(p->hs, EVP_sha3_256(), NULL);
    EVP_DigestUpdate(p->hs, p->body, sizeof p->body);
    p->ready = 1;
}

static void hs_digest(uint8_t out[32], EVP_MD_CTX *base, const uint8_t *ext, size_t n) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned int l;
    EVP_MD_CTX_copy_ex(c, base);
    if (n) EVP_DigestUpdate(c, ext, n);
    EVP_DigestFinal_ex(c, out, &l);
    EVP_MD_CTX_free(c);
}

static void ours(Timer *t, DevState *d, Server *s, Pre *p, int pre) {
    if (pre) SIDE(t, offline, precompute(p, d, s->ek));
    uint8_t uk[32], rk[32], ra[32], am[32], akd[32], tag1[32], h_m1[32];
    SIDE(t, client, {
        uint8_t mask[32];
        bind_uk(uk, d);
        Part pm[2] = {{(const uint8_t *)"RK-MASK", 7}, {uk, 32}};
        sha3(mask, pm, 2);
        xor32(rk, d->masked_rk, mask);
        xor32(ra, uk, rk);
        split_auth(am, akd, ra);
        if (!p->ready || memcmp(p->body, d->tid, 16)) precompute(p, d, s->ek);
        p->ready = 0;
        Part pt[2] = {{(const uint8_t *)"M1", 2}, {p->body, sizeof p->body}};
        hmac3(tag1, am, 32, pt, 2);
        hs_digest(h_m1, p->hs, NULL, 0);
    });
    t->bytes += 16 + 32 + EK + CT + 32;
    uint8_t rg[32], c2[CT], enc_ch[48 + 16], tag2[32], s_khs[32], s_kc[32], s_tr[32], next_ch[32], next_tid[16];
    SIDE(t, server, {
        if (memcmp(p->body, s->rec_tid, 16)) { fprintf(stderr, "unknown tid\n"); exit(2); }
        for (int i = 0; i < s->nseen; i++) if (!memcmp(s->seen[i], p->ri, 32)) { fprintf(stderr, "replay\n"); exit(2); }
        uint8_t plain[64], sam[32], sak[32], chk[32], k1[SS], k2[SS], hb[32], ikm[96], salt[64], info[sizeof PID - 1 + 32], keys[96], pc[48];
        gcm(0, plain, s->master, s->rec, s->rec + 12, 80, s->rec_tid, 16);
        split_auth(sam, sak, plain + 32);
        Part pt[2] = {{(const uint8_t *)"M1", 2}, {p->body, sizeof p->body}};
        hmac3(chk, sam, 32, pt, 2);
        if (memcmp(chk, tag1, 32)) { fprintf(stderr, "device tag\n"); exit(2); }
        memcpy(s->seen[s->nseen++ % 64], p->ri, 32);
        if (s->nseen > 64) s->nseen = 64;
        pqcrystals_kyber768_ref_dec(k1, p->c1, s->dk);
        pqcrystals_kyber768_ref_enc(c2, k2, p->ek_e);
        rnd(rg, 32);
        rnd(next_ch, 32);
        rnd(next_tid, 16);
        EVP_MD_CTX *hsrv = EVP_MD_CTX_new();
        EVP_DigestInit_ex(hsrv, EVP_sha3_256(), NULL);
        EVP_DigestUpdate(hsrv, p->body, sizeof p->body);
        hs_digest(hb, hsrv, NULL, 0);
        uint8_t ext[32 + CT];
        memcpy(ext, rg, 32);
        memcpy(ext + 32, c2, CT);
        hs_digest(s_tr, hsrv, ext, sizeof ext);
        EVP_MD_CTX_free(hsrv);
        memcpy(ikm, k1, 32); memcpy(ikm + 32, k2, 32); memcpy(ikm + 64, sak, 32);
        memcpy(salt, p->ri, 32); memcpy(salt + 32, rg, 32);
        memcpy(info, PID, sizeof PID - 1); memcpy(info + sizeof PID - 1, s_tr, 32);
        hkdf(keys, 96, ikm, 96, salt, 64, info, sizeof info);
        memcpy(s_khs, keys, 32); memcpy(s_kc, keys + 32, 32);
        memcpy(pc, next_ch, 32); memcpy(pc + 32, next_tid, 16);
        uint8_t aad[32 + sizeof AAD_S2D - 1];
        memcpy(aad, s_tr, 32); memcpy(aad + 32, AAD_S2D, sizeof AAD_S2D - 1);
        gcm(1, enc_ch, s_khs, ZERO12, pc, 48, aad, sizeof aad);
        Part p2[5] = {{(const uint8_t *)"M2", 2}, {hb, 32}, {rg, 32}, {c2, CT}, {enc_ch, sizeof enc_ch}};
        hmac3(tag2, sam, 32, p2, 5);
    });
    t->bytes += 32 + CT + sizeof enc_ch + 32;
    uint8_t enc_ra[48], d_kc[32], d_tr[32];
    SIDE(t, client, {
        uint8_t chk[32], k2[SS], ikm[96], salt[64], info[sizeof PID - 1 + 32], keys[96], plain[48], rkn[32], ran[32], mask[32];
        Part p2[5] = {{(const uint8_t *)"M2", 2}, {h_m1, 32}, {rg, 32}, {c2, CT}, {enc_ch, sizeof enc_ch}};
        hmac3(chk, am, 32, p2, 5);
        if (memcmp(chk, tag2, 32)) { fprintf(stderr, "server tag\n"); exit(2); }
        pqcrystals_kyber768_ref_dec(k2, c2, p->dk_e);
        uint8_t ext[32 + CT];
        memcpy(ext, rg, 32);
        memcpy(ext + 32, c2, CT);
        hs_digest(d_tr, p->hs, ext, sizeof ext);
        memcpy(ikm, p->k1, 32); memcpy(ikm + 32, k2, 32); memcpy(ikm + 64, akd, 32);
        memcpy(salt, p->ri, 32); memcpy(salt + 32, rg, 32);
        memcpy(info, PID, sizeof PID - 1); memcpy(info + sizeof PID - 1, d_tr, 32);
        hkdf(keys, 96, ikm, 96, salt, 64, info, sizeof info);
        memcpy(d_kc, keys + 32, 32);
        uint8_t aad[32 + sizeof AAD_S2D - 1];
        memcpy(aad, d_tr, 32); memcpy(aad + 32, AAD_S2D, sizeof AAD_S2D - 1);
        gcm(0, plain, keys, ZERO12, enc_ch, sizeof enc_ch, aad, sizeof aad);
        Part ps[2] = {{(const uint8_t *)"stub-spuf", 9}, {plain, 32}};
        sha3(rkn, ps, 2);
        xor32(ran, uk, rkn);
        uint8_t aad2[32 + sizeof AAD_D2S - 1];
        memcpy(aad2, d_tr, 32); memcpy(aad2 + 32, AAD_D2S, sizeof AAD_D2S - 1);
        gcm(1, enc_ra, keys, NONCE_RA, ran, 32, aad2, sizeof aad2);
        Part pm[2] = {{(const uint8_t *)"RK-MASK", 7}, {uk, 32}};
        sha3(mask, pm, 2);
        xor32(d->masked_rk, rkn, mask);
        memcpy(d->challenge, plain, 32);
        memcpy(d->tid, plain + 32, 16);
    });
    t->bytes += 48;
    uint8_t tag4[32];
    SIDE(t, server, {
        uint8_t ran[32];
        uint8_t aad2[32 + sizeof AAD_D2S - 1];
        memcpy(aad2, s_tr, 32); memcpy(aad2 + 32, AAD_D2S, sizeof AAD_D2S - 1);
        gcm(0, ran, s_khs, NONCE_RA, enc_ra, 48, aad2, sizeof aad2);
        seal(s, next_tid, next_ch, ran);
        Part p4[2] = {{(const uint8_t *)"M4", 2}, {s_tr, 32}};
        hmac3(tag4, s_kc, 32, p4, 2);
    });
    t->bytes += 32;
    SIDE(t, client, {
        uint8_t chk[32];
        Part p4[2] = {{(const uint8_t *)"M4", 2}, {d_tr, 32}};
        hmac3(chk, d_kc, 32, p4, 2);
        if (memcmp(chk, tag4, 32)) { fprintf(stderr, "confirm tag\n"); exit(2); }
    });
}

typedef struct {
    void *lib;
    int (*set_seed)(const uint8_t *, size_t);
    int (*keypair)(uint8_t *, uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
    size_t pk_n, sk_n, sig_n;
} Dsa;

static Dsa dsa_open(const char *dir, int mode) {
    char path[512], sym[128];
    Dsa d;
    memset(&d, 0, sizeof d);
    snprintf(path, sizeof path, "%s/libmldsa_mode%d_seeded.so", dir, mode);
    d.lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!d.lib) { fprintf(stderr, "missing %s\n", path); exit(3); }
    d.set_seed = (int (*)(const uint8_t *, size_t))dlsym(d.lib, "mldsa_set_seed");
    snprintf(sym, sizeof sym, "pqcrystals_dilithium%d_ref_keypair", mode);
    d.keypair = (int (*)(uint8_t *, uint8_t *))dlsym(d.lib, sym);
    snprintf(sym, sizeof sym, "pqcrystals_dilithium%d_ref_signature", mode);
    d.sign = (int (*)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *))dlsym(d.lib, sym);
    snprintf(sym, sizeof sym, "pqcrystals_dilithium%d_ref_verify", mode);
    d.verify = (int (*)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *))dlsym(d.lib, sym);
    d.pk_n = mode == 2 ? 1312 : 1952;
    d.sk_n = mode == 2 ? 2560 : 4032;
    d.sig_n = mode == 2 ? 2420 : 3309;
    return d;
}

static void ours_sig(Timer *t, Dsa *ds, const uint8_t *s_ek, const uint8_t *s_dk, const uint8_t uk[32], const uint8_t *dev_pk, int pre) {
    uint8_t tid[16], tid_next[16], c_next[32];
    rnd(tid, 16); rnd(tid_next, 16); rnd(c_next, 32);
    uint8_t dk_e[DK], ek_e[EK], k1d[SS], c1[CT], rd[32], body[16 + 32 + EK + CT], sig[3309];
    size_t sig_n = 0;
    double t0 = now();
    {
        uint8_t seed[32], pk[1952], sk[4032];
        Part ps[2] = {{(const uint8_t *)"ML-DSA-SEED", 11}, {uk, 32}};
        sha3(seed, ps, 2);
        ds->set_seed(seed, 32);
        ds->keypair(pk, sk);
        pqcrystals_kyber768_ref_keypair(ek_e, dk_e);
        pqcrystals_kyber768_ref_enc(c1, k1d, s_ek);
        rnd(rd, 32);
        memcpy(body, tid, 16); memcpy(body + 16, rd, 32); memcpy(body + 48, ek_e, EK); memcpy(body + 48 + EK, c1, CT);
        ds->sign(sig, &sig_n, body, sizeof body, (const uint8_t *)"M1", 2, sk);
    }
    *(pre ? &t->offline : &t->client) += now() - t0;
    t->bytes += 16 + 32 + EK + CT + sig_n;
    uint8_t rs[32], c2[CT], e_s[64], t2[32], keys_s[96], tr_s[32];
    SIDE(t, server, {
        if (ds->verify(sig, sig_n, body, sizeof body, (const uint8_t *)"M1", 2, dev_pk)) { fprintf(stderr, "device signature\n"); exit(2); }
        uint8_t ikm[64], salt[64], info[15 + 32], pc[48], hb[32], aad[35];
        pqcrystals_kyber768_ref_dec(ikm, c1, s_dk);
        pqcrystals_kyber768_ref_enc(c2, ikm + 32, ek_e);
        rnd(rs, 32);
        Part pt[3] = {{body, sizeof body}, {rs, 32}, {c2, CT}};
        sha3(tr_s, pt, 3);
        memcpy(salt, rd, 32); memcpy(salt + 32, rs, 32);
        memcpy(info, "PQ-HPUF-AKA-SIG", 15); memcpy(info + 15, tr_s, 32);
        hkdf(keys_s, 96, ikm, 64, salt, 64, info, sizeof info);
        memcpy(pc, c_next, 32); memcpy(pc + 32, tid_next, 16);
        memcpy(aad, tr_s, 32); memcpy(aad + 32, "S2D", 3);
        gcm(1, e_s, keys_s, ZERO12, pc, 48, aad, 35);
        Part pb[1] = {{body, sizeof body}};
        sha3(hb, pb, 1);
        Part p2[5] = {{(const uint8_t *)"M2", 2}, {hb, 32}, {rs, 32}, {c2, CT}, {e_s, 64}};
        hmac3(t2, keys_s + 64, 32, p2, 5);
    });
    t->bytes += 32 + CT + 64 + 32;
    uint8_t keys_d[96], tr_d[32], t3[32];
    SIDE(t, client, {
        uint8_t ikm[64], salt[64], info[15 + 32], hb[32], chk[32], plain[48], aad[35];
        memcpy(ikm, k1d, 32);
        pqcrystals_kyber768_ref_dec(ikm + 32, c2, dk_e);
        Part pt[3] = {{body, sizeof body}, {rs, 32}, {c2, CT}};
        sha3(tr_d, pt, 3);
        memcpy(salt, rd, 32); memcpy(salt + 32, rs, 32);
        memcpy(info, "PQ-HPUF-AKA-SIG", 15); memcpy(info + 15, tr_d, 32);
        hkdf(keys_d, 96, ikm, 64, salt, 64, info, sizeof info);
        Part pb[1] = {{body, sizeof body}};
        sha3(hb, pb, 1);
        Part p2[5] = {{(const uint8_t *)"M2", 2}, {hb, 32}, {rs, 32}, {c2, CT}, {e_s, 64}};
        hmac3(chk, keys_d + 64, 32, p2, 5);
        if (memcmp(chk, t2, 32)) { fprintf(stderr, "server tag\n"); exit(2); }
        memcpy(aad, tr_d, 32); memcpy(aad + 32, "S2D", 3);
        gcm(0, plain, keys_d, ZERO12, e_s, 64, aad, 35);
        Part p3[2] = {{(const uint8_t *)"M3", 2}, {tr_d, 32}};
        hmac3(t3, keys_d + 32, 32, p3, 2);
    });
    t->bytes += 32;
    uint8_t t4[32];
    SIDE(t, server, {
        uint8_t chk[32];
        Part p3[2] = {{(const uint8_t *)"M3", 2}, {tr_s, 32}};
        hmac3(chk, keys_s + 32, 32, p3, 2);
        if (memcmp(chk, t3, 32)) { fprintf(stderr, "device confirm\n"); exit(2); }
        Part p4[2] = {{(const uint8_t *)"M4", 2}, {tr_s, 32}};
        hmac3(t4, keys_s + 32, 32, p4, 2);
    });
    t->bytes += 32;
    SIDE(t, client, {
        uint8_t chk[32];
        Part p4[2] = {{(const uint8_t *)"M4", 2}, {tr_d, 32}};
        hmac3(chk, keys_d + 32, 32, p4, 2);
        if (memcmp(chk, t4, 32)) { fprintf(stderr, "server confirm\n"); exit(2); }
    });
}

typedef struct { const char *name; double c[2], s[2], off; size_t bytes; } Row;

static void report(Row *r, int reps) {
    printf("{\"scheme\": \"%s\", \"total_client_ms\": %.4f, \"total_server_ms\": %.4f, \"online_client_ms\": %.4f, \"online_server_ms\": %.4f, \"offline_ms\": %.4f, \"bytes\": %zu, \"sessions\": %d}\n",
           r->name, 1e3 * r->c[0] / reps, 1e3 * r->s[0] / reps, 1e3 * r->c[1] / reps, 1e3 * r->s[1] / reps, 1e3 * r->off / reps, r->bytes, reps);
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s reps helper_bytes mldsa_lib_dir\n", argv[0]); return 1; }
    int reps = atoi(argv[1]);
    size_t helper_n = (size_t)atol(argv[2]);
    const char *dsa_dir = argv[3];
    uint8_t s_ek[EK], s_dk[DK], supi[15], k_long[32];
    pqcrystals_kyber768_ref_keypair(s_ek, s_dk);
    rnd(supi, 15); rnd(k_long, 32);
    EVP_PKEY *sign = ed_gen(), *sign2 = ed_gen();
    DevState d;
    memset(&d, 0, sizeof d);
    d.helper_n = helper_n;
    d.helper = malloc(helper_n ? helper_n : 1);
    rnd(d.helper, helper_n);
    rnd(d.uk_raw, 32); rnd(d.tid, 16); rnd(d.challenge, 32);
    Server s;
    memset(&s, 0, sizeof s);
    memcpy(s.ek, s_ek, EK); memcpy(s.dk, s_dk, DK);
    rnd(s.master, 32);
    {
        uint8_t uk[32], rk[32], mask[32], ra[32];
        bind_uk(uk, &d);
        Part ps[2] = {{(const uint8_t *)"stub-spuf", 9}, {d.challenge, 32}};
        sha3(rk, ps, 2);
        Part pm[2] = {{(const uint8_t *)"RK-MASK", 7}, {uk, 32}};
        sha3(mask, pm, 2);
        xor32(d.masked_rk, rk, mask);
        xor32(ra, uk, rk);
        seal(&s, d.tid, d.challenge, ra);
    }
    Pre pre;
    memset(&pre, 0, sizeof pre);
    int with_dsa = strcmp(dsa_dir, "-") != 0;
    Dsa ds2, ds3;
    memset(&ds2, 0, sizeof ds2);
    memset(&ds3, 0, sizeof ds3);
    if (with_dsa) { ds2 = dsa_open(dsa_dir, 2); ds3 = dsa_open(dsa_dir, 3); }
    uint8_t uk_sig[32], pk2[1312], sk2[2560], pk3[1952], sk3[4032], seed[32];
    rnd(uk_sig, 32);
    Part psd[2] = {{(const uint8_t *)"ML-DSA-SEED", 11}, {uk_sig, 32}};
    sha3(seed, psd, 2);
    if (with_dsa) { ds2.set_seed(seed, 32); ds2.keypair(pk2, sk2); ds3.set_seed(seed, 32); ds3.keypair(pk3, sk3); }
    static const char *names[7] = {"TLS 1.3 hybrid", "KEMTLS", "EDHOC-PQ", "PQAKA", "Ours, crypto only", "Ours + ML-DSA-44", "Ours + ML-DSA-65"};
    Row rows[7];
    memset(rows, 0, sizeof rows);
    for (int k = 0; k < 7; k++) rows[k].name = names[k];
    for (int k = 0; k < (with_dsa ? 7 : 5); k++) {
        for (int mode = 0; mode < 2; mode++) {
            for (int i = 0; i <= reps; i++) {
                Timer t;
                memset(&t, 0, sizeof t);
                switch (k) {
                    case 0: tls13_hybrid(&t, sign, mode); break;
                    case 1: kemtls(&t, s_ek, s_dk, mode); break;
                    case 2: edhoc_pq(&t, sign, sign2, mode); break;
                    case 3: pqaka(&t, s_ek, s_dk, supi, k_long, mode); break;
                    case 4: ours(&t, &d, &s, &pre, mode); break;
                    case 5: ours_sig(&t, &ds2, s_ek, s_dk, uk_sig, pk2, mode); break;
                    case 6: ours_sig(&t, &ds3, s_ek, s_dk, uk_sig, pk3, mode); break;
                }
                if (!i) continue;
                rows[k].c[mode] += t.client;
                rows[k].s[mode] += t.server;
                if (mode) rows[k].off += t.offline;
                rows[k].bytes = t.bytes;
            }
        }
        report(&rows[k], reps);
    }
    return 0;
}
