#include "ceed.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>

uint64_t hash_to_u64(const uint8_t *data, size_t len) {
    uint8_t digest[32];
    ceed_sha256(data, len, digest);
    uint64_t v = 0;
    for (int i = 0; i < 8 && i < 32; i++)
        v = (v << 8) | digest[i];
    return v;
}

static void compute_amplitude(ceed_state_t *st, size_t i, double *re, double *im) {
    uint8_t seed[64];
    size_t klen = st->key_len < 32 ? st->key_len : 32;
    memcpy(seed, st->key, klen);
    for (int b = 0; b < 8; b++)
        seed[klen + b] = (uint8_t)((i >> (56 - b * 8)) & 0xFF);
    size_t seed_len = klen + 8;

    uint8_t digest[32];
    ceed_sha256(seed, seed_len, digest);

    uint64_t r1 = 0, r2 = 0;
    for (int b = 0; b < 8; b++) {
        r1 = (r1 << 8) | digest[b];
        r2 = (r2 << 8) | digest[16 + b];
    }
    double phase1 = (double)r1 / 18446744073709551615.0 * 2.0 * 3.14159265358979323846;
    double phase2 = (double)r2 / 18446744073709551615.0 * 2.0 * 3.14159265358979323846;
    *re = cos(phase1);
    *im = sin(phase2);
}

static void normalize(ceed_state_t *st) {
    double norm = 0.0;
    for (size_t i = 0; i < st->n; i++)
        norm += st->re[i] * st->re[i] + st->im[i] * st->im[i];
    norm = sqrt(norm);
    if (norm > 0.0) {
        double inv = 1.0 / norm;
        for (size_t i = 0; i < st->n; i++) {
            st->re[i] *= inv;
            st->im[i] *= inv;
        }
    }
}

void generate_keystream(const uint8_t *key, size_t key_len,
                        size_t length, uint8_t *out) {
    uint8_t counter[8] = {0};
    size_t produced = 0;
    while (produced < length) {
        uint8_t seed[64];
        size_t klen = key_len < 32 ? key_len : 32;
        memcpy(seed, key, klen);
        memcpy(seed + klen, counter, 8);
        uint8_t digest[32];
        ceed_sha256(seed, klen + 8, digest);
        size_t to_copy = (length - produced < 32) ? (length - produced) : 32;
        memcpy(out + produced, digest, to_copy);
        produced += to_copy;
        for (int i = 7; i >= 0; i--) {
            if (++counter[i]) break;
        }
    }
}

int ceed_state_create(ceed_state_t **st, const uint8_t *key, size_t key_len) {
    if (!st || !key || key_len == 0) return -1;
    ceed_state_t *s = calloc(1, sizeof(*s));
    if (!s) return -1;
    s->n = CEED_STATE_DIM;
    s->re = calloc(s->n, sizeof(double));
    s->im = calloc(s->n, sizeof(double));
    s->key = malloc(key_len);
    if (!s->re || !s->im || !s->key) {
        free(s->re); free(s->im); free(s->key); free(s);
        return -1;
    }
    memcpy(s->key, key, key_len);
    s->key_len = key_len;
    s->collapsed = false;

    for (size_t i = 0; i < s->n; i++) {
        compute_amplitude(s, i, &s->re[i], &s->im[i]);
    }
    normalize(s);
    *st = s;
    return 0;
}

int ceed_encode(ceed_state_t *st, const uint8_t *msg, size_t msg_len) {
    if (!st || st->collapsed) return -1;
    if (msg_len > 0 && !msg) return -1;

    uint8_t *keystream = malloc(msg_len);
    if (!keystream) return -1;
    generate_keystream(st->key, st->key_len, msg_len, keystream);

    st->payload = malloc(msg_len);
    st->boosted_indices = malloc(msg_len * sizeof(size_t));
    if (!st->payload || !st->boosted_indices) {
        free(keystream); free(st->payload); free(st->boosted_indices);
        return -1;
    }
    st->payload_len = msg_len;
    st->boosted_count = msg_len;

    for (size_t k = 0; k < msg_len; k++) {
        st->payload[k] = msg[k] ^ keystream[k];

        uint8_t seed[64];
        size_t klen = st->key_len < 32 ? st->key_len : 32;
        memcpy(seed, st->key, klen);
        seed[klen] = (uint8_t)(k & 0xFF);
        seed[klen + 1] = st->payload[k];
        size_t idx = (size_t)(hash_to_u64(seed, klen + 2) % st->n);
        st->boosted_indices[k] = idx;

        double boost = 6.0;
        st->re[idx] *= boost;
        st->im[idx] *= boost;
    }
    free(keystream);
    normalize(st);

    return ceed_fingerprint(st, st->fingerprint);
}

int ceed_fingerprint(const ceed_state_t *st, uint8_t out[32]) {
    if (!st || !out) return -1;
    size_t buf_len = st->n * sizeof(double) * 2 + st->key_len + st->payload_len + 32;
    uint8_t *buf = malloc(buf_len);
    if (!buf) return -1;
    size_t off = 0;
    memcpy(buf + off, st->re, st->n * sizeof(double)); off += st->n * sizeof(double);
    memcpy(buf + off, st->im, st->n * sizeof(double)); off += st->n * sizeof(double);
    memcpy(buf + off, st->key, st->key_len); off += st->key_len;
    if (st->payload && st->payload_len > 0) {
        memcpy(buf + off, st->payload, st->payload_len); off += st->payload_len;
    }
    ceed_sha256(buf, buf_len, out);
    free(buf);
    return 0;
}

void ceed_state_destroy(ceed_state_t *st) {
    if (!st) return;
    if (st->re) explicit_bzero(st->re, st->n * sizeof(double));
    if (st->im) explicit_bzero(st->im, st->n * sizeof(double));
    if (st->key) explicit_bzero(st->key, st->key_len);
    if (st->payload) explicit_bzero(st->payload, st->payload_len);
    if (st->boosted_indices) explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));
    /* Libération des destinataires (mode multi) */
    if (st->recipients) {
        for (size_t i = 0; i < st->recipient_count; i++) {
            if (st->recipients[i].payload)
                explicit_bzero(st->recipients[i].payload, st->recipients[i].payload_len);
            free(st->recipients[i].payload);
            free(st->recipients[i].boosted_indices);
        }
        free(st->recipients);
    }
    free(st->re);
    free(st->im);
    free(st->key);
    free(st->payload);
    free(st->boosted_indices);
    free(st);
}