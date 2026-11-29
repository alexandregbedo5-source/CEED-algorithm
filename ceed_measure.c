#include "ceed.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

ssize_t ceed_measure_destroy(ceed_state_t *st, const uint8_t *key_attempt,
                             size_t key_len, uint8_t *out, size_t out_max) {
    if (!st || st->collapsed) return -1;
    if (!key_attempt || key_len != st->key_len ||
        memcmp(key_attempt, st->key, st->key_len) != 0) {
        st->collapsed = true;
        if (st->re) explicit_bzero(st->re, st->n * sizeof(double));
        if (st->im) explicit_bzero(st->im, st->n * sizeof(double));
        if (st->key) explicit_bzero(st->key, st->key_len);
        if (st->payload) explicit_bzero(st->payload, st->payload_len);
        if (st->boosted_indices) explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));
        return -1;
    }

    /* Vérification d'intégrité : les pics d'amplitude doivent exister */
    for (size_t k = 0; k < st->boosted_count; k++) {
        size_t idx = st->boosted_indices[k];
        double mag = st->re[idx] * st->re[idx] + st->im[idx] * st->im[idx];
        if (mag < (1.0 / CEED_STATE_DIM)) {
            st->collapsed = true;
            explicit_bzero(st->re, st->n * sizeof(double));
            explicit_bzero(st->im, st->n * sizeof(double));
            explicit_bzero(st->key, st->key_len);
            explicit_bzero(st->payload, st->payload_len);
            explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));
            return -1;
        }
    }

    if (out_max < st->payload_len) {
        st->collapsed = true;
        explicit_bzero(st->re, st->n * sizeof(double));
        explicit_bzero(st->im, st->n * sizeof(double));
        explicit_bzero(st->key, st->key_len);
        explicit_bzero(st->payload, st->payload_len);
        explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));
        return -1;
    }

    uint8_t *keystream = malloc(st->payload_len);
    if (!keystream) return -1;
    generate_keystream(st->key, st->key_len, st->payload_len, keystream);
    for (size_t k = 0; k < st->payload_len; k++) {
        out[k] = st->payload[k] ^ keystream[k];
    }
    free(keystream);

    st->collapsed = true;
    explicit_bzero(st->re, st->n * sizeof(double));
    explicit_bzero(st->im, st->n * sizeof(double));
    explicit_bzero(st->key, st->key_len);
    explicit_bzero(st->payload, st->payload_len);
    explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));

    return (ssize_t)st->payload_len;
}

/* Déclaration forward de generate_keystream (dans ceed_core.c) */
extern void generate_keystream(const uint8_t *key, size_t key_len, size_t length, uint8_t *out);

int ceed_encrypt(const uint8_t *msg, size_t msg_len,
                 const uint8_t *key, size_t key_len,
                 ceed_state_t **out_state) {
    ceed_state_t *st = NULL;
    if (ceed_state_create(&st, key, key_len) != 0) return -1;
    if (ceed_encode(st, msg, msg_len) != 0) {
        ceed_state_destroy(st);
        return -1;
    }
    *out_state = st;
    return 0;
}

ssize_t ceed_decrypt(ceed_state_t *st, const uint8_t *key, size_t key_len,
                     uint8_t *out, size_t out_max) {
    return ceed_measure_destroy(st, key, key_len, out, out_max);
}