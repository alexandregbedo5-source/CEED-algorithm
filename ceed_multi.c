#include "ceed_multi.h"
#include "ceed.h"
#include <stdlib.h>
#include <string.h>

static void compute_key_id(const uint8_t *key, size_t key_len, uint8_t key_id[32]) {
    ceed_sha256(key, key_len, key_id);
}

static void generate_recipient_indices(ceed_state_t *st, const uint8_t *key,
                                       size_t key_len, size_t recipient_idx,
                                       size_t count, size_t *out_indices) {
    for (size_t k = 0; k < count; k++) {
        uint8_t seed[64];
        size_t klen = key_len < 32 ? key_len : 32;
        memcpy(seed, key, klen);
        seed[klen] = (uint8_t)(recipient_idx & 0xFF);
        seed[klen + 1] = (uint8_t)(k & 0xFF);
        seed[klen + 2] = 0xFF;
        size_t idx = (size_t)(hash_to_u64(seed, klen + 3) % st->n);
        out_indices[k] = idx;
        double boost = 6.0;
        st->re[idx] *= boost;
        st->im[idx] *= boost;
    }
}

int ceed_encrypt_multi(const uint8_t **keys, const size_t *key_lens,
                       const uint8_t **msgs, const size_t *msg_lens,
                       size_t n_recipients,
                       ceed_state_t **out_state) {
    if (!keys || !key_lens || !msgs || !msg_lens || !out_state ||
        n_recipients == 0 || n_recipients > CEED_MAX_RECIPIENTS) return -1;

    uint8_t dummy_key[32] = {0};
    ceed_state_t *st = NULL;
    if (ceed_state_create(&st, dummy_key, 32) != 0) return -1;

    st->is_multi = true;
    st->recipient_count = n_recipients;
    st->recipients = calloc(n_recipients, sizeof(ceed_recipient_t));
    if (!st->recipients) { ceed_state_destroy(st); return -1; }

    for (size_t i = 0; i < n_recipients; i++) {
        ceed_recipient_t *rcpt = &st->recipients[i];
        compute_key_id(keys[i], key_lens[i], rcpt->key_id);

        rcpt->payload = malloc(msg_lens[i]);
        rcpt->boosted_indices = malloc(msg_lens[i] * sizeof(size_t));
        if (!rcpt->payload || !rcpt->boosted_indices) {
            ceed_state_destroy(st); return -1;
        }
        rcpt->payload_len = msg_lens[i];
        rcpt->boosted_count = msg_lens[i];
        rcpt->read = false;

        uint8_t *keystream = malloc(msg_lens[i]);
        if (!keystream) { ceed_state_destroy(st); return -1; }
        generate_keystream(keys[i], key_lens[i], msg_lens[i], keystream);
        for (size_t k = 0; k < msg_lens[i]; k++)
            rcpt->payload[k] = msgs[i][k] ^ keystream[k];
        free(keystream);

        generate_recipient_indices(st, keys[i], key_lens[i], i, msg_lens[i],
                                   rcpt->boosted_indices);
    }

    normalize(st);
    return ceed_fingerprint(st, st->fingerprint);
}

ssize_t ceed_decrypt_multi(ceed_state_t *st, const uint8_t *key, size_t key_len,
                           uint8_t *out, size_t out_max) {
    if (!st || !st->is_multi || st->collapsed) return -1;
    if (!key || key_len == 0) return -1;

    uint8_t key_id[32];
    compute_key_id(key, key_len, key_id);

    size_t target = (size_t)-1;
    for (size_t i = 0; i < st->recipient_count; i++) {
        if (!st->recipients[i].read &&
            memcmp(st->recipients[i].key_id, key_id, 32) == 0) {
            target = i;
            break;
        }
    }
    if (target == (size_t)-1) {
        st->collapsed = true;
        explicit_bzero(st->re, st->n * sizeof(double));
        explicit_bzero(st->im, st->n * sizeof(double));
        explicit_bzero(st->key, st->key_len);
        if (st->payload) explicit_bzero(st->payload, st->payload_len);
        if (st->boosted_indices) explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));
        return -1;
    }

    ceed_recipient_t *rcpt = &st->recipients[target];

    for (size_t k = 0; k < rcpt->boosted_count; k++) {
        size_t idx = rcpt->boosted_indices[k];
        double mag = st->re[idx] * st->re[idx] + st->im[idx] * st->im[idx];
        if (mag < CEED_BOOST_THRESHOLD) {
            st->collapsed = true;
            explicit_bzero(st->re, st->n * sizeof(double));
            explicit_bzero(st->im, st->n * sizeof(double));
            explicit_bzero(st->key, st->key_len);
            if (st->payload) explicit_bzero(st->payload, st->payload_len);
            if (st->boosted_indices) explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));
            return -1;
        }
    }

    if (out_max < rcpt->payload_len) return -1;

    uint8_t *keystream = malloc(rcpt->payload_len);
    if (!keystream) return -1;
    generate_keystream(key, key_len, rcpt->payload_len, keystream);
    for (size_t k = 0; k < rcpt->payload_len; k++)
        out[k] = rcpt->payload[k] ^ keystream[k];
    free(keystream);

    rcpt->read = true;
    explicit_bzero(rcpt->payload, rcpt->payload_len);
    free(rcpt->payload);
    rcpt->payload = NULL;
    explicit_bzero(rcpt->boosted_indices, rcpt->boosted_count * sizeof(size_t));
    free(rcpt->boosted_indices);
    rcpt->boosted_indices = NULL;
    rcpt->boosted_count = 0;

    size_t remaining = 0;
    for (size_t i = 0; i < st->recipient_count; i++)
        if (!st->recipients[i].read) remaining++;
    if (remaining == 0) {
        st->collapsed = true;
        explicit_bzero(st->re, st->n * sizeof(double));
        explicit_bzero(st->im, st->n * sizeof(double));
        explicit_bzero(st->key, st->key_len);
        if (st->payload) explicit_bzero(st->payload, st->payload_len);
        if (st->boosted_indices) explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));
    }

    return (ssize_t)rcpt->payload_len;
}

size_t ceed_multi_remaining(const ceed_state_t *st) {
    if (!st || !st->is_multi) return 0;
    size_t remaining = 0;
    for (size_t i = 0; i < st->recipient_count; i++)
        if (!st->recipients[i].read) remaining++;
    return remaining;
}
