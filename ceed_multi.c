#include "ceed_multi.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

static void compute_key_id(const uint8_t *key, size_t key_len, uint8_t key_id[32]) {
    ceed_sha256(key, key_len, key_id);
}

static void build_multi_aad(size_t n, size_t payload_len, size_t rcpt_idx,
                            uint8_t aad_out[25]) {
    ceed_build_aad(n, payload_len, aad_out);
    uint64_t idx64 = (uint64_t)rcpt_idx;
    for (int i = 0; i < 8; i++)
        aad_out[17 + i] = (uint8_t)((idx64 >> (56 - i * 8)) & 0xFF);
}

static void generate_recipient_indices(ceed_state_t *st,
                                       const uint8_t state_key[32],
                                       size_t recipient_idx,
                                       size_t count,
                                       uint8_t seen[CEED_STATE_DIM],
                                       size_t *out_indices) {
    for (size_t k = 0; k < count; k++) {
        uint8_t seed[35];
        memcpy(seed, state_key, 32);
        seed[32] = (uint8_t)(recipient_idx & 0xFF);
        seed[33] = (uint8_t)(k & 0xFF);
        seed[34] = 0xFF;
        size_t idx = (size_t)(hash_to_u64(seed, sizeof(seed)) % st->n);
        while (seen[idx])
            idx = (idx + 1) % st->n;
        seen[idx] = 1;
        out_indices[k] = idx;
        st->re[idx] *= 6.0;
        st->im[idx] *= 6.0;
    }
}

static void wipe_multi_all(ceed_state_t *st) {
    if (!st) return;
    ceed_wipe_state_buffers(st);
    if (st->recipients) {
        for (size_t i = 0; i < st->recipient_count; i++) {
            ceed_recipient_t *rcpt = &st->recipients[i];
            rcpt->read = true;
            if (rcpt->payload) {
                explicit_bzero(rcpt->payload, rcpt->payload_len);
                free(rcpt->payload);
                rcpt->payload = NULL;
            }
            if (rcpt->boosted_indices) {
                explicit_bzero(rcpt->boosted_indices,
                               rcpt->boosted_count * sizeof(size_t));
                free(rcpt->boosted_indices);
                rcpt->boosted_indices = NULL;
            }
            explicit_bzero(rcpt->key_id, 32);
            explicit_bzero(rcpt->nonce, CEED_NONCE_SIZE);
            explicit_bzero(rcpt->tag, CEED_TAG_SIZE);
            rcpt->payload_len = 0;
            rcpt->boosted_count = 0;
        }
    }
}

/* ===== Chiffrement multi-destinataires ===== */

int ceed_encrypt_multi(const uint8_t **keys, const size_t *key_lens,
                       const uint8_t **msgs, const size_t *msg_lens,
                       size_t n_recipients,
                       ceed_state_t **out_state) {
    if (!keys || !key_lens || !msgs || !msg_lens || !out_state ||
        n_recipients == 0 || n_recipients > CEED_MAX_RECIPIENTS)
        return -1;

    for (size_t i = 0; i < n_recipients; i++) {
        if (!keys[i] || key_lens[i] == 0) return -1;
        if (msg_lens[i] > CEED_MAX_PAYLOAD_SIZE) return -1;
        if (msg_lens[i] > 0 && !msgs[i]) return -1;
    }

    uint8_t dummy_key[32] = {0};
    ceed_state_t *st = NULL;
    if (ceed_state_create(&st, dummy_key, sizeof(dummy_key)) != 0) return -1;
    /* Ne pas conserver de clé globale factice en mémoire */
    explicit_bzero(st->key, st->key_len);
    free(st->key);
    st->key = NULL;
    st->key_len = 0;

    st->is_multi        = true;
    st->recipient_count = n_recipients;
    st->recipients      = calloc(n_recipients, sizeof(ceed_recipient_t));
    if (!st->recipients) { ceed_state_destroy(st); return -1; }

    uint8_t seen[CEED_STATE_DIM] = {0};
    size_t max_per_rcpt = CEED_MAX_BOOSTED / n_recipients;

    for (size_t i = 0; i < n_recipients; i++) {
        ceed_recipient_t *rcpt = &st->recipients[i];
        compute_key_id(keys[i], key_lens[i], rcpt->key_id);

        size_t boost_n = (msg_lens[i] < max_per_rcpt) ? msg_lens[i] : max_per_rcpt;

        rcpt->payload = malloc(msg_lens[i] > 0 ? msg_lens[i] : 1);
        rcpt->boosted_indices = malloc((boost_n > 0 ? boost_n : 1)
                                       * sizeof(size_t));
        if (!rcpt->payload || !rcpt->boosted_indices) {
            ceed_state_destroy(st);
            return -1;
        }
        rcpt->payload_len   = msg_lens[i];
        rcpt->boosted_count = boost_n;
        rcpt->read          = false;

        uint8_t state_key[32], aead_key[32];
        if (ceed_derive_subkeys(keys[i], key_lens[i], state_key, aead_key) != 0) {
            ceed_state_destroy(st);
            return -1;
        }

        uint8_t aad[25];
        build_multi_aad(st->n, msg_lens[i], i, aad);

        if (ceed_aead_encrypt(aead_key, aad, sizeof(aad),
                              msgs[i], msg_lens[i],
                              rcpt->payload, rcpt->nonce, rcpt->tag) != 0) {
            explicit_bzero(state_key, sizeof(state_key));
            explicit_bzero(aead_key, sizeof(aead_key));
            ceed_state_destroy(st);
            return -1;
        }
        explicit_bzero(aead_key, sizeof(aead_key));

        generate_recipient_indices(st, state_key, i, boost_n, seen,
                                   rcpt->boosted_indices);
        explicit_bzero(state_key, sizeof(state_key));
    }

    ceed_normalize(st);
    if (ceed_fingerprint(st, st->fingerprint) != 0) {
        ceed_state_destroy(st);
        return -1;
    }

    *out_state = st;
    return 0;
}

/* ===== Déchiffrement multi-destinataires (destructif par destinataire) ===== */

ssize_t ceed_decrypt_multi(ceed_state_t *st, const uint8_t *key, size_t key_len,
                           uint8_t *out, size_t out_max) {
    if (!st || !st->is_multi || st->collapsed || !st->recipients) return -1;
    if (!key || key_len == 0) {
        wipe_multi_all(st);
        return -1;
    }

    /* Vérifier l'empreinte globale avant lecture */
    uint8_t fp_check[CEED_FP_SIZE];
    if (ceed_fingerprint(st, fp_check) != 0 ||
        CRYPTO_memcmp(fp_check, st->fingerprint, CEED_FP_SIZE) != 0) {
        wipe_multi_all(st);
        return -1;
    }

    uint8_t key_id[32];
    compute_key_id(key, key_len, key_id);

    size_t target = (size_t)-1;
    for (size_t i = 0; i < st->recipient_count; i++) {
        if (!st->recipients[i].read &&
            CRYPTO_memcmp(st->recipients[i].key_id, key_id, 32) == 0) {
            target = i;
            break;
        }
    }
    explicit_bzero(key_id, sizeof(key_id));

    if (target == (size_t)-1) {
        /* Clé inconnue ou déjà consommée -> destruction totale */
        wipe_multi_all(st);
        return -1;
    }

    ceed_recipient_t *rcpt = &st->recipients[target];

    /* Vérification des pics d'amplitude (y compris rejet NaN/Inf) */
    for (size_t k = 0; k < rcpt->boosted_count; k++) {
        size_t idx = rcpt->boosted_indices[k];
        if (idx >= st->n) {
            wipe_multi_all(st);
            return -1;
        }
        double mag = st->re[idx] * st->re[idx] + st->im[idx] * st->im[idx];
        if (!isfinite(mag) || mag < CEED_BOOST_THRESHOLD) {
            wipe_multi_all(st);
            return -1;
        }
    }

    if (rcpt->payload_len > 0 && (!out || out_max < rcpt->payload_len))
        return -1;

    uint8_t aead_key[32];
    if (ceed_derive_subkeys(key, key_len, NULL, aead_key) != 0) {
        wipe_multi_all(st);
        return -1;
    }

    uint8_t aad[25];
    build_multi_aad(st->n, rcpt->payload_len, target, aad);

    int ret = ceed_aead_decrypt(aead_key, aad, sizeof(aad),
                                rcpt->payload, rcpt->payload_len,
                                rcpt->nonce, rcpt->tag, out);
    explicit_bzero(aead_key, sizeof(aead_key));

    if (ret != 0) {
        wipe_multi_all(st);
        return -1;
    }

    ssize_t result = (ssize_t)rcpt->payload_len;

    /* Détruire uniquement la part de ce destinataire */
    rcpt->read = true;
    if (rcpt->payload) {
        explicit_bzero(rcpt->payload, rcpt->payload_len);
        free(rcpt->payload);
        rcpt->payload = NULL;
    }
    if (rcpt->boosted_indices) {
        explicit_bzero(rcpt->boosted_indices,
                       rcpt->boosted_count * sizeof(size_t));
        free(rcpt->boosted_indices);
        rcpt->boosted_indices = NULL;
    }
    explicit_bzero(rcpt->key_id, 32);
    explicit_bzero(rcpt->nonce, CEED_NONCE_SIZE);
    explicit_bzero(rcpt->tag, CEED_TAG_SIZE);
    rcpt->payload_len   = 0;
    rcpt->boosted_count = 0;

    size_t remaining = ceed_multi_remaining(st);
    if (remaining == 0) {
        wipe_multi_all(st);
    } else if (ceed_fingerprint(st, st->fingerprint) != 0) {
        wipe_multi_all(st);
        return -1;
    }

    return result;
}

size_t ceed_multi_remaining(const ceed_state_t *st) {
    if (!st || !st->is_multi || st->collapsed || !st->recipients) return 0;
    size_t remaining = 0;
    for (size_t i = 0; i < st->recipient_count; i++)
        if (!st->recipients[i].read) remaining++;
    return remaining;
}
