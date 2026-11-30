#include "ceed.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

/* ===== Déchiffrement destructif ===== */

ssize_t ceed_measure_destroy(ceed_state_t *st, const uint8_t *key_attempt,
                             size_t key_len, uint8_t *out, size_t out_max) {
    if (!st || st->collapsed || st->is_multi) return -1;
    if (st->n != CEED_STATE_DIM || !st->re || !st->im) {
        ceed_wipe_state_buffers(st);
        return -1;
    }
    if (!key_attempt || key_len == 0) {
        ceed_wipe_state_buffers(st);
        return -1;
    }
    if (st->payload_len > 0 && (!out || !st->payload)) {
        ceed_wipe_state_buffers(st);
        return -1;
    }

    /* Vérification en temps constant de la clé en mémoire si présente */
    if (st->key && st->key_len > 0) {
        if (key_len != st->key_len ||
            CRYPTO_memcmp(key_attempt, st->key, st->key_len) != 0) {
            ceed_wipe_state_buffers(st);
            return -1;
        }
    }

    /* Vérification globale de l'empreinte d'interférence (détecte toute altération d'amplitude) */
    uint8_t fp_check[CEED_FP_SIZE];
    if (ceed_fingerprint(st, fp_check) != 0 ||
        CRYPTO_memcmp(fp_check, st->fingerprint, CEED_FP_SIZE) != 0) {
        ceed_wipe_state_buffers(st);
        return -1;
    }

    /* Vérification des pics d'amplitude (y compris rejet NaN/Inf) */
    for (size_t k = 0; k < st->boosted_count; k++) {
        size_t idx = st->boosted_indices[k];
        if (idx >= st->n) {
            ceed_wipe_state_buffers(st);
            return -1;
        }
        double mag = st->re[idx] * st->re[idx] + st->im[idx] * st->im[idx];
        if (!isfinite(mag) || mag < CEED_BOOST_THRESHOLD) {
            ceed_wipe_state_buffers(st);
            return -1;
        }
    }

    if (out_max < st->payload_len) {
        ceed_wipe_state_buffers(st);
        return -1;
    }

    /* Dérivation HKDF + déchiffrement authentifié ChaCha20-Poly1305 */
    uint8_t aead_key[32];
    if (ceed_derive_subkeys(key_attempt, key_len, NULL, aead_key) != 0) {
        ceed_wipe_state_buffers(st);
        return -1;
    }

    uint8_t aad[17];
    ceed_build_aad(st->n, st->payload_len, aad);

    int ret = ceed_aead_decrypt(aead_key, aad, sizeof(aad),
                                st->payload, st->payload_len,
                                st->nonce, st->tag, out);
    explicit_bzero(aead_key, sizeof(aead_key));

    if (ret != 0) {
        /* Échec d'authentification AEAD -> clé incorrecte ou données altérées */
        ceed_wipe_state_buffers(st);
        return -1;
    }

    ssize_t result = (ssize_t)st->payload_len;
    ceed_wipe_state_buffers(st);
    return result;
}

/* ===== Wrappers ===== */

int ceed_encrypt(const uint8_t *msg, size_t msg_len,
                 const uint8_t *key, size_t key_len,
                 ceed_state_t **out_state) {
    if (!out_state) return -1;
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
