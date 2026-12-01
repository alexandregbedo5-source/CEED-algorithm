#include "ceed.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

/* ===== Dechiffrement destructif ===== */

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

    /* Verification en temps constant de la cle en memoire si presente */
    if (st->key && st->key_len > 0) {
        if (key_len != st->key_len ||
            CRYPTO_memcmp(key_attempt, st->key, st->key_len) != 0) {
            ceed_wipe_state_buffers(st);
            return -1;
        }
    }

    /* Verification du MAC HMAC-SHA256 sur les metadonnees (authentification
       contre attaquant actif). On derivera la sous-cle d'etat depuis la cle
       presentee et on recalculera le MAC sur les metadonnees stockees. */
    uint8_t state_key[32];
    if (ceed_derive_subkeys(key_attempt, key_len, state_key, NULL) != 0) {
        ceed_wipe_state_buffers(st);
        return -1;
    }

    /* Reconstruire les metadonnees authentifiees : n || payload_len ||
       nonce || tag || boosted_count || boosted_indices */
    size_t meta_len = 8 + 8 + CEED_NONCE_SIZE + CEED_TAG_SIZE + 8
                    + st->boosted_count * sizeof(size_t);
    uint8_t *meta = malloc(meta_len > 0 ? meta_len : 1);
    int mac_ok = 0;
    if (meta) {
        size_t moff = 0;
        uint64_t n_be = st->n;
        uint64_t pl_be = st->payload_len;
        uint64_t bc_be = st->boosted_count;
        for (int i = 0; i < 8; i++) {
            meta[moff++] = (uint8_t)(n_be >> (56 - i * 8));
            meta[moff++] = (uint8_t)(pl_be >> (56 - i * 8));
        }
        memcpy(meta + moff, st->nonce, CEED_NONCE_SIZE); moff += CEED_NONCE_SIZE;
        memcpy(meta + moff, st->tag, CEED_TAG_SIZE); moff += CEED_TAG_SIZE;
        for (int i = 0; i < 8; i++) meta[moff++] = (uint8_t)(bc_be >> (56 - i * 8));
        for (size_t i = 0; i < st->boosted_count; i++) {
            uint64_t idx = st->boosted_indices[i];
            for (int b = 0; b < 8; b++)
                meta[moff++] = (uint8_t)(idx >> (56 - b * 8));
        }
        uint8_t mac_check[CEED_MAC_SIZE];
        if (ceed_compute_mac(state_key, 32, meta, meta_len, mac_check) == 0) {
            mac_ok = (CRYPTO_memcmp(mac_check, st->mac, CEED_MAC_SIZE) == 0);
        }
        explicit_bzero(mac_check, sizeof(mac_check));
        explicit_bzero(meta, meta_len);
        free(meta);
    }
    explicit_bzero(state_key, sizeof(state_key));

    if (!mac_ok) {
        /* MAC invalide : metadonnees alterees ou cle incorrecte */
        ceed_wipe_state_buffers(st);
        return -1;
    }

    /* Verification des pics d'amplitude (y compris rejet NaN/Inf) */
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

    /* Derivation HKDF + dechiffrement authentifie ChaCha20-Poly1305 */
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
        /* Echec d'authentification AEAD -> cle incorrecte ou donnees alterees */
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
