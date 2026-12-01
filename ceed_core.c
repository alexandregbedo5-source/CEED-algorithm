#include "ceed.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

/* ===== Fonctions utilitaires ===== */

static void write_u64_be(uint8_t out[8], uint64_t v) {
    for (int i = 0; i < 8; i++)
        out[i] = (uint8_t)((v >> (56 - i * 8)) & 0xFF);
}

uint64_t hash_to_u64(const uint8_t *data, size_t len) {
    uint8_t digest[32];
    ceed_sha256(data, len, digest);
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | digest[i];
    return v;
}

/* ===== HKDF-SHA256 (RFC 5869) ===== */

int ceed_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *out, size_t out_len) {
    if (!ikm || ikm_len == 0 || !out || out_len == 0 || out_len > 255u * 32u)
        return -1;
    if (salt_len > 0 && !salt) return -1;
    if (info_len > 0 && !info) return -1;
    if (salt_len > (size_t)INT_MAX) return -1;

    static const uint8_t default_salt[32] = {0};
    const uint8_t *s = (salt && salt_len > 0) ? salt : default_salt;
    size_t s_len     = (salt && salt_len > 0) ? salt_len : 32;

    uint8_t prk[32];
    unsigned int prk_len = 0;
    if (!HMAC(EVP_sha256(), s, (int)s_len, ikm, ikm_len, prk, &prk_len) ||
        prk_len != 32) {
        explicit_bzero(prk, sizeof(prk));
        return -1;
    }

    uint8_t prev[32];
    size_t prev_len = 0;
    uint8_t counter = 1;
    size_t produced = 0;

    while (produced < out_len) {
        if (info_len > SIZE_MAX - prev_len - 1) {
            explicit_bzero(prk, sizeof(prk));
            explicit_bzero(prev, sizeof(prev));
            return -1;
        }
        size_t msg_len = prev_len + info_len + 1;
        uint8_t *msg = malloc(msg_len);
        if (!msg) {
            explicit_bzero(prk, sizeof(prk));
            explicit_bzero(prev, sizeof(prev));
            return -1;
        }

        size_t off = 0;
        if (prev_len > 0) { memcpy(msg, prev, prev_len); off += prev_len; }
        if (info_len > 0) { memcpy(msg + off, info, info_len); off += info_len; }
        msg[off] = counter;

        uint8_t t[32];
        unsigned int t_len = 0;
        if (!HMAC(EVP_sha256(), prk, 32, msg, msg_len, t, &t_len) ||
            t_len != 32) {
            explicit_bzero(msg, msg_len);
            free(msg);
            explicit_bzero(prk, sizeof(prk));
            explicit_bzero(prev, sizeof(prev));
            return -1;
        }
        explicit_bzero(msg, msg_len);
        free(msg);

        size_t to_copy = (out_len - produced < 32) ? (out_len - produced) : 32;
        memcpy(out + produced, t, to_copy);
        memcpy(prev, t, 32);
        explicit_bzero(t, sizeof(t));
        prev_len = 32;
        produced += to_copy;
        counter++;
    }

    explicit_bzero(prk, sizeof(prk));
    explicit_bzero(prev, sizeof(prev));
    return 0;
}

int ceed_derive_subkeys(const uint8_t *key, size_t key_len,
                        uint8_t state_key[32], uint8_t aead_key[32]) {
    static const uint8_t info[] = "CEED-subkeys-v2";
    uint8_t okm[64];
    if (ceed_hkdf_sha256(key, key_len, NULL, 0,
                         info, sizeof(info) - 1, okm, sizeof(okm)) != 0) {
        return -1;
    }
    if (state_key) memcpy(state_key, okm, 32);
    if (aead_key)  memcpy(aead_key, okm + 32, 32);
    explicit_bzero(okm, sizeof(okm));
    return 0;
}

void ceed_build_aad(size_t n, size_t payload_len, uint8_t aad_out[17]) {
    aad_out[0] = CEED_FORMAT_VERSION;
    write_u64_be(aad_out + 1, (uint64_t)n);
    write_u64_be(aad_out + 9, (uint64_t)payload_len);
}

/* ===== Amplitudes ===== */

static void compute_amplitude(const uint8_t state_key[32], size_t i,
                              double *re, double *im) {
    uint8_t seed[40];
    memcpy(seed, state_key, 32);
    write_u64_be(seed + 32, (uint64_t)i);

    uint8_t digest[32];
    ceed_sha256(seed, sizeof(seed), digest);
    explicit_bzero(seed, sizeof(seed));

    uint64_t r1 = 0;
    for (int b = 0; b < 8; b++)
        r1 = (r1 << 8) | digest[b];
    double phase = (double)r1 / 18446744073709551615.0 * 2.0 * 3.14159265358979323846;
    *re = cos(phase);
    *im = sin(phase);
}

void ceed_normalize(ceed_state_t *st) {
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

/* ===== ChaCha20-Poly1305 AEAD (via OpenSSL EVP) ===== */

int ceed_aead_encrypt(const uint8_t key[32],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *plaintext, size_t pt_len,
                      uint8_t *ciphertext,
                      uint8_t nonce[CEED_NONCE_SIZE],
                      uint8_t tag[CEED_TAG_SIZE]) {
    if (!key || !nonce || !tag) return -1;
    if (pt_len > (size_t)INT_MAX || aad_len > (size_t)INT_MAX) return -1;
    if (pt_len > 0 && (!plaintext || !ciphertext)) return -1;
    if (aad_len > 0 && !aad) return -1;

    if (RAND_bytes(nonce, CEED_NONCE_SIZE) != 1) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len = 0, final_len = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) != 1)
        goto fail;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto fail;
    if (aad_len > 0 &&
        EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1)
        goto fail;
    if (pt_len > 0 &&
        EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)pt_len) != 1)
        goto fail;
    if (EVP_EncryptFinal_ex(ctx,
                            (pt_len > 0) ? (ciphertext + len) : NULL,
                            &final_len) != 1)
        goto fail;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, CEED_TAG_SIZE, tag) != 1)
        goto fail;

    EVP_CIPHER_CTX_free(ctx);
    return 0;

fail:
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}

int ceed_aead_decrypt(const uint8_t key[32],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *ciphertext, size_t ct_len,
                      const uint8_t nonce[CEED_NONCE_SIZE],
                      const uint8_t tag[CEED_TAG_SIZE],
                      uint8_t *plaintext) {
    if (!key || !nonce || !tag) return -1;
    if (ct_len > (size_t)INT_MAX || aad_len > (size_t)INT_MAX) return -1;
    if (ct_len > 0 && (!ciphertext || !plaintext)) return -1;
    if (aad_len > 0 && !aad) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len = 0, final_len = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) != 1)
        goto fail;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto fail;
    if (aad_len > 0 &&
        EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1)
        goto fail;
    if (ct_len > 0 &&
        EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, (int)ct_len) != 1)
        goto fail;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, CEED_TAG_SIZE,
                            (void *)tag) != 1)
        goto fail;
    if (EVP_DecryptFinal_ex(ctx,
                            (ct_len > 0) ? (plaintext + len) : NULL,
                            &final_len) != 1)
        goto fail;

    EVP_CIPHER_CTX_free(ctx);
    return 0;

fail:
    if (ct_len > 0 && plaintext) explicit_bzero(plaintext, ct_len);
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}

/* ===== Création et gestion de l'état ===== */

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
    explicit_bzero(s->mac, sizeof(s->mac));

    uint8_t state_key[32];
    if (ceed_derive_subkeys(key, key_len, state_key, NULL) != 0) {
        ceed_state_destroy(s);
        return -1;
    }

    for (size_t i = 0; i < s->n; i++)
        compute_amplitude(state_key, i, &s->re[i], &s->im[i]);
    ceed_normalize(s);

    explicit_bzero(state_key, sizeof(state_key));
    *st = s;
    return 0;
}

int ceed_state_set_key(ceed_state_t *st, const uint8_t *key, size_t key_len) {
    if (!st || !key || key_len == 0) return -1;
    if (st->key) {
        explicit_bzero(st->key, st->key_len);
        free(st->key);
    }
    st->key = malloc(key_len);
    if (!st->key) { st->key_len = 0; return -1; }
    memcpy(st->key, key, key_len);
    st->key_len = key_len;
    return 0;
}

/* ===== Encodage ===== */

int ceed_encode(ceed_state_t *st, const uint8_t *msg, size_t msg_len) {
    if (!st || st->collapsed || !st->key || st->key_len == 0) return -1;
    if (msg_len > CEED_MAX_PAYLOAD_SIZE) return -1;
    if (msg_len > 0 && !msg) return -1;
    if (st->payload != NULL || st->boosted_indices != NULL) return -1;

    uint8_t state_key[32], aead_key[32];
    if (ceed_derive_subkeys(st->key, st->key_len, state_key, aead_key) != 0)
        return -1;

    size_t boost_n = (msg_len < CEED_MAX_BOOSTED) ? msg_len : CEED_MAX_BOOSTED;

    st->payload = malloc(msg_len > 0 ? msg_len : 1);
    st->boosted_indices = malloc((boost_n > 0 ? boost_n : 1) * sizeof(size_t));
    if (!st->payload || !st->boosted_indices) {
        free(st->payload); free(st->boosted_indices);
        st->payload = NULL; st->boosted_indices = NULL;
        explicit_bzero(state_key, sizeof(state_key));
        explicit_bzero(aead_key, sizeof(aead_key));
        return -1;
    }
    st->payload_len = msg_len;
    st->boosted_count = boost_n;

    uint8_t aad[17];
    ceed_build_aad(st->n, msg_len, aad);

    /* Chiffrement authentifié ChaCha20-Poly1305 */
    if (ceed_aead_encrypt(aead_key, aad, sizeof(aad),
                          msg, msg_len, st->payload, st->nonce, st->tag) != 0) {
        explicit_bzero(st->payload, msg_len);
        free(st->payload); free(st->boosted_indices);
        st->payload = NULL; st->boosted_indices = NULL;
        st->payload_len = 0; st->boosted_count = 0;
        explicit_bzero(state_key, sizeof(state_key));
        explicit_bzero(aead_key, sizeof(aead_key));
        return -1;
    }
    explicit_bzero(aead_key, sizeof(aead_key));

    /* Interférence dirigée : amplifier boost_n indices distincts dérivés
       de state_key et du ciphertext complet */
    if (boost_n > 0) {
        uint8_t payload_hash[32];
        ceed_sha256(st->payload, msg_len, payload_hash);
        uint8_t seen[CEED_STATE_DIM] = {0};

        for (size_t k = 0; k < boost_n; k++) {
            uint8_t seed[72]; /* 32 (state_key) + 32 (payload_hash) + 8 (k) */
            memcpy(seed, state_key, 32);
            memcpy(seed + 32, payload_hash, 32);
            write_u64_be(seed + 64, (uint64_t)k);
            size_t idx = (size_t)(hash_to_u64(seed, sizeof(seed)) % st->n);
            while (seen[idx])
                idx = (idx + 1) % st->n;
            seen[idx] = 1;
            st->boosted_indices[k] = idx;

            st->re[idx] *= 6.0;
            st->im[idx] *= 6.0;
        }
        explicit_bzero(payload_hash, sizeof(payload_hash));
    }
    /* Empreinte SHA-256 (detection de corruption accidentelle) */
    if (ceed_fingerprint(st, st->fingerprint) != 0) {
        explicit_bzero(state_key, sizeof(state_key));
        explicit_bzero(aead_key, sizeof(aead_key));
        return -1;
    }

    /* MAC HMAC-SHA256 sur les metadonnees (authentification contre attaquant actif).
       Utilise state_key qui est encore valide a ce stade. */
    /* Donnees authentifiees : n || payload_len || nonce || tag ||
       boosted_count || boosted_indices */
    size_t meta_len = 8 + 8 + CEED_NONCE_SIZE + CEED_TAG_SIZE + 8
                    + st->boosted_count * sizeof(size_t);
    uint8_t *meta = malloc(meta_len > 0 ? meta_len : 1);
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
        ceed_compute_mac(state_key, 32, meta, meta_len, st->mac);
        explicit_bzero(meta, meta_len);
        free(meta);
    }

    explicit_bzero(state_key, sizeof(state_key));
    ceed_normalize(st);

    return 0;
}

/* ===== Empreinte d'interférence ===== */

int ceed_fingerprint(const ceed_state_t *st, uint8_t out[CEED_FP_SIZE]) {
    if (!st || !out || !st->re || !st->im) return -1;

    /* Normalise en représentation big-endian fixe (indépendant de la clé). */
    size_t amp_bytes = st->n * 8 * 2;
    size_t extra_bytes = CEED_NONCE_SIZE + CEED_TAG_SIZE + st->payload_len;
    if (st->is_multi && st->recipients) {
        for (size_t i = 0; i < st->recipient_count; i++) {
            extra_bytes += 32 + CEED_NONCE_SIZE + CEED_TAG_SIZE + 1
                         + st->recipients[i].payload_len;
        }
    }
    size_t buf_len = amp_bytes + extra_bytes + 8;
    uint8_t *buf = malloc(buf_len);
    if (!buf) return -1;

    size_t off = 0;
    write_u64_be(buf + off, (uint64_t)st->n); off += 8;
    for (size_t i = 0; i < st->n; i++) {
        uint64_t bits;
        memcpy(&bits, &st->re[i], sizeof(bits));
        write_u64_be(buf + off, bits);
        off += 8;
    }
    for (size_t i = 0; i < st->n; i++) {
        uint64_t bits;
        memcpy(&bits, &st->im[i], sizeof(bits));
        write_u64_be(buf + off, bits);
        off += 8;
    }

    if (st->is_multi && st->recipients) {
        for (size_t i = 0; i < st->recipient_count; i++) {
            const ceed_recipient_t *rcpt = &st->recipients[i];
            memcpy(buf + off, rcpt->key_id, 32); off += 32;
            buf[off++] = rcpt->read ? 1 : 0;
            memcpy(buf + off, rcpt->nonce, CEED_NONCE_SIZE); off += CEED_NONCE_SIZE;
            memcpy(buf + off, rcpt->tag, CEED_TAG_SIZE); off += CEED_TAG_SIZE;
            if (rcpt->payload && rcpt->payload_len > 0) {
                memcpy(buf + off, rcpt->payload, rcpt->payload_len);
                off += rcpt->payload_len;
            }
        }
    } else {
        if (st->payload && st->payload_len > 0) {
            memcpy(buf + off, st->payload, st->payload_len);
            off += st->payload_len;
        }
        memcpy(buf + off, st->nonce, CEED_NONCE_SIZE); off += CEED_NONCE_SIZE;
        memcpy(buf + off, st->tag, CEED_TAG_SIZE); off += CEED_TAG_SIZE;
    }

    ceed_sha256(buf, off, out);
    explicit_bzero(buf, off);
    free(buf);
    return 0;
}

/* ===== Destruction sécurisée ===== */

void ceed_wipe_state_buffers(ceed_state_t *st) {
    if (!st) return;
    st->collapsed = true;
    if (st->re) explicit_bzero(st->re, st->n * sizeof(double));
    if (st->im) explicit_bzero(st->im, st->n * sizeof(double));
    if (st->key) explicit_bzero(st->key, st->key_len);
    if (st->payload) explicit_bzero(st->payload, st->payload_len);
    if (st->boosted_indices)
        explicit_bzero(st->boosted_indices, st->boosted_count * sizeof(size_t));
    explicit_bzero(st->nonce, CEED_NONCE_SIZE);
    explicit_bzero(st->tag, CEED_TAG_SIZE);
    explicit_bzero(st->fingerprint, CEED_FP_SIZE);
    explicit_bzero(st->mac, CEED_MAC_SIZE);
}

void ceed_state_destroy(ceed_state_t *st) {
    if (!st) return;
    ceed_wipe_state_buffers(st);
    free(st->re);
    free(st->im);
    free(st->key);
    free(st->payload);
    free(st->boosted_indices);
    if (st->recipients) {
        for (size_t i = 0; i < st->recipient_count; i++) {
            if (st->recipients[i].payload) {
                explicit_bzero(st->recipients[i].payload,
                               st->recipients[i].payload_len);
                free(st->recipients[i].payload);
            }
            if (st->recipients[i].boosted_indices) {
                explicit_bzero(st->recipients[i].boosted_indices,
                               st->recipients[i].boosted_count * sizeof(size_t));
                free(st->recipients[i].boosted_indices);
            }
            explicit_bzero(st->recipients[i].key_id, 32);
            explicit_bzero(st->recipients[i].nonce, CEED_NONCE_SIZE);
            explicit_bzero(st->recipients[i].tag, CEED_TAG_SIZE);
        }
        free(st->recipients);
    }
    explicit_bzero(st, sizeof(*st));
    free(st);
}

/* ===== HMAC-SHA256 autonome (pour authentification des métadonnées) ===== */

static void hmac_sha256_inner(const uint8_t *key, size_t key_len,
                              const uint8_t *data, size_t data_len,
                              uint8_t out[32]) {
    uint8_t k_pad[64];
    memset(k_pad, 0, 64);
    if (key_len > 64) {
        ceed_sha256(key, key_len, k_pad);
    } else {
        memcpy(k_pad, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5C;
    }

    size_t inner_len = 64 + data_len;
    uint8_t *inner = malloc(inner_len > 0 ? inner_len : 1);
    if (!inner) return;
    memcpy(inner, ipad, 64);
    memcpy(inner + 64, data, data_len);

    uint8_t inner_hash[32];
    ceed_sha256(inner, inner_len, inner_hash);
    explicit_bzero(inner, inner_len);
    free(inner);

    uint8_t outer[64 + 32];
    memcpy(outer, opad, 64);
    memcpy(outer + 64, inner_hash, 32);

    ceed_sha256(outer, 64 + 32, out);
    explicit_bzero(ipad, 64);
    explicit_bzero(opad, 64);
    explicit_bzero(k_pad, 64);
    explicit_bzero(outer, sizeof(outer));
    explicit_bzero(inner_hash, 32);
}

int ceed_compute_mac(const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len,
                     uint8_t out[32]) {
    if (!key || key_len == 0 || !data || data_len == 0 || !out) return -1;
    hmac_sha256_inner(key, key_len, data, data_len, out);
    return 0;
}
