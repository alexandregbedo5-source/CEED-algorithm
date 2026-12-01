#include "ceed.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

/* ===== Helpers arithmétiques et encodage big-endian ===== */

static int safe_mul(size_t a, size_t b, size_t *result) {
    if (a > 0 && b > SIZE_MAX / a) return -1;
    *result = a * b;
    return 0;
}

static int safe_add(size_t a, size_t b, size_t *result) {
    if (a > SIZE_MAX - b) return -1;
    *result = a + b;
    return 0;
}

static void put_u64_be(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++)
        dst[i] = (uint8_t)((v >> (56 - i * 8)) & 0xFF);
}

static uint64_t get_u64_be(const uint8_t *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | (uint64_t)src[i];
    return v;
}

static void put_f64_be(uint8_t *dst, double d) {
    uint64_t bits = 0;
    memcpy(&bits, &d, sizeof(bits));
    put_u64_be(dst, bits);
}

static double get_f64_be(const uint8_t *src) {
    uint64_t bits = get_u64_be(src);
    double d = 0.0;
    memcpy(&d, &bits, sizeof(d));
    return d;
}

/* ===== Sérialisation portable v2 =====
 *
 * La clé secrète n'est JAMAIS incluse dans le format sérialisé :
 *   [4]  magic          ("CEED")
 *   [1]  version        (2)
 *   [8]  n              (uint64_t BE)
 *   [8]  payload_len    (uint64_t BE)
 *   [8]  boosted_count  (uint64_t BE)
 *   [1]  collapsed      (0 ou 1)
 *   [32] fingerprint
 *   [12] nonce
 *   [16] tag
 *   [payload_len]       payload
 *   [boosted_count * 8] boosted_indices (uint64_t BE)
 *   [n * 8]             re              (IEEE-754 double BE)
 *   [n * 8]             im              (IEEE-754 double BE)
 */

#define FIXED_HEADER_SIZE (CEED_FORMAT_MAGIC_LEN + 1 + 8 * 3 + 1 \
                         + CEED_FP_SIZE + CEED_MAC_SIZE + CEED_NONCE_SIZE + CEED_TAG_SIZE)

int ceed_serialize(const ceed_state_t *st, uint8_t **out_buf, size_t *out_len) {
    if (!st || !out_buf || !out_len) return -1;
    if (st->is_multi) return -1;
    if (!st->re || !st->im) return -1;
    if (st->n != CEED_STATE_DIM || st->payload_len > CEED_MAX_PAYLOAD_SIZE)
        return -1;
    if (st->boosted_count > st->payload_len ||
        st->boosted_count > CEED_MAX_BOOSTED)
        return -1;
    /* Rejet des états incohérents : une taille positive implique un pointeur valide */
    if (st->payload_len > 0 && !st->payload) return -1;
    if (st->boosted_count > 0 && !st->boosted_indices) return -1;

    size_t boosted_size, amplitudes_size, total;
    if (safe_mul(st->boosted_count, 8, &boosted_size) != 0) return -1;
    if (safe_mul(st->n, 16, &amplitudes_size) != 0) return -1;

    total = FIXED_HEADER_SIZE;
    if (safe_add(total, st->payload_len, &total) != 0) return -1;
    if (safe_add(total, boosted_size, &total) != 0) return -1;
    if (safe_add(total, amplitudes_size, &total) != 0) return -1;
    if (total > CEED_NET_MAX_MSG_SIZE) return -1;

    uint8_t *buf = malloc(total);
    if (!buf) return -1;

    size_t off = 0;
    memcpy(buf + off, CEED_FORMAT_MAGIC, CEED_FORMAT_MAGIC_LEN);
    off += CEED_FORMAT_MAGIC_LEN;
    buf[off++] = CEED_FORMAT_VERSION;

    put_u64_be(buf + off, (uint64_t)st->n);             off += 8;
    put_u64_be(buf + off, (uint64_t)st->payload_len);   off += 8;
    put_u64_be(buf + off, (uint64_t)st->boosted_count); off += 8;
    buf[off++] = st->collapsed ? 1 : 0;

    memcpy(buf + off, st->fingerprint, CEED_FP_SIZE);   off += CEED_FP_SIZE;
    memcpy(buf + off, st->mac, CEED_MAC_SIZE);          off += CEED_MAC_SIZE;
    memcpy(buf + off, st->nonce, CEED_NONCE_SIZE);      off += CEED_NONCE_SIZE;
    memcpy(buf + off, st->tag, CEED_TAG_SIZE);          off += CEED_TAG_SIZE;

    if (st->payload_len > 0 && st->payload) {
        memcpy(buf + off, st->payload, st->payload_len);
        off += st->payload_len;
    }
    for (size_t i = 0; i < st->boosted_count; i++) {
        put_u64_be(buf + off, (uint64_t)st->boosted_indices[i]);
        off += 8;
    }
    for (size_t i = 0; i < st->n; i++) {
        put_f64_be(buf + off, st->re[i]);
        off += 8;
    }
    for (size_t i = 0; i < st->n; i++) {
        put_f64_be(buf + off, st->im[i]);
        off += 8;
    }

    *out_buf = buf;
    *out_len = total;
    return 0;
}

/* ===== Désérialisation ===== */

int ceed_deserialize(ceed_state_t **st, const uint8_t *buf, size_t len) {
    if (!st || !buf) return -1;
    if (len < FIXED_HEADER_SIZE || len > CEED_NET_MAX_MSG_SIZE) return -1;

    size_t off = 0;
    if (memcmp(buf + off, CEED_FORMAT_MAGIC, CEED_FORMAT_MAGIC_LEN) != 0)
        return -1;
    off += CEED_FORMAT_MAGIC_LEN;

    uint8_t version = buf[off++];
    if (version != CEED_FORMAT_VERSION) return -1;

    uint64_t n_u64             = get_u64_be(buf + off); off += 8;
    uint64_t payload_len_u64   = get_u64_be(buf + off); off += 8;
    uint64_t boosted_count_u64 = get_u64_be(buf + off); off += 8;
    uint8_t collapsed_u8       = buf[off++];

    /* Validation stricte des champs d'en-tête */
    if (n_u64 != CEED_STATE_DIM) return -1;
    if (payload_len_u64 > CEED_MAX_PAYLOAD_SIZE) return -1;
    if (boosted_count_u64 > payload_len_u64 ||
        boosted_count_u64 > CEED_MAX_BOOSTED) return -1;
    if (collapsed_u8 > 1) return -1;

    size_t n             = (size_t)n_u64;
    size_t payload_len   = (size_t)payload_len_u64;
    size_t boosted_count = (size_t)boosted_count_u64;

    /* Vérification anti-débordement et contrôle strict de longueur exacte */
    size_t boosted_wire_size, amplitudes_wire_size, needed;
    if (safe_mul(boosted_count, 8, &boosted_wire_size) != 0) return -1;
    if (safe_mul(n, 16, &amplitudes_wire_size) != 0) return -1;

    needed = FIXED_HEADER_SIZE;
    if (safe_add(needed, payload_len, &needed) != 0) return -1;
    if (safe_add(needed, boosted_wire_size, &needed) != 0) return -1;
    if (safe_add(needed, amplitudes_wire_size, &needed) != 0) return -1;
    if (len != needed) return -1;

    ceed_state_t *s = calloc(1, sizeof(*s));
    if (!s) return -1;

    s->n             = n;
    s->payload_len   = payload_len;
    s->boosted_count = boosted_count;
    s->collapsed     = (collapsed_u8 != 0);

    memcpy(s->fingerprint, buf + off, CEED_FP_SIZE);    off += CEED_FP_SIZE;
    memcpy(s->mac,         buf + off, CEED_MAC_SIZE);   off += CEED_MAC_SIZE;
    memcpy(s->nonce,       buf + off, CEED_NONCE_SIZE); off += CEED_NONCE_SIZE;
    memcpy(s->tag,         buf + off, CEED_TAG_SIZE);   off += CEED_TAG_SIZE;

    size_t idx_alloc = 1;
    if (s->boosted_count > 0 &&
        safe_mul(s->boosted_count, sizeof(size_t), &idx_alloc) != 0) {
        free(s);
        return -1;
    }

    s->payload         = malloc(s->payload_len > 0 ? s->payload_len : 1);
    s->boosted_indices = malloc(idx_alloc);
    s->re              = malloc(s->n * sizeof(double));
    s->im              = malloc(s->n * sizeof(double));
    if (!s->payload || !s->boosted_indices || !s->re || !s->im) {
        ceed_state_destroy(s);
        return -1;
    }

    if (s->payload_len > 0) {
        memcpy(s->payload, buf + off, s->payload_len);
        off += s->payload_len;
    }
    for (size_t i = 0; i < s->boosted_count; i++) {
        uint64_t idx = get_u64_be(buf + off);
        off += 8;
        if (idx >= s->n) {
            ceed_state_destroy(s);
            return -1;
        }
        s->boosted_indices[i] = (size_t)idx;
    }
    for (size_t i = 0; i < s->n; i++) {
        s->re[i] = get_f64_be(buf + off);
        off += 8;
        if (!isfinite(s->re[i])) {
            ceed_state_destroy(s);
            return -1;
        }
    }
    for (size_t i = 0; i < s->n; i++) {
        s->im[i] = get_f64_be(buf + off);
        off += 8;
        if (!isfinite(s->im[i])) {
            ceed_state_destroy(s);
            return -1;
        }
    }

    *st = s;
    return 0;
}
