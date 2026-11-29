#include "ceed.h"
#include <stdlib.h>
#include <string.h>

int ceed_serialize(const ceed_state_t *st, uint8_t **out_buf, size_t *out_len) {
    if (!st || !out_buf || !out_len) return -1;
    size_t header = sizeof(size_t) * 4 + sizeof(bool) + 32;
    size_t total = header + st->key_len + st->payload_len +
                   st->boosted_count * sizeof(size_t) +
                   st->n * sizeof(double) * 2;
    uint8_t *buf = malloc(total);
    if (!buf) return -1;
    size_t off = 0;
    memcpy(buf + off, &st->n, sizeof(size_t)); off += sizeof(size_t);
    memcpy(buf + off, &st->key_len, sizeof(size_t)); off += sizeof(size_t);
    memcpy(buf + off, &st->payload_len, sizeof(size_t)); off += sizeof(size_t);
    memcpy(buf + off, &st->boosted_count, sizeof(size_t)); off += sizeof(size_t);
    memcpy(buf + off, &st->collapsed, sizeof(bool)); off += sizeof(bool);
    memcpy(buf + off, st->fingerprint, 32); off += 32;
    memcpy(buf + off, st->key, st->key_len); off += st->key_len;
    if (st->payload_len > 0) {
        memcpy(buf + off, st->payload, st->payload_len); off += st->payload_len;
    }
    if (st->boosted_count > 0) {
        memcpy(buf + off, st->boosted_indices, st->boosted_count * sizeof(size_t));
        off += st->boosted_count * sizeof(size_t);
    }
    memcpy(buf + off, st->re, st->n * sizeof(double)); off += st->n * sizeof(double);
    memcpy(buf + off, st->im, st->n * sizeof(double)); off += st->n * sizeof(double);
    *out_buf = buf;
    *out_len = total;
    return 0;
}

int ceed_deserialize(ceed_state_t **st, const uint8_t *buf, size_t len) {
    if (!st || !buf) return -1;
    ceed_state_t *s = calloc(1, sizeof(*s));
    if (!s) return -1;
    size_t off = 0;
    size_t fixed = sizeof(size_t) * 4 + sizeof(bool) + 32;
    if (off + fixed > len) { free(s); return -1; }
    memcpy(&s->n, buf + off, sizeof(size_t)); off += sizeof(size_t);
    memcpy(&s->key_len, buf + off, sizeof(size_t)); off += sizeof(size_t);
    memcpy(&s->payload_len, buf + off, sizeof(size_t)); off += sizeof(size_t);
    memcpy(&s->boosted_count, buf + off, sizeof(size_t)); off += sizeof(size_t);
    memcpy(&s->collapsed, buf + off, sizeof(bool)); off += sizeof(bool);
    memcpy(s->fingerprint, buf + off, 32); off += 32;

    s->key = malloc(s->key_len);
    s->payload = malloc(s->payload_len ? s->payload_len : 1);
    s->boosted_indices = malloc(s->boosted_count ? s->boosted_count * sizeof(size_t) : 1);
    s->re = malloc(s->n * sizeof(double));
    s->im = malloc(s->n * sizeof(double));
    if (!s->key || !s->payload || !s->boosted_indices || !s->re || !s->im) {
        free(s->key); free(s->payload); free(s->boosted_indices);
        free(s->re); free(s->im); free(s);
        return -1;
    }
    if (off + s->key_len + s->payload_len + s->boosted_count * sizeof(size_t) +
        s->n * sizeof(double) * 2 > len) {
        free(s->key); free(s->payload); free(s->boosted_indices);
        free(s->re); free(s->im); free(s);
        return -1;
    }
    memcpy(s->key, buf + off, s->key_len); off += s->key_len;
    if (s->payload_len > 0) {
        memcpy(s->payload, buf + off, s->payload_len);
        off += s->payload_len;
    }
    if (s->boosted_count > 0) {
        memcpy(s->boosted_indices, buf + off, s->boosted_count * sizeof(size_t));
        off += s->boosted_count * sizeof(size_t);
    }
    memcpy(s->re, buf + off, s->n * sizeof(double)); off += s->n * sizeof(double);
    memcpy(s->im, buf + off, s->n * sizeof(double)); off += s->n * sizeof(double);
    *st = s;
    return 0;
}