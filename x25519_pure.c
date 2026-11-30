#include "x25519_pure.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Arithmétique Curve25519 en base 2^16 (16 membres de 64 bits signés),
   à temps constant et conforme à la RFC 7748. */
typedef int64_t gf[16];

static const gf _121665 = { 0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

static void car25519(gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        /* Décalage arithmétique constant-time sans UB sur valeurs négatives */
        int64_t c = (int64_t)(((uint64_t)o[i] + (1ULL << 48)) >> 16) - (1LL << 32);
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536LL;
    }
}

static void sel25519(gf p, gf q, int b) {
    uint64_t mask = (uint64_t)-(int64_t)(b & 1);
    for (int i = 0; i < 16; i++) {
        uint64_t t = mask & ((uint64_t)p[i] ^ (uint64_t)q[i]);
        p[i] = (int64_t)((uint64_t)p[i] ^ t);
        q[i] = (int64_t)((uint64_t)q[i] ^ t);
    }
}

static void pack25519(uint8_t *o, const gf n) {
    gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void unpack25519(gf o, const uint8_t *n) {
    for (int i = 0; i < 16; i++)
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void A(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void Z(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void M(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void S(gf o, const gf a) {
    M(o, a, a);
}

static void inv25519(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

static void x25519_scalarmult_core(uint8_t *q, const uint8_t *n, const uint8_t *p) {
    uint8_t z[32];
    gf x, a, b, c, d, e, f;

    memcpy(z, n, 32);
    unpack25519(x, p);
    for (int i = 0; i < 16; i++) {
        a[i] = 0; b[i] = x[i]; c[i] = 0; d[i] = 0;
    }
    a[0] = 1;
    d[0] = 1;

    for (int i = 254; i >= 0; i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, _121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    inv25519(c, c);
    M(a, a, c);
    pack25519(q, a);
    explicit_bzero(z, sizeof(z));
}

int x25519_random_bytes(uint8_t *buf, size_t n) {
    if (!buf && n > 0) return -1;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t rd = 0;
    while (rd < n) {
        ssize_t r = read(fd, buf + rd, n - rd);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) { close(fd); return -1; }
        rd += (size_t)r;
    }
    close(fd);
    return 0;
}

int x25519_public_from_secret(uint8_t pub[X25519_KEY_SIZE],
                              const uint8_t priv[X25519_KEY_SIZE]) {
    if (!pub || !priv) return -1;
    uint8_t clamped[32];
    memcpy(clamped, priv, 32);
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    uint8_t base[32] = {9};
    x25519_scalarmult_core(pub, clamped, base);
    explicit_bzero(clamped, sizeof(clamped));
    return 0;
}

int x25519_keypair(uint8_t pub[X25519_KEY_SIZE], uint8_t priv[X25519_KEY_SIZE]) {
    if (!pub || !priv) return -1;
    if (x25519_random_bytes(priv, 32) != 0) return -1;
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    return x25519_public_from_secret(pub, priv);
}

int x25519_dh(uint8_t shared[X25519_KEY_SIZE],
              const uint8_t their_pub[X25519_KEY_SIZE],
              const uint8_t my_priv[X25519_KEY_SIZE]) {
    if (!shared || !their_pub || !my_priv) return -1;
    uint8_t clamped[32];
    memcpy(clamped, my_priv, 32);
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    x25519_scalarmult_core(shared, clamped, their_pub);
    explicit_bzero(clamped, sizeof(clamped));

    uint8_t acc = 0;
    for (size_t i = 0; i < X25519_KEY_SIZE; i++)
        acc |= shared[i];
    if (acc == 0) {
        explicit_bzero(shared, X25519_KEY_SIZE);
        return -1;
    }
    return 0;
}

int x25519_scalarmult_raw(uint8_t r[32], const uint8_t k[32], const uint8_t p[32]) {
    if (!r || !k || !p) return -1;
    x25519_scalarmult_core(r, k, p);
    return 0;
}
