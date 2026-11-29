#include "x25519_pure.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>

typedef struct { uint64_t v[4]; } fe;

static inline void fe_copy(fe *r, const fe *x) {
    r->v[0] = x->v[0]; r->v[1] = x->v[1]; r->v[2] = x->v[2]; r->v[3] = x->v[3];
}
static inline void fe_zero(fe *r) { r->v[0] = r->v[1] = r->v[2] = r->v[3] = 0; }
static inline void fe_one(fe *r) { r->v[0] = 1; r->v[1] = 0; r->v[2] = 0; r->v[3] = 0; }
static inline int fe_iszero(const fe *x) {
    return x->v[0] == 0 && x->v[1] == 0 && x->v[2] == 0 && x->v[3] == 0;
}
static const fe curve_p = {
    0xFFFFFFFFFFFFFFEDULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0x7FFFFFFFFFFFFFFFULL
};
static inline void fe_tobytes(uint8_t s[32], const fe *x) {
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            s[i * 8 + j] = (uint8_t)(x->v[i] >> (8 * j));
}
static inline void fe_frombytes(fe *r, const uint8_t s[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++)
            v |= ((uint64_t)s[i * 8 + j]) << (8 * j);
        r->v[i] = v;
    }
}
static void fe_add(fe *r, const fe *x, const fe *y) {
    __uint128_t c = 0;
    uint64_t t0 = (uint64_t)x->v[0] + y->v[0] + (uint64_t)c;
    c = (t0 < x->v[0]) ? 1 : 0;
    r->v[0] = t0;
    uint64_t t1 = (uint64_t)x->v[1] + y->v[1] + (uint64_t)c;
    c = (t1 < x->v[1]) ? 1 : 0;
    r->v[1] = t1;
    uint64_t t2 = (uint64_t)x->v[2] + y->v[2] + (uint64_t)c;
    c = (t2 < x->v[2]) ? 1 : 0;
    r->v[2] = t2;
    uint64_t t3 = (uint64_t)x->v[3] + y->v[3] + (uint64_t)c;
    c = (t3 < x->v[3]) ? 1 : 0;
    r->v[3] = t3;
    if (c || r->v[3] > curve_p.v[3] ||
        (r->v[3] == curve_p.v[3] && r->v[2] > curve_p.v[2]) ||
        (r->v[3] == curve_p.v[3] && r->v[2] == curve_p.v[2] && r->v[1] > curve_p.v[1]) ||
        (r->v[3] == curve_p.v[3] && r->v[2] == curve_p.v[2] && r->v[1] == curve_p.v[1] && r->v[0] >= curve_p.v[0])) {
        __uint128_t borrow = 0;
        uint64_t d0 = (uint64_t)r->v[0] - curve_p.v[0] - (uint64_t)borrow;
        borrow = (d0 > r->v[0]) ? 1 : 0;
        r->v[0] = d0;
        uint64_t d1 = (uint64_t)r->v[1] - curve_p.v[1] - (uint64_t)borrow;
        borrow = (d1 > r->v[1]) ? 1 : 0;
        r->v[1] = d1;
        uint64_t d2 = (uint64_t)r->v[2] - curve_p.v[2] - (uint64_t)borrow;
        borrow = (d2 > r->v[2]) ? 1 : 0;
        r->v[2] = d2;
        uint64_t d3 = (uint64_t)r->v[3] - curve_p.v[3] - (uint64_t)borrow;
        r->v[3] = d3;
    }
}
static void fe_sub(fe *r, const fe *x, const fe *y) {
    __uint128_t borrow = 0;
    uint64_t d0 = (uint64_t)x->v[0] - y->v[0] - (uint64_t)borrow;
    borrow = (d0 > x->v[0]) ? 1 : 0;
    r->v[0] = d0;
    uint64_t d1 = (uint64_t)x->v[1] - y->v[1] - (uint64_t)borrow;
    borrow = (d1 > x->v[1]) ? 1 : 0;
    r->v[1] = d1;
    uint64_t d2 = (uint64_t)x->v[2] - y->v[2] - (uint64_t)borrow;
    borrow = (d2 > x->v[2]) ? 1 : 0;
    r->v[2] = d2;
    uint64_t d3 = (uint64_t)x->v[3] - y->v[3] - (uint64_t)borrow;
    r->v[3] = d3;
    if (borrow) {
        __uint128_t c = 0;
        uint64_t t0 = (uint64_t)r->v[0] + curve_p.v[0] + (uint64_t)c;
        c = (t0 < r->v[0]) ? 1 : 0;
        r->v[0] = t0;
        uint64_t t1 = (uint64_t)r->v[1] + curve_p.v[1] + (uint64_t)c;
        c = (t1 < r->v[1]) ? 1 : 0;
        r->v[1] = t1;
        uint64_t t2 = (uint64_t)r->v[2] + curve_p.v[2] + (uint64_t)c;
        c = (t2 < r->v[2]) ? 1 : 0;
        r->v[2] = t2;
        uint64_t t3 = (uint64_t)r->v[3] + curve_p.v[3] + (uint64_t)c;
        r->v[3] = t3;
    }
}

static void fe_mul(fe *r, const fe *x, const fe *y) {
    __uint128_t t[8] = {0};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            t[i + j] += (__uint128_t)x->v[i] * y->v[j];
    for (int i = 0; i < 7; i++) {
        t[i + 1] += (uint64_t)(t[i] >> 64);
        t[i] &= 0xFFFFFFFFFFFFFFFFULL;
    }
    uint64_t lo[4], hi[4];
    for (int i = 0; i < 4; i++) {
        lo[i] = (uint64_t)t[i];
        hi[i] = (uint64_t)t[i + 4];
    }
    __uint128_t carry = 0;
    for (int i = 0; i < 4; i++) {
        __uint128_t cur = (__uint128_t)lo[i] + 38ULL * hi[i] + carry;
        r->v[i] = (uint64_t)cur;
        carry = cur >> 64;
    }
    __uint128_t c2 = carry;
    for (int i = 3; i >= 0 && c2; i--) {
        __uint128_t cur = (__uint128_t)r->v[i] + c2;
        r->v[i] = (uint64_t)cur;
        c2 = cur >> 64;
    }
    /* Si c2 != 0, on a depasse 2^256. Comme 2^256 ≡ 38 mod p, ajouter 38*c2 */
    if (c2) {
        fe carry_fe;
        fe_zero(&carry_fe);
        carry_fe.v[0] = 38ULL * (uint64_t)c2;
        fe_add(r, r, &carry_fe);
        /* Reduire encore si necessaire (au plus 2 fois) */
        for (int pass = 0; pass < 2; pass++) {
            if (r->v[3] > curve_p.v[3] ||
                (r->v[3] == curve_p.v[3] && r->v[2] > curve_p.v[2]) ||
                (r->v[3] == curve_p.v[3] && r->v[2] == curve_p.v[2] && r->v[1] > curve_p.v[1]) ||
                (r->v[3] == curve_p.v[3] && r->v[2] == curve_p.v[2] && r->v[1] == curve_p.v[1] && r->v[0] >= curve_p.v[0])) {
                __uint128_t borrow = 0;
                uint64_t d0 = (uint64_t)r->v[0] - curve_p.v[0] - (uint64_t)borrow;
                borrow = (d0 > r->v[0]) ? 1 : 0;
                r->v[0] = d0;
                uint64_t d1 = (uint64_t)r->v[1] - curve_p.v[1] - (uint64_t)borrow;
                borrow = (d1 > r->v[1]) ? 1 : 0;
                r->v[1] = d1;
                uint64_t d2 = (uint64_t)r->v[2] - curve_p.v[2] - (uint64_t)borrow;
                borrow = (d2 > r->v[2]) ? 1 : 0;
                r->v[2] = d2;
                uint64_t d3 = (uint64_t)r->v[3] - curve_p.v[3] - (uint64_t)borrow;
                r->v[3] = d3;
            }
        }
    }
}
static void fe_square(fe *r, const fe *x) { fe_mul(r, x, x); }
static void fe_pow22523(fe *r, const fe *x) {
    fe t0, t1, t2, t3, t4, t5;
    fe_copy(&t0, x);
    fe_square(&t0, &t0);
    fe_copy(&t1, &t0);
    fe_square(&t1, &t1);
    fe_mul(&t1, &t1, x);
    fe_copy(&t2, &t1);
    fe_square(&t2, &t2);
    fe_copy(&t2, &t2);
    fe_square(&t2, &t2);
    fe_mul(&t2, &t2, &t1);
    fe_copy(&t3, &t2);
    fe_square(&t3, &t3);
    fe_copy(&t3, &t3);
    fe_square(&t3, &t3);
    fe_mul(&t3, &t3, &t2);
    fe_copy(&t4, &t3);
    for (int i = 0; i < 4; i++) fe_square(&t4, &t4);
    fe_mul(&t4, &t4, &t3);
    fe_copy(&t5, &t4);
    for (int i = 0; i < 5; i++) fe_square(&t5, &t5);
    fe_mul(&t5, &t5, &t4);
    fe_copy(r, &t5);
    for (int i = 0; i < 3; i++) fe_square(r, r);
    fe_mul(r, r, &t1);
    fe_square(r, r);
    fe_square(r, r);
    fe_mul(r, r, x);
}
static void fe_invert(fe *r, const fe *x) {
    fe_pow22523(r, x);
    fe_square(r, r);
    fe_square(r, r);
    fe_mul(r, r, x);
}
static void fe_cswap(fe *r1, fe *r2, uint64_t b) {
    b = -b;
    for (int i = 0; i < 4; i++) {
        uint64_t swap = (r1->v[i] ^ r2->v[i]) & b;
        r1->v[i] ^= swap;
        r2->v[i] ^= swap;
    }
}

static const fe d12 = { 121666ULL, 0ULL, 0ULL, 0ULL };

static void x25519_dbl(fe *x2, fe *z2) {
    fe a, b, aa, bb, c, tmp;
    fe_add(&a, x2, z2);
    fe_square(&aa, &a);
    fe_sub(&b, x2, z2);
    fe_square(&bb, &b);
    fe_sub(&c, &aa, &bb);
    fe_mul(x2, &aa, &bb);
    fe_mul(&tmp, &d12, &c);
    fe_add(&tmp, &bb, &tmp);
    fe_mul(z2, &c, &tmp);
}

static void x25519_add(fe *x3, fe *z3, const fe *x2, const fe *z2,
                       const fe *x3p, const fe *z3p, const fe *x1) {
    fe a, b, c, d, da, cb, t1, t2;
    fe_add(&a, x2, z2);
    fe_sub(&b, x2, z2);
    fe_add(&c, x3p, z3p);
    fe_sub(&d, x3p, z3p);
    fe_mul(&da, &d, &a);
    fe_mul(&cb, &c, &b);
    fe_add(&t1, &da, &cb);
    fe_square(x3, &t1);
    fe_sub(&t2, &da, &cb);
    fe_square(&t2, &t2);
    fe_mul(z3, x1, &t2);
}

static void x25519_scalarmult(uint8_t r[32], const uint8_t k[32], const uint8_t p[32]) {
    fe x0, x1, z1, x2, z2, x3, z3;
    fe_frombytes(&x0, p);
    fe_copy(&x1, &x0);
    fe_one(&z1);
    fe_one(&x2);
    fe_zero(&z2);
    fe_copy(&x3, &x0);
    fe_one(&z3);

    int swap = 0;
    for (int pos = 254; pos >= 0; pos--) {
        int bit = (k[pos >> 3] >> (pos & 7)) & 1;
        if (bit ^ swap) {
            fe_cswap(&x2, &x3, 1);
            fe_cswap(&z2, &z3, 1);
        }
        swap = bit;

        /* Sauvegarder x2,z2 pour l'addition */
        fe x2s, z2s;
        fe_copy(&x2s, &x2);
        fe_copy(&z2s, &z2);

        /* x3, z3 = add(x2, z2, x3, z3, x0) */
        x25519_add(&x3, &z3, &x2s, &z2s, &x3, &z3, &x0);
        /* x2, z2 = dbl(x2, z2) */
        x25519_dbl(&x2, &z2);
    }
    if (swap) {
        fe_cswap(&x2, &x3, 1);
        fe_cswap(&z2, &z3, 1);
    }

    fe_invert(&z2, &z2);
    fe_mul(&x2, &x2, &z2);
    fe_tobytes(r, &x2);
}

int x25519_keypair(uint8_t pub[X25519_KEY_SIZE], uint8_t priv[X25519_KEY_SIZE]) {
    if (x25519_random_bytes(priv, 32) != 0) return -1;
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    uint8_t base[32] = {9};
    x25519_scalarmult(pub, priv, base);
    return 0;
}

int x25519_dh(uint8_t shared[X25519_KEY_SIZE],
              const uint8_t their_pub[X25519_KEY_SIZE],
              const uint8_t my_priv[X25519_KEY_SIZE]) {
    x25519_scalarmult(shared, my_priv, their_pub);
    return 0;
}

int x25519_random_bytes(uint8_t *buf, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t rd = 0;
    while (rd < (ssize_t)n) {
        ssize_t r = read(fd, buf + rd, n - rd);
        if (r <= 0) { close(fd); return -1; }
        rd += r;
    }
    close(fd);
    return 0;
}

int x25519_public_from_secret(uint8_t pub[X25519_KEY_SIZE],
                              const uint8_t priv[X25519_KEY_SIZE]) {
    uint8_t clamped[32];
    memcpy(clamped, priv, 32);
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    uint8_t base[32] = {9};
    x25519_scalarmult(pub, clamped, base);
    return 0;
}

/* Version exportee pour tests: scalarmult sans clamp */
int x25519_scalarmult_raw(uint8_t r[32], const uint8_t k[32], const uint8_t p[32]) {
    x25519_scalarmult(r, k, p);
    return 0;
}
