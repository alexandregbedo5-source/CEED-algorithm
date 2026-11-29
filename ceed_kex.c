#include "ceed_net.h"
#include "ceed.h"
#include <openssl/evp.h>
#include <openssl/err.h>
#include <string.h>
#include <stdio.h>

int ceed_x25519_keypair(uint8_t pub[CEED_X25519_KEY_SIZE],
                        uint8_t priv[CEED_X25519_KEY_SIZE]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!ctx) { fprintf(stderr, "X25519: EVP_PKEY_CTX_new_id failed\n"); ERR_print_errors_fp(stderr); return -1; }
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        fprintf(stderr, "X25519: keygen_init failed\n"); ERR_print_errors_fp(stderr);
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        fprintf(stderr, "X25519: keygen failed\n"); ERR_print_errors_fp(stderr);
        EVP_PKEY_CTX_free(ctx); return -1;
    }

    size_t len = 0;
    uint8_t pub_raw[CEED_X25519_KEY_SIZE];
    uint8_t priv_raw[CEED_X25519_KEY_SIZE];

    if (EVP_PKEY_get_raw_public_key(pkey, NULL, &len) <= 0 || len != 32) {
        fprintf(stderr, "X25519: get_raw_public_key size failed\n"); ERR_print_errors_fp(stderr);
        EVP_PKEY_free(pkey); EVP_PKEY_CTX_free(ctx); return -1;
    }
    if (EVP_PKEY_get_raw_public_key(pkey, pub_raw, &len) <= 0) {
        fprintf(stderr, "X25519: get_raw_public_key fill failed\n"); ERR_print_errors_fp(stderr);
        EVP_PKEY_free(pkey); EVP_PKEY_CTX_free(ctx); return -1;
    }

    len = 0;
    if (EVP_PKEY_get_raw_private_key(pkey, NULL, &len) <= 0 || len != 32) {
        fprintf(stderr, "X25519: get_raw_private_key size failed\n"); ERR_print_errors_fp(stderr);
        EVP_PKEY_free(pkey); EVP_PKEY_CTX_free(ctx); return -1;
    }
    if (EVP_PKEY_get_raw_private_key(pkey, priv_raw, &len) <= 0) {
        fprintf(stderr, "X25519: get_raw_private_key fill failed\n"); ERR_print_errors_fp(stderr);
        EVP_PKEY_free(pkey); EVP_PKEY_CTX_free(ctx); return -1;
    }

    memcpy(pub, pub_raw, 32);
    memcpy(priv, priv_raw, 32);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return 0;
}

int ceed_x25519_dh(const uint8_t priv[CEED_X25519_KEY_SIZE],
                   const uint8_t their_pub[CEED_X25519_KEY_SIZE],
                   uint8_t shared[CEED_X25519_KEY_SIZE]) {
    EVP_PKEY *priv_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                                      priv, 32);
    if (!priv_key) return -1;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv_key, NULL);
    EVP_PKEY_free(priv_key);
    if (!ctx) return -1;

    if (EVP_PKEY_derive_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                 their_pub, 32);
    if (!peer) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_derive_set_peer(ctx, peer) <= 0) {
        EVP_PKEY_free(peer); EVP_PKEY_CTX_free(ctx); return -1;
    }

    size_t len = 32;
    int ret = EVP_PKEY_derive(ctx, shared, &len);
    EVP_PKEY_free(peer);
    EVP_PKEY_CTX_free(ctx);
    if (ret <= 0 || len != 32) return -1;
    return 0;
}

int ceed_kdf_derive(const uint8_t *shared, size_t shared_len,
                    const uint8_t *salt, size_t salt_len,
                    uint8_t *out, size_t out_len) {
    /* KDF simple : SHA-256(salt || shared || counter) répété si besoin */
    uint8_t counter = 0;
    size_t produced = 0;
    while (produced < out_len) {
        size_t buf_len = salt_len + shared_len + 1;
        uint8_t *buf = malloc(buf_len);
        if (!buf) return -1;
        size_t off = 0;
        if (salt && salt_len > 0) {
            memcpy(buf, salt, salt_len); off += salt_len;
        }
        memcpy(buf + off, shared, shared_len); off += shared_len;
        buf[off] = counter; off++;
        uint8_t digest[32];
        ceed_sha256(buf, buf_len, digest);
        free(buf);

        size_t to_copy = (out_len - produced < 32) ? (out_len - produced) : 32;
        memcpy(out + produced, digest, to_copy);
        produced += to_copy;
        counter++;
    }
    return 0;
}