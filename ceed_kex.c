#include "ceed_net.h"
#include "ceed.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===== X25519 Key Exchange (via OpenSSL EVP) ===== */

int ceed_x25519_keypair(uint8_t pub[CEED_X25519_KEY_SIZE],
                        uint8_t priv[CEED_X25519_KEY_SIZE]) {
    if (!pub || !priv) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!ctx) return -1;
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }

    size_t len = CEED_X25519_KEY_SIZE;
    uint8_t pub_raw[CEED_X25519_KEY_SIZE];
    uint8_t priv_raw[CEED_X25519_KEY_SIZE];
    if (EVP_PKEY_get_raw_public_key(pkey, pub_raw, &len) <= 0 ||
        len != CEED_X25519_KEY_SIZE) {
        EVP_PKEY_free(pkey); EVP_PKEY_CTX_free(ctx); return -1;
    }

    len = CEED_X25519_KEY_SIZE;
    if (EVP_PKEY_get_raw_private_key(pkey, priv_raw, &len) <= 0 ||
        len != CEED_X25519_KEY_SIZE) {
        explicit_bzero(priv_raw, sizeof(priv_raw));
        EVP_PKEY_free(pkey); EVP_PKEY_CTX_free(ctx); return -1;
    }

    memcpy(pub, pub_raw, CEED_X25519_KEY_SIZE);
    memcpy(priv, priv_raw, CEED_X25519_KEY_SIZE);
    explicit_bzero(priv_raw, sizeof(priv_raw));
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return 0;
}

int ceed_x25519_dh(const uint8_t priv[CEED_X25519_KEY_SIZE],
                   const uint8_t their_pub[CEED_X25519_KEY_SIZE],
                   uint8_t shared[CEED_X25519_KEY_SIZE]) {
    if (!priv || !their_pub || !shared) return -1;

    EVP_PKEY *priv_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                                       priv, CEED_X25519_KEY_SIZE);
    if (!priv_key) return -1;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv_key, NULL);
    EVP_PKEY_free(priv_key);
    if (!ctx) return -1;

    if (EVP_PKEY_derive_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                  their_pub, CEED_X25519_KEY_SIZE);
    if (!peer) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_derive_set_peer(ctx, peer) <= 0) {
        EVP_PKEY_free(peer); EVP_PKEY_CTX_free(ctx); return -1;
    }

    size_t len = CEED_X25519_KEY_SIZE;
    int ret = EVP_PKEY_derive(ctx, shared, &len);
    EVP_PKEY_free(peer);
    EVP_PKEY_CTX_free(ctx);
    if (ret <= 0 || len != CEED_X25519_KEY_SIZE) {
        explicit_bzero(shared, CEED_X25519_KEY_SIZE);
        return -1;
    }

    /* Rejeter le secret nul (points d'ordre faible selon RFC 7748) */
    uint8_t acc = 0;
    for (size_t i = 0; i < CEED_X25519_KEY_SIZE; i++)
        acc |= shared[i];
    if (acc == 0) {
        explicit_bzero(shared, CEED_X25519_KEY_SIZE);
        return -1;
    }
    return 0;
}

/* ===== HKDF-SHA256 & authentification par transcript ===== */

int ceed_kdf_derive(const uint8_t *shared, size_t shared_len,
                    const uint8_t *salt, size_t salt_len,
                    uint8_t *out, size_t out_len) {
    static const uint8_t info[] = "CEED-session-key-v2";
    return ceed_hkdf_sha256(shared, shared_len, salt, salt_len,
                            info, sizeof(info) - 1, out, out_len);
}

int ceed_kex_derive_keys(const uint8_t shared[CEED_X25519_KEY_SIZE],
                         const uint8_t *psk, size_t psk_len,
                         const uint8_t srv_pub[CEED_X25519_KEY_SIZE],
                         const uint8_t cli_pub[CEED_X25519_KEY_SIZE],
                         uint8_t session_key[CEED_SESSION_KEY_SIZE],
                         uint8_t auth_key[CEED_SESSION_KEY_SIZE]) {
    if (!shared || !srv_pub || !cli_pub || !session_key || !auth_key) return -1;
    if (psk_len > 0 && !psk) return -1;
    if (psk_len > 4096) return -1;

    uint8_t transcript[CEED_X25519_KEY_SIZE * 2];
    memcpy(transcript, srv_pub, CEED_X25519_KEY_SIZE);
    memcpy(transcript + CEED_X25519_KEY_SIZE, cli_pub, CEED_X25519_KEY_SIZE);

    size_t ikm_len = CEED_X25519_KEY_SIZE + psk_len;
    uint8_t *ikm = malloc(ikm_len);
    if (!ikm) return -1;
    memcpy(ikm, shared, CEED_X25519_KEY_SIZE);
    if (psk_len > 0) memcpy(ikm + CEED_X25519_KEY_SIZE, psk, psk_len);

    static const uint8_t info_sess[] = "CEED-session-key-v2";
    static const uint8_t info_auth[] = "CEED-auth-key-v2";

    int rc = ceed_hkdf_sha256(ikm, ikm_len, transcript, sizeof(transcript),
                              info_sess, sizeof(info_sess) - 1,
                              session_key, CEED_SESSION_KEY_SIZE);
    if (rc == 0) {
        rc = ceed_hkdf_sha256(ikm, ikm_len, transcript, sizeof(transcript),
                              info_auth, sizeof(info_auth) - 1,
                              auth_key, CEED_SESSION_KEY_SIZE);
    }

    explicit_bzero(ikm, ikm_len);
    free(ikm);
    if (rc != 0) {
        explicit_bzero(session_key, CEED_SESSION_KEY_SIZE);
        explicit_bzero(auth_key, CEED_SESSION_KEY_SIZE);
    }
    return rc;
}

int ceed_kex_compute_auth_tag(const uint8_t auth_key[CEED_SESSION_KEY_SIZE],
                              const char *role_label,
                              const uint8_t srv_pub[CEED_X25519_KEY_SIZE],
                              const uint8_t cli_pub[CEED_X25519_KEY_SIZE],
                              uint8_t tag_out[CEED_AUTH_TAG_SIZE]) {
    if (!auth_key || !role_label || !srv_pub || !cli_pub || !tag_out) return -1;
    size_t label_len = strlen(role_label);
    if (label_len == 0 || label_len > 64) return -1;

    uint8_t msg[64 + CEED_X25519_KEY_SIZE * 2];
    memcpy(msg, role_label, label_len);
    memcpy(msg + label_len, srv_pub, CEED_X25519_KEY_SIZE);
    memcpy(msg + label_len + CEED_X25519_KEY_SIZE, cli_pub, CEED_X25519_KEY_SIZE);

    unsigned int out_len = 0;
    if (!HMAC(EVP_sha256(), auth_key, CEED_SESSION_KEY_SIZE,
              msg, label_len + CEED_X25519_KEY_SIZE * 2,
              tag_out, &out_len) || out_len != CEED_AUTH_TAG_SIZE) {
        return -1;
    }
    return 0;
}

int ceed_kex_verify_auth_tag(const uint8_t auth_key[CEED_SESSION_KEY_SIZE],
                             const char *role_label,
                             const uint8_t srv_pub[CEED_X25519_KEY_SIZE],
                             const uint8_t cli_pub[CEED_X25519_KEY_SIZE],
                             const uint8_t tag_in[CEED_AUTH_TAG_SIZE]) {
    if (!tag_in) return -1;
    uint8_t expected[CEED_AUTH_TAG_SIZE];
    if (ceed_kex_compute_auth_tag(auth_key, role_label, srv_pub, cli_pub,
                                  expected) != 0) {
        return -1;
    }
    int diff = CRYPTO_memcmp(expected, tag_in, CEED_AUTH_TAG_SIZE);
    explicit_bzero(expected, sizeof(expected));
    return (diff == 0) ? 0 : -1;
}
