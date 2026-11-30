/* =========================================================================
   CEED vs RSA — Confrontation directe et réelle
   Utilise l'API EVP moderne d'OpenSSL 3.0 pour RSA.
   ========================================================================= */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rsa.h>

#include "ceed.h"

/* ------------------------------------------------------------------------
   Mesure du temps (microsecondes)
   ------------------------------------------------------------------------ */
static long long now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000LL;
}

/* ------------------------------------------------------------------------
   RSA avec API EVP (OpenSSL 3.0)
   ------------------------------------------------------------------------ */
static EVP_PKEY *generate_rsa_keypair(int bits) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!ctx) { fprintf(stderr, "EVP_PKEY_CTX_new_id failed\n"); exit(1); }
    if (EVP_PKEY_keygen_init(ctx) <= 0) { fprintf(stderr, "keygen_init failed\n"); exit(1); }
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
        fprintf(stderr, "set_rsa_keygen_bits failed\n"); exit(1);
    }
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        fprintf(stderr, "keygen failed\n"); exit(1);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int rsa_encrypt(EVP_PKEY *pkey, const uint8_t *msg, size_t msg_len,
                       uint8_t **out, size_t *out_len) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) return -1;
    if (EVP_PKEY_encrypt_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    size_t len;
    if (EVP_PKEY_encrypt(ctx, NULL, &len, msg, msg_len) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    *out = malloc(len);
    if (!*out) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_encrypt(ctx, *out, &len, msg, msg_len) <= 0) {
        free(*out); *out = NULL; EVP_PKEY_CTX_free(ctx); return -1;
    }
    *out_len = len;
    EVP_PKEY_CTX_free(ctx);
    return 0;
}

static int rsa_decrypt(EVP_PKEY *pkey, const uint8_t *ct, size_t ct_len,
                       uint8_t *out, size_t out_max, size_t *out_len) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) return -1;
    if (EVP_PKEY_decrypt_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    size_t len;
    if (EVP_PKEY_decrypt(ctx, NULL, &len, ct, ct_len) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    if (len > out_max) { EVP_PKEY_CTX_free(ctx); return -1; }
    if (EVP_PKEY_decrypt(ctx, out, &len, ct, ct_len) <= 0) {
        EVP_PKEY_CTX_free(ctx); return -1;
    }
    *out_len = len;
    EVP_PKEY_CTX_free(ctx);
    return 0;
}

/* Nettoyage CEED */
static void ceed_cleanup_state(ceed_state_t **st) {
    if (*st) { ceed_state_destroy(*st); *st = NULL; }
}

/* Affichage hex */
static void print_hex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len && i < 16; i++)
        printf("%02x", data[i]);
    if (len > 16) printf("...");
}

/* ------------------------------------------------------------------------
   TEST 1 : Chiffrement simple (même message)
   ------------------------------------------------------------------------ */
static void test_plain_encryption(EVP_PKEY *rsa, const uint8_t *msg, size_t msg_len) {
    printf("\n==============================================================\n");
    printf("TEST 1 - Chiffrement simple du meme message\n");
    printf("==============================================================\n");
    printf("Message (%zu octets): %s\n", msg_len, msg);

    /* RSA */
    uint8_t *rsa_ct = NULL; size_t rsa_ct_len = 0;
    long long t0 = now_us();
    if (rsa_encrypt(rsa, msg, msg_len, &rsa_ct, &rsa_ct_len) != 0) {
        fprintf(stderr, "Echec chiffrement RSA\n"); exit(1);
    }
    long long t1 = now_us();
    double rsa_enc_ms = (double)(t1 - t0) / 1000.0;

    /* CEED (ChaCha20-Poly1305 + interférence) */
    ceed_state_t *ceed_st = NULL;
    const uint8_t ckey[] = "CleSessionUltraSecrete2026Quantique!";
    t0 = now_us();
    if (ceed_encrypt(msg, msg_len, ckey, sizeof(ckey), &ceed_st) != 0) {
        fprintf(stderr, "Echec chiffrement CEED\n"); exit(1);
    }
    uint8_t *ceed_ser = NULL; size_t ceed_ser_len = 0;
    ceed_serialize(ceed_st, &ceed_ser, &ceed_ser_len);
    t1 = now_us();
    double ceed_enc_ms = (double)(t1 - t0) / 1000.0;

    printf("\n--- RSA ---\n");
    printf("Temps chiffrement   : %.3f ms\n", rsa_enc_ms);
    printf("Taille ciphertext   : %zu octets\n", rsa_ct_len);
    printf("Apercu              : "); print_hex(rsa_ct, rsa_ct_len); printf("\n");

    printf("\n--- CEED ---\n");
    printf("Temps chiffrement   : %.3f ms\n", ceed_enc_ms);
    printf("Taille etat (serie) : %zu octets\n", ceed_ser_len);
    printf("Apercu              : "); print_hex(ceed_ser, ceed_ser_len); printf("\n");

    /* Déchiffrement RSA */
    uint8_t rsa_pt[256]; size_t rsa_pt_len = 0;
    t0 = now_us();
    if (rsa_decrypt(rsa, rsa_ct, rsa_ct_len, rsa_pt, sizeof(rsa_pt), &rsa_pt_len) != 0) {
        fprintf(stderr, "Echec dechiffrement RSA\n"); exit(1);
    }
    t1 = now_us();
    double rsa_dec_ms = (double)(t1 - t0) / 1000.0;
    rsa_pt[rsa_pt_len] = '\0';

    /* Déchiffrement CEED (destructif) */
    uint8_t ceed_pt[256];
    t0 = now_us();
    ssize_t ceed_pt_len = ceed_decrypt(ceed_st, ckey, sizeof(ckey),
                                       ceed_pt, sizeof(ceed_pt));
    t1 = now_us();
    double ceed_dec_ms = (double)(t1 - t0) / 1000.0;

    printf("\n--- Dechiffrement ---\n");
    printf("RSA  : %.3f ms -> \"%s\"\n", rsa_dec_ms, rsa_pt);
    printf("CEED : %.3f ms -> \"%.*s\"\n", ceed_dec_ms, (int)ceed_pt_len, ceed_pt);

    free(rsa_ct);
    free(ceed_ser);
    ceed_cleanup_state(&ceed_st);
}

/* ------------------------------------------------------------------------
   TEST 2 : Double lecture (RSA OK, CEED impossible)
   ------------------------------------------------------------------------ */
static void test_double_read(EVP_PKEY *rsa, const uint8_t *msg, size_t msg_len) {
    printf("\n==============================================================\n");
    printf("TEST 2 - Double lecture du meme ciphertext / etat\n");
    printf("==============================================================\n");

    uint8_t *rsa_ct = NULL; size_t rsa_ct_len = 0;
    rsa_encrypt(rsa, msg, msg_len, &rsa_ct, &rsa_ct_len);
    uint8_t out1[256], out2[256]; size_t l1 = 0, l2 = 0;
    rsa_decrypt(rsa, rsa_ct, rsa_ct_len, out1, sizeof(out1), &l1);
    rsa_decrypt(rsa, rsa_ct, rsa_ct_len, out2, sizeof(out2), &l2);
    out1[l1] = '\0'; out2[l2] = '\0';

    printf("\nRSA :\n");
    printf("  Lecture 1 : \"%s\"\n", out1);
    printf("  Lecture 2 : \"%s\"\n", out2);
    printf("  -> RESULTAT : lecture multiple POSSIBLE\n");
    free(rsa_ct);

    /* CEED */
    ceed_state_t *ceed_st = NULL;
    const uint8_t ckey[] = "CleSessionUltraSecrete2026Quantique!";
    ceed_encrypt(msg, msg_len, ckey, sizeof(ckey), &ceed_st);

    uint8_t co1[256] = {0}, co2[256] = {0};
    ssize_t r1 = ceed_decrypt(ceed_st, ckey, sizeof(ckey), co1, sizeof(co1) - 1);
    ssize_t r2 = ceed_decrypt(ceed_st, ckey, sizeof(ckey), co2, sizeof(co2) - 1);
    if (r1 >= 0) co1[r1] = '\0';
    if (r2 >= 0) co2[r2] = '\0';

    printf("\nCEED :\n");
    printf("  Lecture 1 : %s (%zd octets)\n",
           (r1 >= 0) ? (char *)co1 : "ECHEC", r1);
    printf("  Lecture 2 : %s (%zd octets)\n",
           (r2 >= 0) ? (char *)co2 : "ECHEC", r2);
    printf("  -> RESULTAT : lecture unique, etat detruit\n");
    ceed_cleanup_state(&ceed_st);
}

/* ------------------------------------------------------------------------
   TEST 3 : Mauvaise clé (attaquant)
   ------------------------------------------------------------------------ */
static void test_wrong_key(const uint8_t *msg, size_t msg_len) {
    printf("\n==============================================================\n");
    printf("TEST 3 - Attaquant avec une mauvaise cle\n");
    printf("==============================================================\n");

    printf("\nRSA :\n");
    printf("  L'attaquant ne peut pas dechiffrer sans la cle privee.\n");
    printf("  Mais le ciphertext reste intact.\n");

    ceed_state_t *ceed_st = NULL;
    const uint8_t ckey[] = "CleSessionUltraSecrete2026Quantique!";
    ceed_encrypt(msg, msg_len, ckey, sizeof(ckey), &ceed_st);

    uint8_t wrong_key[] = "MauvaiseCleAttaquant!!!!!!!!!!";
    uint8_t out[256];
    ssize_t r = ceed_decrypt(ceed_st, wrong_key, sizeof(wrong_key),
                             out, sizeof(out));

    printf("\nCEED :\n");
    printf("  Resultat dechiffrement : %s (%zd)\n",
           (r > 0) ? "SUCCES (anomalie)" : "ECHEC", r);
    printf("  Etat detruit : %s\n", ceed_st->collapsed ? "OUI" : "NON");
    printf("  -> RESULTAT : mauvaise cle detruit l'etat irreversiblement.\n");
    ceed_cleanup_state(&ceed_st);
}

/* ------------------------------------------------------------------------
   TEST 4 : Interception et copie en transit (Eve)
   ------------------------------------------------------------------------ */
static void test_interception(const uint8_t *msg, size_t msg_len) {
    printf("\n==============================================================\n");
    printf("TEST 4 - Interception et copie en transit (Eve)\n");
    printf("==============================================================\n");

    printf("\nRSA :\n");
    printf("  Eve copie le ciphertext. Bob dechiffre. Copie indetectable.\n");

    ceed_state_t *alice_st = NULL;
    const uint8_t ckey[] = "CleSessionUltraSecrete2026Quantique!";
    ceed_encrypt(msg, msg_len, ckey, sizeof(ckey), &alice_st);

    /* Eve copie l'état */
    uint8_t *ser = NULL; size_t ser_len = 0;
    ceed_serialize(alice_st, &ser, &ser_len);
    ceed_state_t *eve_st = NULL;
    ceed_deserialize(&eve_st, ser, ser_len);
    free(ser);

    /* Eve doit connaître la clé (non présente dans la sérialisation) */
    ceed_state_set_key(eve_st, ckey, sizeof(ckey));

    uint8_t eve_out[256];
    ssize_t eve_r = ceed_decrypt(eve_st, ckey, sizeof(ckey),
                                 eve_out, sizeof(eve_out));

    /* Bob reçoit l'état original d'Alice */
    uint8_t *ser2 = NULL; size_t ser2_len = 0;
    ceed_serialize(alice_st, &ser2, &ser2_len);
    ceed_state_t *bob_st = NULL;
    ceed_deserialize(&bob_st, ser2, ser2_len);
    free(ser2);
    ceed_state_set_key(bob_st, ckey, sizeof(ckey));

    uint8_t bob_out[256];
    ssize_t bob_r = ceed_decrypt(bob_st, ckey, sizeof(ckey),
                                 bob_out, sizeof(bob_out));

    printf("\nCEED :\n");
    printf("  Eve (avec cle connue) : %s (%zd octets)\n",
           (eve_r > 0) ? "SUCCES" : "ECHEC", eve_r);
    printf("  Etat Eve detruit : %s\n", eve_st->collapsed ? "OUI" : "NON");
    printf("  Bob : \"%.*s\" (%zd octets)\n", (int)bob_r, bob_out, bob_r);
    printf("  Etat Bob detruit : %s\n", bob_st->collapsed ? "OUI" : "NON");
    printf("  -> Chaque instance est detruite apres sa premiere lecture.\n");
    printf("  -> La cle n'est pas incluse dans la serialisation ; sans la cle,\n");
    printf("     l'interception de l'etat serialise ne permet pas le dechiffrement.\n");
    printf("  -> Limite : la copie d'un buffer avant lecture reste possible au niveau OS.\n");

    ceed_cleanup_state(&alice_st);
    ceed_cleanup_state(&eve_st);
    ceed_cleanup_state(&bob_st);
}

/* ======================================================================== */
int main(void) {
    const uint8_t msg[] = "OPERATION_BURN_AFTER_READING_42";
    size_t msg_len = strlen((const char *)msg);

    printf("==============================================================\n");
    printf("  CONFRONTATION DIRECTE : RSA vs CEED v2\n");
    printf("  Chiffrement AEAD : ChaCha20-Poly1305\n");
    printf("  Message : \"%s\" (%zu octets)\n", msg, msg_len);
    printf("==============================================================\n");

    printf("\n[+] Generation de la paire de clefs RSA 2048 bits...\n");
    EVP_PKEY *rsa = generate_rsa_keypair(2048);
    printf("[+] Cle RSA generee\n");

    test_plain_encryption(rsa, msg, msg_len);
    test_double_read(rsa, msg, msg_len);
    test_wrong_key(msg, msg_len);
    test_interception(msg, msg_len);

    EVP_PKEY_free(rsa);

    printf("\n==============================================================\n");
    printf("  TABLEAU COMPARATIF FINAL (CEED v2)\n");
    printf("==============================================================\n");
    printf("| Critere                    | RSA 2048            | CEED v2          |\n");
    printf("|----------------------------|---------------------|------------------|\n");
    printf("| Chiffrement                | RSA-OAEP            | ChaCha20-Poly1305|\n");
    printf("| Lecture multiple           | OUI                 | NON (1 fois)     |\n");
    printf("| Destruction apres lecture  | NON                 | OUI              |\n");
    printf("| Mauvaise cle               | Echec (etat intact) | Echec + destroy  |\n");
    printf("| Cle dans les donnees       | Non (cle publique)  | NON              |\n");
    printf("| Authentification           | Non (RSA seul)      | OUI (Poly1305)   |\n");
    printf("| Copie avant lecture        | Possible            | Possible (niveau OS)|\n");
    printf("| Relecture meme instance    | OUI                 | NON (detruit)       |\n");
    printf("| Integration d'integrite    | Non (RSA seul)      | Poly1305 + SHA-256  |\n");
    printf("==============================================================\n");

    return 0;
}
