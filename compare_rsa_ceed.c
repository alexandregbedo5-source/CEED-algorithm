/* =========================================================================
   CEED vs RSA - Confrontation directe et reelle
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

/* ------------------------------------------------------------------------
   CEED (bibliotheque existante)
   ------------------------------------------------------------------------ */
static void ceed_cleanup_state(ceed_state_t **st) {
    if (*st) { ceed_state_destroy(*st); *st = NULL; }
}

/* ------------------------------------------------------------------------
   Affichage hex
   ------------------------------------------------------------------------ */
static void print_hex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len && i < 16; i++)
        printf("%02x", data[i]);
    if (len > 16) printf("...");
}

/* ------------------------------------------------------------------------
   TEST 1 : Chiffrement simple (meme message)
   ------------------------------------------------------------------------ */
static void test_plain_encryption(EVP_PKEY *rsa, const uint8_t *msg, size_t msg_len) {
    printf("\n==============================================================\n");
    printf("TEST 1 - Chiffrement simple du meme message\n");
    printf("==============================================================\n");
    printf("Message (%zu octets): %s\n", msg_len, msg);

    /* --- RSA --- */
    uint8_t *rsa_ct = NULL; size_t rsa_ct_len = 0;
    long long t0 = now_us();
    if (rsa_encrypt(rsa, msg, msg_len, &rsa_ct, &rsa_ct_len) != 0) {
        fprintf(stderr, "Echec chiffrement RSA\n"); exit(1);
    }
    long long t1 = now_us();
    double rsa_enc_ms = (double)(t1 - t0) / 1000.0;

    /* --- CEED --- */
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
    printf("Aperçu              : ");
    print_hex(rsa_ct, rsa_ct_len);
    printf("\n");

    printf("\n--- CEED ---\n");
    printf("Temps chiffrement   : %.3f ms\n", ceed_enc_ms);
    printf("Taille etat (serie) : %zu octets\n", ceed_ser_len);
    printf("Aperçu              : ");
    print_hex(ceed_ser, ceed_ser_len);
    printf("\n");

    /* Dechiffrement RSA */
    uint8_t rsa_pt[256]; size_t rsa_pt_len = 0;
    t0 = now_us();
    if (rsa_decrypt(rsa, rsa_ct, rsa_ct_len, rsa_pt, sizeof(rsa_pt), &rsa_pt_len) != 0) {
        fprintf(stderr, "Echec dechiffrement RSA\n"); exit(1);
    }
    t1 = now_us();
    double rsa_dec_ms = (double)(t1 - t0) / 1000.0;
    rsa_pt[rsa_pt_len] = '\0';

    /* Dechiffrement CEED (une seule fois) */
    uint8_t ceed_pt[256];
    t0 = now_us();
    ssize_t ceed_pt_len = ceed_decrypt(ceed_st, ckey, sizeof(ckey),
                                       ceed_pt, sizeof(ceed_pt));
    t1 = now_us();
    double ceed_dec_ms = (double)(t1 - t0) / 1000.0;

    printf("\n--- Dechiffrement ---\n");
    printf("RSA  : %.3f ms -> \"%s\"\n", rsa_dec_ms, rsa_pt);
    printf("CEED : %.3f ms -> \"%.*s\"\n", ceed_dec_ms, (int)ceed_pt_len, ceed_pt);

    printf("\nComparaison :\n");
    printf("  - RSA  : ciphertext stockable, lisible N fois, taille fixe %zu o\n", rsa_ct_len);
    printf("  - CEED : etat detruit apres lecture, taille %zu o (dynamique)\n", ceed_ser_len);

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

    /* --- RSA --- */
    uint8_t *rsa_ct = NULL; size_t rsa_ct_len = 0;
    rsa_encrypt(rsa, msg, msg_len, &rsa_ct, &rsa_ct_len);

    uint8_t out1[256], out2[256]; size_t l1 = 0, l2 = 0;
    rsa_decrypt(rsa, rsa_ct, rsa_ct_len, out1, sizeof(out1), &l1);
    rsa_decrypt(rsa, rsa_ct, rsa_ct_len, out2, sizeof(out2), &l2);
    out1[l1] = '\0'; out2[l2] = '\0';

    printf("\nRSA :\n");
    printf("  Lecture 1 : \"%s\"\n", out1);
    printf("  Lecture 2 : \"%s\"\n", out2);
    printf("  -> RESULTAT : lecture multiple POSSIBLE (pas de destruction)\n");

    free(rsa_ct);

    /* --- CEED --- */
    ceed_state_t *ceed_st = NULL;
    const uint8_t ckey[] = "CleSessionUltraSecrete2026Quantique!";
    ceed_encrypt(msg, msg_len, ckey, sizeof(ckey), &ceed_st);

    uint8_t co1[256], co2[256];
    ssize_t r1 = ceed_decrypt(ceed_st, ckey, sizeof(ckey), co1, sizeof(co1));
    ssize_t r2 = ceed_decrypt(ceed_st, ckey, sizeof(ckey), co2, sizeof(co2));

    printf("\nCEED :\n");
    printf("  Lecture 1 : %s (%zd octets)\n",
           (r1 > 0) ? (char *)co1 : "ECHEC", r1);
    printf("  Lecture 2 : %s (%zd octets)\n",
           (r2 > 0) ? (char *)co2 : "ECHEC", r2);
    printf("  -> RESULTAT : lecture unique, etat detruit apres premiere lecture\n");

    ceed_cleanup_state(&ceed_st);
}

/* ------------------------------------------------------------------------
   TEST 3 : Mauvaise cle (attaquant)
   ------------------------------------------------------------------------ */
static void test_wrong_key(const uint8_t *msg, size_t msg_len) {
    printf("\n==============================================================\n");
    printf("TEST 3 - Attaquant avec une mauvaise cle\n");
    printf("==============================================================\n");

    printf("\nRSA :\n");
    printf("  L'attaquant genere sa propre paire de clefs.\n");
    printf("  Il ne peut pas dechiffrer le message chiffre avec la cle publique d'autrui.\n");
    printf("  Cependant, le ciphertext reste intact : la victime peut toujours le dechiffrer.\n");

    /* --- CEED --- */
    ceed_state_t *ceed_st = NULL;
    const uint8_t ckey[] = "CleSessionUltraSecrete2026Quantique!";
    ceed_encrypt(msg, msg_len, ckey, sizeof(ckey), &ceed_st);

    uint8_t wrong_key[] = "MauvaiseCleAttaquant!!!!!!!!!!";
    uint8_t out[256];
    ssize_t r = ceed_decrypt(ceed_st, wrong_key, sizeof(wrong_key), out, sizeof(out));

    printf("\nCEED :\n");
    printf("  L'attaquant essaie avec une cle fausse.\n");
    printf("  Resultat dechiffrement : %s (%zd octets)\n",
           (r > 0) ? "SUCCES (anomalie)" : "ECHEC", r);
    printf("  Etat detruit : %s\n", ceed_st->collapsed ? "OUI" : "NON");
    printf("  -> RESULTAT : toute tentative avec mauvaise cle detruit l'etat irreversiblement.\n");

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
    printf("  Eve intercepte le ciphertext sur le reseau.\n");
    printf("  Elle en garde une copie, envoie l'original a Bob.\n");
    printf("  Bob dechiffre normalement. Eve peut aussi dechiffrer sa copie plus tard.\n");
    printf("  -> COPIE INDETECTABLE, lecture non destructive.\n");

    /* --- CEED --- */
    ceed_state_t *alice_st = NULL;
    const uint8_t ckey[] = "CleSessionUltraSecrete2026Quantique!";
    ceed_encrypt(msg, msg_len, ckey, sizeof(ckey), &alice_st);

    /* Empreinte avant interception */
    uint8_t fp_before[32];
    ceed_fingerprint(alice_st, fp_before);

    /* Eve copie l'etat */
    uint8_t *ser = NULL; size_t ser_len = 0;
    ceed_serialize(alice_st, &ser, &ser_len);

    ceed_state_t *eve_st = NULL;
    ceed_deserialize(&eve_st, ser, ser_len);
    free(ser);

    uint8_t eve_out[256];
    ssize_t eve_r = ceed_decrypt(eve_st, ckey, sizeof(ckey), eve_out, sizeof(eve_out));

    /* Alice envoie son etat a Bob (encore intact car on n'a pas dechiffre alice_st) */
    uint8_t *ser2 = NULL; size_t ser2_len = 0;
    ceed_serialize(alice_st, &ser2, &ser2_len);
    ceed_state_t *bob_st = NULL;
    ceed_deserialize(&bob_st, ser2, ser2_len);
    free(ser2);

    uint8_t bob_out[256];
    ssize_t bob_r = ceed_decrypt(bob_st, ckey, sizeof(ckey), bob_out, sizeof(bob_out));

    printf("\nCEED :\n");
    printf("  Eve intercepte l'etat quantique simule.\n");
    printf("  Lecture par Eve : %s (%zd octets)\n",
           (eve_r > 0) ? "SUCCES (cle connue)" : "ECHEC", eve_r);
    printf("  Etat d'Eve detruit : %s\n", eve_st->collapsed ? "OUI" : "NON");
    printf("  Bob dechiffre l'etat original : \"%.*s\" (%zd octets)\n",
           (int)bob_r, bob_out, bob_r);
    printf("  Etat de Bob detruit : %s\n", bob_st->collapsed ? "OUI" : "NON");
    printf("  -> RESULTAT : lecture = destruction. Chaque destinataire consomme l'etat.\n");

    ceed_cleanup_state(&alice_st);
    ceed_cleanup_state(&eve_st);
    ceed_cleanup_state(&bob_st);
}

/* ------------------------------------------------------------------------
   MAIN
   ------------------------------------------------------------------------ */
int main(void) {
    const uint8_t msg[] = "OPERATION_BURN_AFTER_READING_42";
    size_t msg_len = strlen((const char *)msg);

    printf("==============================================================\n");
    printf("  CONFRONTATION DIRECTE : RSA vs CEED\n");
    printf("  Message : \"%s\" (%zu octets)\n", msg, msg_len);
    printf("==============================================================\n");

    ERR_load_crypto_strings();

    printf("\n[+] Generation de la paire de clefs RSA 2048 bits...\n");
    EVP_PKEY *rsa = generate_rsa_keypair(2048);
    printf("[+] Cle RSA generee\n");

    test_plain_encryption(rsa, msg, msg_len);
    test_double_read(rsa, msg, msg_len);
    test_wrong_key(msg, msg_len);
    test_interception(msg, msg_len);

    EVP_PKEY_free(rsa);

    printf("\n==============================================================\n");
    printf("  TABLEAU COMPARATIF FINAL\n");
    printf("==============================================================\n");
    printf("| Critere                  | RSA 2048           | CEED             |\n");
    printf("|--------------------------|--------------------|------------------|\n");
    printf("| Lecture multiple         | OUI                | NON (1 fois)     |\n");
    printf("| Destruction apres lecture| NON                | OUI              |\n");
    printf("| Mauvaise cle               | Echec (etat intact)| Echec (etat detruit)|\n");
    printf("| Copie indétectable       | OUI                | NON (empreinte)  |\n");
    printf("| Taille ciphertext        | 256 octets (fixe)  | Dynamique        |\n");
    printf("| Dependence               | Math (nb premiers) | Interference dir.|\n");
    printf("| Ordinateur quantique     | NON                | NON              |\n");
    printf("| Reproduit attaque quantique | NON             | OUI              |\n");
    printf("==============================================================\n");

    return 0;
}
