#include "ceed.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tests_pass = 0;
static int tests_fail = 0;

#define TEST(name) printf("\n[TEST] %s ... ", name)

static void pass(void) { printf("OK\n"); tests_pass++; }
static void fail(const char *reason) { printf("ECHEC: %s\n", reason); tests_fail++; }

int main(void) {
    const uint8_t key[] = "CleSessionUltraSecrete2026Quantique!";
    const uint8_t msg[] = "OPERATION_BURN_AFTER_READING_42";
    size_t msg_len = strlen((const char *)msg);

    /* TEST 1 : Chiffrement / déchiffrement normal (bonne clé) */
    TEST("Chiffrement/dechiffrement normal");
    {
        ceed_state_t *st = NULL;
        if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) { fail("encrypt"); return 1; }
        uint8_t out[256];
        ssize_t r = ceed_decrypt(st, key, sizeof(key), out, sizeof(out));
        if (r != (ssize_t)msg_len) { fail("longueur incorrecte"); ceed_state_destroy(st); return 1; }
        out[r] = '\0';
        if (memcmp(out, msg, msg_len) != 0) { fail("contenu incorrect"); ceed_state_destroy(st); return 1; }
        if (!st->collapsed) { fail("etat non effondre"); ceed_state_destroy(st); return 1; }
        ceed_state_destroy(st);
        pass();
    }

    /* TEST 2 : Mauvaise cle -> echec et destruction */
    TEST("Mauvaise cle rejetee");
    {
        ceed_state_t *st = NULL;
        if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) { fail("encrypt"); return 1; }
        uint8_t wrong_key[] = "MauvaiseCleAttaquant!!!!!!!!!!";
        uint8_t out[256];
        ssize_t r = ceed_decrypt(st, wrong_key, sizeof(wrong_key), out, sizeof(out));
        if (r != -1) { fail("devrait retourner -1"); ceed_state_destroy(st); return 1; }
        if (!st->collapsed) { fail("etat non detruit apres mauvaise cle"); ceed_state_destroy(st); return 1; }
        ceed_state_destroy(st);
        pass();
    }

    /* TEST 3 : Double lecture impossible (effondrement irreversible) */
    TEST("Effondrement irreversible (double lecture)");
    {
        ceed_state_t *st = NULL;
        if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) { fail("encrypt"); return 1; }
        uint8_t out1[256], out2[256];
        ssize_t r1 = ceed_decrypt(st, key, sizeof(key), out1, sizeof(out1));
        if (r1 != (ssize_t)msg_len) { fail("premiere lecture"); ceed_state_destroy(st); return 1; }
        ssize_t r2 = ceed_decrypt(st, key, sizeof(key), out2, sizeof(out2));
        if (r2 != -1) { fail("deuxieme lecture devrait echouer"); ceed_state_destroy(st); return 1; }
        ceed_state_destroy(st);
        pass();
    }

    /* TEST 4 : Serialisation / deserialisation (transport reseau simule) */
    TEST("Serialization/deserialisation");
    {
        ceed_state_t *st = NULL;
        if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) { fail("encrypt"); return 1; }
        uint8_t *ser = NULL;
        size_t ser_len = 0;
        if (ceed_serialize(st, &ser, &ser_len) != 0) { fail("serialize"); ceed_state_destroy(st); return 1; }
        ceed_state_destroy(st);
        ceed_state_t *st2 = NULL;
        if (ceed_deserialize(&st2, ser, ser_len) != 0) { fail("deserialize"); free(ser); return 1; }
        free(ser);
        uint8_t out[256];
        ssize_t r = ceed_decrypt(st2, key, sizeof(key), out, sizeof(out));
        if (r != (ssize_t)msg_len) { fail("dechiffrement apres transport"); ceed_state_destroy(st2); return 1; }
        out[r] = '\0';
        if (memcmp(out, msg, msg_len) != 0) { fail("contenu apres transport"); ceed_state_destroy(st2); return 1; }
        ceed_state_destroy(st2);
        pass();
    }

    /* TEST 5 : Detection d'altération (empreinte d'interference) */
    TEST("Detection d'altération (empreinte)");
    {
        ceed_state_t *st = NULL;
        if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) { fail("encrypt"); return 1; }
        uint8_t fp1[32], fp2[32];
        ceed_fingerprint(st, fp1);
        ceed_fingerprint(st, fp2);
        if (memcmp(fp1, fp2, 32) != 0) { fail("empreinte instable sans alteration"); ceed_state_destroy(st); return 1; }
        st->re[100] *= 2.0;
        uint8_t fp3[32];
        ceed_fingerprint(st, fp3);
        if (memcmp(fp1, fp3, 32) == 0) { fail("empreinte identique apres alteration"); ceed_state_destroy(st); return 1; }
        ceed_state_destroy(st);
        pass();
    }

    /* TEST 6 : Message vide */
    TEST("Message vide");
    {
        ceed_state_t *st = NULL;
        if (ceed_encrypt(NULL, 0, key, sizeof(key), &st) != 0) { fail("encrypt vide"); return 1; }
        uint8_t out[1];
        ssize_t r = ceed_decrypt(st, key, sizeof(key), out, sizeof(out));
        if (r != 0) { fail("dechiffrement vide doit retourner 0"); ceed_state_destroy(st); return 1; }
        ceed_state_destroy(st);
        pass();
    }

    /* RESUME */
    printf("\n========================================\n");
    printf("Tests reussis : %d\n", tests_pass);
    printf("Tests eches : %d\n", tests_fail);
    printf("========================================\n");

    return (tests_fail == 0) ? 0 : 1;
}
