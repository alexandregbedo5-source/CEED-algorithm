#include "ceed.h"
#include "ceed_disk.h"
#include "ceed_multi.h"
#include "ceed_net.h"
#include "x25519_pure.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int tests_pass = 0;
static int tests_fail = 0;

#define TEST(name) printf("[TEST] %-56s ", name)
#define FAIL(reason) do { printf("ECHEC: %s\n", reason); tests_fail++; return; } while (0)
#define PASS() do { printf("OK\n"); tests_pass++; } while (0)

static int contains_bytes(const uint8_t *haystack, size_t hlen,
                          const uint8_t *needle, size_t nlen) {
    if (nlen == 0 || hlen < nlen) return 0;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (memcmp(haystack + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static void put_u64_be(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++)
        dst[i] = (uint8_t)((v >> (56 - i * 8)) & 0xFF);
}

static void put_f64_be(uint8_t *dst, double d) {
    uint64_t bits = 0;
    memcpy(&bits, &d, sizeof(bits));
    put_u64_be(dst, bits);
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t expected_len) {
    if (strlen(hex) != expected_len * 2) return -1;
    for (size_t i = 0; i < expected_len; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* 1. Chiffrement / dechiffrement normal + effacement memoire */
static void test_normal_encrypt_decrypt(void) {
    TEST("1. AEAD ChaCha20-Poly1305 + effacement memoire");
    const uint8_t key[] = "CleSessionUltraSecrete2026Quantique!";
    const uint8_t msg[] = "OPERATION_BURN_AFTER_READING_42";
    size_t msg_len = strlen((const char *)msg);

    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("encrypt");

    uint8_t out[256] = {0};
    ssize_t r = ceed_decrypt(st, key, sizeof(key), out, sizeof(out));
    if (r != (ssize_t)msg_len) { ceed_state_destroy(st); FAIL("longueur"); }
    if (memcmp(out, msg, msg_len) != 0) { ceed_state_destroy(st); FAIL("contenu"); }
    if (!st->collapsed) { ceed_state_destroy(st); FAIL("non effondre"); }

    for (size_t i = 0; i < st->payload_len; i++) {
        if (st->payload[i] != 0) { ceed_state_destroy(st); FAIL("payload non efface"); }
    }
    for (size_t i = 0; i < st->n; i++) {
        if (st->re[i] != 0.0 || st->im[i] != 0.0) {
            ceed_state_destroy(st); FAIL("amplitudes non effacees");
        }
    }
    ceed_state_destroy(st);
    PASS();
}

/* 2. Mauvaise cle rejetee + destruction */
static void test_wrong_key(void) {
    TEST("2. Mauvaise cle rejetee et etat detruit");
    const uint8_t key[] = "CleSessionUltraSecrete2026Quantique!";
    const uint8_t wrong_key[] = "MauvaiseCleAttaquant!!!!!!!!!!";
    const uint8_t msg[] = "SECRET_MESSAGE";

    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, sizeof(msg) - 1, key, sizeof(key), &st) != 0) FAIL("encrypt");

    uint8_t out[64];
    ssize_t r = ceed_decrypt(st, wrong_key, sizeof(wrong_key), out, sizeof(out));
    if (r != -1) { ceed_state_destroy(st); FAIL("aurait du echouer"); }
    if (!st->collapsed) { ceed_state_destroy(st); FAIL("etat non detruit"); }
    ceed_state_destroy(st);
    PASS();
}

/* 3. Double lecture impossible */
static void test_double_read(void) {
    TEST("3. Double lecture impossible (effondrement)");
    const uint8_t key[] = "CleSessionUltraSecrete2026Quantique!";
    const uint8_t msg[] = "ONE_TIME_SECRET";

    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, sizeof(msg) - 1, key, sizeof(key), &st) != 0) FAIL("encrypt");

    uint8_t out1[64], out2[64];
    if (ceed_decrypt(st, key, sizeof(key), out1, sizeof(out1)) != (ssize_t)(sizeof(msg) - 1)) {
        ceed_state_destroy(st); FAIL("1ere lecture");
    }
    if (ceed_decrypt(st, key, sizeof(key), out2, sizeof(out2)) != -1) {
        ceed_state_destroy(st); FAIL("2eme lecture devrait echouer");
    }
    ceed_state_destroy(st);
    PASS();
}

/* 4. Serialisation v3 : pas de cle exposee + MAC present */
static void test_serialization_no_key_leak(void) {
    TEST("4. Serialisation v3 sans fuite de cle");
    const uint8_t key[] = "CleSuperSecreteNeJamaisSerialiser!";
    const uint8_t msg[] = "PayloadConfidentielEnTransit";
    size_t msg_len = strlen((const char *)msg);

    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("encrypt");

    uint8_t *ser = NULL;
    size_t ser_len = 0;
    if (ceed_serialize(st, &ser, &ser_len) != 0) {
        ceed_state_destroy(st); FAIL("serialize");
    }
    ceed_state_destroy(st);

    if (ser_len < 5 || memcmp(ser, CEED_FORMAT_MAGIC, 4) != 0 ||
        ser[4] != CEED_FORMAT_VERSION) {
        free(ser); FAIL("magic/version");
    }
    if (contains_bytes(ser, ser_len, key, sizeof(key) - 1)) {
        free(ser); FAIL("fuite de cle dans buffer serialise");
    }

    ceed_state_t *st2 = NULL;
    if (ceed_deserialize(&st2, ser, ser_len) != 0) { free(ser); FAIL("deserialize"); }
    free(ser);

    if (st2->key != NULL || st2->key_len != 0) {
        ceed_state_destroy(st2); FAIL("cle non nulle apres deserialisation");
    }

    /* Mauvaise cle sans set_key -> doit echouer via MAC/AEAD et effondrer */
    ceed_state_t *st_copy = NULL;
    uint8_t *ser2 = NULL;
    size_t ser2_len = 0;
    if (ceed_serialize(st2, &ser2, &ser2_len) != 0 ||
        ceed_deserialize(&st_copy, ser2, ser2_len) != 0) {
        free(ser2); ceed_state_destroy(st2); FAIL("re-serialize");
    }
    free(ser2);

    uint8_t wrong[] = "AutreCleAttaquant";
    uint8_t out[128];
    if (ceed_decrypt(st_copy, wrong, sizeof(wrong), out, sizeof(out)) != -1 ||
        !st_copy->collapsed) {
        ceed_state_destroy(st_copy); ceed_state_destroy(st2);
        FAIL("mauvaise cle apres deserialisation");
    }
    ceed_state_destroy(st_copy);

    /* Bonne cle sans set_key -> doit reussir via AEAD */
    ssize_t r = ceed_decrypt(st2, key, sizeof(key), out, sizeof(out));
    if (r != (ssize_t)msg_len || memcmp(out, msg, msg_len) != 0) {
        ceed_state_destroy(st2); FAIL("decrypt sans set_key");
    }
    ceed_state_destroy(st2);
    PASS();
}

/* 5. Message vide : authentifie meme apres deserialisation */
static void test_empty_message_auth(void) {
    TEST("5. Message vide authentifie apres deserialisation");
    const uint8_t key[] = "CleTestMessageVide";
    const uint8_t wrong[] = "CleErroneeMessageVide";

    ceed_state_t *st = NULL;
    if (ceed_encrypt(NULL, 0, key, sizeof(key), &st) != 0) FAIL("encrypt vide");

    uint8_t *ser = NULL;
    size_t ser_len = 0;
    if (ceed_serialize(st, &ser, &ser_len) != 0) {
        ceed_state_destroy(st); FAIL("serialize");
    }
    ceed_state_destroy(st);

    /* Tentative avec mauvaise cle sur message vide deserialise */
    ceed_state_t *st_bad = NULL;
    if (ceed_deserialize(&st_bad, ser, ser_len) != 0) { free(ser); FAIL("deser1"); }
    uint8_t out[4];
    if (ceed_decrypt(st_bad, wrong, sizeof(wrong), out, sizeof(out)) != -1 ||
        !st_bad->collapsed) {
        free(ser); ceed_state_destroy(st_bad); FAIL("message vide accepte mauvaise cle");
    }
    ceed_state_destroy(st_bad);

    /* Lecture legitime */
    ceed_state_t *st_ok = NULL;
    if (ceed_deserialize(&st_ok, ser, ser_len) != 0) { free(ser); FAIL("deser2"); }
    free(ser);
    if (ceed_decrypt(st_ok, key, sizeof(key), out, sizeof(out)) != 0 ||
        !st_ok->collapsed) {
        ceed_state_destroy(st_ok); FAIL("decrypt vide legitime");
    }
    ceed_state_destroy(st_ok);
    PASS();
}

/* 6. Detection d'alteration (MAC, ciphertext, tag, nonce, amplitudes, NaN) */
static void test_tamper_detection(void) {
    TEST("6. Detection alteration (MAC + AEAD + NaN)");
    const uint8_t key[] = "CleTamperTest2026!";
    const uint8_t msg[] = "IntegriteCritique";
    size_t msg_len = strlen((const char *)msg);

    /* 6a. Alteration ciphertext */
    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("enc1");
    st->payload[0] ^= 0xFF;
    uint8_t out[64];
    if (ceed_decrypt(st, key, sizeof(key), out, sizeof(out)) != -1 || !st->collapsed) {
        ceed_state_destroy(st); FAIL("tamper ciphertext");
    }
    ceed_state_destroy(st);

    /* 6b. Alteration tag Poly1305 */
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("enc2");
    st->tag[0] ^= 0x01;
    if (ceed_decrypt(st, key, sizeof(key), out, sizeof(out)) != -1 || !st->collapsed) {
        ceed_state_destroy(st); FAIL("tamper tag");
    }
    ceed_state_destroy(st);

    /* 6c. Alteration nonce */
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("enc3");
    st->nonce[0] ^= 0x80;
    if (ceed_decrypt(st, key, sizeof(key), out, sizeof(out)) != -1 || !st->collapsed) {
        ceed_state_destroy(st); FAIL("tamper nonce");
    }
    ceed_state_destroy(st);

    /* 6d. Alteration d'un indice booste (couvert par le MAC) */
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("enc4");
    if (st->boosted_count == 0) { ceed_state_destroy(st); FAIL("pas d'indice booste"); }
    st->boosted_indices[0] = (st->boosted_indices[0] + 1) % st->n;
    if (ceed_decrypt(st, key, sizeof(key), out, sizeof(out)) != -1 || !st->collapsed) {
        ceed_state_destroy(st); FAIL("tamper boosted index");
    }
    ceed_state_destroy(st);

    /* 6e. Injection NaN en memoire */
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("enc5");
    size_t bidx = st->boosted_indices[0];
    st->re[bidx] = NAN;
    if (ceed_decrypt(st, key, sizeof(key), out, sizeof(out)) != -1 || !st->collapsed) {
        ceed_state_destroy(st); FAIL("NaN bypass");
    }
    ceed_state_destroy(st);
    PASS();
}

/* 7. Validation stricte a la deserialisation (format v3) */
static void test_deserialization_fuzz_reject(void) {
    TEST("7. Rejet buffers malformes / overflow / NaN / trailing");
    const uint8_t key[] = "CleDeserialValidation!";
    const uint8_t msg[] = "ABCD";

    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, 4, key, sizeof(key), &st) != 0) FAIL("enc");
    uint8_t *ser = NULL;
    size_t ser_len = 0;
    if (ceed_serialize(st, &ser, &ser_len) != 0) {
        ceed_state_destroy(st); FAIL("ser");
    }
    ceed_state_destroy(st);

    /* Offset des indices boostes dans le format v3 :
       magic(4) + version(1) + n(8) + payload_len(8) + boosted_count(8) + collapsed(1)
       + fingerprint(32) + mac(32) + nonce(12) + tag(16) + payload(4)
       = 4+1+8+8+8+1+32+32+12+16+4 = 126 */
    size_t idx_off = 126;

    ceed_state_t *bad = NULL;

    /* 7a. Buffer trop court */
    uint8_t short_buf[16] = {0};
    if (ceed_deserialize(&bad, short_buf, sizeof(short_buf)) == 0) FAIL("short");

    /* 7b. Mauvais magic */
    uint8_t *copy = malloc(ser_len + 16);
    if (!copy) { free(ser); FAIL("malloc"); }
    memcpy(copy, ser, ser_len);
    copy[0] = 'X';
    if (ceed_deserialize(&bad, copy, ser_len) == 0) { free(copy); free(ser); FAIL("magic"); }

    /* 7c. Mauvaise version */
    memcpy(copy, ser, ser_len);
    copy[4] = 99;
    if (ceed_deserialize(&bad, copy, ser_len) == 0) { free(copy); free(ser); FAIL("version"); }

    /* 7d. Dimension invalide */
    memcpy(copy, ser, ser_len);
    put_u64_be(copy + 5, 16);
    if (ceed_deserialize(&bad, copy, ser_len) == 0) { free(copy); free(ser); FAIL("dim"); }

    /* 7e. payload_len demesure / overflow */
    memcpy(copy, ser, ser_len);
    put_u64_be(copy + 13, UINT64_MAX);
    if (ceed_deserialize(&bad, copy, ser_len) == 0) { free(copy); free(ser); FAIL("overflow"); }

    /* 7f. boosted_count > payload_len */
    memcpy(copy, ser, ser_len);
    put_u64_be(copy + 21, 99);
    if (ceed_deserialize(&bad, copy, ser_len) == 0) { free(copy); free(ser); FAIL("boosted_count"); }

    /* 7g. collapsed invalide (>1) */
    memcpy(copy, ser, ser_len);
    copy[29] = 2;
    if (ceed_deserialize(&bad, copy, ser_len) == 0) { free(copy); free(ser); FAIL("collapsed"); }

    /* 7h. Octets excédentaires en fin de buffer */
    memcpy(copy, ser, ser_len);
    copy[ser_len] = 0xAA;
    if (ceed_deserialize(&bad, copy, ser_len + 1) == 0) { free(copy); free(ser); FAIL("trailing"); }

    /* 7i. Troncature */
    if (ceed_deserialize(&bad, ser, ser_len - 1) == 0) { free(copy); free(ser); FAIL("truncated"); }

    /* 7j. Indice booste hors bornes (>= CEED_STATE_DIM) */
    memcpy(copy, ser, ser_len);
    put_u64_be(copy + idx_off, CEED_STATE_DIM);
    if (ceed_deserialize(&bad, copy, ser_len) == 0) { free(copy); free(ser); FAIL("oob index"); }

    /* 7k. Injection NaN dans re[0] serialise */
    memcpy(copy, ser, ser_len);
    /* re commence apres : header + payload + boosted_indices + ... */
    /* Offset approx : 126 + 8 (index) + n*8 (re) ... on teste le premier double de re */
    /* Le tableau re commence a l'offset : FIXED_HEADER_SIZE + payload_len + boosted_count*8 */
    size_t header_with_payload = 126 + 4; /* header v3 + payload de 4 octets */
    size_t re_off2 = header_with_payload + 1 * 8; /* premier double de re */
    put_f64_be(copy + re_off2, NAN);
    if (ceed_deserialize(&bad, copy, ser_len) == 0) { free(copy); free(ser); FAIL("NaN deser"); }

    free(copy);
    free(ser);
    PASS();
}

/* 8. Stockage disque : binaire portable v3, 0600, O_NOFOLLOW, destruction */
static void test_disk_persistence(void) {
    TEST("8. Disque: portable v3, 0600, sans cle, unlink sur lecture/echec");
    const uint8_t key[] = "CleDisqueSuperSecrete!";
    const uint8_t wrong[] = "CleDisqueMauvaise!";
    const uint8_t msg[] = "MessageSecretSurDisque";
    size_t msg_len = strlen((const char *)msg);

    char path[128], link_path[128];
    snprintf(path, sizeof(path), "/tmp/ceed_test_%d.bin", (int)getpid());
    snprintf(link_path, sizeof(link_path), "/tmp/ceed_link_%d.bin", (int)getpid());
    unlink(path);
    unlink(link_path);

    /* 8a. Ecriture + verification permissions + verification absence cle/clair */
    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("enc");
    if (ceed_disk_write(st, path) != 0) { ceed_state_destroy(st); FAIL("disk_write"); }
    ceed_state_destroy(st);

    struct stat sb;
    if (stat(path, &sb) != 0 || (sb.st_mode & 0777) != 0600) {
        unlink(path); FAIL("permissions != 0600");
    }

    FILE *f = fopen(path, "rb");
    if (!f) { unlink(path); FAIL("fopen"); }
    uint8_t *disk_buf = malloc((size_t)sb.st_size);
    if (!disk_buf || fread(disk_buf, 1, (size_t)sb.st_size, f) != (size_t)sb.st_size) {
        fclose(f); free(disk_buf); unlink(path); FAIL("fread");
    }
    fclose(f);
    if (contains_bytes(disk_buf, (size_t)sb.st_size, key, sizeof(key) - 1) ||
        contains_bytes(disk_buf, (size_t)sb.st_size, msg, msg_len)) {
        free(disk_buf); unlink(path); FAIL("cle ou clair present sur disque");
    }
    free(disk_buf);

    /* 8b. Rejet des liens symboliques */
    uint8_t out[128];
    if (symlink(path, link_path) == 0) {
        if (ceed_disk_read(link_path, key, sizeof(key), out, sizeof(out)) != -1) {
            unlink(link_path); unlink(path); FAIL("symlink accepte");
        }
        unlink(link_path);
    }

    /* 8c. Lecture valide -> restitue message et supprime le fichier */
    ssize_t r = ceed_disk_read(path, key, sizeof(key), out, sizeof(out));
    if (r != (ssize_t)msg_len || memcmp(out, msg, msg_len) != 0) {
        unlink(path); FAIL("disk_read");
    }
    if (access(path, F_OK) == 0) { unlink(path); FAIL("fichier non supprime"); }
    if (ceed_disk_read(path, key, sizeof(key), out, sizeof(out)) != -1) FAIL("double read");

    /* 8d. Mauvaise cle sur disque -> echoue et supprime le fichier */
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) FAIL("enc2");
    if (ceed_disk_write(st, path) != 0) { ceed_state_destroy(st); FAIL("write2"); }
    ceed_state_destroy(st);
    if (ceed_disk_read(path, wrong, sizeof(wrong), out, sizeof(out)) != -1) {
        unlink(path); FAIL("wrong key disk");
    }
    if (access(path, F_OK) == 0) { unlink(path); FAIL("fichier non detruit apres echec"); }
    PASS();
}

/* 9. Multi-destinataires */
static void test_multi_recipient(void) {
    TEST("9. Multi-destinataires: 3 dest., ordre quelconque, destruction");
    const uint8_t k1[] = "CleAlice_12345678901234567890!!";
    const uint8_t k2[] = "CleBob__12345678901234567890!!";
    const uint8_t k3[] = "CleCharlie12345678901234567890!";
    const uint8_t m1[] = "MsgAlice";
    const uint8_t m2[] = "MsgBobLongerMessage";
    const uint8_t m3[] = "";

    const uint8_t *keys[]  = { k1, k2, k3 };
    const size_t klens[]   = { sizeof(k1), sizeof(k2), sizeof(k3) };
    const uint8_t *msgs[]  = { m1, m2, m3 };
    const size_t mlens[]   = { strlen((const char *)m1), strlen((const char *)m2), 0 };

    ceed_state_t *st = NULL;
    if (ceed_encrypt_multi(keys, klens, msgs, mlens, 3, &st) != 0) FAIL("enc_multi");
    if (ceed_multi_remaining(st) != 3) { ceed_state_destroy(st); FAIL("rem 3"); }

    /* La serialisation multi n'est pas supportee */
    uint8_t *ser = NULL;
    size_t ser_len = 0;
    if (ceed_serialize(st, &ser, &ser_len) == 0) {
        free(ser); ceed_state_destroy(st); FAIL("serialize multi devrait echouer");
    }

    uint8_t out[128];
    if (ceed_decrypt_multi(st, k2, sizeof(k2), out, sizeof(out)) != (ssize_t)mlens[1] ||
        memcmp(out, m2, mlens[1]) != 0) {
        ceed_state_destroy(st); FAIL("decrypt Bob");
    }
    if (ceed_multi_remaining(st) != 2) { ceed_state_destroy(st); FAIL("rem 2"); }

    if (ceed_decrypt_multi(st, k3, sizeof(k3), out, sizeof(out)) != 0) {
        ceed_state_destroy(st); FAIL("decrypt Charlie vide");
    }
    if (ceed_decrypt_multi(st, k1, sizeof(k1), out, sizeof(out)) != (ssize_t)mlens[0] ||
        memcmp(out, m1, mlens[0]) != 0) {
        ceed_state_destroy(st); FAIL("decrypt Alice");
    }
    if (ceed_multi_remaining(st) != 0 || !st->collapsed) {
        ceed_state_destroy(st); FAIL("final collapse");
    }
    ceed_state_destroy(st);

    /* Mauvaise cle sur multi -> effondrement total */
    if (ceed_encrypt_multi(keys, klens, msgs, mlens, 2, &st) != 0) FAIL("enc_multi2");
    uint8_t fake[] = "FakeKeyNotARecipient";
    if (ceed_decrypt_multi(st, fake, sizeof(fake), out, sizeof(out)) != -1 ||
        !st->collapsed) {
        ceed_state_destroy(st); FAIL("fake key multi");
    }
    ceed_state_destroy(st);
    PASS();
}

/* 10. Reseau : framing, limite anti-DoS et en-tete tronque */
static void test_network_framing_and_bounds(void) {
    TEST("10. Reseau: socketpair, rejet DoS >16MiB et header tronque");
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) FAIL("socketpair");

    const uint8_t payload[] = "PacketCEED";
    if (ceed_net_send(fds[0], payload, sizeof(payload)) != 0) {
        close(fds[0]); close(fds[1]); FAIL("net_send");
    }
    uint8_t *recvd = NULL;
    ssize_t r = ceed_net_recv(fds[1], &recvd);
    if (r != (ssize_t)sizeof(payload) || !recvd ||
        memcmp(recvd, payload, sizeof(payload)) != 0) {
        free(recvd); close(fds[0]); close(fds[1]); FAIL("net_recv");
    }
    free(recvd);

    /* En-tete annonçant 0xFFFFFFFF octets (DoS) */
    uint8_t dos_hdr[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    if (write(fds[0], dos_hdr, 4) != 4) {
        close(fds[0]); close(fds[1]); FAIL("write dos_hdr");
    }
    if (ceed_net_recv(fds[1], &recvd) != -1 || recvd != NULL) {
        free(recvd); close(fds[0]); close(fds[1]); FAIL("DoS non rejete");
    }
    close(fds[0]); close(fds[1]);

    /* En-tete tronque (2 octets puis EOF) */
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) FAIL("socketpair2");
    uint8_t partial[2] = { 0x00, 0x01 };
    if (write(fds[0], partial, 2) != 2) {
        close(fds[0]); close(fds[1]); FAIL("write partial");
    }
    close(fds[0]);
    if (ceed_net_recv(fds[1], &recvd) != -1) {
        free(recvd); close(fds[1]); FAIL("partial header accepte");
    }
    close(fds[1]);
    PASS();
}

/* 11. X25519 (RFC 7748 + OpenSSL + point nul) + HKDF (RFC 5869) + PSK Auth */
static void test_kex_hkdf_and_x25519(void) {
    TEST("11. X25519 RFC7748 + HKDF RFC5869 + Auth PSK/MITM");

    /* RFC 7748 Section 6.1 vecteur officiel */
    uint8_t a_priv[32], a_pub_exp[32], b_priv[32], b_pub_exp[32], shared_exp[32];
    if (hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_priv, 32) ||
        hex_to_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", a_pub_exp, 32) ||
        hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b_priv, 32) ||
        hex_to_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", b_pub_exp, 32) ||
        hex_to_bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", shared_exp, 32)) {
        FAIL("hex parse");
    }

    uint8_t a_pub[32], b_pub[32], shared_pure[32], shared_ossl[32];
    if (x25519_public_from_secret(a_pub, a_priv) != 0 ||
        x25519_public_from_secret(b_pub, b_priv) != 0 ||
        memcmp(a_pub, a_pub_exp, 32) != 0 ||
        memcmp(b_pub, b_pub_exp, 32) != 0) {
        FAIL("x25519_pure pubkey RFC7748");
    }
    if (x25519_dh(shared_pure, b_pub, a_priv) != 0 ||
        memcmp(shared_pure, shared_exp, 32) != 0) {
        FAIL("x25519_pure DH RFC7748");
    }
    if (ceed_x25519_dh(a_priv, b_pub, shared_ossl) != 0 ||
        memcmp(shared_ossl, shared_exp, 32) != 0) {
        FAIL("OpenSSL X25519 DH RFC7748");
    }

    /* Point d'ordre faible tout a zero -> rejete */
    uint8_t zero_point[32] = {0}, bad_shared[32];
    if (ceed_x25519_dh(a_priv, zero_point, bad_shared) == 0 ||
        x25519_dh(bad_shared, zero_point, a_priv) == 0) {
        FAIL("point ordre faible accepte");
    }

    /* HKDF-SHA256 RFC 5869 Test Case 1 */
    uint8_t ikm[22], salt[13], info[10], okm_exp[42], okm[42];
    if (hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm, 22) ||
        hex_to_bytes("000102030405060708090a0b0c", salt, 13) ||
        hex_to_bytes("f0f1f2f3f4f5f6f7f8f9", info, 10) ||
        hex_to_bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", okm_exp, 42)) {
        FAIL("hkdf hex");
    }
    if (ceed_hkdf_sha256(ikm, 22, salt, 13, info, 10, okm, 42) != 0 ||
        memcmp(okm, okm_exp, 42) != 0) {
        FAIL("HKDF RFC5869");
    }

    /* Derivation de session + verification PSK / rejet MITM */
    const uint8_t psk_ok[]  = "SecretPrePartage2026";
    const uint8_t psk_bad[] = "MauvaisSecretMITM!";
    uint8_t sess1[32], auth1[32], sess2[32], auth2[32], tag[32];
    if (ceed_kex_derive_keys(shared_ossl, psk_ok, sizeof(psk_ok),
                             a_pub, b_pub, sess1, auth1) != 0 ||
        ceed_kex_derive_keys(shared_ossl, psk_bad, sizeof(psk_bad),
                             a_pub, b_pub, sess2, auth2) != 0) {
        FAIL("kex_derive_keys");
    }
    if (ceed_kex_compute_auth_tag(auth1, "CEED-SRV-AUTH-v2", a_pub, b_pub, tag) != 0)
        FAIL("compute_auth_tag");
    if (ceed_kex_verify_auth_tag(auth1, "CEED-SRV-AUTH-v2", a_pub, b_pub, tag) != 0)
        FAIL("verify_auth_tag legitime");
    if (ceed_kex_verify_auth_tag(auth2, "CEED-SRV-AUTH-v2", a_pub, b_pub, tag) == 0)
        FAIL("mauvais PSK accepte");

    /* Alteration transcript -> rejet */
    uint8_t b_pub_tampered[32];
    memcpy(b_pub_tampered, b_pub, 32);
    b_pub_tampered[0] ^= 1;
    if (ceed_kex_verify_auth_tag(auth1, "CEED-SRV-AUTH-v2", a_pub, b_pub_tampered, tag) == 0)
        FAIL("transcript altere accepte");
    PASS();
}

/* 12. Message volumineux (64 KiB) + buffer de sortie insuffisant */
static void test_large_payload_and_out_bounds(void) {
    TEST("12. Payload 64 KiB + rejet out_max insuffisant");
    const uint8_t key[] = "ClePayloadVolumineux64KiB!";
    const size_t len = 65536;
    uint8_t *msg = malloc(len);
    uint8_t *out = malloc(len);
    if (!msg || !out) { free(msg); free(out); FAIL("malloc"); }
    for (size_t i = 0; i < len; i++) msg[i] = (uint8_t)((i * 131 + 17) & 0xFF);

    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, len, key, sizeof(key), &st) != 0) {
        free(msg); free(out); FAIL("encrypt 64K");
    }
    uint8_t *ser = NULL;
    size_t ser_len = 0;
    if (ceed_serialize(st, &ser, &ser_len) != 0) {
        ceed_state_destroy(st); free(msg); free(out); FAIL("ser 64K");
    }
    ceed_state_destroy(st);

    ceed_state_t *st2 = NULL;
    if (ceed_deserialize(&st2, ser, ser_len) != 0) {
        free(ser); free(msg); free(out); FAIL("deser 64K");
    }
    free(ser);

    if (ceed_decrypt(st2, key, sizeof(key), out, len) != (ssize_t)len ||
        memcmp(out, msg, len) != 0) {
        ceed_state_destroy(st2); free(msg); free(out); FAIL("decrypt 64K");
    }
    ceed_state_destroy(st2);

    /* out_max insuffisant */
    if (ceed_encrypt(msg, 128, key, sizeof(key), &st) != 0) {
        free(msg); free(out); FAIL("enc small");
    }
    if (ceed_decrypt(st, key, sizeof(key), out, 64) != -1 || !st->collapsed) {
        ceed_state_destroy(st); free(msg); free(out); FAIL("out_max petit");
    }
    ceed_state_destroy(st);
    free(msg);
    free(out);
    PASS();
}

int main(void) {
    printf("==============================================================\n");
    printf("  SUITE DE TESTS CEED v3 (Unitaire + Securite + Protocole)\n");
    printf("==============================================================\n\n");

    test_normal_encrypt_decrypt();
    test_wrong_key();
    test_double_read();
    test_serialization_no_key_leak();
    test_empty_message_auth();
    test_tamper_detection();
    test_deserialization_fuzz_reject();
    test_disk_persistence();
    test_multi_recipient();
    test_network_framing_and_bounds();
    test_kex_hkdf_and_x25519();
    test_large_payload_and_out_bounds();

    printf("\n==============================================================\n");
    printf("  Resultat : %d reussis, %d echoues\n", tests_pass, tests_fail);
    printf("==============================================================\n");
    return (tests_fail == 0) ? 0 : 1;
}
