#include "ceed_net.h"
#include "ceed.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define DEFAULT_PORT 9999

int main(int argc, char *argv[]) {
    const char *host = "127.0.0.1";
    const char *msg  = "OPERATION_BURN_AFTER_READING_42";
    const char *psk  = getenv("CEED_PSK");
    int port = DEFAULT_PORT;

    int pos = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc) {
            psk = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [-p port] [-k psk] [host] [message]\n", argv[0]);
            return 0;
        } else if (pos == 0) {
            host = argv[i];
            pos++;
        } else if (pos == 1) {
            msg = argv[i];
            pos++;
        } else {
            fprintf(stderr, "Argument inattendu: %s\n", argv[i]);
            return 1;
        }
    }
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Port invalide: %d\n", port);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);

    size_t msg_len = strlen(msg);
    size_t psk_len = psk ? strlen(psk) : 0;
    if (psk_len == 0) {
        printf("[AVERTISSEMENT] Mode sans PSK : echange X25519 vulnerable aux attaques MITM actives.\n");
    }

    printf("[CEED Client] Connexion a %s:%d\n", host, port);
    printf("[CEED Client] Message a envoyer : \"%s\" (%zu octets)\n", msg, msg_len);

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return 1; }
    ceed_net_set_timeout(sock, CEED_NET_TIMEOUT_SEC);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) <= 0) {
        fprintf(stderr, "[CEED Client] Adresse invalide: %s\n", host);
        close(sock);
        return 1;
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(sock);
        return 1;
    }

    int rc = 1;
    uint8_t srv_pub[CEED_X25519_KEY_SIZE] = {0};
    uint8_t cli_pub[CEED_X25519_KEY_SIZE] = {0};
    uint8_t cli_priv[CEED_X25519_KEY_SIZE] = {0};
    uint8_t shared[CEED_X25519_KEY_SIZE] = {0};
    uint8_t session_key[CEED_SESSION_KEY_SIZE] = {0};
    uint8_t auth_key[CEED_SESSION_KEY_SIZE] = {0};

    uint8_t *srv_pub_raw = NULL;
    ssize_t srv_pub_len = ceed_net_recv(sock, &srv_pub_raw);
    if (srv_pub_len != CEED_X25519_KEY_SIZE || !srv_pub_raw) {
        fprintf(stderr, "[CEED Client] Echec reception cle publique (%zd)\n",
                srv_pub_len);
        free(srv_pub_raw);
        goto cleanup;
    }
    memcpy(srv_pub, srv_pub_raw, CEED_X25519_KEY_SIZE);
    free(srv_pub_raw);

    if (ceed_x25519_keypair(cli_pub, cli_priv) != 0 ||
        ceed_net_send(sock, cli_pub, sizeof(cli_pub)) != 0) {
        fprintf(stderr, "[CEED Client] Echec echange cle publique X25519\n");
        goto cleanup;
    }

    if (ceed_x25519_dh(cli_priv, srv_pub, shared) != 0) {
        fprintf(stderr, "[CEED Client] Echec ECDH X25519 (cle invalide)\n");
        goto cleanup;
    }
    explicit_bzero(cli_priv, sizeof(cli_priv));

    if (ceed_kex_derive_keys(shared, (const uint8_t *)psk, psk_len,
                             srv_pub, cli_pub, session_key, auth_key) != 0) {
        fprintf(stderr, "[CEED Client] Echec KDF HKDF-SHA256\n");
        goto cleanup;
    }
    explicit_bzero(shared, sizeof(shared));

    /* Vérification d'authentification mutuelle */
    uint8_t *srv_tag_raw = NULL;
    ssize_t srv_tag_len = ceed_net_recv(sock, &srv_tag_raw);
    if (srv_tag_len != CEED_AUTH_TAG_SIZE || !srv_tag_raw ||
        ceed_kex_verify_auth_tag(auth_key, "CEED-SRV-AUTH-v2",
                                 srv_pub, cli_pub, srv_tag_raw) != 0) {
        fprintf(stderr, "[CEED Client] Echec authentification serveur (PSK/MITM)\n");
        free(srv_tag_raw);
        goto cleanup;
    }
    free(srv_tag_raw);

    uint8_t cli_tag[CEED_AUTH_TAG_SIZE];
    if (ceed_kex_compute_auth_tag(auth_key, "CEED-CLI-AUTH-v2",
                                  srv_pub, cli_pub, cli_tag) != 0 ||
        ceed_net_send(sock, cli_tag, sizeof(cli_tag)) != 0) {
        fprintf(stderr, "[CEED Client] Echec envoi tag authentification\n");
        goto cleanup;
    }
    explicit_bzero(auth_key, sizeof(auth_key));

    printf("[CEED Client] Cle de session etablie (HKDF-SHA256, %s)\n",
           psk_len > 0 ? "PSK authentifie" : "sans PSK");

    /* Chiffrement CEED (ChaCha20-Poly1305 + interférence) */
    ceed_state_t *st = NULL;
    if (ceed_encrypt((const uint8_t *)msg, msg_len,
                     session_key, sizeof(session_key), &st) != 0) {
        fprintf(stderr, "[CEED Client] Echec chiffrement CEED\n");
        goto cleanup;
    }

    uint8_t *ser = NULL;
    size_t ser_len = 0;
    if (ceed_serialize(st, &ser, &ser_len) != 0) {
        fprintf(stderr, "[CEED Client] Echec serialisation\n");
        ceed_state_destroy(st);
        goto cleanup;
    }
    ceed_state_destroy(st);

    printf("[CEED Client] Etat CEED serialize : %zu octets\n", ser_len);

    if (ceed_net_send(sock, ser, ser_len) != 0) {
        fprintf(stderr, "[CEED Client] Echec envoi etat CEED\n");
        free(ser);
        goto cleanup;
    }
    free(ser);
    printf("[CEED Client] Etat envoye au serveur\n");

    uint8_t *ack_raw = NULL;
    ssize_t ack_len = ceed_net_recv(sock, &ack_raw);
    if (ack_len == 2 && ack_raw && memcmp(ack_raw, "OK", 2) == 0) {
        printf("[CEED Client] Accuse de reception recu du serveur\n");
        rc = 0;
    } else {
        printf("[CEED Client] Pas d'accuse de reception valide\n");
    }
    free(ack_raw);

cleanup:
    explicit_bzero(cli_priv, sizeof(cli_priv));
    explicit_bzero(shared, sizeof(shared));
    explicit_bzero(session_key, sizeof(session_key));
    explicit_bzero(auth_key, sizeof(auth_key));
    close(sock);
    printf("[CEED Client] Termine\n");
    return rc;
}
