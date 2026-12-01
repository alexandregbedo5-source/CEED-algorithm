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
#include <time.h>

#define DEFAULT_PORT 9999
#define BACKLOG      5
#define CEED_SESSION_TIMEOUT_SEC 30   /* durée maximale d'une session client */

static volatile sig_atomic_t running = 1;

static void handle_sigint(int sig) {
    (void)sig;
    running = 0;
}

/* Timeout global de session : echeance monotone verifiee avant chaque
   operation bloquante (remplace alarm() qui ne verifiait jamais le drapeau). */
static int session_expired(struct timespec *start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - start->tv_sec) >= CEED_SESSION_TIMEOUT_SEC;
}

static void handle_client(int client_fd, const uint8_t *psk, size_t psk_len) {
    uint8_t srv_pub[CEED_X25519_KEY_SIZE] = {0};
    uint8_t srv_priv[CEED_X25519_KEY_SIZE] = {0};
    uint8_t cli_pub[CEED_X25519_KEY_SIZE] = {0};
    uint8_t shared[CEED_X25519_KEY_SIZE] = {0};
    uint8_t session_key[CEED_SESSION_KEY_SIZE] = {0};
    uint8_t auth_key[CEED_SESSION_KEY_SIZE] = {0};
    uint8_t *plain = NULL;
    ceed_state_t *st = NULL;
    size_t plain_len = 0;
    int client_result = -1;

    struct timespec session_start;
    clock_gettime(CLOCK_MONOTONIC, &session_start);

    ceed_net_set_timeout(client_fd, CEED_NET_TIMEOUT_SEC);

    if (ceed_x25519_keypair(srv_pub, srv_priv) != 0) {
        fprintf(stderr, "[CEED Serveur] Echec generation cle X25519\n");
        client_result = -1;
        goto cleanup;
    }
    if (ceed_net_send(client_fd, srv_pub, sizeof(srv_pub)) != 0) {
        fprintf(stderr, "[CEED Serveur] Echec envoi cle publique\n");
        client_result = -1;
        goto cleanup;
    }

    if (session_expired(&session_start)) {
        fprintf(stderr, "[CEED Serveur] Timeout global de session depasse\n");
        client_result = -1;
        goto cleanup;
    }

    uint8_t *cli_pub_raw = NULL;
    ssize_t cli_pub_len = ceed_net_recv(client_fd, &cli_pub_raw);
    if (cli_pub_len != CEED_X25519_KEY_SIZE || !cli_pub_raw) {
        fprintf(stderr, "[CEED Serveur] Echec reception cle publique (%zd)\n",
                cli_pub_len);
        free(cli_pub_raw);
        client_result = -1;
        goto cleanup;
    }
    memcpy(cli_pub, cli_pub_raw, CEED_X25519_KEY_SIZE);
    free(cli_pub_raw);

    if (ceed_x25519_dh(srv_priv, cli_pub, shared) != 0) {
        fprintf(stderr, "[CEED Serveur] Echec ECDH X25519 (cle invalide)\n");
        client_result = -1;
        goto cleanup;
    }
    explicit_bzero(srv_priv, sizeof(srv_priv));

    if (ceed_kex_derive_keys(shared, psk, psk_len, srv_pub, cli_pub,
                             session_key, auth_key) != 0) {
        fprintf(stderr, "[CEED Serveur] Echec KDF HKDF-SHA256\n");
        client_result = -1;
        goto cleanup;
    }
    explicit_bzero(shared, sizeof(shared));

    /* Authentification mutuelle liee au transcript X25519 */
    uint8_t srv_tag[CEED_AUTH_TAG_SIZE];
    if (ceed_kex_compute_auth_tag(auth_key, "CEED-SRV-AUTH-v2",
                                  srv_pub, cli_pub, srv_tag) != 0 ||
        ceed_net_send(client_fd, srv_tag, sizeof(srv_tag)) != 0) {
        fprintf(stderr, "[CEED Serveur] Echec envoi tag authentification\n");
        client_result = -1;
        goto cleanup;
    }

    uint8_t *cli_tag_raw = NULL;
    ssize_t cli_tag_len = ceed_net_recv(client_fd, &cli_tag_raw);
    if (cli_tag_len != CEED_AUTH_TAG_SIZE || !cli_tag_raw ||
        ceed_kex_verify_auth_tag(auth_key, "CEED-CLI-AUTH-v2",
                                 srv_pub, cli_pub, cli_tag_raw) != 0) {
        fprintf(stderr, "[CEED Serveur] Echec authentification client (PSK/MITM)\n");
        free(cli_tag_raw);
        client_result = -1;
        goto cleanup;
    }
    free(cli_tag_raw);
    explicit_bzero(auth_key, sizeof(auth_key));

    printf("[CEED Serveur] Cle de session etablie (HKDF-SHA256, %s)\n",
           (psk && psk_len > 0) ? "PSK authentifie" : "sans PSK");

    if (session_expired(&session_start)) {
        fprintf(stderr, "[CEED Serveur] Timeout global de session depasse\n");
        client_result = -1;
        goto cleanup;
    }

    /* Reception de l'etat CEED serialise (sans cle) */
    uint8_t *ser = NULL;
    ssize_t ser_len = ceed_net_recv(client_fd, &ser);
    if (ser_len <= 0 || !ser) {
        fprintf(stderr, "[CEED Serveur] Echec reception etat CEED (%zd)\n",
                ser_len);
        free(ser);
        client_result = -1;
        goto cleanup;
    }
    printf("[CEED Serveur] Recu %zd octets d'etat CEED\n", ser_len);

    if (ceed_deserialize(&st, ser, (size_t)ser_len) != 0) {
        fprintf(stderr, "[CEED Serveur] Echec deserialisation (format invalide)\n");
        free(ser);
        client_result = -1;
        goto cleanup;
    }
    free(ser);

    printf("[CEED Serveur] Deserialise OK: payload_len=%zu boosted=%zu collapsed=%d n=%zu\n",
           st->payload_len, st->boosted_count, st->collapsed, st->n);

    /* Validation de la taille avant allocation du buffer de sortie */
    if (st->payload_len > CEED_MAX_PAYLOAD_SIZE) {
        fprintf(stderr, "[CEED Serveur] Payload trop grand (%zu > %u)\n",
                st->payload_len, CEED_MAX_PAYLOAD_SIZE);
        client_result = -1;
        goto cleanup;
    }

    /* Allocation dynamique : le buffer correspond exactement au payload */
    plain_len = st->payload_len > 0 ? st->payload_len : 1;
    plain = malloc(plain_len);
    if (!plain) {
        fprintf(stderr, "[CEED Serveur] Echec allocation buffer decharge\n");
        client_result = -1;
        goto cleanup;
    }

    /* Dechiffrement AEAD destructif avec buffer correctement dimensionne */
    ssize_t pt_len = ceed_decrypt(st, session_key, sizeof(session_key),
                                  plain, plain_len);
    if (pt_len < 0) {
        fprintf(stderr, "[CEED Serveur] Echec dechiffrement AEAD CEED\n");
        client_result = -1;
        goto cleanup;
    }

    printf("[CEED Serveur] Message recu (%zd octets) - contenu non affiche (confidentialite)\n",
           pt_len);
    printf("[CEED Serveur] Etat detruit : %s\n",
           st->collapsed ? "OUI" : "NON");
    client_result = 0;

    const uint8_t ack[] = "OK";
    if (ceed_net_send(client_fd, ack, 2) != 0) {
        fprintf(stderr, "[CEED Serveur] Echec envoi accuse de reception\n");
    }

cleanup:
    explicit_bzero(srv_priv, sizeof(srv_priv));
    explicit_bzero(shared, sizeof(shared));
    explicit_bzero(session_key, sizeof(session_key));
    explicit_bzero(auth_key, sizeof(auth_key));
    if (st) {
        ceed_state_destroy(st);
        st = NULL;
    }
    if (plain) {
        explicit_bzero(plain, plain_len);
        free(plain);
        plain = NULL;
    }
    (void)client_result;
}

int main(int argc, char *argv[]) {
    int port = DEFAULT_PORT;
    const char *psk = getenv("CEED_PSK");
    int once = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc) {
            psk = argv[++i];
        } else if (strcmp(argv[i], "-1") == 0) {
            once = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [-p port] [-k psk] [-1]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Option inconnue: %s\n", argv[i]);
            return 1;
        }
    }
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Port invalide: %d\n", port);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port        = htons((uint16_t)port);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(server_fd); return 1;
    }
    if (listen(server_fd, BACKLOG) < 0) {
        perror("listen"); close(server_fd); return 1;
    }

    size_t psk_len = psk ? strlen(psk) : 0;
    if (psk_len == 0) {
        printf("[AVERTISSEMENT] Mode sans PSK : echange X25519 vulnerable aux attaques MITM actives.\n");
    }
    printf("[CEED Serveur] Ecoute sur le port %d (%s)\n",
           port, once ? "mode 1 connexion" : "Ctrl+C pour arreter");

    while (running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(server_fd, (struct sockaddr *)&client_addr,
                               &client_len);
        if (client_fd < 0) {
            if (!running) break;
            perror("accept");
            continue;
        }

        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, client_ip, sizeof(client_ip));
        printf("[CEED Serveur] Connexion de %s:%d\n",
               client_ip, ntohs(client_addr.sin_port));

        handle_client(client_fd, (const uint8_t *)psk, psk_len);
        close(client_fd);
        printf("[CEED Serveur] Connexion terminee\n\n");

        if (once) break;
    }

    close(server_fd);
    printf("[CEED Serveur] Arret\n");
    return 0;
}
