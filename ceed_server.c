#include "ceed_net.h"
#include "ceed.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>

#define PORT 9999
#define BACKLOG 5

static volatile int running = 1;

static void handle_sigint(int sig) { (void)sig; running = 0; }

int main(void) {
    signal(SIGINT, handle_sigint);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(PORT);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(server_fd); return 1;
    }
    if (listen(server_fd, BACKLOG) < 0) {
        perror("listen"); close(server_fd); return 1;
    }

    printf("[CEED Serveur] Ecoute sur le port %d (Ctrl+C pour arreter)\n", PORT);

    while (running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (!running) break;
            perror("accept");
            continue;
        }

        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, client_ip, sizeof(client_ip));
        printf("[CEED Serveur] Connexion de %s:%d\n",
               client_ip, ntohs(client_addr.sin_port));

        /* --- Echange de cles X25519 --- */
        uint8_t srv_pub[32], srv_priv[32];
        if (ceed_x25519_keypair(srv_pub, srv_priv) != 0) {
            fprintf(stderr, "[CEED Serveur] Echec generation cle X25519\n");
            close(client_fd);
            continue;
        }

        /* Envoie cle publique serveur */
        if (ceed_net_send(client_fd, srv_pub, 32) != 0) {
            fprintf(stderr, "[CEED Serveur] Echec envoi cle publique\n");
            close(client_fd);
            continue;
        }

        /* Recoit cle publique client */
        uint8_t *cli_pub_raw = NULL;
        ssize_t cli_pub_len = ceed_net_recv(client_fd, &cli_pub_raw);
        if (cli_pub_len != 32) {
            fprintf(stderr, "[CEED Serveur] Echec reception cle publique client (%zd)\n", cli_pub_len);
            free(cli_pub_raw);
            close(client_fd);
            continue;
        }
        uint8_t cli_pub[32];
        memcpy(cli_pub, cli_pub_raw, 32);
        free(cli_pub_raw);

        /* Secret partage + KDF */
        uint8_t shared[32];
        if (ceed_x25519_dh(srv_priv, cli_pub, shared) != 0) {
            fprintf(stderr, "[CEED Serveur] Echec DH\n");
            close(client_fd);
            continue;
        }

        uint8_t session_key[32];
        if (ceed_kdf_derive(shared, 32, NULL, 0, session_key, 32) != 0) {
            fprintf(stderr, "[CEED Serveur] Echec KDF\n");
            close(client_fd);
            continue;
        }

        printf("[CEED Serveur] Cle de session etablie\n");

        /* Recoit etat CEED serialise */
        uint8_t *ser = NULL;
        ssize_t ser_len = ceed_net_recv(client_fd, &ser);
        if (ser_len <= 0 || !ser) {
            fprintf(stderr, "[CEED Serveur] Echec reception etat CEED (%zd)\n", ser_len);
            free(ser);
            close(client_fd);
            continue;
        }
        printf("[CEED Serveur] Recu %zd octets d'etat CEED\n", ser_len);

        /* Deserialise et dechiffre */
        ceed_state_t *st = NULL;
        if (ceed_deserialize(&st, ser, (size_t)ser_len) != 0) {
            fprintf(stderr, "[CEED Serveur] Echec deserialisation\n");
            free(ser);
            close(client_fd);
            continue;
        }
        free(ser);
        printf("[CEED Serveur] Deserialise OK: payload_len=%zu boosted=%zu collapsed=%d n=%zu key_len=%zu\n",
               st->payload_len, st->boosted_count, st->collapsed, st->n, st->key_len);

        /* Verification de la cle */
        int key_match = (st->key_len == 32 && memcmp(st->key, session_key, 32) == 0);
        printf("[CEED Serveur] Cle de session correspond: %s\n", key_match ? "OUI" : "NON");

        uint8_t plain[4096];
        ssize_t pt_len = ceed_decrypt(st, session_key, 32, plain, sizeof(plain));
        if (pt_len < 0) {
            fprintf(stderr, "[CEED Serveur] Echec dechiffrement CEED\n");
            ceed_state_destroy(st);
            close(client_fd);
            continue;
        }

        printf("[CEED Serveur] Message recu (%zd octets) : ", pt_len);
        fwrite(plain, 1, (size_t)pt_len, stdout);
        printf("\n");
        printf("[CEED Serveur> Etat detruit : %s\n",
               st->collapsed ? "OUI" : "NON");
        ceed_state_destroy(st);

        /* Accuse de reception */
        const uint8_t ack[] = "OK";
        ceed_net_send(client_fd, ack, 2);

        close(client_fd);
        printf("[CEED Serveur] Connexion terminee\n\n");
    }

    close(server_fd);
    printf("[CEED Serveur] Arret\n");
    return 0;
}