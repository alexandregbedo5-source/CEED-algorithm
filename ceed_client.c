#include "ceed_net.h"
#include "ceed.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#define PORT 9999
#define MAX_MSG 4096

int main(int argc, char *argv[]) {
    const char *host = "127.0.0.1";
    const char *msg = "OPERATION_BURN_AFTER_READING_42";

    if (argc > 1) host = argv[1];
    if (argc > 2) msg = argv[2];
    size_t msg_len = strlen(msg);

    printf("[CEED Client] Connexion a %s:%d\n", host, PORT);
    printf("[CEED Client] Message a envoyer : \"%s\" (%zu octets)\n", msg, msg_len);

    /* --- Connexion TCP --- */
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    if (inet_pton(AF_INET, host, &addr.sin_addr) <= 0) {
        fprintf(stderr, "[CEED Client] Adresse invalide: %s\n", host);
        close(sock);
        return 1;
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect"); close(sock); return 1;
    }

    /* --- Echange de cles X25519 --- */
    /* Recoit cle publique serveur */
    uint8_t *srv_pub_raw = NULL;
    ssize_t srv_pub_len = ceed_net_recv(sock, &srv_pub_raw);
    if (srv_pub_len != 32) {
        fprintf(stderr, "[CEED Client] Echec reception cle publique serveur (%zd)\n", srv_pub_len);
        free(srv_pub_raw);
        close(sock);
        return 1;
    }
    uint8_t srv_pub[32];
    memcpy(srv_pub, srv_pub_raw, 32);
    free(srv_pub_raw);

    /* Genere paire client, envoie cle publique */
    uint8_t cli_pub[32], cli_priv[32];
    if (ceed_x25519_keypair(cli_pub, cli_priv) != 0) {
        fprintf(stderr, "[CEED Client] Echec generation cle X25519\n");
        close(sock);
        return 1;
    }
    if (ceed_net_send(sock, cli_pub, 32) != 0) {
        fprintf(stderr, "[CEED Client] Echec envoi cle publique\n");
        close(sock);
        return 1;
    }

    /* Secret partage + KDF */
    uint8_t shared[32];
    if (ceed_x25519_dh(cli_priv, srv_pub, shared) != 0) {
        fprintf(stderr, "[CEED Client] Echec DH\n");
        close(sock);
        return 1;
    }

    uint8_t session_key[32];
    if (ceed_kdf_derive(shared, 32, NULL, 0, session_key, 32) != 0) {
        fprintf(stderr, "[CEED Client] Echec KDF\n");
        close(sock);
        return 1;
    }
    printf("[CEED Client] Cle de session etablie\n");

    /* --- Chiffrement CEED --- */
    ceed_state_t *st = NULL;
    if (ceed_encrypt((const uint8_t *)msg, msg_len, session_key, 32, &st) != 0) {
        fprintf(stderr, "[CEED Client] Echec chiffrement CEED\n");
        close(sock);
        return 1;
    }

    uint8_t *ser = NULL;
    size_t ser_len = 0;
    if (ceed_serialize(st, &ser, &ser_len) != 0) {
        fprintf(stderr, "[CEED Client] Echec serialisation\n");
        ceed_state_destroy(st);
        close(sock);
        return 1;
    }
    ceed_state_destroy(st); /* Le client n'a plus besoin de l'etat local */

    printf("[CEED Client> Etat CEED serialize : %zu octets\n", ser_len);

    /* Envoie sur le reseau */
    if (ceed_net_send(sock, ser, ser_len) != 0) {
        fprintf(stderr, "[CEED Client] Echec envoi etat CEED\n");
        free(ser);
        close(sock);
        return 1;
    }
    free(ser);
    printf("[CEED Client> Etat envoye au serveur\n");

    /* Attend accuse de reception */
    uint8_t *ack_raw = NULL;
    ssize_t ack_len = ceed_net_recv(sock, &ack_raw);
    if (ack_len == 2 && ack_raw && memcmp(ack_raw, "OK", 2) == 0) {
        printf("[CEED Client] Accuse de reception recu du serveur\n");
    } else {
        printf("[CEED Client] Pas d'accuse de reception valide\n");
    }
    free(ack_raw);

    close(sock);
    printf("[CEED Client] Termine\n");
    return 0;
}