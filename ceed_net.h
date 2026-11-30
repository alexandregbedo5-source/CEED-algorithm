#ifndef CEED_NET_H
#define CEED_NET_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Protocole CEED v2 sur TCP :
   1. Serveur envoie sa clé publique éphémère X25519 (32 octets)
   2. Client envoie sa clé publique éphémère X25519 (32 octets)
   3. Les deux pairs calculent shared = X25519(priv, peer_pub) (rejet si nul)
   4. Dérivation via HKDF-SHA256 liée au transcript (srv_pub || cli_pub) et
      à une clé pré-partagée optionnelle (PSK) -> auth_key + session_key
   5. Confirmation / authentification mutuelle par tags HMAC-SHA256 (32 octets)
   6. Client envoie : uint32_t taille (big-endian) + état CEED v2 sérialisé
   7. Serveur désérialise, déchiffre (AEAD ChaCha20-Poly1305) et détruit l'état
*/

#define CEED_X25519_KEY_SIZE  32
#define CEED_SESSION_KEY_SIZE 32
#define CEED_AUTH_TAG_SIZE    32
#define CEED_NET_HEADER_SIZE  4
#define CEED_NET_TIMEOUT_SEC  10

/* Génère une paire X25519. Remplit pub (32) et priv (32). Retourne 0 si OK. */
int ceed_x25519_keypair(uint8_t pub[CEED_X25519_KEY_SIZE],
                        uint8_t priv[CEED_X25519_KEY_SIZE]);

/* Calcule le secret partagé : shared = ECDH(priv, their_pub) et rejette
   les points d'ordre faible produisant un secret nul. Retourne 0 si OK. */
int ceed_x25519_dh(const uint8_t priv[CEED_X25519_KEY_SIZE],
                   const uint8_t their_pub[CEED_X25519_KEY_SIZE],
                   uint8_t shared[CEED_X25519_KEY_SIZE]);

/* Dérive une clé de session par HKDF-SHA256 depuis le secret partagé. */
int ceed_kdf_derive(const uint8_t *shared, size_t shared_len,
                    const uint8_t *salt, size_t salt_len,
                    uint8_t *out, size_t out_len);

/* Dérive la clé de session (32 o) et la clé d'authentification (32 o)
   liées au transcript X25519 et à un PSK optionnel (NULL / 0 si absent). */
int ceed_kex_derive_keys(const uint8_t shared[CEED_X25519_KEY_SIZE],
                         const uint8_t *psk, size_t psk_len,
                         const uint8_t srv_pub[CEED_X25519_KEY_SIZE],
                         const uint8_t cli_pub[CEED_X25519_KEY_SIZE],
                         uint8_t session_key[CEED_SESSION_KEY_SIZE],
                         uint8_t auth_key[CEED_SESSION_KEY_SIZE]);

/* Calcule et vérifie le tag d'authentification HMAC-SHA256 sur le transcript. */
int ceed_kex_compute_auth_tag(const uint8_t auth_key[CEED_SESSION_KEY_SIZE],
                              const char *role_label,
                              const uint8_t srv_pub[CEED_X25519_KEY_SIZE],
                              const uint8_t cli_pub[CEED_X25519_KEY_SIZE],
                              uint8_t tag_out[CEED_AUTH_TAG_SIZE]);

int ceed_kex_verify_auth_tag(const uint8_t auth_key[CEED_SESSION_KEY_SIZE],
                             const char *role_label,
                             const uint8_t srv_pub[CEED_X25519_KEY_SIZE],
                             const uint8_t cli_pub[CEED_X25519_KEY_SIZE],
                             const uint8_t tag_in[CEED_AUTH_TAG_SIZE]);

/* Configure SO_RCVTIMEO et SO_SNDTIMEO sur un socket. Retourne 0 si OK. */
int ceed_net_set_timeout(int fd, int timeout_sec);

/* Envoie un buffer préfixé par sa taille (uint32_t big-endian). Retourne 0 si OK. */
int ceed_net_send(int fd, const uint8_t *buf, size_t len);

/* Reçoit un buffer préfixé par sa taille (<= CEED_NET_MAX_MSG_SIZE).
   Alloue *out (à libérer par l'appelant). Retourne la taille, 0 sur EOF propre,
   ou -1 en cas d'erreur / dépassement de taille. */
ssize_t ceed_net_recv(int fd, uint8_t **out);

#endif /* CEED_NET_H */
