#ifndef CEED_NET_H
#define CEED_NET_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Protocole CEED sur TCP :
   1. Serveur envoie sa cle publique X25519 (32 octets)
   2. Client envoie sa cle publique X25519 (32 octets)
   3. Secret partage + KDF -> cle de session (32 octets)
   4. Client envoie : uint32_t taille (big-endian) + etat CEED serialize
   5. Serveur deserialise, dechiffre, affiche, detruit l'etat
*/

#define CEED_X25519_KEY_SIZE 32
#define CEED_SESSION_KEY_SIZE 32
#define CEED_NET_HEADER_SIZE 4

/* Genere une paire X25519. Remplit pub (32) et priv (32). Retourne 0 si OK. */
int ceed_x25519_keypair(uint8_t pub[CEED_X25519_KEY_SIZE],
                        uint8_t priv[CEED_X25519_KEY_SIZE]);

/* Calcule le secret partage : secret = ECDH(priv, their_pub).
   Ecrit 32 octets dans shared. Retourne 0 si OK. */
int ceed_x25519_dh(const uint8_t priv[CEED_X25519_KEY_SIZE],
                   const uint8_t their_pub[CEED_X25519_KEY_SIZE],
                   uint8_t shared[CEED_X25519_KEY_SIZE]);

/* Derive une cle de session depuis le secret partage.
   out doit etre pre-alloue (>= out_len). */
int ceed_kdf_derive(const uint8_t *shared, size_t shared_len,
                    const uint8_t *salt, size_t salt_len,
                    uint8_t *out, size_t out_len);

/* Envoie un buffer avec longueur precede (uint32_t big-endian). Retourne 0 si OK. */
int ceed_net_send(int fd, const uint8_t *buf, size_t len);

/* Recoit un buffer avec longueur precede. Alloue *out (a liberer par l'appelant).
   Retourne la taille lue, ou -1 en cas d'erreur. */
ssize_t ceed_net_recv(int fd, uint8_t **out);

#endif /* CEED_NET_H */