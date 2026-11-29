#ifndef X25519_PURE_H
#define X25519_PURE_H

#include <stddef.h>
#include <stdint.h>

#define X25519_KEY_SIZE 32

/* Génère une paire de clés X25519.
   priv : sortie, 32 octets (clé privée brute, déjà clamped)
   pub  : sortie, 32 octets (clé publique)
   Retourne 0 si succès, -1 sinon. */
int x25519_keypair(uint8_t pub[X25519_KEY_SIZE],
                   uint8_t priv[X25519_KEY_SIZE]);

/* Calcule le secret partagé : shared = scalarmult(their_pub, my_priv).
   Retourne 0 si succès, -1 sinon. */
int x25519_dh(uint8_t shared[X25519_KEY_SIZE],
              const uint8_t their_pub[X25519_KEY_SIZE],
              const uint8_t my_priv[X25519_KEY_SIZE]);

/* Derive la cle publique depuis une cle privee donnee (deja clampee ou non).
   Retourne 0 si succès. */
int x25519_public_from_secret(uint8_t pub[X25519_KEY_SIZE],
                              const uint8_t priv[X25519_KEY_SIZE]);

/* Remplit buf avec n octets aléatoires cryptographiquement sûrs. */
int x25519_random_bytes(uint8_t *buf, size_t n);

/* Version exportee pour tests/debug: scalarmult brut (sans clamp). */
int x25519_scalarmult_raw(uint8_t r[32], const uint8_t k[32], const uint8_t p[32]);

#endif /* X25519_PURE_H */