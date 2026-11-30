#ifndef CEED_MULTI_H
#define CEED_MULTI_H

#include "ceed.h"

/* Crée un état CEED chiffré pour N destinataires (ChaCha20-Poly1305 par dest.).
   keys, msgs, msg_lens : un élément par destinataire.
   n_recipients <= CEED_MAX_RECIPIENTS. */
int ceed_encrypt_multi(const uint8_t **keys, const size_t *key_lens,
                       const uint8_t **msgs, const size_t *msg_lens,
                       size_t n_recipients,
                       ceed_state_t **out_state);

/* Déchiffre pour un destinataire identifié par sa clé.
   Détruit la part de ce destinataire (lecture unique).
   Retourne la longueur du message, ou -1 si échec / déjà lu. */
ssize_t ceed_decrypt_multi(ceed_state_t *st, const uint8_t *key, size_t key_len,
                           uint8_t *out, size_t out_max);

/* Nombre de destinataires restants (non lus). */
size_t ceed_multi_remaining(const ceed_state_t *st);

#endif /* CEED_MULTI_H */
