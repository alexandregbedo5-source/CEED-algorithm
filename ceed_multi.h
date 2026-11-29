#ifndef CEED_MULTI_H
#define CEED_MULTI_H

#include "ceed.h"

#define CEED_MAX_RECIPIENTS 16

typedef struct {
    uint8_t key_id[32];        /* SHA-256 de la cle de session du destinataire */
    uint8_t *payload;          /* Message chiffre pour ce destinataire (XOR keystream) */
    size_t payload_len;
    size_t *boosted_indices;   /* Indices d'amplitude boostes pour cette cle */
    size_t boosted_count;
    bool read;                 /* Detruit apres lecture par ce destinataire */
} ceed_recipient_t;

/* Cree un etat CEED chiffre pour N destinataires differents.
   keys : tableau de cles (une par destinataire)
   msgs : tableau de messages (un par destinataire)
   msg_lens : longueurs des messages
   n_recipients : nombre de destinataires (<= CEED_MAX_RECIPIENTS) */
int ceed_encrypt_multi(const uint8_t **keys, const size_t *key_lens,
                       const uint8_t **msgs, const size_t *msg_lens,
                       size_t n_recipients,
                       ceed_state_t **out_state);

/* Dechiffre pour un destinataire donne par sa cle.
   Detruit uniquement la partie de cet destinataire (lecture a usage unique).
   Retourne la longueur du message, ou -1 si echec / dejà lu. */
ssize_t ceed_decrypt_multi(ceed_state_t *st, const uint8_t *key, size_t key_len,
                           uint8_t *out, size_t out_max);

/* Nombre de destinataires restants (non lus) */
size_t ceed_multi_remaining(const ceed_state_t *st);

#endif /* CEED_MULTI_H */