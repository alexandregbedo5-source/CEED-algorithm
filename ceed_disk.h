#ifndef CEED_DISK_H
#define CEED_DISK_H

#ifndef CEED_FP_SIZE
#define CEED_FP_SIZE 32
#endif

#ifndef CEED_MAX_RECIPIENTS
#define CEED_MAX_RECIPIENTS 16
#endif

#ifndef CEED_STATE_DIM
#define CEED_STATE_DIM 8192
#endif

#include "ceed.h"

/* Écrire un état CEED dans un fichier de façon sécurisée.
   Retourne 0 si succès, -1 si erreur. */
int ceed_disk_write(const ceed_state_t *st, const char *filename);

/* Lire et déchiffrer un état CEED depuis un fichier.
   Après lecture réussie, le fichier est effacé (unlink) et la mémoire sensible
   est écrasée (explicit_bzero). Retourne la longueur du message déchiffré,
   ou -1 en cas d'erreur. */
ssize_t ceed_disk_read(const char *filename, const uint8_t *session_key,
                       size_t key_len, uint8_t *out, size_t out_max);

#endif /* CEED_DISK_H */