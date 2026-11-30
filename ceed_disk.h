#ifndef CEED_DISK_H
#define CEED_DISK_H

#include "ceed.h"

/* Écrire un état CEED sérialisé dans un fichier régulier (permissions 0600, O_NOFOLLOW).
   La clé secrète n'est PAS écrite sur le disque.
   Retourne 0 si succès, -1 si erreur. */
int ceed_disk_write(const ceed_state_t *st, const char *filename);

/* Lire un état CEED depuis un fichier régulier (O_NOFOLLOW), le désérialiser
   et tenter le déchiffrement destructif.
   Une fois le déchiffrement tenté (succès ou clé incorrecte/altération),
   le fichier est supprimé (unlink) afin d'empêcher la relecture ou le brute-force.
   Retourne la longueur du message déchiffré, ou -1 en cas d'erreur. */
ssize_t ceed_disk_read(const char *filename, const uint8_t *session_key,
                       size_t key_len, uint8_t *out, size_t out_max);

#endif /* CEED_DISK_H */
