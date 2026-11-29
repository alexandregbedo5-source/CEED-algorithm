#ifndef CEED_H
#define CEED_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>

/* Dimension de l'état quantique simulé (espace de Hilbert classique). */
#define CEED_STATE_DIM 8192

/* Seuil de magnitude pour considérer une amplitude comme "boostée". */
#define CEED_BOOST_THRESHOLD (1.0 / CEED_STATE_DIM)

/* Nombre maximum de destinataires pour un état chiffré multi-destinataires */
#define CEED_MAX_RECIPIENTS 16

typedef struct ceed_recipient_t ceed_recipient_t;

typedef struct {
    size_t n;                         /* Dimension de l'état */
    double *re;                       /* Parties réelles des amplitudes */
    double *im;                       /* Parties imaginaires des amplitudes */
    uint8_t *key;                     /* Clé de session (mode simple) */
    size_t key_len;
    bool collapsed;                   /* État déjà mesuré / détruit */
    uint8_t fingerprint[CEED_FP_SIZE];/* Empreinte d'interférence */

    /* Payload : message XORé avec keystream dérivé de la clé (mode simple) */
    uint8_t *payload;
    size_t payload_len;

    /* Indices d'amplitude boostés (mode simple) */
    size_t *boosted_indices;
    size_t boosted_count;

    /* --- Mode multiple destinataires --- */
    ceed_recipient_t *recipients;     /* Tableau de destinataires */
    size_t recipient_count;           /* Nombre de destinataires */
    bool is_multi;                    /* Vrai si mode multi-destinataires */
} ceed_state_t;

/* Structure d'un destinataire */
struct ceed_recipient_t {
    uint8_t key_id[32];               /* SHA-256 de la clé de session du destinataire */
    uint8_t *payload;                 /* Message chiffré pour ce destinataire */
    size_t payload_len;
    size_t *boosted_indices;          /* Indices d'amplitude boostés pour cette clé */
    size_t boosted_count;
    bool read;                        /* Détruit après lecture par ce destinataire */
};

/* Crée un état quantique simulé vierge à partir d'une clé de session. */
int ceed_state_create(ceed_state_t **st, const uint8_t *key, size_t key_len);

/* Encode un message dans l'état (interférence dirigée + XOR avec keystream). */
int ceed_encode(ceed_state_t *st, const uint8_t *msg, size_t msg_len);

/* Calcule l'empreinte d'interférence pour détection d'écoute / altération. */
int ceed_fingerprint(const ceed_state_t *st, uint8_t out[CEED_FP_SIZE]);

/* Sérialisation pour transport réseau / disque / shared memory. */
int ceed_serialize(const ceed_state_t *st, uint8_t **out_buf, size_t *out_len);
int ceed_deserialize(ceed_state_t **st, const uint8_t *buf, size_t len);

/*
 * Déchiffrement destructif.
 *  - Clé correcte + état intact : recopie le message dans `out`,
 *    détruit irréversiblement l'état en mémoire, retourne la longueur.
 *  - Clé incorrecte ou état déjà effondré : détruit l'état, retourne -1.
 */
ssize_t ceed_measure_destroy(ceed_state_t *st, const uint8_t *key_attempt,
                             size_t key_len, uint8_t *out, size_t out_max);

/* Détruit explicitement l'état et libère la mémoire (explicit_bzero). */
void ceed_state_destroy(ceed_state_t *st);

/* Fonctions pratiques : chiffrement complet / déchiffrement complet. */
int ceed_encrypt(const uint8_t *msg, size_t msg_len,
                 const uint8_t *key, size_t key_len,
                 ceed_state_t **out_state);

ssize_t ceed_decrypt(ceed_state_t *st, const uint8_t *key, size_t key_len,
                     uint8_t *out, size_t out_max);

/* SHA-256 autonome (aucun dépendance externe) */
void ceed_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

void generate_keystream(const uint8_t *key, size_t key_len, size_t length, uint8_t *out);
uint64_t hash_to_u64(const uint8_t *data, size_t len);

#endif /* CEED_H */