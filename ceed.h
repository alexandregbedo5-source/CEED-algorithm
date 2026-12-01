#ifndef CEED_H
#define CEED_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>

/* ===== Constantes ===== */

/* Dimension de l'espace d'état (nombre d'amplitudes complexes). */
#define CEED_STATE_DIM         8192

/* Nombre maximal d'indices boostés distincts (25% de l'espace d'état)
   pour garantir le contraste des pics après normalisation. */
#define CEED_MAX_BOOSTED       (CEED_STATE_DIM / 4)

/* Seuil de magnitude pour considérer une amplitude comme boostée. */
#define CEED_BOOST_THRESHOLD   (1.0 / CEED_STATE_DIM)

/* Nombre maximum de destinataires pour le mode multi. */
#define CEED_MAX_RECIPIENTS    16

/* Taille de l'empreinte d'interférence (SHA-256, non keyee). */
#define CEED_FP_SIZE           32

/* Taille du nonce ChaCha20-Poly1305. */
#define CEED_NONCE_SIZE        12

/* Taille du tag d'authentification Poly1305. */
#define CEED_TAG_SIZE          16

/* Taille du MAC d'authentification des metadonnees (HMAC-SHA256). */
#define CEED_MAC_SIZE          32

/* En-tête binaire de sérialisation. */
#define CEED_FORMAT_MAGIC      "CEED"
#define CEED_FORMAT_MAGIC_LEN  4
#define CEED_FORMAT_VERSION    3

/* Taille maximale d'un payload clair (1 MiB) pour que l'état sérialisé
   (incluant boosted_indices et amplitudes) reste sous CEED_NET_MAX_MSG_SIZE. */
#define CEED_MAX_PAYLOAD_SIZE  (1024u * 1024u)

/* Taille maximale d'un message réseau / fichier (16 MiB). */
#define CEED_NET_MAX_MSG_SIZE  (16u * 1024u * 1024u)

/* ===== Structures ===== */

typedef struct ceed_recipient_t ceed_recipient_t;

typedef struct {
    size_t n;                             /* Dimension de l'état */
    double *re;                           /* Parties réelles des amplitudes */
    double *im;                           /* Parties imaginaires des amplitudes */

    uint8_t *key;                         /* Clé de session (NULL après désérialisation) */
    size_t key_len;

    bool collapsed;                       /* État détruit */
    uint8_t fingerprint[CEED_FP_SIZE];    /* Empreinte d'interférence (SHA-256, non keyee) */
    uint8_t mac[CEED_MAC_SIZE];           /* MAC des metadonnees (HMAC-SHA256, keyee) */

    /* Payload chiffré (ChaCha20-Poly1305) */
    uint8_t *payload;
    size_t payload_len;
    uint8_t nonce[CEED_NONCE_SIZE];       /* Nonce AEAD */
    uint8_t tag[CEED_TAG_SIZE];           /* Tag d'authentification AEAD */

    /* Indices d'amplitude boostés */
    size_t *boosted_indices;
    size_t boosted_count;

    /* Mode multi-destinataires */
    ceed_recipient_t *recipients;
    size_t recipient_count;
    bool is_multi;
} ceed_state_t;

/* Structure d'un destinataire (mode multi). */
struct ceed_recipient_t {
    uint8_t key_id[32];                   /* SHA-256 de la clé du destinataire */
    uint8_t *payload;                     /* Ciphertext AEAD pour ce destinataire */
    size_t payload_len;
    uint8_t nonce[CEED_NONCE_SIZE];       /* Nonce AEAD */
    uint8_t tag[CEED_TAG_SIZE];           /* Tag d'authentification AEAD */
    size_t *boosted_indices;
    size_t boosted_count;
    bool read;                            /* Détruit après lecture */
};

/* ===== API principale ===== */

/* Crée un état quantique simulé vierge à partir d'une clé de session. */
int ceed_state_create(ceed_state_t **st, const uint8_t *key, size_t key_len);

/* Affecte (ou remplace) la clé de session en mémoire (optionnel après désérialisation). */
int ceed_state_set_key(ceed_state_t *st, const uint8_t *key, size_t key_len);

/* Encode un message dans l'état (ChaCha20-Poly1305 + interférence dirigée). */
int ceed_encode(ceed_state_t *st, const uint8_t *msg, size_t msg_len);

/* Calcule l'empreinte d'interférence (SHA-256).
 *
 * ATTENTION : cette empreinte est calculée SANS clé secrète. Elle permet
 * de détecter une corruption accidentelle des données (bit-flip, coupure
 * de fichier), mais elle NE CONSTITUE PAS une authentification
 * cryptographique contre un attaquant actif : quiconque peut modifier les
 * données et recalculer l'empreinte. Pour authentifier les métadonnées,
 * utiliser ceed_compute_mac() avec une clé secrète partagée.
 */
int ceed_fingerprint(const ceed_state_t *st, uint8_t out[CEED_FP_SIZE]);

/* Calcule un HMAC-SHA256 sur les données fournies avec la clé donnée.
 * À utiliser pour authentifier les métadonnées (indices boostés, etc.)
 * lorsque l'empreinte SHA-256 seule est insuffisante. */
int ceed_compute_mac(const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len,
                     uint8_t out[32]);

/* Sérialisation / désérialisation portable v2 (la clé n'est PAS incluse).
   La sérialisation des états multi-destinataires n'est pas supportée. */
int ceed_serialize(const ceed_state_t *st, uint8_t **out_buf, size_t *out_len);
int ceed_deserialize(ceed_state_t **st, const uint8_t *buf, size_t len);

/*
 * Déchiffrement destructif authentifié (ChaCha20-Poly1305).
 *  - Clé correcte + état intact : restitue le message, détruit l'état.
 *  - Clé incorrecte ou état altéré : détruit l'état, retourne -1.
 */
ssize_t ceed_measure_destroy(ceed_state_t *st, const uint8_t *key_attempt,
                             size_t key_len, uint8_t *out, size_t out_max);

/* Libère la mémoire et écrase les données sensibles. */
void ceed_state_destroy(ceed_state_t *st);

/* Wrappers pratiques. */
int ceed_encrypt(const uint8_t *msg, size_t msg_len,
                 const uint8_t *key, size_t key_len,
                 ceed_state_t **out_state);

ssize_t ceed_decrypt(ceed_state_t *st, const uint8_t *key, size_t key_len,
                     uint8_t *out, size_t out_max);

/* SHA-256 autonome (sans dépendance externe). */
void ceed_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* ===== Fonctions internes partagées (ceed_core / ceed_measure / ceed_multi / ceed_kex) ===== */

uint64_t hash_to_u64(const uint8_t *data, size_t len);
void ceed_normalize(ceed_state_t *st);
void ceed_wipe_state_buffers(ceed_state_t *st);

/* HKDF-SHA256 (RFC 5869). */
int ceed_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *out, size_t out_len);

/* Dérive deux sous-clés distinctes par séparation de domaine via HKDF-SHA256. */
int ceed_derive_subkeys(const uint8_t *key, size_t key_len,
                        uint8_t state_key[32], uint8_t aead_key[32]);

/* Construit l'AAD (17 octets) liant version, dimension et longueur de payload. */
void ceed_build_aad(size_t n, size_t payload_len, uint8_t aad_out[17]);

/* Chiffrement / déchiffrement AEAD (ChaCha20-Poly1305 via OpenSSL EVP). */
int ceed_aead_encrypt(const uint8_t key[32],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *plaintext, size_t pt_len,
                      uint8_t *ciphertext,
                      uint8_t nonce[CEED_NONCE_SIZE],
                      uint8_t tag[CEED_TAG_SIZE]);

int ceed_aead_decrypt(const uint8_t key[32],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *ciphertext, size_t ct_len,
                      const uint8_t nonce[CEED_NONCE_SIZE],
                      const uint8_t tag[CEED_TAG_SIZE],
                      uint8_t *plaintext);

#endif /* CEED_H */
