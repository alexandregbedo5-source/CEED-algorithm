# Spécification du protocole et Modèle de menace — CEED v3

## 1. Objectif et positionnement

CEED (*Chiffrement par État Éphémère et Destruction dirigée*) est un **prototype expérimental** en C qui combine :

1. Des primitives cryptographiques standards pour la confidentialité, l'authenticité et l'échange de clés (**ChaCha20-Poly1305**, **HKDF-SHA256**, **X25519**, **HMAC-SHA256**).
2. Un mécanisme logiciel de **cycle de vie à usage unique** : la lecture (ou une tentative invalide) provoque l'effacement explicite des structures en mémoire (`explicit_bzero`) et la suppression du fichier disque (`unlink`).
3. Une structure d'amplitudes simulées liées au texte chiffré par une empreinte **SHA-256** (`ceed_fingerprint`), permettant de détecter les altérations de l'objet d'état.
4. Un **MAC HMAC-SHA256** authentifiant les métadonnées sérialisées (indices boostés, amplitudes, état).

> **Avertissement fondamental** : la destruction après lecture est une propriété **logicielle** de gestion du cycle de vie. Elle ne constitue ni une primitive physique quantique (théorème de non-clonage), ni une garantie matérielle face à un adversaire contrôlant la RAM, le swap ou le système de fichiers avant la lecture.

---


## 2. Spécification du format binaire v3 (`ceed_io.c`)

La clé secrète de session **n'est jamais incluse** dans le format sérialisé. Tous les entiers multi-octets et flottants IEEE-754 sont encodés en **big-endian**.

| Décalage / Taille | Champ | Contraintes de validation (`ceed_deserialize`) |
|---|---|---|
| `4` octets | `magic` | Doit valoir `"CEED"` (`0x43 0x45 0x44 0x44`) |
| `1` octet | `version` | Doit valoir `3` (`CEED_FORMAT_VERSION`) |
| `8` octets | `n` (`uint64_t`) | Doit valoir `CEED_STATE_DIM` (`8192`) |
| `8` octets | `payload_len` (`uint64_t`) | `<= CEED_MAX_PAYLOAD_SIZE` (`1 MiB`) |
| `8` octets | `boosted_count` (`uint64_t`) | `<= payload_len` et `<= CEED_MAX_BOOSTED` (`2048`) |
| `1` octet | `collapsed` (`uint8_t`) | `0` ou `1` |
| `32` octets | `fingerprint` | Empreinte SHA-256 des amplitudes, payload, nonce et tag |
| `32` octets | `mac` | MAC HMAC-SHA256 des métadonnées (authentification contre attaquant actif) |
| `12` octets | `nonce` | Nonce ChaCha20-Poly1305 |
| `16` octets | `tag` | Tag Poly1305 |
| `payload_len` octets | `payload` | Ciphertext ChaCha20-Poly1305 |
| `boosted_count * 8` octets | `boosted_indices` | Chaque indice `< n` |
| `n * 8` octets | `re` | `n` doubles IEEE-754 finis (`isfinite`) |
| `n * 8` octets | `im` | `n` doubles IEEE-754 finis (`isfinite`) |

Contrôles additionnels :
- Arithmétique sans débordement (`safe_mul`, `safe_add`).
- Longueur exacte du buffer : `len == needed` (tout octet tronqué ou excédentaire est rejeté).
- AAD ChaCha20-Poly1305 (17 octets) : `version (1) || n (8 BE) || payload_len (8 BE)`.
- Sous-clés dérivées par HKDF-SHA256 (`"CEED-subkeys-v2"`) : `state_key` (32 o) et `aead_key` (32 o) distinctes.

---


## 3. Protocole réseau TCP v2 (`ceed_net.c` / `ceed_kex.c`)

Chaque trame est préfixée par un entier `uint32_t` big-endian borné à `CEED_NET_MAX_MSG_SIZE` (`16 MiB`). Les sockets utilisent un timeout (`SO_RCVTIMEO` / `SO_SNDTIMEO`) et ignorent `SIGPIPE`.

1. **Serveur → Client** : clé publique éphémère X25519 `srv_pub` (`32` o).
2. **Client → Serveur** : clé publique éphémère X25519 `cli_pub` (`32` o).
3. **ECDH + validation RFC 7748** : `shared = X25519(priv, peer_pub)`. Tout secret partagé tout à zéro (point d'ordre faible) est rejeté.
4. **HKDF-SHA256** :
   - `salt = srv_pub || cli_pub` (`64` o)
   - `ikm = shared || psk` (si un PSK est configuré via `-k` ou `CEED_PSK`)
   - `session_key` (`"CEED-session-key-v2"`, `32` o) et `auth_key` (`"CEED-auth-key-v2"`, `32` o)
5. **Authentification mutuelle** :
   - **Serveur → Client** : `HMAC-SHA256(auth_key, "CEED-SRV-AUTH-v2" || srv_pub || cli_pub)` (`32` o)
   - **Client → Serveur** : `HMAC-SHA256(auth_key, "CEED-CLI-AUTH-v2" || srv_pub || cli_pub)` (`32` o)
6. **Client → Serveur** : état CEED v3 sérialisé (sans clé).
7. **Serveur** : désérialise, vérifie le MAC des metadonnées, déchiffre via `ChaCha20-Poly1305` avec `session_key`, détruit l'état en mémoire et renvoie `"OK"`.

---


## 4. Modèle de menace (ce qui est protégé et limites réelles)

### Menures atténuées

| Menace | Mécanisme CEED v3 | Statut |
|---|---|---|
| Interception réseau passive / fichier disque sans clé | ChaCha20-Poly1305 + absence totale de clé dans le format v3 | Protégé |
| Altération du ciphertext, du nonce, du tag ou des amplitudes | Tag Poly1305 + AAD + empreinte SHA-256 + MAC HMAC-SHA256 + rejet NaN/Inf | Protégé |
| Relecture d'une même instance en mémoire ou sur disque | `collapsed = true`, `explicit_bzero`, `unlink` dès la tentative | Protégé |
| Déni de service par allocation réseau / désérialisation malformée | Bornes `16 MiB` / `1 MiB`, `safe_mul`/`safe_add`, longueur exacte, timeouts | Protégé |
| Attaque MITM active sur X25519 | Authentification mutuelle HMAC liée au transcript quand un PSK est configuré | Protégé avec PSK |
| Liens symboliques malveillants sur disque | `O_NOFOLLOW`, `S_ISREG`, permissions `0600` | Protégé |

### Limites hors périmètre (non garanties)

1. **Copie avant lecture par un attaquant privilégié** : tout processus ou utilisateur ayant accès en lecture à la RAM ou au fichier avant son `unlink()` peut dupliquer les octets chiffrés. Sans la clé, la copie reste chiffrée ; avec la clé, chaque copie indépendante peut être déchiffrée une fois.
2. **Traces résiduelles système** : `explicit_bzero()` efface les buffers heap/pile ciblés dans le processus, mais ne peut garantir l'effacement des registres CPU, du swap OS, des core dumps, ni des blocs déjà écrits sur un système de fichiers journalisé ou Copy-on-Write (Btrfs, ZFS, SSD wear-leveling) avant `unlink()`.
3. **Absence de PKI / certificats en mode sans PSK** : sans clé pré-partagée (`-k` / `CEED_PSK`), l'échange X25519 éphémère seul est vulnérable à un attaquant actif en position de *Man-in-the-Middle*.
4. **Usage recommandé** : projet expérimental et pédagogique. Un audit cryptographique formel reste requis avant tout emploi en production.
