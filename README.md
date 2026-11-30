# CEED — Chiffrement par État Éphémère et Destruction dirigée (v2)

[![CEED CI](https://github.com/alexandregbedo5-source/CEED-algorithm/actions/workflows/ci.yml/badge.svg)](https://github.com/alexandregbedo5-source/CEED-algorithm/actions/workflows/ci.yml)

CEED est une bibliothèque expérimentale et un ensemble d'outils en C11 combinant des primitives cryptographiques authentifiées (**ChaCha20-Poly1305**, **HKDF-SHA256**, **X25519**) avec une gestion de cycle de vie **à lecture unique et destruction dirigée** en mémoire et sur disque.

> **Statut** : prototype expérimental à vocation de recherche et d'apprentissage. Consultez [THREAT_MODEL.md](THREAT_MODEL.md) pour le modèle de menace détaillé, les garanties exactes et les limites connues.

## Propriétés principales

- **Confidentialité et intégrité authentifiées (AEAD)** : chiffrement **ChaCha20-Poly1305** via OpenSSL EVP avec nonce aléatoire (`RAND_bytes`), données associées (`AAD`) liant la version/dimension/taille, et sous-clés séparées par domaine via **HKDF-SHA256** (RFC 5869).
- **Lecture = destruction** : `ceed_measure_destroy()` / `ceed_decrypt()` restitue le message puis efface irréversiblement l'état (`collapsed = true` et `explicit_bzero`). Une seconde lecture est rejetée.
- **Mauvaise clé ou altération = effondrement** : toute clé incorrecte, altération du ciphertext/nonce/tag, perte d'amplitude ou injection `NaN`/`Inf` détruit immédiatement l'état et retourne `-1`.
- **Aucune clé exposée lors du transport** : le format binaire portable v2 (`ceed_io.c`) **n'embarque jamais la clé secrète** et vérifie strictement les bornes, la magie `"CEED"`, la version et l'absence de débordement.
- **Stockage disque sécurisé** : `ceed_disk.c` écrit le format binaire portable (`0600`, `O_NOFOLLOW`) et supprime le fichier (`unlink`) lors de la lecture (succès ou tentative invalide).
- **Mode multi-destinataires** : `ceed_multi` permet de chiffrer pour jusqu'à `16` destinataires indépendants, chacun ne déchiffrant et ne consumant que sa part.
- **Transport TCP + X25519 + PSK** : échange X25519 lié au transcript via HKDF-SHA256, confirmation/authentification mutuelle par HMAC-SHA256 (avec PSK optionnel anti-MITM), timeouts socket (`10 s`) et limite de trame (`16 MiB`).

## Structure du projet

| Fichier | Rôle |
| --- | --- |
| `ceed.h` | API publique, constantes, structures `ceed_state_t` et `ceed_recipient_t` |
| `ceed_core.c` | HKDF-SHA256, ChaCha20-Poly1305 (OpenSSL EVP), création d'état, encodage, empreinte et `explicit_bzero` |
| `ceed_measure.c` | Déchiffrement destructif (`ceed_measure_destroy`), vérification d'empreinte/amplitudes/AEAD |
| `ceed_io.c` | Sérialisation / désérialisation binaire portable v2 (big-endian, sans clé, validation stricte) |
| `sha256.c` | Implémentation SHA-256 autonome (`ceed_sha256`) |
| `ceed_multi.h`, `ceed_multi.c` | Mode multi-destinataires AEAD indépendant par destinataire |
| `ceed_disk.h`, `ceed_disk.c` | Persistance disque via format v2 (`O_NOFOLLOW`, `0600`, `unlink` après lecture) |
| `ceed_net.h`, `ceed_net.c` | Transport TCP borné (`<= 16 MiB`), gestion `EINTR`/`SIGPIPE`, timeouts |
| `ceed_kex.c` | Échange de clés X25519 (rejet des points d'ordre faible), HKDF-SHA256 et tags d'authentification HMAC |
| `x25519_pure.h`, `x25519_pure.c` | Implémentation X25519 autonome en C (temps constant, conforme RFC 7748) |
| `ceed_server.c`, `ceed_client.c` | Démonstrateur client/serveur TCP (port `9999` par défaut, support `-p`, `-k` / `CEED_PSK`) |
| `test_ceed.c` | Suite de 12 tests unitaires et de sécurité (AEAD, fuzz désérialisation, disque, multi, réseau, RFC 7748/5869) |
| `tests/e2e_net_test.sh` | Tests bout-en-bout TCP client/serveur (PSK valide et rejet MITM / mauvais PSK) |
| `compare_rsa_ceed.c` | Comparatif pratique RSA-2048 OAEP vs CEED v2 |
| `debug.c` | Programme minimal de vérification rapide |
| `THREAT_MODEL.md` | Spécification détaillée des formats, du protocole et du modèle de menace |
| `.github/workflows/ci.yml` | Pipeline CI (compilation stricte, suite de tests, ASan + UBSan, smoke test) |
| `Makefile` | Cibles `all`, `test`, `test-ubsan`, `clean` |

## Prérequis et compilation

### Dépendances

- Compilateur C compatible C11 (`cc` / `gcc`)
- `make`
- Bibliothèque mathématique standard (`-lm`)
- OpenSSL (`libssl`, `libcrypto`, `-lssl -lcrypto`)

### Compiler et lancer tous les tests

```bash
make clean test
```

Pour exécuter avec UndefinedBehaviorSanitizer (mode trap) :

```bash
make test-ubsan
```

Avec AddressSanitizer + UBSan (lorsque `libasan`/`libubsan` sont installés) :

```bash
make SANITIZE="-fsanitize=address,undefined -fno-omit-frame-pointer" clean test
```

## Utilisation

### Comparatif RSA-2048 vs CEED v2

```bash
./compare_rsa_ceed
```

### Démonstration client / serveur TCP

Démarrer le serveur avec une clé pré-partagée (recommandé pour prévenir les attaques MITM) :

```bash
./ceed_server -p 9999 -k "MonSecretPrePartage"
```

Dans un second terminal, envoyer un message avec le client (ou via `CEED_PSK`) :

```bash
./ceed_client -p 9999 -k "MonSecretPrePartage" 127.0.0.1 "Message confidentiel a lecture unique"
```

Options utiles :
- `-p <port>` : port TCP (défaut : `9999`)
- `-k <psk>` (ou variable d'environnement `CEED_PSK`) : active l'authentification mutuelle HMAC-SHA256 liée au transcript X25519
- `-1` (côté serveur) : traite une seule connexion puis quitte proprement
