# CEED — Chiffrement par État Éphémère et Destruction dirigée

CEED est une bibliothèque et un ensemble de démonstrateurs en C implémentant un mécanisme de chiffrement classique inspiré du comportement d'un état quantique face à la mesure et à l'interception.

## Propriétés principales

- **Lecture = destruction** : le déchiffrement (`ceed_measure_destroy` / `ceed_decrypt`) restitue le message puis efface irréversiblement l'état en mémoire (`collapsed = true` et `explicit_bzero`). Une seconde lecture échoue.
- **Mauvaise clé = effondrement** : toute tentative de déchiffrement avec une clé incorrecte (ou un état dont les pics d'amplitude ont été altérés) détruit immédiatement l'état et retourne `-1`.
- **Altération détectable** : `ceed_fingerprint` calcule une empreinte SHA-256 couvrant les amplitudes complexes de l'état, la clé et le payload chiffré.
- **Mode multi-destinataires** : `ceed_multi` permet d'adresser un même état à plusieurs destinataires (jusqu'à `CEED_MAX_RECIPIENTS = 16`), chacun ne pouvant lire et consumer que sa propre part.
- **Transport réseau X25519 + TCP** : un client et un serveur de démonstration négocient une clé de session éphémère via X25519 avant de transmettre l'état CEED sérialisé.

## Principe de fonctionnement

1. **Création d'état (`ceed_state_create`)** : initialise un vecteur d'état complexe (`re`, `im`) de dimension `CEED_STATE_DIM` (`8192`) de façon déterministe à partir de la clé via SHA-256, puis le normalise.
2. **Encodage (`ceed_encode`)** :
   - Génère un flux pseudo-aléatoire (keystream SHA-256 en mode compteur) et chiffre le message par XOR dans `payload`.
   - Amplifie (`boost = 6.0`) des indices d'amplitude calculés à partir de la clé, de l'indice et de l'octet chiffré, puis renormalise l'état.
   - Calcule l'empreinte d'interférence (`ceed_fingerprint`).
3. **Mesure et destruction (`ceed_measure_destroy`)** : vérifie la clé et la présence des pics d'amplitude (`>= 1.0 / CEED_STATE_DIM`), déchiffre le payload par XOR, puis écrase les données sensibles en mémoire (`explicit_bzero`) et marque l'état comme effondré (`collapsed = true`).

## Structure du projet

| Fichier | Rôle |
| --- | --- |
| `ceed.h` | API publique, structures `ceed_state_t` et `ceed_recipient_t`, constantes principales |
| `ceed_core.c` | Création de l'état, normalisation, génération du keystream, encodage, empreinte et libération sécurisée |
| `ceed_measure.c` | Déchiffrement destructif (`ceed_measure_destroy`), wrappers `ceed_encrypt` / `ceed_decrypt` |
| `ceed_io.c` | Sérialisation et désérialisation binaire d'un état CEED (`ceed_serialize`, `ceed_deserialize`) |
| `sha256.c` | Implémentation SHA-256 autonome (`ceed_sha256`) |
| `ceed_multi.h`, `ceed_multi.c` | Chiffrement et déchiffrement destructif par destinataire (`ceed_encrypt_multi`, `ceed_decrypt_multi`, `ceed_multi_remaining`) |
| `ceed_disk.h`, `ceed_disk.c` | Écriture et lecture destructive d'un état sur disque (`ceed_disk_write`, `ceed_disk_read` avec `unlink` et `explicit_bzero`) |
| `ceed_net.h`, `ceed_net.c` | Protocole réseau TCP avec préfixe de taille sur 4 octets big-endian (`ceed_net_send`, `ceed_net_recv`) |
| `ceed_kex.c` | Échange de clés X25519 et dérivation de clé par SHA-256 via OpenSSL EVP |
| `x25519_pure.h`, `x25519_pure.c` | Implémentation X25519 autonome en C |
| `ceed_server.c`, `ceed_client.c` | Serveur et client TCP de démonstration (port `9999`) |
| `test_ceed.c` | Suite de 6 tests unitaires (lecture normale, mauvaise clé, double lecture, sérialisation, empreinte, message vide) |
| `compare_rsa_ceed.c` | Comparatif pratique entre RSA-2048 (OpenSSL EVP / OAEP) et CEED |
| `debug.c` | Petit programme de vérification rapide du chiffrement/déchiffrement |
| `Makefile` | Règles de compilation pour les tests, le comparatif et les binaires réseau |

## Prérequis et compilation

### Dépendances

- Compilateur C compatible C11 (`cc` / `gcc`)
- `make`
- Bibliothèque mathématique standard (`-lm`)
- OpenSSL (`libssl` / `libcrypto`, `-lssl -lcrypto`) pour `compare_rsa_ceed`, `ceed_server` et `ceed_client`

### Compiler le projet

```bash
make
```

Cibles disponibles dans le `Makefile` :

- `make test_ceed` — compile la suite de tests unitaires
- `make compare_rsa_ceed` — compile le comparatif RSA vs CEED
- `make ceed_server` — compile le serveur TCP
- `make ceed_client` — compile le client TCP
- `make clean` — supprime les fichiers objets et exécutables générés

## Utilisation

### Lancer les tests unitaires

```bash
./test_ceed
```

### Lancer le comparatif RSA vs CEED

```bash
./compare_rsa_ceed
```

### Démonstration client / serveur (port 9999)

Dans un premier terminal, démarrer le serveur :

```bash
./ceed_server
```

Dans un second terminal, envoyer un message avec le client (`[hote]` et `[message]` sont optionnels, par défaut `127.0.0.1` et `"OPERATION_BURN_AFTER_READING_42"`) :

```bash
./ceed_client 127.0.0.1 "Message confidentiel a lecture unique"
```

Le serveur et le client établissent une clé de session via X25519, le client chiffre et sérialise l'état CEED, puis le serveur le déchiffre une seule fois et détruit l'état immédiatement après lecture.
