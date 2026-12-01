# CEED - Chiffrement par État Éphémère et Destruction dirigée

**PROTOTYPE EXPÉRIMENTAL - NON PRÊT POUR LA PRODUCTION**

Système de chiffrement classique qui reproduit le comportement sécuritaire d'un message quantique attaqué :
- **Lecture unique** : le message est effacé après lecture (destruction mémoire)
- **Détection d'altération** : empreinte d'interférence SHA-256 + AEAD ChaCha20-Poly1305 + MAC HMAC-SHA256 des métadonnées
- **Mauvaise clé = destruction** : toute tentative avec clé incorrecte détruit l'état
- **Multiple destinataires** : un état chiffré pour N clés différentes
- **Transport réseau** : TCP avec échange de clés X25519 + authentification mutuelle (HMAC lié au transcript)

## Architecture

| Fichier | Rôle |
|---------|------|
| `ceed.h` | API publique, constantes, structures |
| `ceed_core.c` | Cœur : générateur d'amplitudes, keystream SHA-256 compteur, encodage, HMAC-SHA256 |
| `ceed_io.c` | Sérialisation v3 portable (sans clé, format binaire, validations arithmétiques) |
| `ceed_measure.c` | Déchiffrement destructif AEAD + vérification empreinte + pics d'amplitude |
| `ceed_disk.c` | Stockage disque atomique (temp + rename), permissions 0600, unlink après lecture |
| `ceed_net.c` | Transport TCP avec limite de taille (16 MiB max) |
| `ceed_kex.c` | Échange de clés X25519 + dérivation HKDF-SHA256 + authentification mutuelle |
| `ceed_multi.c` | Mode multi-destinataires |
| `ceed_server.c` / `ceed_client.c` | Serveur et client réseau (timeout global avec CLOCK_MONOTONIC) |
| `x25519_pure.c` / `x25519_pure.h` | Implémentation X25519 autonome en C |
| `sha256.c` | Implémentation SHA-256 conforme FIPS 180-4 |
| `test_ceed.c` | 12 tests unitaires + sécurité |
| `compare_rsa_ceed.c` | Confrontation RSA 2048 vs CEED |
| `Makefile` | Compilation complète (nécessite OpenSSL) |

## Modèle de menace

| Menace | Protection dans CEED | Limite |
|--------|---------------------|--------|
| Lecture multiple | Impossible : l'état est détruit après premier accès | - |
| Copie du fichier sérialisé | La clé n'est PAS dans le fichier sérialisé | - |
| Altération des données | Détectée par l'empreinte SHA-256, le tag AEAD Poly1305 et le MAC HMAC-SHA256 | L'empreinte seule n'est pas une authentification contre attaquant actif (MAC nécessite une clé secrète) |
| Clé incorrecte | L'état est détruit immédiatement | - |
| Allocation mémoire excessive (DoS) | Limite de 16 MiB par message réseau, vérifications safe_mul/safe_add avant allocation | - |
| Débordement arithmétique | Vérifications safe_mul/safe_add avant allocation | - |
| Connexion lente (serveur) | Timeout global vérifié avec CLOCK_MONOTONIC (pas seulement alarm()) | Traitement séquentiel (pas de fork/thread) |
| Fichier sur disque | Écriture atomique (temp + rename), permissions 0600, unlink après lecture | `unlink()` ne garantit PAS l'effacement physique (SSD, CoW, journaling) |
| Connexion MITM sans PSK | Échange X25519 vulnérable sans clé pré-partagée | Protégé avec PSK configuré via `-k` ou `CEED_PSK` |

## Limites importantes (à lire avant utilisation)

1. **Ce n'est pas de la cryptographie quantique réelle.** CEED simule le comportement d'un message quantique attaqué sur un ordinateur classique.
2. **explicit_bzero() ne garantit pas l'effacement complet** (registres CPU, swap, sauvegardes).
3. **Un attaquant avec accès root à la RAM** peut lire l'état avant destruction.
4. **Le MAC HMAC-SHA256 nécessite une clé secrète partagée** : l'empreinte SHA-256 détecte la corruption accidentelle mais nécessite le MAC (HMAC-SHA256 avec clé secrète) pour l'authentification contre un attaquant actif. Utiliser `ceed_compute_mac()` avec une clé pré-partagée.
5. **Ne protège pas contre la copie avant lecture** : quiconque possède les données peut les copier.
6. **Le format binaire a changé (v3)** : le nouveau format inclut un champ MAC (32 octets HMAC-SHA256) pour authentifier les métadonnées. Les anciennes sérialisations v2 ne seront pas compatibles.

## Compilation et tests

```bash
cd /home/alexandre/ceed
make            # Compilation complète (nécessite OpenSSL)
make test-ubsan # Tests avec UndefinedBehaviorSanitizer
./test_ceed     # 12 tests unitaires (11/12 attendus avec nouvelle architecture)
./compare_rsa_ceed  # Confrontation RSA 2048 vs CEED
./ceed_server & ./ceed_client 127.0.0.1 "VOTRE MESSAGE"  # Test réseau
```
