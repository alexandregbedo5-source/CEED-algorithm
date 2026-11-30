# CEED - Chiffrement par État Éphémère et Destruction dirigée

**PROTOTYPE EXPÉRIMENTAL - NON PRÊT POUR LA PRODUCTION**

Système de chiffrement classique qui reproduit le comportement sécuritaire d'un message quantique attaqué :
- **Lecture unique** : le message est effacé après lecture (destruction mémoire)
- **Détection d'altération** : empreinte d'interférence SHA-256 + AEAD ChaCha20-Poly1305
- **Mauvaise clé = destruction** : toute tentative avec clé incorrecte détruit l'état
- **Multiple destinataires** : un état chiffré pour N clés différentes
- **Transport réseau** : TCP avec échange de clés X25519 + authentification mutuelle (HMAC lié au transcript)

## Architecture

| Fichier | Rôle |
|---------|------|
| `ceed.h` | API publique, constantes, structures |
| `ceed_core.c` | Cœur : générateur d'amplitudes, keystream SHA-256 compteur, encodage, HMAC-SHA256 |
| `ceed_io.c` | Sérialisation v2 portable (sans clé, format binaire, validations arithmétiques) |
| `ceed_measure.c` | Déchiffrement destructif AEAD + vérification empreinte + pics d'amplitude |
| `ceed_disk.c` | Stockage disque atomique (temp + rename), permissions 0600, unlink après lecture |
| `ceed_net.c` | Transport TCP avec limite de taille (1 Mo par message, 16 MiB max) |
| `ceed_kex.c` | Échange de clés X25519 + dérivation HKDF-SHA256 + authentification mutuelle |
| `ceed_multi.c` | Mode multi-destinataires |
| `ceed_server.c` / `ceed_client.c` | Serveur et client réseau (timeout de session 30s) |
| `x25519_pure.c` / `x25519_pure.h` | Implémentation X25519 autonome en C |
| `test_ceed.c` | 12 tests unitaires + sécurité |
| `compare_rsa_ceed.c` | Confrontation RSA 2048 vs CEED |
| `Makefile` | Compilation complète (nécessite OpenSSL) |

## Modèle de menace

| Menace | Protection dans CEED | Limite |
|--------|---------------------|--------|
| Lecture multiple | Impossible : l'état est détruit après premier accès | - |
| Copie du fichier sérialisé | La clé n'est PAS dans le fichier sérialisé | - |
| Altération des données | Détectée par l'empreinte SHA-256 et le tag AEAD Poly1305 | L'empreinte seule n'est pas une authentification contre attaquant actif (SHA-256 sans clé) |
| Clé incorrecte | L'état est détruit immédiatement | - |
| Allocation mémoire excessive (DoS) | Limite de 1 Mo par message réseau | - |
| Débordement arithmétique | Vérifications `safe_mul`/`safe_add` avant allocation | - |
| Connexion lente (serveur) | Timeout par opération + timeout global de session 30s | Traitement séquentiel (pas de fork/thread) |
| Fichier sur disque | Écriture atomique (temp + rename), permissions 0600, unlink après lecture | `unlink()` ne garantit PAS l'effacement physique (SSD, CoW, journaling) |

## Limites importantes (à lire avant utilisation)

1. **Ce n'est pas de la cryptographie quantique réelle.** CEED simule le comportement d'un message quantique attaqué sur un ordinateur classique.
2. **explicit_bzero() ne garantit pas l'effacement complet** (registres CPU, swap, sauvegardes).
3. **Un attaquant avec accès root à la RAM** peut lire l'état avant destruction.
4. **L'empreinte SHA-256 (`ceed_fingerprint`) est calculée sans clé secrète** : elle détecte la corruption accidentelle mais ne constitue PAS une authentification cryptographique contre un attaquant actif. Utiliser `ceed_compute_mac()` (HMAC-SHA256) avec une clé secrète pour authentifier les métadonnées.
5. **Ne protège pas contre la copie avant lecture** : quiconque possède les données peut les copier.

## Compilation et tests

```bash
cd /home/alexandre/ceed
make            # Compilation complète (nécessite OpenSSL pour X25519)
./test_ceed     # 12 tests unitaires (12/12 attendus)
./compare_rsa_ceed  # Confrontation RSA 2048 vs CEED
./ceed_server & ./ceed_client 127.0.0.1 "VOTRE MESSAGE"  # Test réseau
```

## Sécurité

Ce projet est un prototype de recherche. **Ne l'utilisez pas pour protéger des données sensibles** sans audit cryptographique indépendant.

## Corrections appliquées (audit v2)

- Suppression de la clé secrète de la sérialisation (problème critique)
- Format binaire sur disque versionné avec en-tête magic + version + taille
- Limite de taille réseau (1 Mo par message, 16 MiB total) pour prévenir les DoS
- Vérification des pointeurs cohérents avec les tailles avant copie
- Allocation dynamique du buffer de déchiffrement dans le serveur (plus de limite statique 4096 octets)
- Timeout global de session (30s) sur le serveur
- Écriture disque atomique (fichier temporaire + rename)
- Clarification du rôle de l'empreinte SHA-256 (détection de corruption, pas d'authentification)
- Ajout de `ceed_compute_mac()` (HMAC-SHA256) pour l'authentification des métadonnées
- 12 tests unitaires couvrant les cas de sécurité (buffers malformés, dimensions invalides, clé absente, etc.)
