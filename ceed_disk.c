#include "ceed_disk.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(fd, buf + written, len - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        written += (size_t)w;
    }
    return 0;
}

static int read_all_fd(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

/* ===== Écriture sécurisée (format binaire portable sans pointeurs) =====
 *
 * Écriture atomique : on écrit d'abord dans un fichier temporaire unique
 * (suffixe .tmp.<pid>), puis on renomme atomiquement sur la cible finale.
 * Ainsi, une lecture concurrente ne voit jamais un fichier partiellement
 * écrit. Les permissions sont forcées à 0600 même si le fichier cible
 * existait déjà avec d'autres permissions.
 *
 * AVERTISSEMENT : unlink() supprime l'entrée de répertoire, mais ne
 * garantit PAS l'effacement physique des données sur un SSD, un système
 * de fichiers journalisé (Copy-on-Write), ou un support avec wear-leveling.
 * La suppression sur disque est une commodité, pas une destruction
 * physique certifiée.
 */

int ceed_disk_write(const ceed_state_t *st, const char *filename) {
    if (!st || !filename) return -1;

    uint8_t *ser = NULL;
    size_t ser_len = 0;
    if (ceed_serialize(st, &ser, &ser_len) != 0) return -1;

    /* Nom de fichier temporaire unique pour éviter les conditions de course */
    char tmpname[PATH_MAX];
    snprintf(tmpname, sizeof(tmpname), "%s.tmp.XXXXXX", filename);

    int fd = mkstemp(tmpname);
    if (fd < 0) {
        explicit_bzero(ser, ser_len);
        free(ser);
        return -1;
    }
    if (fd < 0) {
        explicit_bzero(ser, ser_len);
        free(ser);
        return -1;
    }

    /* Forcer les permissions même si le fichier existait déjà */
    fchmod(fd, 0600);

    int rc = write_all_fd(fd, ser, ser_len);
    if (rc == 0 && fsync(fd) < 0) {
        if (errno != EINVAL) rc = -1;
    }
    close(fd);

    if (rc == 0) {
        /* Rename atomique : la cible est remplacée d'un seul coup */
        if (rename(tmpname, filename) < 0) {
            unlink(tmpname);
            rc = -1;
        }
    } else {
        unlink(tmpname);
    }

    explicit_bzero(ser, ser_len);
    free(ser);
    return rc;
}

/* ===== Lecture destructive =====

 * La lecture efface l'état en mémoire après déchiffrement, puis supprime
 * le fichier sur disque. Comme pour l'écriture, unlink() ne garantit pas
 * l'effacement physique des supports modernes.
 */

ssize_t ceed_disk_read(const char *filename, const uint8_t *session_key,
                       size_t key_len, uint8_t *out, size_t out_max) {
    if (!filename || !session_key || key_len == 0) return -1;

    int fd = open(filename, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;

    struct stat st_info;
    if (fstat(fd, &st_info) < 0 || !S_ISREG(st_info.st_mode) ||
        st_info.st_size <= 0 ||
        (uint64_t)st_info.st_size > CEED_NET_MAX_MSG_SIZE) {
        close(fd);
        return -1;
    }

    size_t file_size = (size_t)st_info.st_size;
    uint8_t *buf = malloc(file_size);
    if (!buf) { close(fd); return -1; }

    int rd_rc = read_all_fd(fd, buf, file_size);
    close(fd);
    if (rd_rc != 0) {
        explicit_bzero(buf, file_size);
        free(buf);
        return -1;
    }

    ceed_state_t *state = NULL;
    int des_rc = ceed_deserialize(&state, buf, file_size);
    explicit_bzero(buf, file_size);
    free(buf);
    if (des_rc != 0) {
        /* Detruire le fichier sur echec pour empecher le brute-force. */
        unlink(filename);
        return -1;
    }

    if (state->payload_len > 0 && (!out || out_max < state->payload_len)) {
        ceed_state_destroy(state);
        return -1;
    }

    ssize_t pt_len = ceed_decrypt(state, session_key, key_len, out, out_max);
    bool burned = state->collapsed;
    ceed_state_destroy(state);

    /* Toute tentative de déchiffrement (succès ou clé fausse/altération)
       détruit également la copie sur disque pour empêcher le brute-force.
       ATTENTION : unlink supprime l'entrée de répertoire mais ne garantit
       pas l'effacement physique (SSD, CoW, journaling). */
    if (burned) {
        unlink(filename);
    }

    return pt_len;
}
