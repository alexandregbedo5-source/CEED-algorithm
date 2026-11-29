#include "ceed_disk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

int ceed_disk_write(const ceed_state_t *st, const char *filename) {
    if (!st || !filename) return -1;
    int fd = open(filename, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    ssize_t r = write(fd, st, sizeof(ceed_state_t));
    close(fd);
    if (r != (ssize_t)sizeof(ceed_state_t)) return -1;
    return 0;
}

ssize_t ceed_disk_read(const char *filename, const uint8_t *session_key,
                       size_t key_len, uint8_t *out, size_t out_max) {
    if (!filename || !session_key || !out) return -1;
    
    /* Lire le fichier */
    int fd = open(filename, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return -1; }
    if (st.st_size < (off_t)sizeof(ceed_state_t)) { close(fd); return -1; }
    
    ceed_state_t *mem = malloc(sizeof(ceed_state_t));
    if (!mem) { close(fd); return -1; }
    ssize_t r = read(fd, mem, sizeof(ceed_state_t));
    close(fd);
    if (r != (ssize_t)sizeof(ceed_state_t)) { free(mem); return -1; }
    
    /* Vérifier la cle de session */
    if (memcmp(mem->key, session_key, key_len) != 0) {
        free(mem); return -1;
    }
    /* L'état peut être déjà effondré (collapsed == true) ou non */
    
    /* Déchiffrer */
    ssize_t pt_len = ceed_decrypt(mem, session_key, key_len, out, out_max);
    if (pt_len < 0) { free(mem); return -1; }
    
    /* Effacer le fichier sur disque */
    if (unlink(filename) < 0) { /* on continue quand même */ }
    
    /* Effacer la mémoire du état et du fichier lu */
    explicit_bzero(mem, sizeof(ceed_state_t));
    free(mem);
    
    /* Effacer la clé en mémoire (déjà fait par ceed_decrypt qui appelle
     * ceed_measure_destroy qui explicit_bzero le key) */
    
    return pt_len;
}
