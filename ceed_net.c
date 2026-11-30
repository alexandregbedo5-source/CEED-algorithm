#include "ceed_net.h"
#include "ceed.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static ssize_t recv_all(int fd, uint8_t *buf, size_t len) {
    size_t received = 0;
    while (received < len) {
        ssize_t r = recv(fd, buf + received, len - received, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return (ssize_t)received;
        received += (size_t)r;
    }
    return (ssize_t)received;
}

static ssize_t send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t r = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        sent += (size_t)r;
    }
    return (ssize_t)sent;
}

int ceed_net_set_timeout(int fd, int timeout_sec) {
    if (fd < 0 || timeout_sec < 0) return -1;
    struct timeval tv;
    tv.tv_sec  = timeout_sec;
    tv.tv_usec = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) return -1;
    return 0;
}

int ceed_net_send(int fd, const uint8_t *buf, size_t len) {
    if (fd < 0 || len > CEED_NET_MAX_MSG_SIZE) return -1;
    if (len > 0 && !buf) return -1;

    uint8_t header[CEED_NET_HEADER_SIZE];
    header[0] = (uint8_t)((len >> 24) & 0xFF);
    header[1] = (uint8_t)((len >> 16) & 0xFF);
    header[2] = (uint8_t)((len >> 8) & 0xFF);
    header[3] = (uint8_t)(len & 0xFF);
    if (send_all(fd, header, CEED_NET_HEADER_SIZE) < 0) return -1;
    if (len > 0 && send_all(fd, buf, len) < 0) return -1;
    return 0;
}

ssize_t ceed_net_recv(int fd, uint8_t **out) {
    if (fd < 0 || !out) return -1;
    *out = NULL;

    uint8_t header[CEED_NET_HEADER_SIZE];
    ssize_t r = recv_all(fd, header, CEED_NET_HEADER_SIZE);
    if (r < 0) return -1;
    if (r == 0) return 0;
    if (r != CEED_NET_HEADER_SIZE) return -1; /* En-tête tronqué */

    uint32_t len = ((uint32_t)header[0] << 24) |
                   ((uint32_t)header[1] << 16) |
                   ((uint32_t)header[2] << 8)  |
                   ((uint32_t)header[3]);
    if (len == 0) return 0;

    /* Rejeter les messages hors limites avant allocation */
    if (len > CEED_NET_MAX_MSG_SIZE) return -1;

    uint8_t *buf = malloc(len);
    if (!buf) return -1;
    r = recv_all(fd, buf, len);
    if (r < 0 || (size_t)r != len) {
        explicit_bzero(buf, len);
        free(buf);
        return -1;
    }
    *out = buf;
    return (ssize_t)len;
}
