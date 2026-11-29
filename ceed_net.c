#include "ceed_net.h"
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <string.h>
#include <errno.h>

static ssize_t recv_all(int fd, uint8_t *buf, size_t len) {
    size_t received = 0;
    while (received < len) {
        ssize_t r = recv(fd, buf + received, len - received, 0);
        if (r <= 0) return (r == 0) ? (ssize_t)received : -1;
        received += (size_t)r;
    }
    return (ssize_t)received;
}

static ssize_t send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t r = send(fd, buf + sent, len - sent, 0);
        if (r <= 0) return -1;
        sent += (size_t)r;
    }
    return (ssize_t)sent;
}

int ceed_net_send(int fd, const uint8_t *buf, size_t len) {
    uint8_t header[4];
    header[0] = (uint8_t)((len >> 24) & 0xFF);
    header[1] = (uint8_t)((len >> 16) & 0xFF);
    header[2] = (uint8_t)((len >> 8) & 0xFF);
    header[3] = (uint8_t)(len & 0xFF);
    if (send_all(fd, header, 4) < 0) return -1;
    if (len > 0 && send_all(fd, buf, len) < 0) return -1;
    return 0;
}

ssize_t ceed_net_recv(int fd, uint8_t **out) {
    uint8_t header[4];
    ssize_t r = recv_all(fd, header, 4);
    if (r < 0) return -1;
    if (r == 0) return 0;
    uint32_t len = ((uint32_t)header[0] << 24) |
                   ((uint32_t)header[1] << 16) |
                   ((uint32_t)header[2] << 8) |
                   ((uint32_t)header[3]);
    if (len == 0) {
        *out = NULL;
        return 0;
    }
    uint8_t *buf = malloc(len);
    if (!buf) return -1;
    r = recv_all(fd, buf, len);
    if (r < 0) { free(buf); return -1; }
    if ((size_t)r < len) { free(buf); return -1; }
    *out = buf;
    return (ssize_t)len;
}