#include "ceed.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    const uint8_t key[] = "CleSessionUltraSecrete2026Quantique!";
    const uint8_t msg[] = "OPERATION_BURN_AFTER_READING_42";
    size_t msg_len = strlen((const char *)msg);
    printf("msg_len = %zu\n", msg_len);
    printf("key_len = %zu\n", sizeof(key));

    ceed_state_t *st = NULL;
    if (ceed_encrypt(msg, msg_len, key, sizeof(key), &st) != 0) {
        printf("encrypt failed\n");
        return 1;
    }
    printf("state created. payload_len=%zu boosted_count=%zu collapsed=%d\n",
           st->payload_len, st->boosted_count, st->collapsed);

    uint8_t out[256];
    ssize_t r = ceed_decrypt(st, key, sizeof(key), out, sizeof(out));
    printf("decrypt returned: %zd\n", r);
    if (r > 0) {
        out[r] = '\0';
        printf("output: %s\n", out);
    }
    ceed_state_destroy(st);
    return 0;
}
