# Sanitizers :
#   make SANITIZE="-fsanitize=address,undefined -fno-omit-frame-pointer" clean test
#   make test-ubsan   (UBSan mode trap, sans libubsan requis)

SANITIZE ?=
CC       = cc
CFLAGS   = -O2 -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE $(SANITIZE)
LDFLAGS  = -lm $(SANITIZE)
OPENSSL  = -lssl -lcrypto

LIB_OBJS   = sha256.o ceed_core.o ceed_io.o ceed_measure.o
MULTI_OBJS = ceed_multi.o
DISK_OBJS  = ceed_disk.o
NET_OBJS   = ceed_kex.o ceed_net.o
# X25519_OBJ = x25519_pure.o  # Deprecie : non utilise (OpenSSL EVP utilise a la place)

all: test_ceed compare_rsa_ceed ceed_server ceed_client debug

test_ceed: $(LIB_OBJS) $(MULTI_OBJS) $(DISK_OBJS) $(NET_OBJS) x25519_pure.o test_ceed.o
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL) $(LDFLAGS)

compare_rsa_ceed: $(LIB_OBJS) compare_rsa_ceed.o
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL) $(LDFLAGS)

ceed_server: $(LIB_OBJS) $(NET_OBJS) ceed_server.o
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL) $(LDFLAGS)

ceed_client: $(LIB_OBJS) $(NET_OBJS) ceed_client.o
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL) $(LDFLAGS)

debug: $(LIB_OBJS) debug.o
	$(CC) $(CFLAGS) -o $@ $^ $(OPENSSL) $(LDFLAGS)

%.o: %.c ceed.h
	$(CC) $(CFLAGS) -c $< -o $@

test: all
	./test_ceed
	bash tests/e2e_net_test.sh

test-ubsan:
	$(MAKE) SANITIZE="-fsanitize=undefined -fsanitize-undefined-trap-on-error -fno-omit-frame-pointer" clean test

clean:
	rm -f *.o test_ceed compare_rsa_ceed ceed_server ceed_client debug

.PHONY: all test test-ubsan clean
