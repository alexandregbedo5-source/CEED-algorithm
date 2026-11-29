CC      = cc
CFLAGS  = -O2 -Wall -Wextra -std=c11 -D_GNU_SOURCE
LDFLAGS = -lm
OPENSSL = -lssl -lcrypto

LIB_OBJS = sha256.o ceed_core.o ceed_io.o ceed_measure.o
NET_OBJS = ceed_kex.o ceed_net.o

all: test_ceed compare_rsa_ceed ceed_server ceed_client

test_ceed: $(LIB_OBJS) test_ceed.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

compare_rsa_ceed: $(LIB_OBJS) compare_rsa_ceed.c
	$(CC) $(CFLAGS) -o $@ compare_rsa_ceed.c $(LIB_OBJS) $(OPENSSL) $(LDFLAGS)

ceed_server: $(LIB_OBJS) $(NET_OBJS) ceed_server.o
	$(CC) $(CFLAGS) -o $@ ceed_server.o $(LIB_OBJS) $(NET_OBJS) $(OPENSSL) $(LDFLAGS)

ceed_client: $(LIB_OBJS) $(NET_OBJS) ceed_client.o
	$(CC) $(CFLAGS) -o $@ ceed_client.o $(LIB_OBJS) $(NET_OBJS) $(OPENSSL) $(LDFLAGS)

%.o: %.c ceed.h ceed_net.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f *.o test_ceed compare_rsa_ceed ceed_server ceed_client

.PHONY: all clean