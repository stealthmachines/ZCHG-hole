CFLAGS = -std=c11 -O2 -Wall -Wextra -Werror
all: aether_test spiral8_test
aether_test: aether.c aether.h aether_test.c
	$(CC) $(CFLAGS) aether.c aether_test.c -lm -o $@
spiral8_test: aether.c aether.h spiral8.c spiral8.h spiral8_test.c
	$(CC) $(CFLAGS) aether.c spiral8.c spiral8_test.c -lm -o $@
