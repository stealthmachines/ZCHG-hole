CFLAGS = -std=c11 -O2 -Wall -Wextra -Werror
all: aether_test ae4_test spiral8_test s8lib_test
aether_test: aether.c aether.h aether_test.c
	$(CC) $(CFLAGS) aether.c aether_test.c -lm -o $@
ae4_test: ae4.c ae4.h ae4_test.c
	$(CC) $(CFLAGS) ae4.c ae4_test.c -o $@
spiral8_test: aether.c aether.h ae4.c ae4.h spiral8.c spiral8.h spiral8_test.c
	$(CC) $(CFLAGS) aether.c ae4.c spiral8.c spiral8_test.c -lm -o $@
s8lib_test: aether.c aether.h ae4.c ae4.h spiral8.c spiral8.h s8lib.c s8lib.h s8lib_test.c
	$(CC) $(CFLAGS) aether.c ae4.c spiral8.c s8lib.c s8lib_test.c -lm -o $@
