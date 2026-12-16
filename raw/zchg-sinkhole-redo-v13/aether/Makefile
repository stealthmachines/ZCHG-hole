CFLAGS = -std=c11 -O2 -Wall -Wextra -Werror
all: aether_test ae4_test z8_test dna_test hybrid_test
aether_test: aether.c aether.h aether_test.c
	$(CC) $(CFLAGS) aether.c aether_test.c -lm -o $@
ae4_test: ae4.c ae4.h ae4_test.c
	$(CC) $(CFLAGS) ae4.c ae4_test.c -o $@
z8_test: aether.c aether.h ae4.c ae4.h z8.c z8.h z8_test.c
	$(CC) $(CFLAGS) aether.c ae4.c z8.c z8_test.c -lm -o $@
dna_test: aether.c aether.h ae4.c ae4.h z8.c z8.h dna.c dna.h dna_test.c
	$(CC) $(CFLAGS) aether.c ae4.c z8.c dna.c dna_test.c -lm -o $@
hybrid_test: aether.c aether.h ae4.c ae4.h z8.c z8.h dna.c dna.h hybrid_test.c
	$(CC) $(CFLAGS) aether.c ae4.c z8.c dna.c hybrid_test.c -lm -o $@
