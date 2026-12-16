CFLAGS = -std=c11 -O2 -Wall -Wextra -Werror
all: aether_test ae4_test z8_test dna_test dna_persist_test hybrid_test origin_test axioms_test auth_test conf_test pipe_attack pipe_lib_test
pipe_lib_test: aether.c ae4.c z8.c dna.c pipe_lib.c pipe_lib.h pipe_auth.h pipe_lib_test.c
	$(CC) $(CFLAGS) aether.c ae4.c z8.c dna.c pipe_lib.c pipe_lib_test.c -lm -lpthread -o $@
aether_test: aether.c aether.h aether_test.c
	$(CC) $(CFLAGS) aether.c aether_test.c -lm -o $@
ae4_test: ae4.c ae4.h ae4_test.c
	$(CC) $(CFLAGS) ae4.c ae4_test.c -o $@
z8_test: aether.c aether.h ae4.c ae4.h z8.c z8.h z8_test.c
	$(CC) $(CFLAGS) aether.c ae4.c z8.c z8_test.c -lm -o $@
dna_test: aether.c aether.h ae4.c ae4.h z8.c z8.h dna.c dna.h dna_test.c
	$(CC) $(CFLAGS) aether.c ae4.c z8.c dna.c dna_test.c -lm -o $@
dna_persist_test: ae4.c ae4.h aether.c aether.h dna.c dna.h dna_persist_test.c
	$(CC) $(CFLAGS) aether.c ae4.c dna.c dna_persist_test.c -lm -o $@
hybrid_test: aether.c aether.h ae4.c ae4.h z8.c z8.h dna.c dna.h hybrid_test.c
	$(CC) $(CFLAGS) aether.c ae4.c z8.c dna.c hybrid_test.c -lm -o $@

# the hybrid links nothing but libc and libm: no OpenSSL, no zlib, nothing else
nothirdparty: hybrid_test
	@ldd hybrid_test | awk '{print $$1}' | grep -v -E '^(linux-vdso|libc\.so|libm\.so|/lib64/ld-linux|ld-linux)' && { echo "FAIL: third-party library linked"; exit 1; } || echo "PASS: hybrid_test links only libc and libm"
	@! grep -l -E 'openssl|EVP_|HMAC|SHA256|zlib|crypto' *.c *.h && echo "PASS: no third-party names in the source" || { echo "FAIL: third-party name in source"; exit 1; }

origin_test: aether.c aether.h ae4.c ae4.h total.h origin_test.c
	$(CC) $(CFLAGS) aether.c ae4.c origin_test.c -lm -o $@

# the same tests under the undefined-behaviour checker: an integer divide by zero would be reported here
ubsan: aether.c ae4.c z8.c dna.c total.h
	$(CC) -std=c11 -O1 -g -fsanitize=undefined,address -fno-sanitize-recover=all aether.c ae4.c origin_test.c -lm -o origin_ubsan && ./origin_ubsan | tail -1
	$(CC) -std=c11 -O1 -g -fsanitize=undefined,address -fno-sanitize-recover=all aether.c ae4.c z8.c z8_test.c -lm -o z8_ubsan && ./z8_ubsan | tail -1

# the axioms as law: every axiom of tri-emergent/AXIOMS.md executed in exact integers, and the whole suite gated on it
axioms_test: axioms.c axioms.h total.h axioms_test.c
	$(CC) $(CFLAGS) axioms.c axioms_test.c -lm -o $@
law: axioms_test origin_test
	./axioms_test | tail -1
	./origin_test | tail -1

pipe_udp: aether.c aether.h ae4.c ae4.h z8.c z8.h dna.c dna.h pipe_udp.c pipe_auth.h
	$(CC) $(CFLAGS) aether.c ae4.c z8.c dna.c pipe_udp.c -lm -o $@

pipe_test: pipe_udp pipe_test.sh
	sh ./pipe_test.sh

auth_test: auth_test.c pipe_auth.h ae4.c ae4.h aether.c aether.h
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Werror auth_test.c ae4.c aether.c -lm -o $@ && ./auth_test

conf_test: conf_test.c pipe_auth.h ae4.c ae4.h aether.c aether.h z8.c z8.h dna.c dna.h
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Werror conf_test.c ae4.c aether.c z8.c dna.c -lm -o $@ && ./conf_test

pipe_attack: pipe_attack.c pipe_auth.h ae4.c ae4.h aether.c aether.h
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Werror pipe_attack.c ae4.c aether.c -lm -o $@

attack_test: pipe_udp pipe_attack pipe_attack_test.sh
	sh ./pipe_attack_test.sh
