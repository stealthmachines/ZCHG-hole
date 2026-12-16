# HDGL engine, all C11.
CC      ?= gcc
CFLAGS  ?= -std=c11 -O3 -march=native -Wall -Wextra -Werror
LIBSRC   = hdgl_core.c hdgl_library.c hdgl_carrier.c hdgl_traffic.c hdgl_stream.c
HDRS     = hdgl_core.h hdgl_library.h hdgl_carrier.h hdgl_traffic.h hdgl_stream.h hdgl_mesh_route.h
LDLIBS   = -lm

all: libhdgl_core.so hdgl_stream hdgl_pipe verify bench test_stream test_1271 test_wave test_mate test_matecodec hdgl_wave_link hdgl_mate_link hdgl_mate_pipe
libhdgl_core.so: $(LIBSRC) $(HDRS)
	$(CC) $(CFLAGS) -shared -fPIC $(LIBSRC) -o $@ $(LDLIBS)
hdgl_stream: hdgl_stream_main.c $(LIBSRC) $(HDRS)
	$(CC) $(CFLAGS) hdgl_stream_main.c $(LIBSRC) -o $@ $(LDLIBS)
hdgl_pipe: hdgl_pipe.c $(LIBSRC) $(HDRS)
	$(CC) $(CFLAGS) hdgl_pipe.c $(LIBSRC) -o $@ $(LDLIBS)
POST1271 = hdgl_sha256.c hdgl_atoms.c hdgl_delta.c hdgl_fib.c
test_1271: test_1271.c $(POST1271) hdgl_sha256.h hdgl_atoms.h hdgl_delta.h hdgl_fib.h
	$(CC) $(CFLAGS) -D_GNU_SOURCE test_1271.c $(POST1271) -o $@ $(LDLIBS)
test_wave: test_wave.c hdgl_wave.c hdgl_atoms.c hdgl_sha256.c hdgl_wave.h hdgl_atoms.h hdgl_sha256.h
	$(CC) $(CFLAGS) -D_GNU_SOURCE test_wave.c hdgl_wave.c hdgl_atoms.c hdgl_sha256.c -o $@ $(LDLIBS)
test_mate: test_mate.c
	$(CC) $(CFLAGS) -D_GNU_SOURCE test_mate.c -o $@ $(LDLIBS)
test_matecodec: test_matecodec.c hdgl_mate.c hdgl_mate.h hdgl_sha256.c
	$(CC) $(CFLAGS) -D_GNU_SOURCE test_matecodec.c hdgl_mate.c hdgl_sha256.c -o $@ $(LDLIBS)
hdgl_mate_pipe: hdgl_mate_pipe.c hdgl_mate.c hdgl_mate.h hdgl_sha256.c
	$(CC) $(CFLAGS) -D_GNU_SOURCE hdgl_mate_pipe.c hdgl_mate.c hdgl_sha256.c -o $@ $(LDLIBS)
hdgl_mate_link: hdgl_mate_link.c hdgl_mate.c hdgl_mate.h hdgl_sha256.c
	$(CC) $(CFLAGS) -D_GNU_SOURCE hdgl_mate_link.c hdgl_mate.c hdgl_sha256.c -o $@ $(LDLIBS)
hdgl_wave_link: hdgl_wave_link.c hdgl_wave.c hdgl_atoms.c hdgl_sha256.c hdgl_wave.h hdgl_atoms.h hdgl_sha256.h
	$(CC) $(CFLAGS) -D_GNU_SOURCE hdgl_wave_link.c hdgl_wave.c hdgl_atoms.c hdgl_sha256.c -o $@ $(LDLIBS)
verify: verify.c hdgl_core.c $(HDRS)
	$(CC) $(CFLAGS) verify.c hdgl_core.c -o $@
bench: bench.c hdgl_core.c $(HDRS)
	$(CC) $(CFLAGS) bench.c hdgl_core.c -o $@
test_stream: test_stream.c $(LIBSRC) $(HDRS)
	$(CC) $(CFLAGS) test_stream.c $(LIBSRC) -o $@ $(LDLIBS)

# discoveries.jsonl next to this Makefile -> discoveries.hdglib
discoveries.hdglib: discoveries.jsonl hdgl_stream
	./hdgl_stream index discoveries.jsonl $@

test: all
	./verify
	./test_stream $(if $(wildcard discoveries.hdglib),--library discoveries.hdglib)
stream_bench: all
	./test_stream --bench $(if $(wildcard discoveries.hdglib),--library discoveries.hdglib)
bench_c: bench
	./bench
clean:
	rm -f libhdgl_core.so hdgl_stream hdgl_pipe test_1271 test_wave test_mate test_matecodec hdgl_wave_link hdgl_mate_link hdgl_mate_pipe verify bench test_stream
.PHONY: all test stream_bench bench_c clean
