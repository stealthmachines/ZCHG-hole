# HDGL engine: hot path in C11, cold path in Python (hdgl_stream.py).
CC      ?= gcc
CFLAGS  ?= -std=c11 -O3 -march=native -Wall -Wextra -Werror
all: libhdgl_core.so verify bench
libhdgl_core.so: hdgl_core.c hdgl_core.h
	$(CC) $(CFLAGS) -shared -fPIC hdgl_core.c -o $@
verify: verify.c hdgl_core.c hdgl_core.h hdgl_mesh_route.h
	$(CC) $(CFLAGS) verify.c hdgl_core.c -o $@
test: all
	./verify
	python3 hdgl_stream.py --selftest
stream_bench: all
	python3 hdgl_stream.py --bench
bench_c: bench
	./bench
bench: bench.c hdgl_core.c hdgl_core.h
	$(CC) $(CFLAGS) bench.c hdgl_core.c -o $@
clean:
	rm -f libhdgl_core.so verify bench
.PHONY: all test stream_bench bench_c clean
