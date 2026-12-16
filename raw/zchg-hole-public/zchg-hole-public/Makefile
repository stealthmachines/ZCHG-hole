# ZCHG v0.6 - Pure C Implementation Makefile
#
# Build targets:
#   make build          - Compile HDGL daemon
#   make clean          - Remove build artifacts
#   make test           - Run performance tests
#   make install        - Install daemon to /opt/hdgl/
#   make help           - Show this help

CC              = gcc
CFLAGS          = -Wall -Wextra -O3 -march=native -std=c11 -fPIC
LDFLAGS         = -lm -lcrypto -lssl -lpthread
DEBUG_FLAGS     = -g -O0 -DDEBUG

# Directories
SRCDIR           = src
INCDIR           = include
BINDIR           = bin
OBJDIR           = obj

# Source files
SOURCES         = $(SRCDIR)/zchg_main.c \
                  $(SRCDIR)/zchg_lattice.c \
				  $(SRCDIR)/zchg_frame.c \
				  $(SRCDIR)/zchg_ch0.c \
				  $(SRCDIR)/zchg_http.c \
				  $(SRCDIR)/zchg_transport.c \
				  $(SRCDIR)/zchg_gossip.c \
				  $(SRCDIR)/zchg_fileswap.c \
				  $(SRCDIR)/zh_util.c \
				  $(SRCDIR)/zh_worker.c \
				  $(SRCDIR)/zh_tls.c \
				  $(SRCDIR)/zh_cluster.c \
				  $(SRCDIR)/zh_dhcp.c \
				  $(SRCDIR)/zh_dhcp6.c \
				  $(SRCDIR)/zh_mdns.c \
				  $(SRCDIR)/zh_tunnel.c \
				  $(SRCDIR)/zh_hdglfwd.c \
				  $(SRCDIR)/zh_pipe.c \
				  $(SRCDIR)/zh_seal.c \
				  $(SRCDIR)/zh_onion.c \
				  $(SRCDIR)/zh_onion_node.c \
				  $(SRCDIR)/zh_presets.c \
				  $(SRCDIR)/zh_converge.c \
				  $(SRCDIR)/zh_recover.c \
				  $(SRCDIR)/zh_config.c \
				  $(SRCDIR)/zh_lists.c \
				  $(SRCDIR)/zh_stats.c \
				  $(SRCDIR)/zh_dns.c \
				  $(SRCDIR)/zh_iter.c \
				  $(SRCDIR)/zh_dnssec.c \
				  $(SRCDIR)/zh_sync.c \
				  $(SRCDIR)/zh_selftest.c \
				  $(SRCDIR)/zh_core.c \
				  $(SRCDIR)/zh_api.c \
				  $(SRCDIR)/zh_web.c \
				  $(SRCDIR)/hdgl_atoms.c $(SRCDIR)/hdgl_phimix.c $(SRCDIR)/hdgl_substrate.c $(SRCDIR)/hdgl_wavecar.c \
				  $(SRCDIR)/hdgl_living.c $(SRCDIR)/hdgl_wire.c $(SRCDIR)/hdgl_residual.c $(SRCDIR)/hdgl_step.c \
				  $(SRCDIR)/hdgl_delta.c \
				  $(SRCDIR)/hdgl_dict_ring.c \
				  $(SRCDIR)/hdgl_tunnel.c

HEADERS         = $(INCDIR)/zchg_hole.h \
                  $(INCDIR)/zchg_core.h \
                  $(INCDIR)/zchg_transport.h \
                  $(INCDIR)/zchg_lattice.h \
                  $(INCDIR)/hdgl_living.h \
                  $(INCDIR)/hdgl_tafel.h $(INCDIR)/hdgl_wire.h $(INCDIR)/hdgl_residual.h $(INCDIR)/hdgl_step.h

AETHER_SRC      = ae4 aether z8 dna pipe_lib
OBJECTS         = $(SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o) $(AETHER_SRC:%=$(OBJDIR)/aether_%.o)

# Targets
TARGET_DAEMON   = $(BINDIR)/zchg_daemon
TARGET_TEST     = $(BINDIR)/zchg_test
TARGET_BENCH    = $(BINDIR)/zchg_bench

# ============================================================================
# Build Rules
# ============================================================================

.PHONY: all build clean install test help debug bench

all: build

build: $(BINDIR) $(OBJDIR) $(TARGET_DAEMON)
	@echo "✓ Build complete: $(TARGET_DAEMON)"
	@ls -lh $(TARGET_DAEMON)

$(BINDIR):
	@mkdir -p $(BINDIR)

$(OBJDIR):
	@mkdir -p $(OBJDIR)

$(TARGET_DAEMON): $(OBJECTS)
	$(CC) $(CFLAGS) -I$(INCDIR) -o $@ $^ $(LDFLAGS)
	@echo "✓ Linked: $@"

# the hybrid pipe (aether/): libc, libm and pthread only; its own flags (no -march=native: both ends must compute the same floating-point results)
$(OBJDIR)/aether_%.o: aether/%.c $(wildcard aether/*.h)
	$(CC) -std=c11 -O2 -Wall -Wextra -fPIC -c -o $@ $<

$(OBJDIR)/%.o: $(SRCDIR)/%.c $(HEADERS)
	$(CC) $(CFLAGS) -I$(INCDIR) -c -o $@ $<
	@echo "✓ Compiled: $<"

# ============================================================================
# Embedded dashboard (web/dashboard.html -> src/zh_web.c)
# ============================================================================

$(SRCDIR)/zh_web.c: web/dashboard.html tools/embed.sh
	@sh tools/embed.sh web/dashboard.html zh_dashboard_html > $@
	@echo "✓ Embedded: web/dashboard.html"

# ============================================================================
# Debug Build
# ============================================================================

debug: CFLAGS += $(DEBUG_FLAGS)
debug: clean build
	@echo "✓ Debug build complete"

# ============================================================================
# Benchmark
# ============================================================================

bench: $(BINDIR) $(OBJDIR) $(SRCDIR)/zchg_bench.c
	$(CC) $(CFLAGS) -I$(INCDIR) -o $(TARGET_BENCH) $(SRCDIR)/zchg_bench.c $(LDFLAGS)
	@echo "✓ Benchmark compiled: $(TARGET_BENCH)"

# ============================================================================
# Testing
# ============================================================================

test: build
	@echo "Running performance tests..."
	@./$(TARGET_DAEMON) --test-frame-serialization
	@./$(TARGET_DAEMON) --test-phi-tau-routing
	@./$(TARGET_DAEMON) --test-connection-pool
	@echo "✓ All tests passed"

# ============================================================================
# Installation
# ============================================================================

install: build
	@echo "Installing HDGL v0.6 daemon..."
	@mkdir -p /opt/hdgl/bin
	@install -m 0755 $(TARGET_DAEMON) /opt/hdgl/bin/hdgl_daemon
	@mkdir -p /opt/hdgl_swap
	@mkdir -p /opt/hdgl_cache
	@echo "✓ Installation complete"
	@echo "Start daemon: /opt/hdgl/bin/hdgl_daemon"

# ============================================================================
# Sinkhole install / test
# ============================================================================

.PHONY: install-hole test-hole

install-hole: build
	@id zchg-hole >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin zchg-hole
	@install -d -m 0755 /opt/zchg-hole
	@install -m 0755 $(TARGET_DAEMON) /opt/zchg-hole/zchg_daemon
	@install -m 0755 scripts/zchg-gravity /opt/zchg-hole/zchg-gravity
	@install -m 0755 tools/import-pihole.sh /opt/zchg-hole/import-pihole.sh
	@install -m 0644 deploy/zchg-hole.service /etc/systemd/system/zchg-hole.service
	@[ -f /etc/zchg-hole.env ] || install -m 0600 deploy/zchg-hole.env.example /etc/zchg-hole.env
	@echo "Installed. Edit /etc/zchg-hole.env, then: systemctl daemon-reload && systemctl enable --now zchg-hole"

test-hole: build test_iter test_dnssec test_hdgl_living
	python3 tests/test_hole.py $(TARGET_DAEMON)
	python3 tests/test_sync.py $(TARGET_DAEMON)
	python3 tests/test_v2.py $(TARGET_DAEMON)
	python3 tests/test_doh.py $(TARGET_DAEMON)
	python3 tests/test_cache_live_apply.py $(TARGET_DAEMON)
	python3 tests/test_dhcp_repl.py $(TARGET_DAEMON)
	python3 tests/test_dhcp6.py $(TARGET_DAEMON)
	python3 tests/test_pipe.py $(TARGET_DAEMON)
	python3 tests/test_pipe_dns.py $(TARGET_DAEMON)
	python3 tests/test_tunnel.py $(TARGET_DAEMON)
	python3 tests/test_exit.py $(TARGET_DAEMON)
	$(BINDIR)/test_iter
	$(BINDIR)/test_dnssec
	$(BINDIR)/test_hdgl_living

# the onion engine on loopback (libc and the keyed mix only), and every preset applied in one loop
.PHONY: test_onion test_presets
test_onion:
	@mkdir -p $(BINDIR)
	$(CC) $(CFLAGS) -pthread -o $(BINDIR)/test_onion tests/test_onion.c $(SRCDIR)/zh_onion.c aether/ae4.c -lm
	$(BINDIR)/test_onion

test_presets: build
	$(TARGET_DAEMON) --presets-test

.PHONY: test_iter
test_iter: build
	$(CC) $(CFLAGS) -o $(BINDIR)/test_iter tests/test_iter.c $(OBJDIR)/zh_iter.o $(OBJDIR)/zh_dnssec.o $(OBJDIR)/zh_util.o $(LDFLAGS)

.PHONY: test_hdgl_living
test_hdgl_living: build
	$(CC) $(CFLAGS) -I$(INCDIR) -o $(BINDIR)/test_hdgl_living tests/test_hdgl_living.c $(OBJDIR)/hdgl_living.o $(OBJDIR)/hdgl_wire.o $(OBJDIR)/hdgl_residual.o $(OBJDIR)/hdgl_step.o $(OBJDIR)/hdgl_tunnel.o $(OBJDIR)/hdgl_delta.o $(OBJDIR)/hdgl_dict_ring.o $(OBJDIR)/hdgl_atoms.o $(OBJDIR)/hdgl_phimix.o $(OBJDIR)/hdgl_substrate.o $(LDFLAGS)

.PHONY: test_dnssec
test_dnssec: build
	$(CC) $(CFLAGS) -I$(INCDIR) -o $(BINDIR)/test_dnssec tests/test_dnssec.c $(OBJDIR)/zh_dnssec.o $(LDFLAGS)

# ============================================================================
# Utility Targets
# ============================================================================

clean:
	@rm -rf $(OBJDIR) $(BINDIR)
	@echo "✓ Cleaned build artifacts"

distclean: clean
	@rm -f *.o *.a $(TARGET_DAEMON) $(TARGET_TEST)
	@echo "✓ Clean distribution"

help:
	@echo "HDGL v0.6 - Pure C Implementation"
	@echo ""
	@echo "Build targets:"
	@echo "  make build          - Compile HDGL daemon"
	@echo "  make clean          - Remove build artifacts"
	@echo "  make debug          - Debug build (symbols, no optimization)"
	@echo "  make test           - Run performance tests"
	@echo "  make install        - Install daemon to /opt/hdgl/bin"
	@echo "  make distclean      - Remove all generated files"
	@echo "  make help           - Show this help"
	@echo ""
	@echo "Performance targets (v0.6):"
	@echo "  Throughput: 200K+ req/sec"
	@echo "  Latency P99: <1ms"
	@echo "  Memory: <10MB per 10K concurrent"
	@echo "  Concurrency: 500K+ connections"
	@echo ""
	@echo "Configuration:"
	@echo "  LN_LOCAL_NODE=<IP> - This node's IP address"
	@echo "  LN_CLUSTER_SECRET=<secret> - HMAC secret (must match on all nodes)"
	@echo "  LN_SIMULATION=1 - Simulation mode (dry-run)"
	@echo ""
	@echo "Example:"
	@echo "  make build"
	@echo "  LN_LOCAL_NODE=127.0.0.1 LN_CLUSTER_SECRET=mysecret /opt/hdgl/bin/hdgl_daemon"

# ============================================================================
# Profiling & Benchmarking
# ============================================================================

profile: CFLAGS += -pg
profile: clean build
	@echo "✓ Built with profiling support (-pg)"
	@echo "Run: gprof ./$(TARGET_DAEMON) gmon.out"

benchmark: build
	@echo "Running HDGL v0.6 benchmark suite..."
	@echo "  • Frame serialization (target: 125K ser/sec)"
	@echo "  • Phi-tau routing (target: O(1) with 90%+ cache hit)"
	@echo "  • Connection pool reuse (target: 96%+ reuse)"
	@echo "  • Strand routing (target: <1μs per lookup)"
	@echo ""
	@time -p ./$(TARGET_DAEMON) --benchmark
	@echo ""
	@echo "Benchmark complete. Expected improvement over v0.5: 4x throughput, 10x latency"

# ============================================================================
# Development Targets
# ============================================================================

format:
	@clang-format -i $(SOURCES) $(HEADERS)
	@echo "✓ Code formatted"

lint:
	@cppcheck --enable=all --suppress=missingIncludeSystem $(SRCDIR) $(INCDIR)
	@echo "✓ Static analysis complete"

valgrind: debug
	@echo "Running memory leak detection..."
	@valgrind --leak-check=full --show-leak-kinds=all \
		--track-origins=yes --verbose \
		./$(TARGET_DAEMON) --test-memory

# ============================================================================
# Dependency Information
# ============================================================================

info:
	@echo "HDGL v0.6 Build Configuration"
	@echo "=============================="
	@echo "Compiler: $(CC)"
	@echo "CFLAGS: $(CFLAGS)"
	@echo "LDFLAGS: $(LDFLAGS)"
	@echo ""
	@echo "Sources: $(SOURCES)"
	@echo "Headers: $(HEADERS)"
	@echo "Objects: $(OBJECTS)"
	@echo ""
	@echo "Required libraries:"
	@echo "  - libssl-dev (OpenSSL)"
	@echo "  - libcrypto (for HMAC-SHA256)"
	@echo ""
	@echo "Optional:"
	@echo "  - libuv (for event loop, currently using placeholders)"

.PRECIOUS: $(OBJDIR)/%.o

# White-noise carrier for hdgl:// frames, modulated by waves (hdgl_wavecar.h): flatness, comodulation, identification, rate
static_bench: tools/static_bench.c src/hdgl_wavecar.c src/hdgl_wire.c src/hdgl_living.c src/hdgl_phimix.c src/hdgl_substrate.c
	$(CC) -std=c11 -O2 -Wall -Wextra -D_GNU_SOURCE -I$(INCDIR) $^ -lm -o $@
