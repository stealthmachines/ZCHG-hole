#!/bin/sh
# tools/zh_test_all.sh - every test in the tree, on this machine, no network beyond loopback and fakes. Exit 0 only if all pass.
# Needs: cc, make, python3 with dnspython (the daemon tests), and optionally node (the preset test).
cd "$(dirname "$0")/.." || exit 2
P=0; F=0; LOG=$(mktemp)
run() { name=$1; shift; if "$@" >"$LOG" 2>&1; then P=$((P+1)); printf 'PASS  %s\n' "$name"; else F=$((F+1)); printf 'FAIL  %s\n' "$name"; tail -15 "$LOG" | sed 's/^/        /'; fi; }
echo "== daemon"
run "build the daemon"                  make -s build
run "daemon selftest"                   sh -c 'LN_LOCAL_NODE=127.0.0.1 LN_BIND=127.0.0.1 LN_CLUSTER_SECRET=t LN_HTTP_PORT=28080 ZH_ADMIN_TLS_PORT=28443 ZH_DNS_PORT=28053 ZH_DATA_DIR=$(mktemp -d) ./bin/zchg_daemon --selftest 2>&1 | grep -q "all checks passed"'
[ "$(id -u)" = 0 ] || echo "NOTE  not root: test_iter binds 127.0.0.21-23:53 and will fail; run this script as root (or sudo) for the full set"
run "daemon suites (make test-hole)"    make -s test-hole
run "fuzz: malformed packets, the daemon must survive" sh -c 'D=$(mktemp -d); LN_LOCAL_NODE=127.0.0.1 LN_BIND=127.0.0.1 LN_CLUSTER_SECRET=t LN_HTTP_PORT=25380 ZH_ADMIN_TLS_PORT=0 ZH_DNS_PORT=25354 ZH_DNS_BIND=127.0.0.1 ZH_DNS_BIND6=off ZH_UPSTREAMS=127.0.0.1:1 ZH_DATA_DIR=$D ./bin/zchg_daemon >$D/log 2>&1 & P=$!; sleep 1; python3 tests/fuzz_dns.py 25354 >$D/fz 2>&1; kill -0 $P 2>/dev/null; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; rm -rf $D; exit $R'
command -v node >/dev/null 2>&1 && run "dashboard presets (node)" node tests/test_presets.js
echo "== aether (the hybrid)"
cd aether || exit 2
run "build and run every aether test"   sh -c 'make -s all && for t in aether_test ae4_test z8_test dna_test dna_persist_test origin_test axioms_test hybrid_test auth_test conf_test pipe_lib_test; do ./$t | grep -q "ALL PASS" || { echo "$t failed"; exit 1; }; done'
run "make law (the axioms)"             make -s law
run "libc and libm only (no third party)" make -s nothirdparty
run "UBSan + ASan on z8 and origin"     make -s ubsan
run "pipe under loss, reorder, duplicates" make -s pipe_test
run "pipe against an attacker without the key" make -s attack_test
cd ..
echo "---- $P passed, $F failed"; rm -f "$LOG"; [ $F -eq 0 ]
