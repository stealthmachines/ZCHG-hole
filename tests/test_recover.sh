cd "$(dirname "$0")/.." || exit 1; [ -x bin/zchg_daemon ] || make build >/dev/null 2>&1
D=/tmp/zrec; rm -rf $D; mkdir -p $D; E=$D/env
cat > $E <<EOT
LN_LOCAL_NODE=127.0.0.1
LN_CLUSTER_SECRET=devsecret
LN_BIND=127.0.0.1
ZH_ADMIN_PLAIN=1
ZH_ADMIN_TLS_PORT=8791
ZH_ADMIN_TOKEN=devtoken
ZH_DNS_PORT=5391
ZH_DNS_BIND=127.0.0.1
ZH_DNS_BIND6=
ZH_DATA_DIR=$D
LN_HTTP_PORT=8792
ZH_PEER_PORT=8792
ZH_UPSTREAMS=none
ZH_ITERATIVE=0
ZH_HOSTNAME=zchg.hole
ZH_CACHE_MIN_TTL=5
EOT
run() { ( set -a; . $E; set +a; export ZH_ENV_FILE=$E ZH_RECOVER_SECS=3 ZH_RECOVER_NAME=$1; ./bin/zchg_daemon > $D/log$2 2>&1; echo "exit=$?" >> $D/log$2 ) & }
api() { curl -sk -m 5 -H "Authorization: Bearer devtoken" "$@"; echo; }
echo "== 1. fresh start: the first answered probe becomes the baseline"
run zchg.hole 1; sleep 12; ls $D | tr '\n' ' '; echo; grep recover $D/log1 | cut -c1-160
echo "== 2. a good change is confirmed"
api -d "key=ZH_CACHE_MIN_TTL&value=77" https://127.0.0.1:8791/api/config | head -c 120; ls $D | tr '\n' ' '; echo; sleep 12; grep -c "ZH_CACHE_MIN_TTL=77" $D/env.good; ls $D | tr '\n' ' '; echo; api https://127.0.0.1:8791/api/recover
for p in $(ps -o pid= -C zchg_daemon); do kill $p; done; sleep 2; ps -o pid= -C zchg_daemon | wc -l
echo "== 3. a change that breaks answering is reverted, and the daemon exits 75"
run nothing.example 3; sleep 6; api -d "key=ZH_CACHE_MIN_TTL&value=99" https://127.0.0.1:8791/api/config | head -c 100; grep -c "ZH_CACHE_MIN_TTL=99" $E; sleep 32; tail -3 $D/log3 | cut -c1-170; echo "env now: $(grep ZH_CACHE_MIN_TTL $E)"; ls $D | tr '\n' ' '; echo
for p in $(ps -o pid= -C zchg_daemon); do kill $p; done; sleep 1
echo "== 4. a configuration that keeps crashing: the fourth start (self test and daemon count each) puts the good one back"
echo "ZH_CACHE_MIN_TTL=123" >> $E; printf 'boots=7\n' > $D/env.trial; ( set -a; . $E; set +a; export ZH_ENV_FILE=$E ZH_RECOVER_SECS=3; timeout 10 ./bin/zchg_daemon 2>&1 | grep recover | cut -c1-170; echo "exit=${PIPESTATUS[0]}" ); grep ZH_CACHE_MIN_TTL $E | tr '\n' ' '; echo
echo "== 5. manual restore"
echo "ZH_CACHE_MIN_TTL=555" >> $E; run zchg.hole 5; sleep 5; api -X POST -d "action=restore" https://127.0.0.1:8791/api/recover | head -c 120; sleep 3; grep ZH_CACHE_MIN_TTL $E | tr '\n' ' '; echo
for p in $(ps -o pid= -C zchg_daemon); do kill $p; done; sleep 1; ps -o pid= -C zchg_daemon | wc -l
