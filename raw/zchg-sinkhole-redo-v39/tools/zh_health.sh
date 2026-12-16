#!/bin/sh
# tools/zh_health.sh - one-screen health check of a zchg-hole node. Read-only: it changes nothing and prints no secret.
# Run on the node:  sh zh_health.sh        (exit status 0 = no FAIL, 1 = at least one FAIL)
ENV=/etc/zchg-hole.env; SVC=zchg-hole; F=0; W=0
ok()   { printf 'PASS  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; W=$((W+1)); }
bad()  { printf 'FAIL  %s\n' "$*"; F=$((F+1)); }
val()  { grep "^$1=" "$ENV" 2>/dev/null | tail -1 | cut -d= -f2-; }

[ "$(systemctl is-active $SVC)" = active ] && ok "service active" || bad "service not active"
[ "$(systemctl is-enabled $SVC 2>/dev/null)" = enabled ] && ok "starts at boot" || warn "not enabled at boot"
n=$(systemctl show $SVC -p NRestarts --value 2>/dev/null); [ "${n:-0}" = 0 ] && ok "0 restarts since start" || warn "$n restarts since start"
v=$(journalctl -u $SVC --no-pager 2>/dev/null | grep -o 'ZCHG Sinkhole [0-9.]*' | tail -1); [ -n "$v" ] && ok "$v" || warn "no version banner in the journal"
e=$(journalctl -u $SVC --since -30min --no-pager 2>/dev/null | grep -i -E 'error|fail|reject|refus|stale|bad ' | grep -v -i selftest | wc -l)
[ "$e" = 0 ] && ok "no errors in the last 30 min" || warn "$e error-like journal lines in the last 30 min"
s=$(val LN_CLUSTER_SECRET); [ -n "$s" ] && ok "cluster secret set, fingerprint $(printf %s "LN_CLUSTER_SECRET=$s" | sha256sum | cut -c1-8)" || bad "LN_CLUSTER_SECRET empty"
for k in ZH_PEERS ZH_HDGL_UPSTREAM ZH_SYNC_INTERVAL ZH_ITERATIVE ZH_DNSSEC ZH_CACHE_MIN_TTL ZH_TUNNEL ZH_TUNNEL_PEER ZH_TUNNEL_NAT_PEERS ZH_TUNNEL_PULL; do x=$(val $k); [ -n "$x" ] && printf '      %s=%s\n' "$k" "$x"; done
if [ "$(val ZH_TUNNEL)" = 1 ]; then
  journalctl -u $SVC --no-pager 2>/dev/null | grep -q 'tunnel: ' && ok "tunnel configured and announced" || bad "ZH_TUNNEL=1 but no tunnel line in the journal"
fi
# DNS must not be an open resolver: bound to loopback or the LAN address on purpose
b=$(ss -lunp 2>/dev/null | grep ':53 ' | grep zchg | awk '{print $4}' | tr '\n' ' '); [ -n "$b" ] && ok "DNS bound on $b" || warn "no DNS socket from the daemon"
case "$b" in *0.0.0.0:53*) [ -n "$(val ZH_DNS_BIND)" ] || warn "DNS on all addresses: be sure the network around it is closed" ;; esac
if command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q 'saddr !='; then ok "firewall guard loaded"; fi
free=$(df -P / | awk 'NR==2{print $5+0}'); [ "$free" -lt 90 ] && ok "disk ${free}% used" || bad "disk ${free}% used"
m=$(free -m | awk 'NR==2{print $7}'); [ "$m" -gt 100 ] && ok "memory available ${m} MB" || warn "memory available ${m} MB"
t=$(ps -eo etimes,cmd | awk '$1>86400 && /pipe_bench|pipe_udp|hdgl_pipe|hdgl_stream/ && !/awk/' | wc -l); [ "$t" = 0 ] && ok "no day-old test processes" || warn "$t test processes older than a day (pipe_bench / pipe_udp / hdgl_*)"
echo "---- $F FAIL, $W WARN"; [ $F -eq 0 ]
