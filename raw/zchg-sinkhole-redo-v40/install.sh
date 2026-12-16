#!/bin/sh
# ZCHG Hole installer. Run as root on the machine that will be the node.
#
#   sh install.sh                         the first node: installs, starts, and prints the one line to run on the next nodes
#   sh install.sh join <node-ip> <secret> another node of the same cluster (the line the first node printed)
#   sh install.sh peer <node-ip>          tell this node about one more node (nodes on one LAN find each other by themselves)
#   sh install.sh status                  is it running, and what does it answer
#   sh install.sh uninstall               remove the service and the program (the data in /var/lib/zchg-hole is kept)
#
# It uses the prebuilt bin/zchg_daemon from this folder if it runs on this machine, otherwise it builds one (needs make, a C compiler and the OpenSSL
# headers). It installs nothing else: no packages, no downloads. The node resolves names itself from the root servers (no resolver company sees your
# names); set UPSTREAMS="..." to forward instead; SEAL=1 makes the node talk to its peers over sealed links (the first node prints the right line).
# A changed setting that stops the node answering is undone by the node itself (see README.md).
set -eu
export LC_ALL=C LANG=C
SRC="$(cd "$(dirname "$0")" && pwd)"; ENVF=/etc/zchg-hole.env; BIN=/opt/zchg-hole/zchg_daemon
say() { printf '%s\n' "$*"; }
die() { printf 'stopped: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root (sudo sh install.sh)"
CMD="${1:-install}"

my_ip() {
  set -- $(ip -4 route get 192.0.2.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
  [ -n "${1:-}" ] && { printf '%s' "$1"; return; }
  hostname -I 2>/dev/null | awk '{print $1}'
}
getenvv() { sed -n "s/^$1=//p" "$ENVF" 2>/dev/null | head -1; }
setenvv() {     # key value: replace the line or add it, keeping the file's owner and mode
  if grep -q "^$1=" "$ENVF" 2>/dev/null; then sed -i "s|^$1=.*|$1=$2|" "$ENVF"; else printf '%s=%s\n' "$1" "$2" >> "$ENVF"; fi
}
restart() { if [ -d /run/systemd/system ]; then systemctl daemon-reload; systemctl enable zchg-hole >/dev/null 2>&1 || true; systemctl restart zchg-hole; else say "systemd not found: start it with  set -a; . $ENVF; set +a; $BIN"; fi; }
wait_up() {
  IP=$(getenvv LN_BIND); [ "$IP" = 0.0.0.0 ] && IP=127.0.0.1; i=0
  while [ $i -lt 40 ]; do
    if command -v curl >/dev/null 2>&1; then curl -sk -m 2 "https://$IP:$(getenvv ZH_ADMIN_TLS_PORT)/api/ping" >/dev/null 2>&1 && return 0
    else ss -ltn 2>/dev/null | grep -q ":$(getenvv ZH_ADMIN_TLS_PORT) " && return 0; fi
    i=$((i+1)); sleep 1
  done; return 1
}
summary() {
  TOKEN=$(cat /var/lib/zchg-hole/admin.token 2>/dev/null || echo "(made on first start: /var/lib/zchg-hole/admin.token)")
  IP=$(getenv_ip); say ""; say "  Dashboard : https://$IP:$(getenvv ZH_ADMIN_TLS_PORT)/admin   (self-signed certificate)"
  say "  Token     : $TOKEN"; say "  DNS       : $IP port $(getenvv ZH_DNS_PORT)  -> give this address to your router's DHCP DNS, or to any client"
  say "  Config    : $ENVF   Logs: journalctl -u zchg-hole"
}
getenv_ip() { getenvv LN_LOCAL_NODE; }

case "$CMD" in
status)
  systemctl is-active zchg-hole 2>/dev/null || say "not running"; [ -f "$ENVF" ] && summary
  command -v dig >/dev/null 2>&1 && dig +short +time=5 +tries=1 @"$(getenv_ip)" zchg.org A | head -2 || true; exit 0 ;;
uninstall)
  systemctl disable --now zchg-hole 2>/dev/null || true; rm -f /etc/systemd/system/zchg-hole.service; rm -rf /opt/zchg-hole; systemctl daemon-reload 2>/dev/null || true
  say "removed the service and /opt/zchg-hole. Kept: $ENVF and /var/lib/zchg-hole (delete them by hand to start fresh)."; exit 0 ;;
peer)
  [ -n "${2:-}" ] || die "usage: sh install.sh peer <node-ip>"; [ -f "$ENVF" ] || die "this machine has no node yet: sh install.sh"
  cur=$(getenvv ZH_PEERS); case ",$cur," in *",$2,"*) say "already knows $2";; *) setenvv ZH_PEERS "${cur:+$cur,}$2"; restart; say "now knows $2 (restarted)";; esac; exit 0 ;;
install|join) ;;
*) die "unknown command '$CMD' (install | join <ip> <secret> | peer <ip> | status | uninstall)" ;;
esac

if [ "$CMD" = join ]; then JOIN_IP="${2:-}"; JOIN_SECRET="${3:-}"; [ -n "$JOIN_IP" ] && [ -n "$JOIN_SECRET" ] || die "usage: sh install.sh join <node-ip> <secret>"; fi

# 1. the program: the prebuilt one if it runs here, else build it
say "==> program"
chmod +x "$SRC/bin/zchg_daemon" 2>/dev/null || true
if [ -x "$SRC/bin/zchg_daemon" ] && "$SRC/bin/zchg_daemon" --presets-json >/dev/null 2>&1; then say "    using the prebuilt bin/zchg_daemon"
else
  command -v make >/dev/null 2>&1 && command -v cc >/dev/null 2>&1 || die "no prebuilt program runs here and there is no make/cc to build one. Install a C compiler and make with your system's package manager, then run this again."
  make -C "$SRC" build >/tmp/zchg-build.log 2>&1 || { tail -25 /tmp/zchg-build.log; die "the build failed (log above; it needs the OpenSSL headers, libssl-dev or openssl-devel)"; }
fi
id zchg-hole >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin zchg-hole 2>/dev/null || adduser --system --no-create-home --shell /usr/sbin/nologin zchg-hole
install -d -m 0755 /opt/zchg-hole
[ -f "$BIN" ] && cp -p "$BIN" /opt/zchg-hole/zchg_daemon.previous
install -m 0755 "$SRC/bin/zchg_daemon" "$BIN"
[ -f "$SRC/scripts/zchg-gravity" ] && install -m 0755 "$SRC/scripts/zchg-gravity" /opt/zchg-hole/zchg-gravity
install -m 0644 "$SRC/deploy/zchg-hole.service" /etc/systemd/system/zchg-hole.service

# 2. the settings: made once, never overwritten by a reinstall
if [ ! -f "$ENVF" ]; then
  IP=$(my_ip); [ -n "$IP" ] || die "cannot tell this machine's IPv4 address"
  SECRET="${JOIN_SECRET:-$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')}"
  umask 077
  { echo "LN_LOCAL_NODE=$IP"; echo "LN_CLUSTER_SECRET=$SECRET"; echo "LN_HTTP_PORT=8080"; echo "LN_BIND=$IP"
    echo "ZH_DNS_PORT=53"; echo "ZH_DATA_DIR=/var/lib/zchg-hole"; echo "ZH_ADMIN_TLS_PORT=8443"
    if [ -n "${UPSTREAMS:-}" ]; then echo "ZH_UPSTREAMS=$UPSTREAMS"; else echo "ZH_UPSTREAMS=none"; echo "ZH_ITERATIVE=1"; fi
    [ "$CMD" = join ] && echo "ZH_PEERS=$JOIN_IP"
    [ "${SEAL:-0}" = 1 ] && { echo "ZH_SEAL=1"; echo "ZH_SEAL_PORT=9902"; }
    [ -n "${DHCP_RANGE:-}" ] && { echo "ZH_DHCP=1"; echo "ZH_DHCP_RANGE=$DHCP_RANGE"; }
  } > "$ENVF"
fi
chown zchg-hole:zchg-hole "$ENVF"; chmod 600 "$ENVF"

# 3. start and wait until it answers
say "==> starting"; restart
wait_up || { systemctl --no-pager --lines=0 status zchg-hole 2>&1 | head -6 || true; journalctl -u zchg-hole -n 25 --no-pager 2>&1 || true; die "the service did not come up (log above). Port 53 busy? On Ubuntu: systemd-resolved holds it; set DNSStubListener=no in /etc/systemd/resolved.conf"; }
say "==> up"; summary
if [ "$CMD" = install ]; then
  say ""; say "  Add another node: on that machine, in this same folder, run"
  S=""; [ "$(getenvv ZH_SEAL)" = 1 ] && S="SEAL=1 "      # a sealed cluster must be joined sealed: both ends the same
  say "      ${S}sh install.sh join $(getenv_ip) $(getenvv LN_CLUSTER_SECRET)"
  say "  (that line ends by telling you the last step: run  sh install.sh peer <new-node-ip>  here, so this node knows the new one too)"
else say ""; say "  Last step, on $JOIN_IP (it has to know this node too; it restarts once):   sh install.sh peer $(getenv_ip)"; fi
