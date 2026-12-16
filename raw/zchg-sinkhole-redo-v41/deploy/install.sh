#!/bin/sh
# install.sh - build and install ZCHG Sinkhole on Debian/Ubuntu (run as root, e.g. inside the LXC).
#   sh deploy/install.sh
# Optional environment:  UPSTREAMS="tls://1.1.1.1#cloudflare-dns.com,tls://9.9.9.9#dns.quad9.net"
#                        DHCP_RANGE="192.168.1.100,192.168.1.200"   (also turns the DHCP server on)
set -eu
export LC_ALL=C LANG=C                      # silence perl/locale warnings in minimal containers
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> installing build dependencies"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq build-essential libssl-dev ca-certificates curl openssl iproute2 >/dev/null

echo "==> building"
BUILD_LOG=/tmp/zchg-build.log
make -C "$SRC" build >"$BUILD_LOG" 2>&1 || { echo "build failed, last lines of $BUILD_LOG:"; tail -40 "$BUILD_LOG"; exit 1; }
id zchg-hole >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin zchg-hole
install -d -m 0755 /opt/zchg-hole
install -m 0755 "$SRC/bin/zchg_daemon" /opt/zchg-hole/zchg_daemon
install -m 0755 "$SRC/scripts/zchg-gravity" /opt/zchg-hole/zchg-gravity
install -m 0755 "$SRC/tools/import-pihole.sh" /opt/zchg-hole/import-pihole.sh
install -m 0644 "$SRC/deploy/zchg-hole.service" /etc/systemd/system/zchg-hole.service

if [ ! -f /etc/zchg-hole.env ]; then
  set -- $(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++){if($i=="src")s=$(i+1);if($i=="via")g=$(i+1)}} END{print s, g}')
  IP="${1:-$(hostname -I | awk '{print $1}')}"; GW="${2:-}"
  [ -n "$IP" ] || { echo "cannot detect this machine's IPv4 address"; exit 1; }
  umask 077
  {
    echo "LN_LOCAL_NODE=$IP"
    echo "LN_CLUSTER_SECRET=$(openssl rand -hex 24)"
    echo "LN_HTTP_PORT=8080"
    echo "LN_BIND=$IP"
    echo "ZH_DNS_PORT=53"
    echo "ZH_UPSTREAMS=${UPSTREAMS:-1.1.1.1,9.9.9.9}"
    echo "ZH_DATA_DIR=/var/lib/zchg-hole"
    echo "ZH_ADMIN_TLS_PORT=8443"
    if [ -n "${DHCP_RANGE:-}" ]; then
      echo "ZH_DHCP=1"; echo "ZH_DHCP_RANGE=$DHCP_RANGE"; [ -n "$GW" ] && echo "ZH_DHCP_ROUTER=$GW"
    fi
  } > /etc/zchg-hole.env
  chmod 600 /etc/zchg-hole.env
fi
# Owned by zchg-hole (the user the daemon actually runs as, after systemd
# drops root per User=/Group= in the unit), not root: systemd itself reads
# EnvironmentFile= as root before the service ever starts, so this doesn't
# affect that - but the running daemon's own persist_kv() (dashboard
# settings -> this file) opens it directly as the unprivileged zchg-hole
# user, and a root:root 0600 file (what a plain `> file` redirect as root
# always produces) is permission-denied to everyone else, regardless of
# ProtectSystem=strict/ReadWritePaths= being satisfied. Re-applied on every
# run (not just first-create) so an existing root-owned file from an older
# install gets fixed on upgrade too.
chown zchg-hole:zchg-hole /etc/zchg-hole.env 2>/dev/null || true
. /etc/zchg-hole.env 2>/dev/null || true

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  # `enable --now` only STARTS the unit - on an already-running install (every
  # redeploy over an existing container) it is a silent no-op, so the just-built
  # binary sits on disk while the OLD process, with the old compiled-in code,
  # keeps right on running and answering queries. A real bug: this is exactly
  # the kind of thing that makes a genuine fix look like it "didn't take" after
  # a redeploy. `enable` first (idempotent, safe to repeat), then an explicit
  # `restart`, which starts it fresh if it wasn't running and actually replaces
  # the running process if it was.
  systemctl enable zchg-hole >/dev/null 2>&1 || true
  systemctl restart zchg-hole >/dev/null 2>&1 || true
  echo "==> waiting for the service"
  # The admin listener binds to LN_BIND (the LAN address), NOT loopback, so probe that address.
  PROBE_HOST="${LN_BIND:-127.0.0.1}"; [ "$PROBE_HOST" = "0.0.0.0" ] && PROBE_HOST=127.0.0.1
  PROBE_URL="https://$PROBE_HOST:${ZH_ADMIN_TLS_PORT:-8443}/api/ping"
  i=0; ok=0
  while [ $i -lt 30 ]; do
    if curl -sk -m 2 "$PROBE_URL" >/dev/null 2>&1; then ok=1; break; fi
    # fail fast if systemd already gave up on the unit instead of waiting the full 30 s
    if systemctl is-failed --quiet zchg-hole; then break; fi
    i=$((i+1)); sleep 1
  done
  if [ $ok -ne 1 ]; then
    echo "!! service did not answer on $PROBE_URL"
    systemctl --no-pager --lines=0 status zchg-hole 2>&1 | head -8 || true
    echo "---- journalctl -u zchg-hole -n 40 ----"
    journalctl -u zchg-hole -n 40 --no-pager 2>&1 || true
    echo "(inside Proxmox, run journalctl on the CONTAINER:  pct exec <CTID> -- journalctl -u zchg-hole -n 50)"
    exit 1
  fi
else
  echo "systemd not detected: start manually with  set -a; . /etc/zchg-hole.env; set +a; /opt/zchg-hole/zchg_daemon"
fi

TOKEN=$(cat /var/lib/zchg-hole/admin.token 2>/dev/null || echo "(created on first start: /var/lib/zchg-hole/admin.token)")
FP=$(openssl x509 -in /var/lib/zchg-hole/tls/cert.pem -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
cat <<MSG

 ZCHG Sinkhole installed.
   Dashboard : https://${LN_LOCAL_NODE:-this-host}:${ZH_ADMIN_TLS_PORT:-8443}/admin   (self-signed certificate)
   Token     : $TOKEN
   Cert SHA-256: ${FP:-n/a}
   DNS       : ${LN_LOCAL_NODE:-this-host}:53   -> point your router's DHCP DNS (or clients) here
   Config    : /etc/zchg-hole.env    Logs: journalctl -u zchg-hole
MSG
