#!/usr/bin/env bash
# proxmox-create-lxc.sh - run ON THE PROXMOX HOST as root instead of install.sh if you don't have a container already created. 
# This assumes you've got two files 1) zchg-sinkhole.zip 2) this file (proxmox-create-lxc.sh) located in your working directory.  
#
# Creates a small Debian 12 LXC and installs the sinkhole.
#
#   ./proxmox-create-lxc.sh zchg-sinkhole.zip
# Options (environment):
#   IP=192.168.0.77/24 [GW=192.168.0.1]   static address (STRONGLY recommended; default is DHCP).
#                                         Must be on the same subnet as the Proxmox bridge; GW is auto-detected.
#   CTID=<id>  HOSTNAME_CT=zchg-hole  STORAGE=local-lvm  TEMPLATE_STORAGE=local  BRIDGE=vmbr0  VLAN=<tag>
#   DHCP_RANGE=192.168.0.100,192.168.0.200   also run the DHCP server (turn the router's DHCP off first)
#   UPSTREAMS="tls://1.1.1.1#cloudflare-dns.com,tls://9.9.9.9#dns.quad9.net"
#   NS=1.1.1.1            DNS the container itself uses while installing
#   DESTROY_ON_FAIL=1     remove the half-built container if anything fails (default: keep it for debugging)
#   WAIT_NET=90           seconds to wait for container networking
#   NESTING=1             default on: zchg-hole.service's own sandboxing (ProtectSystem=strict,
#                         PrivateTmp=yes, ReadWritePaths=) needs private mount-namespace operations
#                         that an unprivileged LXC's default AppArmor profile can block without this -
#                         this is the "Systemd 252 detected, you may need to enable nesting" warning
#                         some installs hit. Set NESTING=0 for a more isolated container if you don't
#                         need dashboard settings to persist to /etc/zchg-hole.env across a restart
#                         (everything still applies live for the current run either way).
set -euo pipefail
export LC_ALL=C LANG=C

die() { echo "error: $*" >&2; exit 1; }

ZIP="${1:?usage: $0 zchg-sinkhole.zip}"
[ -f "$ZIP" ] || die "no such file: $ZIP"
command -v pct >/dev/null || die "run this on a Proxmox VE host"
[ "$(id -u)" = 0 ] || die "run as root"

CTID="${CTID:-$(pvesh get /cluster/nextid)}"
HOSTNAME_CT="${HOSTNAME_CT:-zchg-hole}"
STORAGE="${STORAGE:-local-lvm}"; TSTORE="${TEMPLATE_STORAGE:-local}"; BRIDGE="${BRIDGE:-vmbr0}"
NESTING="${NESTING:-1}"
WAIT_NET="${WAIT_NET:-90}"

# ---- helpers: pure-bash IPv4 math -------------------------------------------------------------
ip2int() { local IFS=.; set -- $1; echo $(( ($1<<24) + ($2<<16) + ($3<<8) + $4 )); }
same_subnet() {  # same_subnet A.B.C.D  E.F.G.H  PREFIXLEN
  local mask=$(( (0xFFFFFFFF << (32-$3)) & 0xFFFFFFFF ))
  [ $(( $(ip2int "$1") & mask )) -eq $(( $(ip2int "$2") & mask )) ]
}

# ---- refuse to clobber an existing container ---------------------------------------------------
if pct status "$CTID" >/dev/null 2>&1; then
  die "CT $CTID already exists. Remove it first:  pct stop $CTID; pct destroy $CTID   (or set CTID=<other id>)"
fi

# ---- network sanity checks BEFORE creating anything -------------------------------------------
HOST_CIDR=$(ip -4 -o addr show dev "$BRIDGE" 2>/dev/null | awk '{print $4; exit}')
[ -n "$HOST_CIDR" ] || die "bridge '$BRIDGE' has no IPv4 address on this host (set BRIDGE=...)"
HOST_IP="${HOST_CIDR%/*}"; HOST_PFX="${HOST_CIDR#*/}"

NET="name=eth0,bridge=$BRIDGE,firewall=0"
[ -n "${VLAN:-}" ] && NET="$NET,tag=$VLAN"
if [ -n "${IP:-}" ]; then
  [[ "$IP" == */* ]] || die "IP must include a mask, e.g. IP=${HOST_IP%.*}.77/$HOST_PFX"
  IP_ONLY="${IP%/*}"; PFX="${IP#*/}"
  [[ "$IP_ONLY" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "IP '$IP_ONLY' is not a valid IPv4 address"
  if [ -z "${GW:-}" ]; then
    GW=$(ip -4 route show default dev "$BRIDGE" 2>/dev/null | awk '{print $3; exit}')
    [ -n "$GW" ] || GW=$(ip -4 route show default | awk '{print $3; exit}')
    [ -n "$GW" ] && echo "note: auto-detected gateway GW=$GW"
  fi
  if [ -z "${VLAN:-}" ] && ! same_subnet "$IP_ONLY" "$HOST_IP" "$PFX"; then
    die "IP $IP is not on the Proxmox bridge's network ($HOST_CIDR on $BRIDGE). Try IP=${HOST_IP%.*}.77/$PFX  (or set VLAN=<tag> if the CT is meant for another VLAN)"
  fi
  if [ -n "${GW:-}" ] && ! same_subnet "$IP_ONLY" "$GW" "$PFX"; then
    die "GW $GW is not inside $IP"
  fi
  if ping -c1 -W1 "$IP_ONLY" >/dev/null 2>&1; then
    die "$IP_ONLY already answers ping - address is in use. Pick a free one."
  fi
  NET="$NET,ip=$IP${GW:+,gw=$GW}"
else
  NET="$NET,ip=dhcp"
  echo "note: using DHCP for the container; reserve its address on your router, or set IP=/GW="
fi

# ---- template ----------------------------------------------------------------------------------
echo "==> template"
pveam update >/dev/null
TPL=$(pveam available --section system | awk '/debian-12-standard/ {print $2}' | sort -V | tail -1)
[ -n "$TPL" ] || die "no debian-12 template found"
pveam list "$TSTORE" | grep -q "$TPL" || pveam download "$TSTORE" "$TPL"

# ---- failure handling --------------------------------------------------------------------------
CREATED=0
on_fail() {
  rc=$?
  trap - ERR
  echo >&2; echo "!! failed (exit $rc)" >&2
  if [ "$CREATED" = 1 ]; then
    echo "-- container state --" >&2
    pct status "$CTID" >&2 || true
    pct exec "$CTID" -- journalctl -u zchg-hole -n 40 --no-pager >&2 2>/dev/null || true
    if [ "${DESTROY_ON_FAIL:-0}" = 1 ]; then
      echo "removing CT $CTID (DESTROY_ON_FAIL=1)" >&2
      pct stop "$CTID" >/dev/null 2>&1 || true; pct destroy "$CTID" >/dev/null 2>&1 || true
    else
      echo "CT $CTID kept for inspection:  pct enter $CTID   |   pct exec $CTID -- journalctl -u zchg-hole -n 50" >&2
      echo "remove it with:                pct stop $CTID; pct destroy $CTID" >&2
    fi
  fi
  exit "$rc"
}
trap on_fail ERR

# ---- create & start ----------------------------------------------------------------------------
echo "==> creating CT $CTID"
pct create "$CTID" "$TSTORE:vztmpl/$TPL" --hostname "$HOSTNAME_CT" --cores 1 --memory 256 --swap 0 \
  --rootfs "$STORAGE:2" --net0 "$NET" --nameserver "${NS:-1.1.1.1}" --unprivileged 1 --onboot 1 --features "nesting=$NESTING"
CREATED=1
pct start "$CTID"

# ---- wait for network, in stages so a failure says WHICH stage broke ---------------------------
cexec() { pct exec "$CTID" -- "$@"; }
echo -n "==> waiting for network"
stage=addr; deadline=$(( $(date +%s) + WAIT_NET ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  case $stage in
    addr) cexec sh -c "ip -4 -o addr show dev eth0 | grep -q 'inet '" >/dev/null 2>&1 && stage=route ;;
    route) cexec sh -c "ip -4 route show default | grep -q default" >/dev/null 2>&1 && stage=dns ;;
    dns)  cexec getent hosts deb.debian.org >/dev/null 2>&1 && { stage=ok; break; } ;;
  esac
  echo -n .; sleep 2
done
echo
if [ "$stage" != ok ]; then
  echo "!! container network not usable after ${WAIT_NET}s (stuck at stage: $stage)" >&2
  echo "   addr  = eth0 never got an IPv4 address (DHCP not answering / wrong VLAN tag?)" >&2
  echo "   route = no default route (GW missing or wrong)" >&2
  echo "   dns   = routing works but names don't resolve (try NS=<your router> or NS=9.9.9.9)" >&2
  echo "   bridge $BRIDGE is $HOST_CIDR on this host; container net0 is: $NET" >&2
  cexec ip -4 addr show dev eth0 >&2 2>/dev/null || true
  cexec ip -4 route >&2 2>/dev/null || true
  false
fi

# ---- install -----------------------------------------------------------------------------------
echo "==> installing"
pct push "$CTID" "$ZIP" /root/zchg-sinkhole.zip
cexec env LC_ALL=C LANG=C bash -c "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unzip >/dev/null && rm -rf /opt/zchg-src && mkdir -p /opt/zchg-src && unzip -qo /root/zchg-sinkhole.zip -d /opt/zchg-src"
cexec env LC_ALL=C LANG=C UPSTREAMS="${UPSTREAMS:-}" DHCP_RANGE="${DHCP_RANGE:-}" \
  sh -c 'd=/opt/zchg-src/; [ -f "${d}deploy/install.sh" ] || d=$(ls -d /opt/zchg-src/*/ | head -1); echo "==> building from ${d}"; sh "${d}deploy/install.sh"'
cexec rm -f /root/zchg-sinkhole.zip
trap - ERR

CT_IP=$(cexec sh -c "ip -4 -o addr show dev eth0 | awk '{print \$4}' | cut -d/ -f1" 2>/dev/null | head -1)
echo; echo "Container $CTID ready at ${CT_IP:-<unknown>}."
echo "Next: set your router's DHCP DNS (or client DNS) to ${CT_IP:-the container address}."
echo "Token:  pct exec $CTID -- cat /var/lib/zchg-hole/admin.token"
