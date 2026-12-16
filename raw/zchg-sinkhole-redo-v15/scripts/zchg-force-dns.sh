#!/bin/sh
# zchg-force-dns.sh - Phase 5: force all LAN DNS to this node, and block the
# common ways clients route around it (hardcoded public resolvers, DoT/DoH).
#
# This is deliberately an OPTIONAL snippet, not something the daemon runs
# itself: whether to hijack port 53 at all, which interface it applies to,
# and which bypass hosts matter are router/network decisions the daemon has
# no business making on its own, and getting it wrong (e.g. on the node's
# own WAN-facing interface) can cut off its own upstream queries. Read it,
# adjust LAN_IFACE/HOLE_IP, then run it by hand or from your router's own
# firewall hook - it is NOT installed or invoked by install.sh.
#
# Usage:  sh zchg-force-dns.sh up     # install the rules
#         sh zchg-force-dns.sh down   # remove them
#         sh zchg-force-dns.sh status
#
# Requires nft (nftables); an iptables-legacy fallback is included below
# in a comment for hosts without nft.
set -eu

LAN_IFACE="${LAN_IFACE:-eth0}"       # the LAN-facing interface only - never the WAN/uplink one
HOLE_IP="${HOLE_IP:?set HOLE_IP=<this node's LAN address>}"
TABLE="zchg_force_dns"

# Known public DNS resolvers that bypass a LAN resolver when a client is
# hardcoded to them (not url-filtering - just the common escape hatches).
# Extend this list for your environment; it is not exhaustive.
BYPASS_V4="
1.1.1.1 1.0.0.1
8.8.8.8 8.8.4.4
9.9.9.9 149.112.112.112
208.67.222.222 208.67.220.220
"

nft_up() {
    nft -f - <<EOF
table inet $TABLE {
  chain force_dns {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "$LAN_IFACE" ip daddr != $HOLE_IP udp dport 53 redirect to :53
    iifname "$LAN_IFACE" ip daddr != $HOLE_IP tcp dport 53 redirect to :53
  }
  chain block_bypass {
    type filter hook forward priority filter; policy accept;
$(for ip in $BYPASS_V4; do
    echo "    iifname \"$LAN_IFACE\" ip daddr $ip udp dport 53 drop"
    echo "    iifname \"$LAN_IFACE\" ip daddr $ip tcp dport 53 drop"
  done)
    # DoT: the one standard port, regardless of destination IP
    iifname "$LAN_IFACE" ip daddr != $HOLE_IP tcp dport 853 drop
    # Common public DoH endpoints by IP (DoH itself is just HTTPS/443, so it
    # cannot be told apart from other traffic on an IP you don't also block;
    # this only catches the resolvers above when used over DoH)
$(for ip in $BYPASS_V4; do
    echo "    iifname \"$LAN_IFACE\" ip daddr $ip tcp dport 443 drop"
  done)
  }
}
EOF
}

nft_down() {
    nft delete table inet "$TABLE" 2>/dev/null || true
}

case "${1:-}" in
    up)     nft_up;    echo "zchg-force-dns: rules installed (LAN_IFACE=$LAN_IFACE, HOLE_IP=$HOLE_IP)" ;;
    down)   nft_down;  echo "zchg-force-dns: rules removed" ;;
    status) nft list table inet "$TABLE" 2>/dev/null || echo "zchg-force-dns: not installed" ;;
    *)      echo "usage: $0 {up|down|status}"; exit 1 ;;
esac

# ---- iptables-legacy fallback (hosts without nft) --------------------------
# iptables -t nat -N ZCHG_FORCE_DNS
# iptables -t nat -A PREROUTING -i "$LAN_IFACE" ! -d "$HOLE_IP" -p udp --dport 53 -j REDIRECT --to-port 53
# iptables -t nat -A PREROUTING -i "$LAN_IFACE" ! -d "$HOLE_IP" -p tcp --dport 53 -j REDIRECT --to-port 53
# for ip in $BYPASS_V4; do
#   iptables -A FORWARD -i "$LAN_IFACE" -d "$ip" -p udp --dport 53 -j DROP
#   iptables -A FORWARD -i "$LAN_IFACE" -d "$ip" -p tcp --dport 53 -j DROP
#   iptables -A FORWARD -i "$LAN_IFACE" -d "$ip" -p tcp --dport 443 -j DROP
# done
# iptables -A FORWARD -i "$LAN_IFACE" ! -d "$HOLE_IP" -p tcp --dport 853 -j DROP
# Undo with the mirrored -D / -X commands, or just flush the FORWARD chain
# and the nat table's ZCHG_FORCE_DNS chain if nothing else uses them.
