#!/bin/sh
# zchg-gateway.sh - make this node the LAN's gateway for the tunnel (ZH_TUNNEL_TRANSPARENT) and keep
# everything else from leaving: IPv4 and IPv6 alike.
#
# What it installs (two nft tables, both named zchg_gw):
#   IPv4  - TCP from the LAN to a public address is redirected to the tunnel listener (ZH_TUNNEL_LISTEN).
#           Everything else the LAN tries to forward is dropped, and the common IPv4 carriers of IPv6 are
#           counted as they are dropped: 6in4 / 6to4 / ISATAP (protocol 41), Teredo (UDP 3544), GRE, and
#           AYIYA / AICCU-style UDP 5072.
#   IPv6  - V6=block (default): nothing from the LAN is forwarded over IPv6, and the sender is told at once
#           (ICMPv6 address-unreachable) so an application falls back to IPv4 and through the tunnel instead
#           of waiting. V6=stack: TCP is redirected to the tunnel listener the way IPv4 is, and the rest is
#           dropped (needs a tunnel build that carries IPv6 and a listener bound on ::).
#           V6=off leaves IPv6 alone (not recommended on a gateway).
# Not done here (a node cannot): a LAN whose own router advertises IPv6 lets a device reach that router
# directly, and nothing passes this node. Turn IPv6 off on that router, or set ZH_AAAA=0 so this node's DNS
# answers no IPv6 addresses. See README, "Gateway and IPv6".
#
# Usage:  LAN_IFACE=eth0 LAN_NET4=192.168.0.0/24 sh zchg-gateway.sh up | down | status
#
# The daemon does not run this: which interface is the LAN is a decision about the network. Make sure the
# tunnel is up and listening BEFORE `up`: a redirect to a port nothing listens on stops that LAN's TCP.

LAN_IFACE="${LAN_IFACE:-eth0}"
LAN_NET4="${LAN_NET4:-}"
PRIVATE4="${PRIVATE4:-192.168.0.0/16}"      # destinations left alone (the LAN itself)
PORT="${PORT:-9900}"                         # ZH_TUNNEL_LISTEN's port
V6="${V6:-block}"                            # block | stack | off
T=zchg_gw

up() {
    [ -n "$LAN_NET4" ] || { echo "set LAN_NET4=<the LAN, e.g. 192.168.0.0/24>" >&2; return 2; }
    sysctl -qw net.ipv4.ip_forward=1
    [ "$V6" != off ] && sysctl -qw net.ipv6.conf.all.forwarding=1 2>/dev/null
    down quiet
    nft -f - <<EOF || return 1
table ip $T {
  chain gwprerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "$LAN_IFACE" ip saddr $LAN_NET4 ip daddr != $PRIVATE4 meta l4proto tcp redirect to :$PORT
  }
  chain gwforward {
    type filter hook forward priority filter; policy drop;
    iifname "$LAN_IFACE" ip protocol 41 counter drop
    iifname "$LAN_IFACE" udp dport 3544 counter drop
    iifname "$LAN_IFACE" udp dport 5072 counter drop
    iifname "$LAN_IFACE" ip protocol gre counter drop
  }
}
EOF
    case "$V6" in
    block)
        nft -f - <<EOF
table ip6 $T {
  chain gwforward {
    type filter hook forward priority filter; policy drop;
    iifname "$LAN_IFACE" counter reject with icmpv6 type addr-unreachable
  }
}
EOF
        ;;
    stack)
        nft -f - <<EOF
table ip6 $T {
  chain gwprerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "$LAN_IFACE" ip6 daddr != { fc00::/7, fe80::/10, ff00::/8 } meta l4proto tcp redirect to :$PORT
  }
  chain gwforward {
    type filter hook forward priority filter; policy drop;
    iifname "$LAN_IFACE" counter reject with icmpv6 type addr-unreachable
  }
}
EOF
        ;;
    esac
    echo "zchg-gateway: up (LAN_IFACE=$LAN_IFACE LAN_NET4=$LAN_NET4 PORT=$PORT V6=$V6)"
}

down() {
    nft delete table ip  $T 2>/dev/null
    nft delete table ip6 $T 2>/dev/null
    [ "$1" = quiet ] || echo "zchg-gateway: rules removed"
}

case "$1" in
    up)     up ;;
    down)   down ;;
    status) nft list table ip $T 2>/dev/null; nft list table ip6 $T 2>/dev/null || true
            nft list table ip $T >/dev/null 2>&1 || echo "zchg-gateway: not installed" ;;
    *)      echo "usage: LAN_NET4=... sh $0 up|down|status" >&2; exit 2 ;;
esac
