#!/bin/sh
# tools/public_scan.sh DIR - fail if DIR (a tree about to be published) holds anything private. Prints each finding; exit 0 only when clean.
# Private here means: the author's own server addresses and names, personal addresses, node ids, secrets, and files that only make sense on a running node.
D=${1:?usage: public_scan.sh DIR}; HERE=$(cd "$(dirname "$0")" && pwd); BAD=0
say() { printf 'FOUND  %s\n' "$*"; BAD=$((BAD+1)); }
# 1. literal private strings (kept in tools/public-private-strings.txt, which is itself never published)
grep -rIn -F -f "$HERE/public-private-strings.txt" "$D" | cut -c1-200 | while IFS= read -r l; do printf 'FOUND  literal: %s\n' "$l"; done | tee /tmp/ps_lit.$$ >/dev/null; [ -s /tmp/ps_lit.$$ ] && { cat /tmp/ps_lit.$$; BAD=$((BAD+1)); }; rm -f /tmp/ps_lit.$$
# 2. IPv4 addresses: only loopback, wildcard, documentation and example ranges, the well-known public resolvers and the root servers may appear
ALLOW='^(127\.|0\.0\.0\.0$|255\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.1\.|192\.168\.0\.0$|192\.168\.255\.|100\.64\.|169\.254\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|224\.|9\.9\.9\.|1\.1\.1\.1$|1\.0\.0\.1$|8\.8\.8\.8$|8\.8\.4\.4$|208\.67\.22[02]\.22[02]$|208\.67\.220\.220$|198\.41\.0\.4$|199\.9\.14\.201$|192\.33\.4\.12$|199\.7\.91\.13$|192\.203\.230\.10$|192\.5\.5\.241$|192\.112\.36\.4$|198\.97\.190\.53$|192\.36\.148\.17$|192\.58\.128\.30$|193\.0\.14\.129$|199\.7\.83\.42$|202\.12\.27\.33$|93\.184\.216\.34$|1\.2\.3\.4$|5\.6\.7\.8$|5\.0\.0\.0$|3\.1\.8\.1$|149\.112\.112\.112$|192\.168\.9\.9$|99\.1\.168\.192$)'
grep -rIno -E '\b[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b' "$D" | awk -F: '{print $NF"\t"$1":"$2}' | while IFS="$(printf '\t')" read -r ip where; do
  echo "$ip" | grep -E -q "$ALLOW" || echo "FOUND  address $ip at ${where#$D/}"; done | sort -u | tee /tmp/ps_ip.$$ ; [ -s /tmp/ps_ip.$$ ] && BAD=$((BAD+1)); rm -f /tmp/ps_ip.$$
# 3. e-mail addresses
grep -rIn -E '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}' "$D" | cut -c1-160 | sed 's/^/FOUND  email: /' | tee /tmp/ps_em.$$; [ -s /tmp/ps_em.$$ ] && BAD=$((BAD+1)); rm -f /tmp/ps_em.$$
# 4. the author's node ids and live-test wording (prose files only: numbers like 100 in code are not node ids)
grep -rInP '(?<![.\d:])\b10[01]\b(,| (to|and|alone)\b)|(container|CT|LXC) 10[01]\b|(to|and|between) (the )?10[01]\b(?![.%]| times)|pct (exec|push|enter) 10[01]' --include='*.md' --include='*.py' --include='*.sh' "$D" | grep -v -E '/deploy/|100 ?%|100 KB' | cut -c1-160 | sed 's/^/FOUND  node id: /' | tee /tmp/ps_nd.$$; [ -s /tmp/ps_nd.$$ ] && BAD=$((BAD+1)); rm -f /tmp/ps_nd.$$
grep -rIn -F '/root/' "$D" | grep -v '/deploy/' | cut -c1-160 | sed 's/^/FOUND  node path: /' | tee /tmp/ps_rt.$$; [ -s /tmp/ps_rt.$$ ] && BAD=$((BAD+1)); rm -f /tmp/ps_rt.$$
# 5. secrets: a real-looking secret value, or files that belong on a node
grep -rIn -E '(LN_CLUSTER_SECRET|ZH_ADMIN_TOKEN)=[A-Fa-f0-9]{16,}' "$D" | sed 's/^/FOUND  secret: /' | cut -c1-100
find "$D" \( -name '*.env' -o -name '*.token' -o -name '*.genome' -o -name '*.pem' -o -name '*.key' -o -name 'id_*' -o -name '*.ticks' -o -name '*.log' -o -name '*.bak' \) | sed 's/^/FOUND  file that belongs on a node: /'
# count: any FOUND line above means failure
N=$( { grep -rIn -F -f "$HERE/public-private-strings.txt" "$D"; find "$D" \( -name '*.env' -o -name '*.token' -o -name '*.genome' -o -name '*.pem' -o -name '*.key' -o -name 'id_*' -o -name '*.ticks' -o -name '*.log' -o -name '*.bak' \); grep -rIn -E '(LN_CLUSTER_SECRET|ZH_ADMIN_TOKEN)=[A-Fa-f0-9]{16,}' "$D"; } | wc -l)
[ "$BAD" -eq 0 ] && [ "$N" -eq 0 ] && { echo "CLEAN  nothing private found in $D"; exit 0; }
echo "NOT CLEAN"; exit 1
