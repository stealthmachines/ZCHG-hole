#!/bin/sh
# import-pihole.sh [/etc/pihole] [data-dir]
# Imports adlists, exact allow/deny entries and custom DNS records from a Pi-hole v5/v6 install.
# Regex entries are NOT supported by the sinkhole and are listed so you can convert them
# to wildcard entries by hand. Needs sqlite3. Writes into <data-dir>; restart the daemon after.
set -eu
PH="${1:-/etc/pihole}"; OUT="${2:-${ZH_DATA_DIR:-/var/lib/zchg-hole}}"
DB="$PH/gravity.db"; [ -r "$DB" ] || { echo "cannot read $DB"; exit 1; }
command -v sqlite3 >/dev/null || { echo "sqlite3 required"; exit 1; }
mkdir -p "$OUT"
now=$(($(date +%s) * 1000))
sqlite3 "$DB" "SELECT address FROM adlist WHERE enabled=1;" > "$OUT/adlists.txt"
echo "adlists: $(wc -l < "$OUT/adlists.txt")"
: > "$OUT/custom.tsv.new"
# type 0 = exact allow, 1 = exact deny
sqlite3 -separator '	' "$DB" "SELECT type, domain, replace(replace(coalesce(comment,''),char(9),' '),char(10),' ') FROM domainlist WHERE enabled=1 AND type IN (0,1);" |
while IFS='	' read -r t d c; do
  l=deny; [ "$t" = 0 ] && l=allow
  printf 'E\t%s\t0\t0\t%s\t%s\t%s\n' "$l" "$now" "$d" "$c"
done >> "$OUT/custom.tsv.new"
mv "$OUT/custom.tsv.new" "$OUT/custom.tsv"
echo "custom entries: $(wc -l < "$OUT/custom.tsv")"
rx=$(sqlite3 "$DB" "SELECT count(*) FROM domainlist WHERE enabled=1 AND type IN (2,3);")
[ "$rx" -eq 0 ] || { echo "SKIPPED $rx regex entries (unsupported):"; sqlite3 "$DB" "SELECT CASE type WHEN 2 THEN 'allow' ELSE 'deny' END, domain FROM domainlist WHERE enabled=1 AND type IN (2,3);"; }
# custom DNS (v5: custom.list "ip name"); format matches local.hosts
[ -r "$PH/custom.list" ] && { cp "$PH/custom.list" "$OUT/local.hosts"; echo "local records: $(wc -l < "$OUT/local.hosts")"; }
# dnsmasq conditional forwarding is not auto-converted: put "zone ip" lines in $OUT/forward.conf
echo "done. Start the daemon, then run scripts/zchg-gravity to fetch the lists."
