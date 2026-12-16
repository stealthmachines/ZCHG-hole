#!/bin/sh
# tools/make_public.sh [OUTDIR] - build the sanitized, ready-to-deploy tree from what is committed (git HEAD), scan it, and zip it.
# The public tree is the committed source with: no dist/ (old builds), no list of private strings, and the maintainer's own test-node
# names and paths in the notes replaced by neutral wording. If the scan finds anything it stops and nothing is zipped.
set -e
cd "$(dirname "$0")/.."; ROOT=$(pwd); OUT=${1:-$ROOT/dist}; T=$(mktemp -d); NAME=zchg-hole-public
mkdir -p "$T/$NAME" "$OUT"; git archive HEAD | tar -x -C "$T/$NAME"
rm -rf "$T/$NAME/dist" "$T/$NAME/tools/public-private-strings.txt"
# PREBUILT=path/to/zchg_daemon puts a ready program in bin/ so install.sh needs no compiler; it is checked for private strings like the text files
if [ -n "${PREBUILT:-}" ]; then
  mkdir -p "$T/$NAME/bin"; cp "$PREBUILT" "$T/$NAME/bin/zchg_daemon"; chmod 755 "$T/$NAME/bin/zchg_daemon"
  if grep -a -F -q -f "$ROOT/tools/public-private-strings.txt" "$T/$NAME/bin/zchg_daemon"; then echo "stopped: the prebuilt program holds a private string, nothing zipped"; exit 1; fi
  ( cd "$T/$NAME/bin" && sha256sum zchg_daemon > zchg_daemon.sha256 )
fi
for f in tri-emergent/NOTES.md VERSIONS.md BENCHMARK.md tools/pipe_bench.py README.md README-HOLE.md WINNERS.md; do
  [ -f "$T/$NAME/$f" ] || continue
  perl -0pi -e '
    s/\(the previous binary and env file kept as backups on each node)]*\)/(the previous binary and env file kept as backups on each node)/g;
    s/\/root\/[A-Za-z0-9_.\-]+/the node'"'"'s home directory/g;
    s/192\.168\.0\.x/private LAN addresses/g;
    s/\b(?:container|CT|LXC)\s+10[01]\b/a home node/gi;
    s/(?<![.\d:])\b100(?=(?:,| and| to| alone| random| blocklist| json| repeat| zeros| \+|\)|:))(?!\s*(?:%|KB|bytes|times|x\b))/node A/g;
    s/(?<![.\d:])\b101(?=(?:,| and| to| alone| random| blocklist| json| repeat| zeros| \+|\)|:))(?!\s*(?:%|KB|bytes|times|x\b))/node B/g;
    s/\b(and|between|Between|to) 100\b(?!\s*(?:%|KB|bytes|times|x\b|\.\d))/$1 node A/g;
    s/\b(and|between|Between|to) 101\b(?!\s*(?:%|KB|bytes|times|x\b|\.\d))/$1 node B/g;
    s/\bthe three nodes/the three nodes/g;
  ' "$T/$NAME/$f"
done
sh tools/public_scan.sh "$T/$NAME" || { echo "stopped: the tree is not clean, nothing zipped (left in $T/$NAME for inspection)"; exit 1; }
( cd "$T" && rm -f "$OUT/$NAME.zip" && python3 -I -c "import shutil;shutil.make_archive('$OUT/$NAME','zip','$T','$NAME')" 2>/dev/null || zip -qr "$OUT/$NAME.zip" "$NAME" )
echo "public build: $OUT/$NAME.zip ($(wc -c <"$OUT/$NAME.zip") bytes, $(cd "$T/$NAME" && find . -type f | wc -l) files)"; rm -rf "$T"
