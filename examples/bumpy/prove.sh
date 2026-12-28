#!/bin/sh
# Prove Exhume reproduces the Bumpy project's results, writing nothing into the project: every output
# goes to $OUT (default build/bumpy in this checkout). The shape is examples/uw2/prove.sh's.
#
#   examples/bumpy/prove.sh [--fuzz]
#
# 1. build every source (build.py --all);
# 2. match.py on one C file and one assembly module;
# 3. verify.py on every source;
# 4. symbols.tsv rebuilt from scratch (rebuild-symbols.py), compared with the project's;
# 5. the exact link (examples/bumpy/link.py), which must be byte-identical to your BUMPY.EXE;
# 6. tools/addrscan.py;
# 7. the modding build (link.py --mod) with no source changed, which must equal the exact link;
# 8. with --fuzz, the port's C against the original's routines (tools/fuzzasm.py, port/).
# Exit status 0 only when everything asked for passes.
# Needs: the Bumpy project at $BUMPYDECOMP (default ~/bumpy-exhumed/bumpy), and the toolchain,
# BUMPY.EXE and the IDA listing as in examples/bumpy/exhume.toml.
set -eu
here=$(cd "$(dirname "$0")" && pwd); ex=$(cd "$here/../.." && pwd)
export BUMPYDECOMP="${BUMPYDECOMP:-$HOME/bumpy-exhumed/bumpy}"
[ -f "$BUMPYDECOMP/map/units.tsv" ] || { echo "no Bumpy project at $BUMPYDECOMP (BUMPYDECOMP names another)"; exit 1; }
BP=$(cd "$BUMPYDECOMP" && pwd); BUMPYDECOMP=$BP
OUT=${OUT:-$ex/build/bumpy}
case "$OUT/" in "$BP"/*) echo "refusing: OUT is inside $BP"; exit 1;; esac
export EXHUME="$ex" EXHUME_CONFIG="$here/exhume.toml" EXHUME_BUILD="$OUT" EXHUME_SYMBOLS="$OUT/symbols.tsv" EXHUME_MATCHED="$OUT/matched.txt" EXHUME_MAP="$OUT/map"
PY=${PY:-$ex/.venv/bin/python}
for k in build symbols matched map queue; do     # every path a tool may write
  v=$($PY "$ex/tools/config.py" $k)
  case "$v/" in "$BP"/*) echo "refusing: $k resolves inside $BP ($v)"; exit 1;; esac
done
mkdir -p "$OUT/proof"; P="$OUT/proof"; rm -rf "$OUT/map"; cp -R "$BP/map" "$OUT/map"
cp "$BP/symbols.tsv" "$OUT/symbols.tsv"; cp "$BP/matched.txt" "$OUT/matched.txt"
cd "$BP"; fail=0
bad() { echo "   FAILED: $1"; fail=1; }

echo "== 1. build everything"
$PY "$ex/tools/build.py" --all > "$P/build.txt" || bad "build.py --all"
tail -1 "$P/build.txt" | sed 's/^/   /'

echo "== 2. match, one C file and one assembly module"
all=$($PY "$ex/tools/sources.py" | awk -F'\t' '$2 != "-" {print $3}')
for f in $(echo "$all" | grep -E '/(DISKIO\.C|UNPACK\.ASM)$'); do
  $PY "$ex/tools/match.py" "$f" > "$P/match-$(basename "$f").txt" || bad "match.py $f"
  tail -1 "$P/match-$(basename "$f").txt" | sed 's/^/   /'
done

echo "== 3. verify every source"
ok=0; no=0
for f in $all; do
  if $PY "$ex/tools/verify.py" "$f" > "$P/verify-$(basename "$f").txt"; then ok=$((ok+1)); else no=$((no+1)); bad "verify.py $f"; fi
done
echo "   verified: $ok, with problems: $no"

echo "== 4. symbols.tsv from scratch"
$PY "$ex/tools/rebuild-symbols.py" > "$P/symbols.txt" || bad "rebuild-symbols.py"
tail -1 "$P/symbols.txt" | sed 's/^/   /'
cmp -s "$OUT/symbols.tsv" "$BP/symbols.tsv" && echo "   equal to the project's" || bad "symbols.tsv differs from the project's"

echo "== 5. link"
$PY "$here/link.py" > "$P/link.txt" 2>&1 || bad "link.py"
exe=${BUMPY_EXE:-$HOME/game/BUMPY.EXE}
cmp -s "$OUT/LINK/out/BUMPY.EXE" "$exe" && echo "   byte-identical to BUMPY.EXE" || bad "the link DIFFERS from BUMPY.EXE"

echo "== 6. addrscan"
$PY "$ex/tools/addrscan.py" > "$P/addrscan.txt" 2> "$P/addrscan.err" || bad "addrscan.py"
tail -1 "$P/addrscan.err" | sed 's/^/   /'

echo "== 7. modding build, no source changed"
$PY "$here/link.py" --mod > "$P/modlink.txt" 2>&1 || bad "link.py --mod"
grep '^changed sources' "$P/modlink.txt" | sed 's/^/   /' || true
cmp -s "$OUT/MODLINK/out/BUMPY.EXE" "$OUT/LINK/out/BUMPY.EXE" && echo "   byte-identical to the exact link" || bad "the modding build DIFFERS from the exact link"

if [ "${1:-}" = --fuzz ]; then
  echo "== 8. the port's C against the original's routines"
  { $PY "$ex/tools/portbuild.py" --check && $PY "$ex/tools/fuzzasm.py"; } > "$P/fuzz.txt" 2>&1 || bad "fuzzasm.py"
  tail -2 "$P/fuzz.txt" | sed 's/^/   /'
fi
[ $fail = 0 ] && echo "all pass" || { echo "something failed: the reports are in $P"; exit 1; }
