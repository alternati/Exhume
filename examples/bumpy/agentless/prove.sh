#!/bin/sh
# Get Bumpy's source, C and assembler, from the executable alone and prove it: no agent, no listing, no source of the Bumpy
# project. Everything written goes to $OUT (default build/bumpy-agentless in this checkout).
#
#   examples/bumpy/agentless/prove.sh
#
# Runs tools/exe2c.py's steps, all but `control` (docs/exe2c.md has it; it takes much longer), and then
# checks the program that comes out against your BUMPY.EXE. TCC101_WORKERS=4 in the environment: four processes at a time (else
# all the processors but one). $OUT/source has the sources, to change and to build.
# Exit status 0 only when the link is EQUAL.
# Needs: BUMPY.EXE and the toolchain as in agentless/exhume.toml, the decompiler (EXHUME_DECOMPILER)
# and the tc101 port's library (TCC101_LIB). Those two are not part of Exhume: README.md, beside this, says
# where they are.
set -eu
here=$(cd "$(dirname "$0")" && pwd); ex=$(cd "$here/../../.." && pwd)
: "${EXHUME_DECOMPILER:?names the decompiler (docs/exe2c.md)}" "${TCC101_LIB:?names the library of the tc101 port (docs/exe2c.md)}"
OUT=${OUT:-$ex/build/bumpy-agentless}
export EXHUME="$ex" EXHUME_BUILD="$OUT"
PY=${PY:-$ex/.venv/bin/python}
mkdir -p "$OUT/proof"
echo "it takes some minutes. How far it is: tail -f $OUT/proof/exe2c.txt"
$PY "$ex/tools/exe2c.py" --config "$here/exhume.toml" --no-listing objects switches decompile judge files assembler link source report > "$OUT/proof/exe2c.txt" 2>&1 || { tail -5 "$OUT/proof/exe2c.txt"; exit 1; }
grep -E '^(judge|files: against|assembler|link: (EQUAL|DIFFERENT|NOT|[0-9]|control)|source|The |To build)' "$OUT/proof/exe2c.txt" || true
echo "the report: $OUT/exe2c/report.md"
grep -q '^link: EQUAL' "$OUT/proof/exe2c.txt"
