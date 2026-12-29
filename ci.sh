#!/bin/bash
# One shard of Exhume's program list, from encrypted packages. Nothing of a package's is printed: only counts and exit codes.
#   CI_KEY=... ci.sh open BASE.age CANDIDATE.age      the only step that has the key; it goes to age on its standard input
#   ci.sh run SHARD                                   Exhume's tools/sieve.py on the shard's programs
#   ci.sh close RECIPIENT OUT.age                     the results, encrypted for the owner; then everything opened is deleted
#   ci.sh wipe                                        deletes it, whatever happened before
set -uo pipefail; umask 077; D=/srv/ci; P=${PROC:-4}
case ${1:-} in
open)
  [ -n "${CI_KEY:-}" ] || { echo "no key"; exit 1; }
  sudo mkdir -p $D && sudo chown "$(id -u):$(id -g)" $D && chmod 700 $D || exit 1
  for f in "$2" "$3"; do printf '%s\n' "$CI_KEY" | age -d -i - "$f" 2>/dev/null | tar -xzf - -C $D 2>/dev/null || { echo "a package does not open"; exit 1; }; done
  unset CI_KEY; cd $D; for s in SHA256SUMS candidate/SHA256SUMS; do [ -f $s ] || { echo "a package is not whole"; exit 1; }; done
  sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1 && (cd candidate && sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1) || { echo "a file is not as packed"; exit 1; }
  echo "opened: $(cat SHA256SUMS candidate/SHA256SUMS | wc -l) files as packed";;
run)
  [ -z "${CI_KEY:-}" ] || { echo "the key must not be here"; exit 1; }
  cd $D; mkdir -p result; T=$D/toolchain/borland-tc101; mkdir -p candidate/Exhume/tools/emu2; cp base/emu2/emu2 candidate/Exhume/tools/emu2/
  only=$(python3 -c 'import json, sys; print(",".join(json.load(open("trozos.json"))[int(sys.argv[1])]))' "$2" 2>/dev/null) || { echo "no such shard"; exit 1; }
  export EXHUME_TC=$T/TC EXHUME_TASM=$T/TASM EXHUME_DECOMPILER=$D/candidate/inverse TCC101_LIB=$D/base/libtcc101.so TCC101_RUN=$D/base/tcc101run BUMPY_EXE=$D/programas/bj/_EXE.EXE
  s=$(date +%s); "${PY:-python3}" -W ignore candidate/Exhume/tools/sieve.py programs lista.toml --only "$only" --out $D/result/out --cache $D/cache --processes $P --go-on > result/log.txt 2>&1; e=$?
  n=$(tr ',' '\n' <<< "$only" | grep -c .); echo "shard $2: exit $e, $n programs, $(grep -c ' functions, ' result/log.txt) with a result, $(($(date +%s) - s)) s"; echo "$2 $e $n $(($(date +%s) - s)) $(nproc)" > result/shard.txt; exit $e;;
close)
  o=$(realpath -m "$3"); case $o in $D/*) echo "the output cannot be there"; exit 1;; esac
  cd $D/result 2>/dev/null && cd .. || { echo "nothing to close"; exit 1; }
  find result -name .tmp -prune -o -type f \( -name summary.json -o -name log.txt -o -name shard.txt -o -name '*.log' -o -path '*/build/exe2c/*.tsv' -o -path '*/build/exe2c/src/*' -o -name report.md \) -print0 2>/dev/null \
    | tar -czf - --null -T - 2>/dev/null | age -r "$2" -o "$o" 2>/dev/null; e=$?; [ -s "$o" ] || e=1; cd /; rm -rf $D/* $D/.[!.]*; echo "closed: exit $e, $(stat -c %s "$o" 2>/dev/null || echo 0) bytes; $(find $D -mindepth 1 | wc -l) files left"; exit $e;;
wipe) [ ! -d $D ] || { rm -rf $D/* $D/.[!.]*; echo "wiped: $(find $D -mindepth 1 2>/dev/null | wc -l) files left"; };;
*) sed -n 2,6p "$0"; exit 2;; esac
