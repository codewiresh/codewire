#!/bin/sh
set -eu
mode=""
db=""
nick=""
trust=""
input=""
while [ $# -gt 0 ]; do
  case "$1" in
    -N|-L|-A|-D) mode="$1"; shift ;;
    -d) db="${2#sql:}"; shift 2 ;;
    -n) nick="$2"; shift 2 ;;
    -t) trust="$2"; shift 2 ;;
    -i) input="$2"; shift 2 ;;
    --empty-password) shift ;;
    *) echo "unexpected arg: $1" >&2; exit 2 ;;
  esac
done
index="$db/entries.txt"
case "$mode" in
  -N)
    mkdir -p "$db"
    : > "$db/cert9.db"
    : > "$index"
    ;;
  -L)
    printf 'Certificate Nickname                                         Trust Attributes\n'
    printf '                                                             SSL,S/MIME,JAR/XPI\n\n'
    if [ -f "$index" ]; then
      cat "$index"
    fi
    ;;
  -A)
    [ -f "$input" ] || { echo "missing input $input" >&2; exit 1; }
    printf '%-60s %s\n' "$nick" "$trust" >> "$index"
    ;;
  -D)
    if [ -f "$index" ]; then
      grep -Fv "$nick" "$index" > "$index.tmp" || true
      mv "$index.tmp" "$index"
    fi
    ;;
  *)
    echo "no mode" >&2
    exit 2
    ;;
esac
