#!/usr/bin/env bash

set -euo pipefail
# Runs keysmash on each fixture (all, or the names given) and checks the verdict against its `expect`.
# -v prints the full report of every case; failures always print theirs.
root="$(cd "$(dirname "$0")/.." && pwd)"
verbose=0
if [[ "${1:-}" == "-v" ]]; then verbose=1; shift; fi
if [[ $# -gt 0 ]]; then names=("$@"); else names=($(ls "$root/fixtures")); fi

# Palette as in src/style.rs: off for pipes, NO_COLOR or TERM=dumb.
if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-}" != dumb ]]; then
  ok=$'\e[38;5;80m' bad=$'\e[1;38;5;203m' dim=$'\e[38;5;245m' head=$'\e[1;38;5;141m' rst=$'\e[0m'
  export CLICOLOR_FORCE=1 # keysmash's output is captured below, so ask it to keep its colors
else
  ok='' bad='' dim='' head='' rst=''
fi

cargo build -q --release --manifest-path "$root/Cargo.toml"
failed=0
for name in "${names[@]}"; do
  dir="$root/fixtures/$name"
  set +e
  out="$("$root/scripts/cli.sh" --fixture "$dir" 2>&1)"
  code=$?
  set -e
  case $code in 0) got=clean ;; 1) got=compromised ;; *) got="error ($code)" ;; esac
  want="$(cat "$dir/expect")"
  if [[ "$got" == "$want" ]]; then
    printf '%sPASS%s  %-32s %s%s%s\n' "$ok" "$rst" "$name" "$dim" "$got" "$rst"
  else
    printf '%sFAIL%s  %-32s want %s, got %s%s%s\n' "$bad" "$rst" "$name" "$want" "$bad" "$got" "$rst"
    failed=$((failed + 1))
  fi
  if [[ $verbose == 1 || "$got" != "$want" ]]; then printf '%s\n\n' "$out"; fi
done
echo
summary="$(( ${#names[@]} - failed ))/${#names[@]} fixtures passed"
if (( failed > 0 )); then printf '%s%s%s\n' "$bad" "$summary" "$rst"; else printf '%s%s%s\n' "$head" "$summary" "$rst"; fi
exit $(( failed > 0 ))
