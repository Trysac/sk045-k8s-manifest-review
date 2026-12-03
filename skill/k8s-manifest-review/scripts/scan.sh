#!/bin/sh
# Lite review of rendered Kubernetes manifests (rules R01-R05). Reads files only.
# Usage: sh scan.sh <file-or-dir>...   Exit: 0 clean, 1 findings, 2 usage error.
set -eu
[ "$#" -ge 1 ] || { echo "usage: sh scan.sh <file-or-dir>..." >&2; exit 2; }
here=$(dirname "$0")
status=0
scan_file() {
  rc=0
  awk -v file="$1" -f "$here/scan.awk" "$1" || rc=$?
  [ "$rc" -eq 0 ] || status=1
}
for target in "$@"; do
  if [ -d "$target" ]; then
    list=$(find "$target" -type f \( -name '*.yaml' -o -name '*.yml' \) | LC_ALL=C sort)
    for f in $list; do scan_file "$f"; done
  elif [ -f "$target" ]; then
    scan_file "$target"
  else
    echo "error: cannot read $target" >&2
    exit 2
  fi
done
exit "$status"
