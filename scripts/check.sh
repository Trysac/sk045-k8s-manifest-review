#!/bin/sh
# Full local validation: build, vet, unit + e2e tests, lite scripts on fixtures, determinism.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "== build"
go build -o "$tmp/k8srev" .
go vet ./...

echo "== unit tests"
go test -count=1 -v -run 'TestUnit' ./... > "$tmp/unit.txt" || { cat "$tmp/unit.txt"; exit 1; }
n=$(grep -c '^--- PASS' "$tmp/unit.txt" || true)
[ "$n" -gt 0 ] || { echo "no unit tests ran"; exit 1; }
echo "unit tests passed: $n"

echo "== e2e tests"
go test -count=1 -v -run 'TestE2E' ./... > "$tmp/e2e.txt" || { cat "$tmp/e2e.txt"; exit 1; }
n=$(grep -c '^--- PASS' "$tmp/e2e.txt" || true)
[ "$n" -gt 0 ] || { echo "no e2e tests ran"; exit 1; }
echo "e2e tests passed: $n"

echo "== binary exit codes"
rc=0; "$tmp/k8srev" scan testdata/clean > /dev/null || rc=$?
[ "$rc" -eq 0 ] || { echo "clean fixture should exit 0, got $rc"; exit 1; }
rc=0; "$tmp/k8srev" scan testdata/rules/r01_pos.yaml > /dev/null || rc=$?
[ "$rc" -eq 1 ] || { echo "positive fixture should exit 1, got $rc"; exit 1; }
rc=0; "$tmp/k8srev" scan testdata/invalid/multi-invalid.yaml.bad > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || { echo "invalid yaml should exit 2, got $rc"; exit 1; }

echo "== determinism"
"$tmp/k8srev" scan testdata --format json > "$tmp/a.json" || true
"$tmp/k8srev" scan testdata --format json > "$tmp/b.json" || true
cmp "$tmp/a.json" "$tmp/b.json"
"$tmp/k8srev" fix testdata/misc/combo.yaml --suggest > "$tmp/p1.yaml" || true
"$tmp/k8srev" fix testdata/misc/combo.yaml --suggest > "$tmp/p2.yaml" || true
cmp "$tmp/p1.yaml" "$tmp/p2.yaml"

echo "== lite skill scripts"
scan=skill/k8s-manifest-review/scripts/scan.sh
for f in skill/k8s-manifest-review/scripts/*.sh; do sh -n "$f"; done
for r in r01 r02 r03 r04 r05; do
  rc=0; sh "$scan" "testdata/rules/${r}_pos.yaml" > "$tmp/l.txt" || rc=$?
  [ "$rc" -eq 1 ] || { echo "lite scan: ${r}_pos should exit 1, got $rc"; exit 1; }
  rid=$(echo "$r" | tr 'a-z' 'A-Z')
  grep -q "SK045-$rid" "$tmp/l.txt" || { echo "lite scan: missing $rid"; exit 1; }
  sh "$scan" "testdata/rules/${r}_neg.yaml" > /dev/null
done
sh "$scan" testdata/clean/deploy.yaml > /dev/null

echo "check ok"
