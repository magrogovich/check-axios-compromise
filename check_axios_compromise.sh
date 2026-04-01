#!/usr/bin/env bash
set -u

ROOT="${1:-/}"

echo "Starting scan under: $ROOT"
echo

echo "==== 1) package manifests and lockfiles mentioning suspicious Axios versions ===="
find "$ROOT" \
  \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containers \) -prune -o \
  -type f \( -name package.json -o -name package-lock.json -o -name pnpm-lock.yaml -o -name yarn.lock -o -name npm-shrinkwrap.json \) \
  -print0 2>/dev/null | while IFS= read -r -d '' file; do
    if grep -HnE 'axios[^[:alnum:]]*(1\.14\.1|0\.30\.4)|(1\.14\.1|0\.30\.4)[^[:alnum:]]*axios|"axios"[[:space:]]*:[[:space:]]*".*(1\.14\.1|0\.30\.4)|axios@1\.14\.1|axios@0\.30\.4|version:[[:space:]]*(1\.14\.1|0\.30\.4)' "$file" >/tmp/axios_hit.$$ 2>/dev/null; then
      cat /tmp/axios_hit.$$
    fi
  done

echo
echo "==== 2) installed node_modules containing malicious dependency name ===="
find "$ROOT" \
  \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containers \) -prune -o \
  -type d \( -name plain-crypto-js -o -name blamed-crypto-js \) \
  -path '*/node_modules/*' \
  -print 2>/dev/null

echo
echo "==== 3) package.json files inside node_modules that declare plain-crypto-js ===="
find "$ROOT" \
  \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containers \) -prune -o \
  -type f -path '*/node_modules/*/package.json' \
  -print0 2>/dev/null | while IFS= read -r -d '' file; do
    if grep -HnE '"name"[[:space:]]*:[[:space:]]*"plain-crypto-js"|"name"[[:space:]]*:[[:space:]]*"blamed-crypto-js"' "$file" >/tmp/plain_hit.$$ 2>/dev/null; then
      cat /tmp/plain_hit.$$
    fi
  done

echo
echo "==== 4) optional direct npm tree check for top level projects ===="
find "$ROOT" \
  \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containers \) -prune -o \
  -type f -name package.json -not -path '*/node_modules/*' \
  -print0 2>/dev/null | while IFS= read -r -d '' pkg; do
    dir="$(dirname "$pkg")"
    if [ -d "$dir/node_modules" ]; then
      out="$(cd "$dir" && npm ls axios plain-crypto-js --depth=3 2>/dev/null || true)"
      if printf '%s\n' "$out" | grep -qE 'axios@(1\.14\.1|0\.30\.4)|plain-crypto-js@'; then
        echo "PROJECT: $dir"
        printf '%s\n' "$out" | grep -E 'axios@(1\.14\.1|0\.30\.4)|plain-crypto-js@'
        echo
      fi
    fi
  done

rm -f /tmp/axios_hit.$$ /tmp/plain_hit.$$
