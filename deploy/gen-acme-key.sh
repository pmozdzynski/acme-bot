#!/usr/bin/env bash
# Generate TSIG key and install to /opt/acme/acme.key (run on a secure host / via Ansible).
set -euo pipefail
OUT="${1:-/opt/acme/acme.key}"
TMP="$(mktemp)"
# tsig-keygen prints a full key clause; rename to le-acme if needed
if command -v tsig-keygen >/dev/null 2>&1; then
  tsig-keygen -a hmac-sha256 le-acme >"$TMP"
elif command -v dnssec-keygen >/dev/null 2>&1; then
  echo "tsig-keygen not found; install bind-utils / bind9-utils" >&2
  exit 1
else
  echo "tsig-keygen not found; install bind-utils / bind9-utils" >&2
  exit 1
fi
install -d -m 0750 "$(dirname "$OUT")"
install -m 0640 "$TMP" "$OUT"
rm -f "$TMP"
echo "Wrote $OUT - copy identically to BIND masters and acme-bot host"
