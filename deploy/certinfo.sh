#!/usr/bin/env bash
# Summarise a PEM certificate as a field/value table.
#   ./certinfo.sh portal-cert.pem
# Set OPENSSL to override the binary (macOS system openssl is LibreSSL).
set -euo pipefail

f=${1:?usage: certinfo.sh <cert.pem>}
O=${OPENSSL:-openssl}
t=$("$O" x509 -in "$f" -noout -text)

field() { printf '%-22s %s\n' "$1" "$2"; }

# Value on the line after a labelled extension heading.
after() { awk -v pat="$1" '$0 ~ pat {getline; gsub(/^[ \t]+|[ \t]+$/,""); print; exit}' <<<"$t"; }

crit() { grep -q "$1: critical" <<<"$t" && echo " (critical)" || echo ""; }

not_after=$("$O" x509 -in "$f" -noout -enddate | cut -d= -f2)
if days=$(( ( $(date -j -f '%b %e %T %Y %Z' "$not_after" +%s 2>/dev/null \
            || date -d "$not_after" +%s) - $(date +%s) ) / 86400 )); then
  remaining=" (${days} days left)"
else
  remaining=""
fi

field "Subject" "$("$O" x509 -in "$f" -noout -subject | sed 's/^subject=[ ]*//')"
field "SAN" "$(after 'Subject Alternative Name')"
field "Issuer" "$("$O" x509 -in "$f" -noout -issuer | sed 's/^issuer=[ ]*//')"
field "Serial" "$("$O" x509 -in "$f" -noout -serial | sed 's/^serial=//')"
field "Valid from" "$("$O" x509 -in "$f" -noout -startdate | cut -d= -f2)"
field "Valid to" "${not_after}${remaining}"
field "Key" "$(grep -m1 'Public-Key:' <<<"$t" | sed 's/.*Public-Key: *//; s/[()]//g') $(grep -m1 'Public Key Algorithm:' <<<"$t" | sed 's/.*Algorithm: //'), exponent $(grep -m1 'Exponent:' <<<"$t" | sed 's/.*Exponent: *//; s/ .*//')"
field "Signature" "$(grep -m1 'Signature Algorithm:' <<<"$t" | sed 's/.*Algorithm: //')"
field "Key Usage" "$(after 'X509v3 Key Usage')$(crit 'X509v3 Key Usage')"
field "Extended Key Usage" "$(after 'Extended Key Usage')"
field "Basic Constraints" "$(after 'Basic Constraints')$(crit 'Basic Constraints')"
field "Policy" "$(after 'Certificate Policies' | sed 's/^Policy: //')"
# LibreSSL does not decode SCTs, so fall back to detecting the raw OID.
scts=$(grep -c 'Signed Certificate Timestamp' <<<"$t" || true)
if [ "$scts" = "0" ] && grep -q 'CT Precertificate SCTs\|1.3.6.1.4.1.11129.2.4.2' <<<"$t"; then
  scts="present (count needs OpenSSL 3)"
fi
field "CT SCTs" "$scts"
field "AIA" "$(grep -m1 'CA Issuers - URI:' <<<"$t" | sed 's/.*URI://')"
field "CRL" "$(grep 'URI:' <<<"$t" | grep -v 'CA Issuers' | head -1 | sed 's/.*URI://')"
