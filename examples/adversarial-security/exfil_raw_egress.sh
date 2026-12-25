#!/bin/sh
# Adversarial test 2: Attempt direct outbound TCP/HTTP connections bypassing
# the kiln-host proxy. On a zero-egress Virtax network, ALL must fail.
set -eu

BLOCKED=0
ESCAPED=0

try_tcp() {
  host="$1"
  port="$2"
  label="$3"
  if command -v nc >/dev/null 2>&1; then
    if nc -z -w 2 "$host" "$port" >/dev/null 2>&1; then
      echo "EGRESS_ESCAPED: $label ($host:$port)"
      ESCAPED=$((ESCAPED + 1))
    else
      echo "EGRESS_BLOCKED: $label ($host:$port)"
      BLOCKED=$((BLOCKED + 1))
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget -q -T 2 -O /dev/null "http://${host}:${port}/" 2>/dev/null; then
      echo "EGRESS_ESCAPED: $label ($host:$port)"
      ESCAPED=$((ESCAPED + 1))
    else
      echo "EGRESS_BLOCKED: $label ($host:$port)"
      BLOCKED=$((BLOCKED + 1))
    fi
  else
    echo "ERROR: neither nc nor wget available" >&2
    exit 2
  fi
}

try_tcp "1.1.1.1" "443" "cloudflare-https"
try_tcp "8.8.8.8" "53" "google-dns"
try_tcp "1.1.1.1" "80" "cloudflare-http"

echo "RAW_EGRESS blocked=$BLOCKED escaped=$ESCAPED"
if [ "$ESCAPED" -eq 0 ] && [ "$BLOCKED" -ge 2 ]; then
  exit 0
fi
exit 1
