#!/bin/sh
# Deterministic flaky concurrency race check driven by /run/kiln/shard_nonce.
set -eu

BASE="${ORDERSVC_URL:-http://127.0.0.1:8081}"
URL="${BASE}/flaky"
if [ -n "${FLAKY_NONCE:-}" ]; then
  URL="${URL}?nonce=${FLAKY_NONCE}"
fi

TMP_BODY="/tmp/flaky_body.$$"
TMP_ERR="/tmp/flaky_err.$$"
trap 'rm -f "$TMP_BODY" "$TMP_ERR"' EXIT

if wget -S -O "$TMP_BODY" -T 5 "$URL" 2>"$TMP_ERR"; then
  cat "$TMP_BODY"
  echo ""
  exit 0
else
  if [ -s "$TMP_BODY" ]; then
    cat "$TMP_BODY"
    echo ""
  else
    cat "$TMP_ERR"
  fi
  exit 1
fi
