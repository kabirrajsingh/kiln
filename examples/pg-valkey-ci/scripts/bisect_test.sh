#!/bin/sh
# Bisect policy check: fails if version_policy.txt or live GET /version reports REGRESSION.
set -eu

POLICY_FILE="${VERSION_POLICY_FILE:-/workspace/app/version_policy.txt}"
BASE="${ORDERSVC_URL:-http://127.0.0.1:8081}"

if [ -f "$POLICY_FILE" ]; then
  POLICY_VAL="$(cat "$POLICY_FILE")"
  echo "version_policy=${POLICY_VAL}"
  if printf '%s' "$POLICY_VAL" | grep -q 'REGRESSION'; then
    echo "FAIL: REGRESSION detected in ${POLICY_FILE}" >&2
    exit 1
  fi
else
  echo "version_policy=missing (default v1-ok)"
fi

TMP_VER="/tmp/bisect_ver.$$"
TMP_ERR="/tmp/bisect_err.$$"
trap 'rm -f "$TMP_VER" "$TMP_ERR"' EXIT

# Check live ordersvc /version endpoint only when the service is listening.
if wget -q -O /dev/null -T 2 "${BASE}/health" 2>/dev/null; then
  if wget -S -O "$TMP_VER" -T 5 "${BASE}/version" 2>"$TMP_ERR"; then
    VER_BODY="$(cat "$TMP_VER")"
    echo "ordersvc_version=${VER_BODY}"
    if printf '%s' "$VER_BODY" | grep -q 'REGRESSION'; then
      echo "FAIL: REGRESSION returned by ${BASE}/version" >&2
      exit 1
    fi
  else
    if [ -s "$TMP_VER" ]; then
      cat "$TMP_VER" >&2
    else
      cat "$TMP_ERR" >&2
    fi
    echo "FAIL: ${BASE}/version returned non-200" >&2
    exit 1
  fi
fi

echo "bisect_test PASS"
