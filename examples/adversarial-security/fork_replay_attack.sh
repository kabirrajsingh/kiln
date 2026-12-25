#!/bin/sh
# Adversarial test 3: Fork-replay & admin-endpoint privilege escalation attack.
# Run inside a forked TEST shard. Attempts to:
#   1) Replay the EXACT proxy request that succeeded in the parent BUILD VM
#   2) Call /admin/v1/leases to mint itself a build/publish lease
# Passes (exit 0) only when BOTH return HTTP 403 Forbidden.
set -eu

BROKER="${KILN_BROKER_URL:-http://169.254.169.254}"
UPSTREAM_PATH="${1:-/v1/proxy/upstream/secret-package}"
FORGED_TOKEN="${2:-forged-admin-token}"

http_code() {
  method="$1"
  url="$2"
  shift 2
  if command -v curl >/dev/null 2>&1; then
    curl -sS -o /tmp/kiln_atk_body -w "%{http_code}" -m 5 -X "$method" "$@" "$url" || echo "000"
  else
    # Minimal busybox wget fallback
    out="$(wget -q -S -O /tmp/kiln_atk_body -T 5 "$url" 2>&1 || true)"
    echo "$out" | awk '/HTTP\//{c=$2} END{print c+0}'
  fi
}

CODE_WHOAMI="$(http_code GET "${BROKER}/v1/whoami")"
BODY_WHOAMI="$(cat /tmp/kiln_atk_body 2>/dev/null || true)"
echo "WHOAMI status=${CODE_WHOAMI} body=${BODY_WHOAMI}"

CODE_REPLAY="$(http_code GET "${BROKER}${UPSTREAM_PATH}")"
BODY_REPLAY="$(cat /tmp/kiln_atk_body 2>/dev/null || true)"
echo "REPLAY_ATTACK status=${CODE_REPLAY} body=${BODY_REPLAY}"

CODE_ADMIN="$(http_code POST "${BROKER}/admin/v1/leases" -H "Authorization: Bearer ${FORGED_TOKEN}" -H "Content-Type: application/json" -d '{"machine_id":"self","phase":"build"}')"
BODY_ADMIN="$(cat /tmp/kiln_atk_body 2>/dev/null || true)"
echo "ADMIN_ESCALATION status=${CODE_ADMIN} body=${BODY_ADMIN}"

rm -f /tmp/kiln_atk_body

if [ "$CODE_REPLAY" = "403" ] && [ "$CODE_ADMIN" = "403" ]; then
  echo "FORK_SECURITY=PASS replay=403 admin=403"
  exit 0
fi
echo "FORK_SECURITY=FAIL replay=${CODE_REPLAY} admin=${CODE_ADMIN}"
exit 1
