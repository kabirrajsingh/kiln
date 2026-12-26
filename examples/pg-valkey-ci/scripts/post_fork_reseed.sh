#!/bin/sh
# Pure userspace post-fork PRNG/backend isolation hook for stock PostgreSQL 16.
# Runs inside kiln-guest HOOK_AFTER_START_FROM_POINT (ZERO custom PG C extensions).
# Terminates inherited pre-fork client backends and verifies userspace setseed() from KILN_SHARD_NONCE.
set -eu

PG_PATH="/usr/local/bin:/usr/lib/postgresql/16/bin:/usr/bin:/bin"
export PATH="${PG_PATH}:${PATH}"

STATE_DIR="${KILN_RUN_DIR:-/run/kiln}"
if ! mkdir -p "$STATE_DIR" 2>/dev/null; then
  STATE_DIR="/workspace/.kiln"
  mkdir -p "$STATE_DIR"
fi

NONCE="${KILN_SHARD_NONCE:-}"
if [ -z "$NONCE" ] && [ -r /run/kiln/shard_nonce ]; then
  NONCE="$(tr -d '[:space:]' < /run/kiln/shard_nonce 2>/dev/null || true)"
fi
if [ -z "$NONCE" ] && [ -r /workspace/.kiln/shard_nonce ]; then
  NONCE="$(tr -d '[:space:]' < /workspace/.kiln/shard_nonce 2>/dev/null || true)"
fi
if [ -z "$NONCE" ]; then
  echo "ERROR: shard_nonce missing for post_fork_reseed.sh" >&2
  exit 1
fi

# Portable hex-to-float in [-0.999999, 0.999999] (no gawk strtonum required).
SEED_VAL="$(printf '%s' "$NONCE" | awk '{
  s = tolower(substr($0, 1, 6));
  digits = "0123456789abcdef";
  n = 0;
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1);
    d = index(digits, c) - 1;
    if (d < 0) d = 0;
    n = n * 16 + d;
  }
  val = (n / 16777215.0) * 1.999998 - 0.999999;
  printf "%.6f", val;
}')"

if [ ! -f /workspace/data/pgdata/PG_VERSION ]; then
  echo "ERROR: pgdata missing in post_fork_reseed.sh" >&2
  exit 1
fi

if ! su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_isready -U postgres" >/dev/null 2>&1 && \
   ! su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_isready -h 127.0.0.1 -p 5432 -U postgres" >/dev/null 2>&1; then
  echo "ERROR: PostgreSQL 16 not ready in post_fork_reseed.sh" >&2
  exit 1
fi

SQL_OUT="$(su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -U postgres -d kiln -tA -v ON_ERROR_STOP=1" <<EOSQL
SELECT 'TERM=' || count(*) FROM pg_stat_activity WHERE datname = 'kiln' AND pid <> pg_backend_pid() AND backend_type = 'client backend' AND pg_terminate_backend(pid);
SELECT setseed(${SEED_VAL});
SELECT 'PROBE=' || pg_backend_pid() || '|' || random();
EOSQL
)"

TERM_COUNT="$(printf '%s\n' "$SQL_OUT" | awk -F= '/^TERM=/{print $2; exit}')"
PROBE_LINE="$(printf '%s\n' "$SQL_OUT" | awk -F= '/^PROBE=/{print $2; exit}')"
HOOK_PID="$(printf '%s' "$PROBE_LINE" | cut -d'|' -f1)"
HOOK_RAND="$(printf '%s' "$PROBE_LINE" | cut -d'|' -f2)"

if [ -z "$TERM_COUNT" ] || [ -z "$HOOK_PID" ] || [ -z "$HOOK_RAND" ]; then
  echo "ERROR: unexpected psql output in post_fork_reseed.sh: ${SQL_OUT}" >&2
  exit 1
fi

NONCE_SHORT="$(printf '%s' "$NONCE" | cut -c1-16)"
TMP_JSON="${STATE_DIR}/post_fork_reseed.json.tmp"
printf '{"pg_terminated":%s,"setseed":%s,"hook_pid":%s,"hook_random":%s,"nonce_prefix":"%s"}\n' \
  "$TERM_COUNT" "$SEED_VAL" "$HOOK_PID" "$HOOK_RAND" "$NONCE_SHORT" > "$TMP_JSON"
mv "$TMP_JSON" "${STATE_DIR}/post_fork_reseed.json"

printf 'post_fork pg_terminated=%s setseed=%s hook_pid=%s\n' "$TERM_COUNT" "$SEED_VAL" "$HOOK_PID"
