#!/bin/sh
# Pure userspace post-fork PRNG/backend isolation hook for stock PostgreSQL 16.
# Runs inside kiln-guest HOOK_AFTER_START_FROM_POINT (ZERO custom PG C extensions).
# Terminates inherited pre-fork client backends and verifies userspace setseed() from KILN_SHARD_NONCE.
set -eu

PG_PATH="/usr/local/bin:/usr/lib/postgresql/16/bin:/usr/bin:/bin"
export PATH="${PG_PATH}:${PATH}"

if [ ! -f /workspace/data/pgdata/PG_VERSION ]; then
  printf 'post_fork pg=not-initialized\n'
  exit 0
fi

if ! su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_isready -U postgres" >/dev/null 2>&1 && \
   ! su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_isready -h 127.0.0.1 -p 5432 -U postgres" >/dev/null 2>&1; then
  printf 'post_fork pg=stopped\n'
  exit 0
fi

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

# Portable hex-to-float in [-0.999999, 0.999999] with no stdin newline or gawk dependency.
SEED_VAL="$(awk -v h="$NONCE" 'BEGIN {
  s = tolower(substr(h, 1, 6));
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
NONCE_SHORT="$(awk -v h="$NONCE" 'BEGIN { printf "%s", substr(h, 1, 16); }')"

if [ -z "$SEED_VAL" ]; then
  echo "ERROR: failed to derive SEED_VAL from nonce" >&2
  exit 1
fi

Q1="SELECT format('TERM=%s', coalesce(sum(CASE WHEN pg_terminate_backend(pid) THEN 1 ELSE 0 END), 0)) FROM pg_stat_activity WHERE datname = 'kiln' AND pid <> pg_backend_pid() AND backend_type = 'client backend';"
Q2="SELECT setseed(${SEED_VAL});"
Q3="SELECT format('PROBE=%s|%s', pg_backend_pid(), random());"
if ! SQL_OUT="$(su -s /bin/sh postgres -c "PATH=\"${PG_PATH}\" psql -U postgres -d kiln -tA -v ON_ERROR_STOP=1 -c \"${Q1}\" -c \"${Q2}\" -c \"${Q3}\"" 2>&1)"; then
  echo "ERROR: psql failed in post_fork_reseed.sh: ${SQL_OUT}" >&2
  exit 1
fi

TERM_COUNT="$(printf '%s\n' "$SQL_OUT" | awk -F= '/^TERM=/{print $2; exit}')"
HOOK_PID="$(printf '%s\n' "$SQL_OUT" | awk -F'[=|]' '/^PROBE=/{print $2; exit}')"
HOOK_RAND="$(printf '%s\n' "$SQL_OUT" | awk -F'[=|]' '/^PROBE=/{print $3; exit}')"

if [ -z "$TERM_COUNT" ] || [ -z "$HOOK_PID" ] || [ -z "$HOOK_RAND" ]; then
  echo "ERROR: unexpected psql output in post_fork_reseed.sh: ${SQL_OUT}" >&2
  exit 1
fi

TMP_JSON="${STATE_DIR}/post_fork_reseed.json.tmp"
printf '{"pg_terminated":%s,"setseed":%s,"hook_pid":%s,"hook_random":%s,"nonce_prefix":"%s"}\n' \
  "$TERM_COUNT" "$SEED_VAL" "$HOOK_PID" "$HOOK_RAND" "$NONCE_SHORT" > "$TMP_JSON"
chmod 0644 "$TMP_JSON"
mv "$TMP_JSON" "${STATE_DIR}/post_fork_reseed.json"

printf 'post_fork pg_terminated=%s setseed=%s hook_pid=%s\n' "$TERM_COUNT" "$SEED_VAL" "$HOOK_PID"
