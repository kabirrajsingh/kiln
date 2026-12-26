#!/bin/sh
# Stage 2: Start PostgreSQL 16, Valkey/Redis, and ordersvc, then bulk-seed and warm cache.
set -eu

PG_PATH="/usr/local/bin:/usr/lib/postgresql/16/bin:/usr/bin:/bin"
export PATH="${PG_PATH}:${PATH}"

if command -v valkey-server >/dev/null 2>&1 && command -v valkey-cli >/dev/null 2>&1; then
  CACHE_SERVER="valkey-server"
  CACHE_CLI="valkey-cli"
elif command -v redis-server >/dev/null 2>&1 && command -v redis-cli >/dev/null 2>&1; then
  CACHE_SERVER="redis-server"
  CACHE_CLI="redis-cli"
else
  echo "ERROR: neither valkey nor redis binaries found in PATH" >&2
  exit 1
fi

SEED_ROWS="${SEED_ROWS:-100000}"
WARM_KEYS="${WARM_KEYS:-10000}"
BASE="http://127.0.0.1:8081"

mkdir -p /workspace/data/pgdata /workspace/data/valkey /run/kiln/ephemeral /run/postgresql
chown postgres:postgres /run/postgresql

if [ ! -f /workspace/data/pgdata/PG_VERSION ]; then
  echo "ERROR: PostgreSQL data directory missing; run deps.sh first" >&2
  exit 1
fi

if [ ! -x /workspace/bin/ordersvc ]; then
  echo "ERROR: /workspace/bin/ordersvc not found or not executable" >&2
  exit 1
fi

# 1. Start PostgreSQL 16 if not already running.
touch /workspace/data/pg.log
chown postgres:postgres /workspace/data/pg.log
if ! su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_ctl -D /workspace/data/pgdata status" >/dev/null 2>&1; then
  su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_ctl -D /workspace/data/pgdata -l /workspace/data/pg.log start"
fi

i=0
while [ "$i" -lt 75 ]; do
  if command -v pg_isready >/dev/null 2>&1; then
    if su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_isready -h 127.0.0.1 -p 5432 -U postgres" >/dev/null 2>&1; then
      break
    fi
  else
    if su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -c 'SELECT 1'" >/dev/null 2>&1; then
      break
    fi
  fi
  i=$((i + 1))
  sleep 0.2
done

if [ "$i" -ge 75 ]; then
  echo "ERROR: PostgreSQL 16 failed to become ready" >&2
  cat /workspace/data/pg.log >&2 || true
  exit 1
fi

# 2. Ensure postgres password is set and database 'kiln' exists.
su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1" >/dev/null <<'SQL'
ALTER USER postgres WITH PASSWORD 'postgres';
SQL

HAS_DB="$(su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -tAc \"SELECT 1 FROM pg_database WHERE datname='kiln'\"")"
if [ "$HAS_DB" != "1" ]; then
  su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1" >/dev/null <<'SQL'
CREATE DATABASE kiln;
SQL
fi

# 3. Start Valkey (or Redis fallback) daemonized on 127.0.0.1:6379.
if ! "$CACHE_CLI" -h 127.0.0.1 -p 6379 ping >/dev/null 2>&1; then
  "$CACHE_SERVER" \
    --dir /workspace/data/valkey \
    --port 6379 \
    --bind 127.0.0.1 \
    --save "" \
    --appendonly no \
    --daemonize yes \
    --pidfile /workspace/data/valkey.pid \
    --logfile /workspace/data/valkey.log

  i=0
  while [ "$i" -lt 50 ]; do
    if "$CACHE_CLI" -h 127.0.0.1 -p 6379 ping >/dev/null 2>&1; then
      break
    fi
    i=$((i + 1))
    sleep 0.2
  done

  if [ "$i" -ge 50 ]; then
    echo "ERROR: ${CACHE_SERVER} failed to become ready" >&2
    cat /workspace/data/valkey.log >&2 || true
    exit 1
  fi
fi

# 4. Restart ordersvc cleanly.
if [ -f /workspace/data/ordersvc.pid ]; then
  OLD_PID="$(cat /workspace/data/ordersvc.pid 2>/dev/null || true)"
  if [ -n "$OLD_PID" ]; then
    kill "$OLD_PID" 2>/dev/null || true
    sleep 0.2
  fi
fi

nohup /workspace/bin/ordersvc \
  -addr 127.0.0.1:8081 \
  -pg "postgres://postgres:postgres@127.0.0.1:5432/kiln?sslmode=disable" \
  -redis 127.0.0.1:6379 \
  > /workspace/data/ordersvc.log 2>&1 < /dev/null &
echo "$!" > /workspace/data/ordersvc.pid

TMP_HEALTH="/tmp/ordersvc_health.$$"
trap 'rm -f "$TMP_HEALTH"' EXIT

i=0
while [ "$i" -lt 100 ]; do
  if wget -q -O "$TMP_HEALTH" -T 5 "${BASE}/health" 2>/dev/null; then
    if grep -q '"ok":true' "$TMP_HEALTH"; then
      break
    fi
  fi
  i=$((i + 1))
  sleep 0.2
done

if [ "$i" -ge 100 ]; then
  echo "ERROR: ordersvc failed to become healthy" >&2
  cat /workspace/data/ordersvc.log >&2 || true
  exit 1
fi

# 5. Bulk seed PostgreSQL and warm Valkey cache.
SEED_RESP="$(wget -q -O - -T 120 --post-data="" "${BASE}/seed?rows=${SEED_ROWS}&warm=${WARM_KEYS}")"
echo "seed_result=${SEED_RESP}"
echo "$SEED_RESP" | grep -q '"ok":true' || {
  echo "ERROR: ordersvc /seed did not report ok:true" >&2
  exit 1
}

if [ "${KILN_PG_PRE_CHECKPOINT:-0}" = "1" ] && [ "${KILN_PG_VACUUM_FREEZE:-0}" != "1" ]; then
  # Prevent autovacuum from setting hint bits / freezing ledger_entries before unfrozen Arm A capture.
  # Metadata-only catalog update: does not scan ledger_entries.
  su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -U postgres -d kiln -v ON_ERROR_STOP=1 -c 'ALTER TABLE ledger_entries SET (autovacuum_enabled = false);'" >/dev/null || true
fi

if [ "${KILN_PG_SKIP_POST_SEED_HEALTH:-0}" != "1" ] && [ "${KILN_PG_PRE_CHECKPOINT:-0}" != "1" ]; then
  HEALTH="$(wget -q -O - -T 5 "${BASE}/health")"
  echo "ordersvc_health=${HEALTH}"
  echo "$HEALTH" | grep -q '"ok":true' || {
    echo "ERROR: ordersvc /health did not report ok:true after seed" >&2
    exit 1
  }
fi

if [ "${KILN_PG_VACUUM_FREEZE:-0}" = "1" ]; then
  su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -U postgres -d kiln -v ON_ERROR_STOP=1 -c 'VACUUM (FREEZE, ANALYZE);'"
  echo "pg_vacuum_freeze=done"
fi

if [ "${KILN_PG_PRE_CHECKPOINT:-0}" = "1" ]; then
  su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -U postgres -d kiln -v ON_ERROR_STOP=1 -c 'CHECKPOINT;'"
  echo "pg_pre_checkpoint=done"
fi

if [ "${KILN_PG_WARM_PRNG:-0}" = "1" ]; then
  PRNG_WARM="$(wget -q -O - -T 15 --post-data="" "${BASE}/prng-warm")"
  echo "prng_warm=${PRNG_WARM}"
  echo "$PRNG_WARM" | grep -q '"ok":true' || {
    echo "ERROR: ordersvc /prng-warm did not report ok:true" >&2
    exit 1
  }
fi
