#!/bin/sh
# Fast pre-snapshot quiesce hook for PostgreSQL 16 + Valkey/Redis (< 2s).
set -eu

PG_PATH="/usr/local/bin:/usr/lib/postgresql/16/bin:/usr/bin:/bin"
export PATH="${PG_PATH}:${PATH}"

if [ -f /workspace/data/pgdata/PG_VERSION ]; then
  if su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_ctl -D /workspace/data/pgdata status" >/dev/null 2>&1; then
    if ! su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -U postgres -d kiln -c 'CHECKPOINT;'" >/dev/null; then
      echo "WARN: PostgreSQL CHECKPOINT failed" >&2
      exit 1
    fi
  fi
fi

CACHE_CLI=""
if command -v valkey-cli >/dev/null 2>&1; then
  CACHE_CLI="valkey-cli"
elif command -v redis-cli >/dev/null 2>&1; then
  CACHE_CLI="redis-cli"
fi

if [ -n "$CACHE_CLI" ]; then
  if "$CACHE_CLI" -h 127.0.0.1 -p 6379 ping >/dev/null 2>&1; then
    if ! "$CACHE_CLI" -h 127.0.0.1 -p 6379 SAVE >/dev/null; then
      echo "WARN: ${CACHE_CLI} SAVE failed" >&2
      exit 1
    fi
  fi
fi

sync
