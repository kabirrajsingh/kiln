#!/bin/sh
# LSN- and dirty-counter-aware pre-snapshot quiesce hook for PostgreSQL 16 + Valkey/Redis (< 2s).
# Skips redundant CHECKPOINT / SAVE / sync when neither engine mutated state since the last quiesce.
set -eu

PG_PATH="/usr/local/bin:/usr/lib/postgresql/16/bin:/usr/bin:/bin"
export PATH="${PG_PATH}:${PATH}"

STATE_DIR="${KILN_QUIESCE_STATE_DIR:-/run/kiln}"
if ! mkdir -p "$STATE_DIR" 2>/dev/null; then
  STATE_DIR="/tmp/kiln-quiesce"
  mkdir -p "$STATE_DIR"
fi

DID_FLUSH=0
PG_STATUS="pg=stopped"
CACHE_STATUS="valkey=stopped"

if [ -f /workspace/data/pgdata/PG_VERSION ]; then
  if su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_isready -U postgres" >/dev/null 2>&1 || \
     su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_isready -h 127.0.0.1 -p 5432 -U postgres" >/dev/null 2>&1 || \
     su -s /bin/sh postgres -c "PATH='${PG_PATH}' pg_ctl -D /workspace/data/pgdata status" >/dev/null 2>&1; then
    CUR_LSN="$(su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -U postgres -d kiln -tAc 'SELECT pg_current_wal_lsn();'" 2>/dev/null | tr -d '[:space:]' || true)"
    PREV_LSN=""
    if [ -r "$STATE_DIR/pg_quiesced_lsn" ]; then
      PREV_LSN="$(tr -d '[:space:]' < "$STATE_DIR/pg_quiesced_lsn" 2>/dev/null || true)"
    fi
    if [ -n "$CUR_LSN" ] && [ "$CUR_LSN" = "$PREV_LSN" ]; then
      PG_STATUS="pg=skip-clean(${CUR_LSN})"
    else
      if ! su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -U postgres -d kiln -c 'CHECKPOINT;'" >/dev/null; then
        echo "WARN: PostgreSQL CHECKPOINT failed" >&2
        exit 1
      fi
      POST_LSN="$(su -s /bin/sh postgres -c "PATH='${PG_PATH}' psql -U postgres -d kiln -tAc 'SELECT pg_current_wal_lsn();'" 2>/dev/null | tr -d '[:space:]' || true)"
      if [ -n "$POST_LSN" ]; then
        printf '%s\n' "$POST_LSN" > "$STATE_DIR/pg_quiesced_lsn.tmp"
        mv "$STATE_DIR/pg_quiesced_lsn.tmp" "$STATE_DIR/pg_quiesced_lsn"
      fi
      DID_FLUSH=1
      PG_STATUS="pg=checkpoint(${POST_LSN:-ok})"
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
    DIRTY="$("$CACHE_CLI" -h 127.0.0.1 -p 6379 INFO persistence 2>/dev/null | tr -d '\r' | awk -F: '/^rdb_changes_since_last_save:/{print $2; exit}' || true)"
    if [ "$DIRTY" = "0" ] && [ -f /workspace/data/valkey/dump.rdb ]; then
      CACHE_STATUS="valkey=skip-clean(dirty=0)"
    else
      if ! "$CACHE_CLI" -h 127.0.0.1 -p 6379 SAVE >/dev/null; then
        echo "WARN: ${CACHE_CLI} SAVE failed" >&2
        exit 1
      fi
      DID_FLUSH=1
      CACHE_STATUS="valkey=save(dirty=${DIRTY:-unknown})"
    fi
  fi
fi

if [ "$DID_FLUSH" -eq 1 ]; then
  sync
fi

printf 'quiesce %s %s sync=%d\n' "$PG_STATUS" "$CACHE_STATUS" "$DID_FLUSH"
