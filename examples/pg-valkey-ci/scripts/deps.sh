#!/bin/sh
# Stage 1: Initialize PostgreSQL 16 cluster and Valkey/Redis data directories.
set -eu

PG_PATH="/usr/local/bin:/usr/lib/postgresql/16/bin:/usr/bin:/bin"
export PATH="${PG_PATH}:${PATH}"

if command -v valkey-server >/dev/null 2>&1 && command -v valkey-cli >/dev/null 2>&1; then
  CACHE_BIN="valkey"
elif command -v redis-server >/dev/null 2>&1 && command -v redis-cli >/dev/null 2>&1; then
  CACHE_BIN="redis"
else
  echo "ERROR: neither valkey nor redis binaries found in PATH" >&2
  exit 1
fi

mkdir -p /workspace/data/pgdata /workspace/data/valkey /workspace/bin /workspace/app /run/kiln/ephemeral /run/postgresql
chown -R postgres:postgres /workspace/data/pgdata /run/postgresql

# Ephemeral scratch file expected to be scrubbed by HOOK_BEFORE_CAPTURE before shards fork.
echo "deps-scratch-$(date -u +%s)" > /run/kiln/ephemeral/deps_scratch.tmp

if [ ! -f /workspace/data/pgdata/PG_VERSION ]; then
  su -s /bin/sh postgres -c "PATH='${PG_PATH}' initdb -D /workspace/data/pgdata --username=postgres --auth=trust"
fi

PG_CONF="/workspace/data/pgdata/postgresql.conf"
if ! grep -q '^# kiln-tuned$' "$PG_CONF" 2>/dev/null; then
  cat >> "$PG_CONF" <<'EOF'

# kiln-tuned
listen_addresses = '127.0.0.1'
shared_buffers = 64MB
max_connections = 32
fsync = on
wal_level = replica
checkpoint_timeout = 10min
EOF
  chown postgres:postgres "$PG_CONF"
fi

if [ ! -f /workspace/app/version_policy.txt ]; then
  echo "v1-ok" > /workspace/app/version_policy.txt
fi

{
  echo "deps-ready=true"
  echo "cache_engine=${CACHE_BIN}"
  if [ -f /workspace/app/go.mod ]; then
    sha256sum /workspace/app/go.mod
  fi
} > /workspace/data/deps.marker

echo "deps stage complete (pg16 initialized, cache=${CACHE_BIN})"
