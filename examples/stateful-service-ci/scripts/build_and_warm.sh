#!/bin/sh
# Stage 2: Seed 50,000 SQLite WAL rows and start live inventorysvc with warmed 5,000-entry RAM cache.
# When captured as a Virtax Point, kiln-guest's HOOK_BEFORE_CAPTURE checkpoints WAL & scrubs ephemeral files.
set -eu

mkdir -p /workspace/data /run/kiln/ephemeral
echo "build-ephemeral-token-xyz" > /run/kiln/ephemeral/build_tmp.token

# Stop any prior instance cleanly
if [ -f /workspace/data/svc.pid ]; then
  OLD_PID="$(cat /workspace/data/svc.pid 2>/dev/null || true)"
  if [ -n "$OLD_PID" ]; then
    kill "$OLD_PID" 2>/dev/null || true
    sleep 0.2
  fi
fi

# Start inventorysvc daemon (seeds 50k rows + warms 5k cache entries in RAM)
ROWS="${SEED_ROWS:-50000}"
WARM="${WARM_CACHE:-5000}"
nohup /workspace/bin/inventorysvc \
  -mode serve \
  -db /workspace/data/inventory.db \
  -addr 127.0.0.1:8080 \
  -rows "$ROWS" \
  -warm "$WARM" \
  > /workspace/data/svc.log 2>&1 &
SVC_PID=$!
echo "$SVC_PID" > /workspace/data/svc.pid

# Wait until HTTP service is healthy with all rows seeded
i=0
while [ "$i" -lt 100 ]; do
  if wget -q -O /tmp/inv_health http://127.0.0.1:8080/health 2>/dev/null; then
    if grep -q '"ok":true' /tmp/inv_health; then
      echo "inventorysvc healthy: $(cat /tmp/inv_health)"
      rm -f /tmp/inv_health
      exit 0
    fi
  fi
  i=$((i + 1))
  sleep 0.2
done

echo "ERROR: inventorysvc failed to become healthy" >&2
cat /workspace/data/svc.log >&2 || true
exit 1
