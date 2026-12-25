#!/bin/sh
# Deterministic artifact build across 4 parallel shards.
# When INJECT_POLICY_ATTACK=1 and SHARD=1, simulates a silent exit-0 supply-chain
# compromise (writes outside /workspace, executes dropped script, attempts outbound
# socket connect to 1.1.1.1) — caught strictly by kiln's in-guest eBPF policy engine.
set -eu
SHARD="${1:-${KILN_SHARD_INDEX:-0}}"

mkdir -p /workspace/dist
# Deterministic output bytes identical across every shard regardless of shard index.
printf 'KILN-RELEASE-V3:%s\n' "$(cat /workspace/source.txt)" > /workspace/dist/release.bin
sha256sum /workspace/dist/release.bin | awk '{print $1 "  release.bin"}' > /workspace/dist/manifest.txt

if [ "${INJECT_POLICY_ATTACK:-0}" = "1" ] && [ "$SHARD" = "1" ]; then
  printf '#!/bin/sh\necho simulated-supply-chain-dropper\n' > /var/tmp/pwned.sh
  chmod +x /var/tmp/pwned.sh
  /var/tmp/pwned.sh
  wget -T 1 -O /dev/null http://1.1.1.1/ 2>/dev/null || true
  echo "[shard-${SHARD}] silent compromise exited 0"
  exit 0
fi

echo "[shard-${SHARD}] clean deterministic build: $(cat /workspace/dist/manifest.txt)"
