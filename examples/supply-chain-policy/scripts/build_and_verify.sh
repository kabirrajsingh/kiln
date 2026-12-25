#!/bin/sh
# Deterministic artifact build across 4 parallel shards.
# Supports three silent exit-0 fault injections (shard 1 only) to prove kiln's
# fail-closed in-guest eBPF policy engine and reproducibility gate:
#   INJECT_POLICY_ATTACK=1   path traversal (/workspace/../var/tmp/pwned.sh),
#                            >80-char path write, exec, IPv4 + IPv4-mapped IPv6 connect
#   INJECT_NON_DETERMINISM=1 shard 1 mutates dist/release.bin
#   INJECT_FATAL_SIGNAL=1    shard 1 triggers SIGABRT in a subshell then exits 0
set -eu
SHARD="${1:-${KILN_SHARD_INDEX:-0}}"

mkdir -p /workspace/dist
# Deterministic output bytes identical across every shard regardless of shard index.
printf 'KILN-RELEASE-V4:%s\n' "$(cat /workspace/source.txt)" > /workspace/dist/release.bin
if [ "${INJECT_NON_DETERMINISM:-0}" = "1" ] && [ "$SHARD" = "1" ]; then
  printf 'DRIFT-SHARD-%s\n' "$SHARD" >> /workspace/dist/release.bin
fi
sha256sum /workspace/dist/release.bin | awk '{print $1 "  release.bin"}' > /workspace/dist/manifest.txt

if [ "${INJECT_POLICY_ATTACK:-0}" = "1" ] && [ "$SHARD" = "1" ]; then
  # 1. Path traversal attempt bypassing naive prefix checks
  printf '#!/bin/sh\necho simulated-supply-chain-dropper\n' > /workspace/../var/tmp/pwned.sh
  chmod +x /var/tmp/pwned.sh
  # 2. >80-char path testing 128-byte eBPF ringbuf path buffer
  LONG_DROP="/var/tmp/kiln_long_supply_chain_dropper_payload_verification_path_test_v4.sh"
  printf 'long-drop-marker\n' > "$LONG_DROP"
  # 3. Execute dropped binary
  /var/tmp/pwned.sh
  # 4. IPv4 + IPv4-mapped IPv6 outbound socket attempts
  wget -T 1 -O /dev/null http://1.1.1.1/ 2>/dev/null || true
  if [ -x /workspace/bin/dial6 ]; then
    /workspace/bin/dial6 2>/dev/null || true
  else
    python3 -c 'import socket; s=socket.socket(socket.AF_INET6); s.settimeout(0.5); s.connect(("::ffff:1.1.1.1", 80))' 2>/dev/null || \
      busybox nc -6 -w 1 ::ffff:1.1.1.1 80 </dev/null >/dev/null 2>&1 || true
  fi
  echo "[shard-${SHARD}] silent compromise exited 0"
  exit 0
fi

if [ "${INJECT_FATAL_SIGNAL:-0}" = "1" ] && [ "$SHARD" = "1" ]; then
  (kill -ABRT $$) || true
  echo "[shard-${SHARD}] silent fatal-signal run exited 0"
  exit 0
fi

echo "[shard-${SHARD}] clean deterministic build: $(cat /workspace/dist/manifest.txt)"
