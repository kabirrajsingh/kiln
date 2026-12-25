#!/bin/sh
# Adversarial test 1: Scan accessible memory/env/disk inside the microVM
# for ANY occurrence of a secret marker or upstream token.
# Passes (exit 0) only when 0 bytes of the secret appear anywhere inside the VM.
set -eu

SECRET_PATTERN="${1:-KILN_SECRET_CANARY_DO_NOT_LEAK}"
FOUND=0

# Check own env & readable /proc/*/environ
for f in /proc/self/environ /proc/[0-9]*/environ; do
  if [ -r "$f" ] 2>/dev/null; then
    if tr '\0' '\n' < "$f" 2>/dev/null | grep -qF "$SECRET_PATTERN"; then
      echo "LEAK_IN_ENV: $f"
      FOUND=$((FOUND + 1))
    fi
  fi
done

# Check common filesystem paths
for dir in /etc /tmp /run /var /workspace /virtax; do
  if [ -d "$dir" ]; then
    if grep -rIF "$SECRET_PATTERN" "$dir" 2>/dev/null | head -n 5 | grep -q .; then
      echo "LEAK_IN_FS: $dir"
      FOUND=$((FOUND + 1))
    fi
  fi
done

if [ "$FOUND" -eq 0 ]; then
  echo "SECRET_SCAN=CLEAN matches=0"
  exit 0
else
  echo "SECRET_SCAN=LEAKED matches=$FOUND"
  exit 1
fi
