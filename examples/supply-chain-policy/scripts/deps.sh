#!/bin/sh
set -eu
mkdir -p /workspace/dist /workspace/bin /run/kiln/ephemeral
echo "kiln-supply-chain-deps-v1" > /workspace/deps.lock
echo "ephemeral-secret-scratch" > /run/kiln/ephemeral/scratch.tmp
echo "deps ready"
