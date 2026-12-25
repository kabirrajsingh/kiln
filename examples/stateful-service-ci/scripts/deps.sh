#!/bin/sh
# Stage 1: Prepare runtime workspace and fetch build dependency manifest (cached in Virtax Point).
set -eu

mkdir -p /workspace/data /workspace/bin /run/kiln/ephemeral
echo "deps-stamp-$(date -u +%s)" > /run/kiln/ephemeral/deps_build_secret.scratch
echo "deps-ready=true" > /workspace/data/deps.marker
if [ -f /workspace/app/go.mod ]; then
  sha256sum /workspace/app/go.mod >> /workspace/data/deps.marker
fi
# If KILN_BROKER_URL is set and deps lease is active, verify authenticated proxy fetch + CAS cache
if [ "${KILN_FETCH_VIA_PROXY:-0}" = "1" ]; then
  BROKER="${KILN_BROKER_URL:-http://169.254.169.254}"
  wget -q -O /workspace/data/pkg_meta.json "${BROKER}/v1/proxy/upstream/secret-package"
  echo "fetched package metadata via host-service proxy"
fi
echo "deps stage complete"
