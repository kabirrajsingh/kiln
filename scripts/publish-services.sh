#!/usr/bin/env bash
# Builds static linux/<arch> binaries for kiln-host and kiln-guest, packages them as
# single-layer OCI images via crane, pushes them to the local cluster registry,
# and prints immutable @sha256:... image references.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f "${VIRTAX_WORK_DIR:-$HOME/virtax-one}/virtax.env" ]; then
  # shellcheck disable=SC1091
  source "${VIRTAX_WORK_DIR:-$HOME/virtax-one}/virtax.env"
fi

REGISTRY="${VIRTAX_REGISTRY:-127.0.0.1:5000}"
TAG="${KILN_IMAGE_TAG:-dev}"
ARCH_RAW="${KILN_TARGET_ARCH:-$(uname -m)}"
case "$ARCH_RAW" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH_RAW" >&2; exit 1 ;;
esac

CRANE="$(command -v crane || true)"
if [ -z "$CRANE" ] && [ -x /var/tmp/virtax-registry/crane ]; then
  CRANE="/var/tmp/virtax-registry/crane"
fi
if [ -z "$CRANE" ]; then
  CRANE="${HOME}/go/bin/crane"
fi
if [ ! -x "$CRANE" ]; then
  echo "Installing crane..."
  CGO_ENABLED=0 go install github.com/google/go-containerregistry/cmd/crane@latest
  CRANE="$(command -v crane || echo "${HOME}/go/bin/crane")"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ "${KILN_USE_PREBUILT:-0}" != "1" ] && command -v go >/dev/null 2>&1; then
  echo "Building static linux/${GOARCH} binaries..."
  for bin in kiln-host kiln-guest; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build \
      -trimpath -ldflags="-s -w" \
      -o "$WORK/${bin}" "./cmd/${bin}"
  done
else
  echo "Using prebuilt static linux/${GOARCH} binaries from dist/${GOARCH}/..."
  for bin in kiln-host kiln-guest; do
    cp "dist/${GOARCH}/${bin}" "$WORK/${bin}"
  done
fi

for bin in kiln-host kiln-guest; do
  file "$WORK/${bin}" || true
  mkdir -p "$WORK/pkg-${bin}/bin"
  cp "$WORK/${bin}" "$WORK/pkg-${bin}/bin/${bin}"
  tar -C "$WORK/pkg-${bin}" --owner=0 --group=0 -cf "$WORK/${bin}.tar" bin
  REF="${REGISTRY}/kiln/${bin}:${TAG}"
  "$CRANE" append --insecure -f "$WORK/${bin}.tar" -t "$REF" >/dev/null
  "$CRANE" mutate --insecure "$REF" --entrypoint="/bin/${bin}" >/dev/null
  DIGEST="$("$CRANE" digest --insecure "$REF")"
  echo "${bin}=${REF}@${DIGEST}"
done
