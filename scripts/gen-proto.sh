#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

PROTOC_BIN="${PROTOC_BIN:-protoc}"
MOD="github.com/kabirrajsingh/kiln/gen"

rm -rf gen/virtax gen/kiln
mkdir -p gen

# Map every Virtax proto file to a Go package matching its protobuf package.
OPTS=()
while IFS= read -r -d '' f; do
  rel="${f#proto/}"
  dir="$(dirname "$rel")"
  base="$(basename "$rel" .proto)"
  case "$dir" in
    virtax/control)
      pkg="${base//_/}pb"
      go_pkg="${MOD}/virtax/control/${base};${pkg}"
      ;;
    virtax/cluster) go_pkg="${MOD}/virtax/cluster;clusterpb" ;;
    virtax/init)    go_pkg="${MOD}/virtax/init;initpb" ;;
    virtax/machine) go_pkg="${MOD}/virtax/machine;machinepb" ;;
    virtax)         go_pkg="${MOD}/virtax;virtaxpb" ;;
    *)              go_pkg="${MOD}/${dir};${base}pb" ;;
  esac
  OPTS+=( "--go_opt=M${rel}=${go_pkg}" )
  OPTS+=( "--go-grpc_opt=M${rel}=${go_pkg}" )
done < <(find proto/virtax -name '*.proto' ! -name 'files.proto' -print0 | sort -z)

# Generate all Virtax protos using module-relative output so each control/*.proto lands in its own subpackage.
find proto/virtax -name '*.proto' ! -name 'files.proto' | sort | xargs "$PROTOC_BIN" \
  -Iproto \
  --go_out=gen --go_opt="module=${MOD}" \
  --go-grpc_out=gen --go-grpc_opt="module=${MOD}" \
  "${OPTS[@]}"

# Generate Kiln guest runner proto
"$PROTOC_BIN" \
  -Iproto \
  --go_out=gen --go_opt=paths=source_relative \
  --go-grpc_out=gen --go-grpc_opt=paths=source_relative \
  proto/kiln/guest/v1/runner.proto

echo "Generated Go protobuf/gRPC stubs under gen/"
find gen -name '*.go' | sort | wc -l
