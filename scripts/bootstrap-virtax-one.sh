#!/usr/bin/env bash
# Bootstraps a single-node Virtax cluster (pinned to v0.1.20) on Ubuntu 24.04/26.04
# Works identically on arm64 (local Apple M5 Lima nested-virt) and x86_64 (GitHub Actions ubuntu-26.04).
set -euo pipefail

VIRTAX_VERSION="${VIRTAX_VERSION:-0.1.20}"
WORK_DIR="${VIRTAX_WORK_DIR:-$HOME/virtax-one}"
POOL_GIB="${VIRTAX_POOL_GIB:-}"
REGISTRY_PORT="${VIRTAX_REGISTRY_PORT:-5000}"

echo "=== [kiln] Bootstrapping Virtax v${VIRTAX_VERSION} ==="
uname -a
ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)
    V_ARCH="x86_64"
    ;;
  aarch64|arm64)
    V_ARCH="aarch64"
    ;;
  *)
    echo "ERROR: unsupported arch: $ARCH_RAW" >&2
    exit 1
    ;;
esac

if [ ! -e /dev/kvm ]; then
  echo "ERROR: /dev/kvm not found — KVM is required for Virtax." >&2
  exit 1
fi
ls -l /dev/kvm

FREE_GIB="$(df --output=avail -BG / | tail -1 | tr -dc '0-9')"
if [ -z "$POOL_GIB" ]; then
  if [ "$FREE_GIB" -ge 86 ]; then
    POOL_GIB=64
  elif [ "$FREE_GIB" -ge 62 ]; then
    POOL_GIB=40
  elif [ "$FREE_GIB" -ge 54 ]; then
    POOL_GIB=32
  elif [ "$FREE_GIB" -ge 46 ]; then
    POOL_GIB=24
  else
    echo "ERROR: insufficient free disk (${FREE_GIB} GiB). Need >= 46 GiB." >&2
    exit 1
  fi
fi
if [ "$FREE_GIB" -lt $((POOL_GIB + 22)) ]; then
  echo "ERROR: free disk (${FREE_GIB} GiB) < pool (${POOL_GIB} GiB) + 22 GiB headroom." >&2
  exit 1
fi
echo "Disk OK: ${FREE_GIB} GiB free, using pool size ${POOL_GIB} GiB"

sudo -n true || { echo "ERROR: passwordless sudo is required" >&2; exit 1; }

# Detect primary NIC & IPv4 address
read -r PRIMARY_NIC PRIMARY_IP < <(ip route get 1.1.1.1 | sed -nE 's/.* dev ([^ ]+) .*src ([^ ]+).*/\1 \2/p')
if [ -z "${PRIMARY_NIC:-}" ] || [ -z "${PRIMARY_IP:-}" ]; then
  echo "ERROR: could not detect primary NIC/IP" >&2
  ip -br -4 addr >&2
  exit 1
fi
echo "Detected NIC=${PRIMARY_NIC} IP=${PRIMARY_IP} ARCH=${V_ARCH}"

# Ensure SSH self-access works for virtax-install
sudo systemctl enable --now ssh >/dev/null 2>&1 || sudo systemctl start ssh >/dev/null 2>&1 || true
mkdir -p -m 700 "$HOME/.ssh"
if [ ! -f "$HOME/.ssh/id_ed25519" ]; then
  ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/id_ed25519"
fi
PUBKEY="$(cat "$HOME/.ssh/id_ed25519.pub")"
grep -qxF "$PUBKEY" "$HOME/.ssh/authorized_keys" 2>/dev/null || echo "$PUBKEY" >> "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
ssh-keyscan -H "$PRIMARY_IP" >> "$HOME/.ssh/known_hosts" 2>/dev/null || true
ssh-keyscan "$PRIMARY_IP" >> "$HOME/.ssh/known_hosts" 2>/dev/null || true
ssh -o StrictHostKeyChecking=no -o BatchMode=yes "${USER}@${PRIMARY_IP}" 'sudo -n true && echo ssh-self-ok'

# Download virtax-install and vx pinned to VIRTAX_VERSION + verify SHA256
mkdir -p "$WORK_DIR" "$HOME/.local/bin"
cd "$WORK_DIR"
RELEASE_BASE="https://storage.googleapis.com/virtax-releases"
# Fetch SHA256SUMS for the pinned version (fallback to direct latest path if version-prefixed missing)
SUMS_URL="${RELEASE_BASE}/${VIRTAX_VERSION}/SHA256SUMS"
if ! curl -fsSL --retry 3 -o SHA256SUMS "$SUMS_URL"; then
  SUMS_URL="https://github.com/boxd-sh/virtax/releases/download/v${VIRTAX_VERSION}/SHA256SUMS"
  curl -fsSL --retry 3 -o SHA256SUMS "$SUMS_URL"
  ASSET_BASE="https://github.com/boxd-sh/virtax/releases/download/v${VIRTAX_VERSION}"
else
  ASSET_BASE="${RELEASE_BASE}/${VIRTAX_VERSION}"
fi

if [ ! -x "$WORK_DIR/virtax-install" ]; then
  INSTALLER_NAME="virtax-install-linux-${V_ARCH}"
  curl -fsSL --retry 3 -o "$INSTALLER_NAME" "${ASSET_BASE}/${INSTALLER_NAME}"
  grep "  ${INSTALLER_NAME}$" SHA256SUMS | sha256sum -c -
  mv "$INSTALLER_NAME" virtax-install
  chmod +x virtax-install
fi

if [ ! -x "$HOME/.local/bin/vx" ]; then
  VX_TAR="vx-linux-${V_ARCH}.tar.gz"
  curl -fsSL --retry 3 -o "$VX_TAR" "${ASSET_BASE}/${VX_TAR}"
  grep "  ${VX_TAR}$" SHA256SUMS | sha256sum -c -
  tar -xzf "$VX_TAR" -C "$HOME/.local/bin"
  chmod +x "$HOME/.local/bin/vx"
  rm -f "$VX_TAR"
fi

export PATH="$HOME/.local/bin:$PATH"
echo "vx help: $(vx --help 2>&1 | head -n 1 || true)"

# Write cluster.toml (preserving host_services/guest_services if caller passes extra file)
if [ ! -f "$WORK_DIR/cluster.toml" ]; then
  cat > "$WORK_DIR/cluster.toml" <<EOF
[release]
url = "https://storage.googleapis.com/virtax-releases"
version = "${VIRTAX_VERSION}"

[cluster]
ssh = "${USER}@${PRIMARY_IP}"
at = "${PRIMARY_IP}"
name_servers = ["1.1.1.1", "8.8.8.8"]

[[cluster.ranges]]
name = "ports"
use = "ports"
blocks = ["${PRIMARY_IP}/32"]
only = [{ from = 30000, to = 32767 }]

[[cluster.ranges]]
name = "hosts"
use = "hosts"
blocks = ["${PRIMARY_IP}/32"]

[cluster.worker]
outside = "${PRIMARY_NIC}"

[[control]]
name = "ctl-0"

[[worker]]
name = "worker-0"

[worker.storage.pools.local]
file = "/var/lib/virtax/pool.img"
size = "${POOL_GIB}GiB"

[[ingress]]
name = "ingress-0"
addresses = ["${PRIMARY_IP}"]
EOF
fi

echo "=== Dry-run virtax-install ==="
./virtax-install up cluster.toml --dry-run

echo "=== Running virtax-install up ==="
./virtax-install up cluster.toml

# Save convenient env file for scripts
if [ -f "$WORK_DIR/.virtax-state/api-key" ]; then
  API_KEY="$(cat "$WORK_DIR/.virtax-state/api-key")"
else
  API_KEY=""
fi
cat > "$WORK_DIR/virtax.env" <<EOF
export VIRTAX_API="${PRIMARY_IP}"
export VIRTAX_API_KEY="${API_KEY}"
export VIRTAX_PRIMARY_NIC="${PRIMARY_NIC}"
export VIRTAX_PRIMARY_IP="${PRIMARY_IP}"
export VIRTAX_REGISTRY="${PRIMARY_IP}:${REGISTRY_PORT}"
export VIRTAX_WORK_DIR="${WORK_DIR}"
export PATH="$HOME/.local/bin:\$PATH"
EOF
chmod 600 "$WORK_DIR/virtax.env"

echo "=== Starting local crane OCI registry on ${PRIMARY_IP}:${REGISTRY_PORT} ==="
REG_DIR="/var/tmp/virtax-registry"
if ! [ -x "$REG_DIR/crane" ]; then
  if command -v go >/dev/null 2>&1; then
    TMP_GOBIN="$(mktemp -d)"
    GOBIN="$TMP_GOBIN" CGO_ENABLED=0 go install github.com/google/go-containerregistry/cmd/crane@latest
    sudo install -D -m 755 "$TMP_GOBIN/crane" "$REG_DIR/crane"
    rm -rf "$TMP_GOBIN"
  else
    echo "WARNING: go not found; install crane into ${REG_DIR}/crane before publishing services" >&2
  fi
fi
if [ -x "$REG_DIR/crane" ]; then
  sudo mkdir -p "$REG_DIR/blobs"
  if sudo systemctl is-active --quiet virtax-registry 2>/dev/null; then
    sudo systemctl stop virtax-registry
  fi
  sudo systemctl reset-failed virtax-registry 2>/dev/null || true
  sudo systemd-run --unit virtax-registry --description "kiln local OCI registry" \
    "$REG_DIR/crane" registry serve --address "${PRIMARY_IP}:${REGISTRY_PORT}" --disk "$REG_DIR/blobs" >/dev/null
  for _ in $(seq 50); do
    if curl -sf "http://${PRIMARY_IP}:${REGISTRY_PORT}/v2/" >/dev/null; then
      echo "virtax-registry ready at http://${PRIMARY_IP}:${REGISTRY_PORT}/v2/"
      break
    fi
    sleep 0.2
  done
  curl -sf "http://${PRIMARY_IP}:${REGISTRY_PORT}/v2/" >/dev/null || { echo "ERROR: virtax-registry failed to start" >&2; exit 1; }
fi

echo "=== Verifying host module and nodes ==="
lsmod | grep virtax_host
# Configure vx if API key available
if [ -n "$API_KEY" ]; then
  VIRTAX_API="$PRIMARY_IP" VIRTAX_API_KEY="$API_KEY" vx node list
else
  echo "NOTE: .virtax-state/api-key not found; inspect .virtax-state:"
  ls -la "$WORK_DIR/.virtax-state" || true
fi
echo "=== Virtax v${VIRTAX_VERSION} bootstrap complete ==="
