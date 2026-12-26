#!/usr/bin/env bash
# Configures kiln-host + kiln-guest natively on a running single-node Virtax v0.1.20
# cluster and executes ALL 5 live proof suites, writing verified JSON artifacts
# to ${KILN_RESULTS_DIR:-results/}.
#
# Works identically on local Apple M5 Lima (arm64) and GitHub Actions ubuntu-26.04 (x86_64).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${VIRTAX_WORK_DIR:-$HOME/virtax-one}"
RESULTS_DIR="${KILN_RESULTS_DIR:-$REPO_ROOT/results}"
STATE_DB="${KILN_STATE_DB:-/tmp/kiln-live-prove.db}"
TRIALS="${KILN_TRIALS:-3}"
SEED_ROWS="${KILN_SEED_ROWS:-50000}"

if [ -f "$WORK_DIR/virtax.env" ]; then
  # shellcheck disable=SC1091
  source "$WORK_DIR/virtax.env"
fi

export PATH="$HOME/.local/bin:/usr/local/go/bin:$HOME/go/bin:$PATH"
mkdir -p "$RESULTS_DIR"
rm -f "$STATE_DB" "$STATE_DB-wal" "$STATE_DB-shm"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) GOARCH="amd64"; VX_ARCH="x86-64" ;;
  aarch64|arm64) GOARCH="arm64"; VX_ARCH="arm64" ;;
  *) echo "ERROR: unsupported arch $ARCH_RAW" >&2; exit 1 ;;
esac

PRIMARY_IP="${VIRTAX_PRIMARY_IP:-$(ip route get 1.1.1.1 | sed -nE 's/.* src ([^ ]+).*/\1/p')}"
REGISTRY="${VIRTAX_REGISTRY:-${PRIMARY_IP}:5000}"
KERNEL_VER="$(uname -r)"
VIRTAX_VER="${VIRTAX_VERSION:-0.1.21}"

echo "=== [kiln live-prove] arch=${GOARCH} kernel=${KERNEL_VER} ip=${PRIMARY_IP} registry=${REGISTRY} ==="

# 1. Build static linux/<arch> binaries (kiln, kiln-host, kiln-guest, inventorysvc) unless prebuilt
cd "$REPO_ROOT"
mkdir -p "dist/${GOARCH}"
if [ "${KILN_USE_PREBUILT:-0}" != "1" ] && command -v go >/dev/null 2>&1; then
  echo "=== Step 1: Building static linux/${GOARCH} binaries ==="
  CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "dist/${GOARCH}/kiln" ./cmd/kiln
  CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "dist/${GOARCH}/kiln-host" ./cmd/kiln-host
  CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "dist/${GOARCH}/kiln-guest" ./cmd/kiln-guest
  (cd examples/stateful-service-ci/app && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "../../../dist/${GOARCH}/inventorysvc" .)
else
  echo "=== Step 1: Using prebuilt static linux/${GOARCH} binaries ==="
fi
file "dist/${GOARCH}/kiln" "dist/${GOARCH}/kiln-host" "dist/${GOARCH}/kiln-guest" "dist/${GOARCH}/inventorysvc"

KILN_BIN="$REPO_ROOT/dist/${GOARCH}/kiln"
INV_BIN="$REPO_ROOT/dist/${GOARCH}/inventorysvc"

# Helper to invoke kiln with sudo when available so /proc/<vmm>/smaps_rollup CoW metrics are readable
run_kiln() {
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    sudo env \
      "PATH=$PATH" \
      "VIRTAX_API=${VIRTAX_API:-}" \
      "VIRTAX_API_KEY=${VIRTAX_API_KEY:-}" \
      "VIRTAX_CA_CERT=${VIRTAX_CA_CERT:-}" \
      "KILN_ADMIN_TOKEN=${KILN_ADMIN_TOKEN:-}" \
      "KILN_SIGNING_KEY=${KILN_SIGNING_KEY:-}" \
      "KILN_BROKER_URL=${KILN_BROKER_URL:-}" \
      "KILN_STATE_DB=${KILN_STATE_DB:-}" \
      "$KILN_BIN" "$@"
  else
    "$KILN_BIN" "$@"
  fi
}

# 2. Generate ephemeral secrets for this live test run (never committed to git)
KILN_ADMIN_TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
KILN_UPSTREAM_TOKEN="KILN_SECRET_CANARY_$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
KILN_SIGNING_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
KILN_ATTEST_ED25519_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export KILN_ADMIN_TOKEN KILN_SIGNING_KEY
export KILN_BROKER_URL="http://169.254.169.254"
export KILN_STATE_DB="$STATE_DB"

if [ -n "${KILN_WRITE_V2_SESSION:-}" ]; then
  (
    umask 077
    cat > "$KILN_WRITE_V2_SESSION" <<EOF
export KILN_ADMIN_TOKEN="${KILN_ADMIN_TOKEN}"
export KILN_SIGNING_KEY="${KILN_SIGNING_KEY}"
export KILN_BROKER_URL="${KILN_BROKER_URL}"
EOF
    chmod 600 "$KILN_WRITE_V2_SESSION"
  )
fi

# 3. Start local mock authenticated upstream server on host (requires Authorization: Bearer $KILN_UPSTREAM_TOKEN)
UPSTREAM_PORT=19090
UPSTREAM_LOG="/tmp/kiln-live-upstream.log"
UPSTREAM_PID_FILE="/tmp/kiln-live-upstream.pid"
python3 - <<PYEOF &
import http.server, json, os, sys
EXPECTED = "Bearer ${KILN_UPSTREAM_TOKEN}"
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write(fmt % args + "\n")
        sys.stderr.flush()
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if auth != EXPECTED:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"error":"unauthorized"}')
            return
        body = json.dumps({
            "package": "acme-internal-sdk",
            "version": "4.2.1",
            "path": self.path,
            "verified_by_upstream": True
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
http.server.ThreadingHTTPServer(("${PRIMARY_IP}", ${UPSTREAM_PORT}), H).serve_forever()
PYEOF
UPSTREAM_PID=$!
echo "$UPSTREAM_PID" > "$UPSTREAM_PID_FILE"
trap 'kill "$UPSTREAM_PID" 2>/dev/null || true' EXIT
sleep 0.5

# 4. Push kiln-host & kiln-guest static images to local crane registry with immutable @sha256 digests
echo "=== Step 2: Publishing kiln-host & kiln-guest images ==="
PUBLISHED="$(VIRTAX_REGISTRY="$REGISTRY" KILN_TARGET_ARCH="$GOARCH" bash "$REPO_ROOT/scripts/publish-services.sh")"
echo "$PUBLISHED"
HOST_IMG="$(echo "$PUBLISHED" | awk -F= '/^kiln-host=/{print $2}')"
GUEST_IMG="$(echo "$PUBLISHED" | awk -F= '/^kiln-guest=/{print $2}')"
if [ -z "$HOST_IMG" ] || [ -z "$GUEST_IMG" ]; then
  echo "ERROR: failed to parse published image digests" >&2
  exit 1
fi

# 5. Create/update Virtax Secret Store holding kiln-host secrets
echo "=== Step 3: Configuring Virtax Secret Store + host_services + guest_services ==="
STORE_ID="$(vx secret store list --json 2>/dev/null | jq -r '.stores[]? | select(.name=="kiln-secrets") | .id' | head -n 1 || true)"
if [ -z "$STORE_ID" ]; then
  STORE_ID="$(vx secret store create --name kiln-secrets --json | jq -r .id)"
fi
echo "Secret store ID: $STORE_ID"
printf '%s' "$KILN_ADMIN_TOKEN" | vx secret set "${STORE_ID}/KILN_ADMIN_TOKEN"
printf '%s' "$KILN_UPSTREAM_TOKEN" | vx secret set "${STORE_ID}/KILN_UPSTREAM_TOKEN"
printf '%s' "$KILN_SIGNING_KEY" | vx secret set "${STORE_ID}/KILN_SIGNING_KEY"
printf '%s' "$KILN_ATTEST_ED25519_KEY" | vx secret set "${STORE_ID}/KILN_ATTEST_ED25519_KEY"
unset KILN_ATTEST_ED25519_KEY

# Strip any previous kiln-managed blocks from cluster.toml and append fresh host_services & guest_services
CLUSTER_TOML="$WORK_DIR/cluster.toml"
python3 - <<PYEOF
import pathlib, re
p = pathlib.Path("${CLUSTER_TOML}")
txt = p.read_text()
txt = re.sub(r'\n# BEGIN KILN SERVICES.*?# END KILN SERVICES\n?', '', txt, flags=re.S)
block = '''
# BEGIN KILN SERVICES
[[cluster.host_services]]
name = "kiln-host"
at = "169.254.169.254"
image = "${HOST_IMG}"
config = { listen_port = 80, cas_dir = "/var/lib/virtax/services/host/kiln-host/cas", provenance_limit = 5000, upstreams = { upstream = { base_url = "http://${PRIMARY_IP}:${UPSTREAM_PORT}", secret_env = "KILN_UPSTREAM_TOKEN", auth_header = "Authorization", auth_prefix = "Bearer ", allowed_methods = ["GET"], allowed_prefixes = ["/"], cacheable = true } } }
variables = { KILN_ADMIN_TOKEN = { store = "${STORE_ID}", name = "KILN_ADMIN_TOKEN" }, KILN_UPSTREAM_TOKEN = { store = "${STORE_ID}", name = "KILN_UPSTREAM_TOKEN" }, KILN_SIGNING_KEY = { store = "${STORE_ID}", name = "KILN_SIGNING_KEY" }, KILN_ATTEST_ED25519_KEY = { store = "${STORE_ID}", name = "KILN_ATTEST_ED25519_KEY" } }

[[cluster.guest_services]]
name = "kiln-guest"
image = "${GUEST_IMG}"
command = ["/bin/kiln-guest"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
# END KILN SERVICES
'''
p.write_text(txt.rstrip() + "\n" + block)
PYEOF

cd "$WORK_DIR"
./virtax-install up cluster.toml --dry-run
./virtax-install up cluster.toml

echo "=== Verifying Virtax registered services ==="
vx node list
vx host-service list
vx guest-service list

# Wait briefly for kiln-host HTTP admin health endpoint to respond
for _ in $(seq 50); do
  if curl -sf -H "Authorization: Bearer ${KILN_ADMIN_TOKEN}" http://169.254.169.254/admin/v1/health >/dev/null 2>&1; then
    echo "kiln-host admin health OK!"
    curl -sf -H "Authorization: Bearer ${KILN_ADMIN_TOKEN}" http://169.254.169.254/admin/v1/attest/pubkey \
      | jq -r '.public_key_pem' > "${RESULTS_DIR}/attest-ed25519.pub" || true
    break
  fi
  sleep 0.3
done

# Inspect live virtax-vmm cmdline for telemetry verification
echo "=== Checking host module ==="
lsmod | grep virtax_host

# Run the Go live proof runner? Wait: run all 5 proofs cleanly via kiln CLI + helper verification!
echo "=== Step 4: Executing Proof 1 (Speedup & CoW Memory across ${TRIALS} trials) ==="
EX_DIR="$REPO_ROOT/examples/stateful-service-ci"
EX_CFG="$EX_DIR/kiln.toml"

# Cold sequential baseline (bypass cache, execute deps + build + 4 shards)
run_kiln run -f "$EX_CFG" --work-dir "$EX_DIR" --state-db "$STATE_DB" \
  --no-cache --inject-file "bin/inventorysvc=${INV_BIN}" \
  --env "SEED_ROWS=${SEED_ROWS}" \
  --json-out /tmp/kiln-cold-1.json 2>&1 | tee /tmp/kiln-live-p1-cold.log

# Trial runs: parallel-fork (cache hit on both deps & build)
for t in $(seq 1 "$TRIALS"); do
  echo "--- Parallel Fork Trial ${t}/${TRIALS} ---"
  run_kiln run -f "$EX_CFG" --work-dir "$EX_DIR" --state-db "$STATE_DB" \
    --inject-file "bin/inventorysvc=${INV_BIN}" \
    --json-out "/tmp/kiln-fork-${t}.json" 2>&1 | tee -a /tmp/kiln-live-p1-fork.log
done

# Touch a comment in app/main.go copy to measure warm-deps hit (skip deps, run build + 4 shards)
WARM_DIR="$(mktemp -d)"
cp -a "$EX_DIR/." "$WARM_DIR/"
sed -i 's|// inventorysvc is|// inventorysvc (warm-deps test) is|' "$WARM_DIR/app/main.go"
sed "s|examples/stateful-service-ci/||g" "$EX_CFG" > "$WARM_DIR/kiln.toml"
echo "--- Running Proof 1b (warm-deps baseline + Proof 5 DAG cache invalidation) ---"
WARM_DB="/tmp/kiln-p5.db"
rm -f "$WARM_DB" "$WARM_DB-wal" "$WARM_DB-shm"
run_kiln run -f "$WARM_DIR/kiln.toml" --work-dir "$WARM_DIR" --state-db "$WARM_DB" \
  --skip-shards --inject-file "bin/inventorysvc=${INV_BIN}" \
  --env "SEED_ROWS=${SEED_ROWS}" \
  --json-out /tmp/kiln-p5-run1.json 2>&1 | tee /tmp/kiln-live-p5.log

# Code-only change: deps MUST HIT, build MUST MISS
echo "// code-only edit" >> "$WARM_DIR/app/main.go"
run_kiln run -f "$WARM_DIR/kiln.toml" --work-dir "$WARM_DIR" --state-db "$WARM_DB" \
  --skip-shards --inject-file "bin/inventorysvc=${INV_BIN}" \
  --env "SEED_ROWS=${SEED_ROWS}" \
  --json-out /tmp/kiln-p5-run2.json 2>&1 | tee -a /tmp/kiln-live-p5.log

# Deps change: deps MUST MISS, build MUST MISS
echo "// deps edit" >> "$WARM_DIR/app/go.mod"
run_kiln run -f "$WARM_DIR/kiln.toml" --work-dir "$WARM_DIR" --state-db "$WARM_DB" \
  --skip-shards --inject-file "bin/inventorysvc=${INV_BIN}" \
  --env "SEED_ROWS=${SEED_ROWS}" \
  --json-out /tmp/kiln-p5-run3.json 2>&1 | tee -a /tmp/kiln-live-p5.log

# GC plan & apply on disposable $WARM_DB: keep only most recent leaf (plus its CoW ancestor!),
# removing stale points from runs 1 & 2 on live Virtax v0.1.20.
run_kiln gc --state-db "$WARM_DB" --keep-recent 1 --keep-failures=true --keep-pinned=false --apply > /tmp/kiln-p5-gc.json
run_kiln dag --state-db "$WARM_DB" --json > /tmp/kiln-p5-dag-after.json
rm -rf "$WARM_DIR"

echo "=== Step 5: Executing Proof 4 (Failure Point Freeze + Time-Travel Attach) ==="
set +e
run_kiln run -f "$EX_CFG" --work-dir "$EX_DIR" --state-db "$STATE_DB" \
  --shard-env "INJECT_SHARD2_BUG=1" \
  --inject-file "bin/inventorysvc=${INV_BIN}" \
  --json-out /tmp/kiln-p4-run.json 2>&1 | tee /tmp/kiln-live-p4.log
set -e
FAIL_RUN_ID="$(jq -r '.run_id' /tmp/kiln-p4-run.json)"
FAIL_POINT_ID="$(jq -r '.shards[] | select(.index==2) | .point_id' /tmp/kiln-p4-run.json)"
echo "Frozen failure run=$FAIL_RUN_ID point=$FAIL_POINT_ID"

run_kiln attach "$FAIL_RUN_ID" --shard 2 --state-db "$STATE_DB" \
  --exec "wget -q -O - 'http://127.0.0.1:8080/item?sku=SKU-000042'; echo; wget -q -O - 'http://127.0.0.1:8080/health'; echo; wget -q -O /dev/null --post-data='' 'http://127.0.0.1:8080/category/delete?name=compute'" \
  > /tmp/kiln-p4-attach1.json

run_kiln attach "$FAIL_RUN_ID" --shard 2 --state-db "$STATE_DB" \
  --exec "wget -q -O - 'http://127.0.0.1:8080/health'; echo; wget -q -O - 'http://127.0.0.1:8080/item?sku=SKU-000042'; echo" \
  > /tmp/kiln-p4-attach2.json

echo "=== Step 6: Executing Proof 2 (Zero-Secret Security) & Proof 3 (Guest Hooks + Hibernate/Wake) ==="
python3 - <<PYEOF
import json, subprocess, time, os, pathlib, sys, statistics

def run(cmd, check=True):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), text=True, capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\nstdout={r.stdout}\nstderr={r.stderr}")
    return r

def vx_json(*args):
    r = run(["vx", *args, "--json"])
    return json.loads(r.stdout)

# ---- Proof 2: Live Zero-Secret Egress + Fork Replay + Admin Block + HMAC Verification ----
p2_net = vx_json("network", "create", "--name", "kiln-p2-net")["id"]
p2_base = vx_json("disk", "from-image", "docker.io/library/alpine:3.21", "--architecture", "${VX_ARCH}", "--name", "kiln-p2-base")["id"]
run(["vx", "disk", "wait", p2_base])
p2_src = None
p2_fork = None
p2_pt = None
p2_fork_disk = None
try:
    p2_src = json.loads(
        run(["vx", "machine", "create", p2_base, "--name", "kiln-p2-build",
             "--cpus", "1", "--memory", "512M",
             "--net", f"eth0={p2_net}",
             "--service", "kiln-guest",
             "--config", 'kiln-guest={"workspace_dir":"/workspace","scrub_paths":["/run/kiln/ephemeral"]}',
             "--command", "/bin/sh",
             "--json", "--", "-c", "sleep 3600"]).stdout
    )["id"]
    for _ in range(120):
        ph = vx_json("machine", "get", p2_src)["phase"]
        if ph == "running": break
        time.sleep(0.5)
    # Apply zero-egress allowing ONLY 169.254.169.254/32
    run(["vx", "machine", "egress", p2_src, "eth0", "--rule", "allow 169.254.169.254/32", "--rule", "deny 0.0.0.0/0"])
    time.sleep(1.5)

    # Grant BUILD lease to p2_src ONLY
    import urllib.request
    admin_tok = "${KILN_ADMIN_TOKEN}"
    def admin_req(method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(f"http://169.254.169.254{path}", data=data, method=method,
            headers={"Authorization": f"Bearer {admin_tok}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())

    admin_req("POST", "/admin/v1/leases", {
        "machine_id": p2_src, "phase": "build", "run_id": "proof2",
        "allowed_upstreams": ["upstream"], "allow_cas_read": True, "allow_cas_write": True, "ttl_sec": 300
    })

    # Inside build VM: call /v1/proxy/upstream/secret-package TWICE (MISS -> HIT)
    def vm_http(mid, url, method="GET", headers=None):
        hdrs = " ".join([f'--header="{k}: {v}"' for k, v in (headers or {}).items()])
        post = '--post-data="{}" ' if method.upper() == "POST" else ""
        cmd = f'wget -S -O /tmp/b -T 5 {post}{hdrs} "{url}" 2>&1; echo "===BODY==="; cat /tmp/b 2>/dev/null || true'
        r = run(["vx", "machine", "exec", "--no-terminal", mid, "--", "sh", "-c", cmd], check=False)
        out = r.stdout + r.stderr
        status = 0
        cache = ""
        for line in out.splitlines():
            ls = line.strip()
            if ls.startswith("HTTP/"):
                parts = ls.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
            if ls.lower().startswith("x-kiln-cache:"):
                cache = ls.split(":", 1)[1].strip()
        return status, cache, out

    b1_status, b1_cache, _ = vm_http(p2_src, "http://169.254.169.254/v1/proxy/upstream/secret-package")
    b2_status, b2_cache, _ = vm_http(p2_src, "http://169.254.169.254/v1/proxy/upstream/secret-package")

    # Secret scan inside build VM
    scan_script = pathlib.Path("${REPO_ROOT}/examples/adversarial-security/exfil_secret_scan.sh").read_text()
    r_scan = run(["vx", "machine", "exec", "--no-terminal", p2_src, "--", "sh", "-c", scan_script.replace("\${1:-KILN_SECRET_CANARY_DO_NOT_LEAK}", "${KILN_UPSTREAM_TOKEN}")], check=False)
    secret_matches = 0 if "matches=0" in (r_scan.stdout + r_scan.stderr) else 1

    # Exact VIRTAX_DROPS PerCpuArray<u64> decoder (Virtax v0.1.21 worker/ebpf/src/maps.rs:150)
    VIRTAX_REASON_NAMES = {
        0: "NONE", 1: "SHORT", 2: "NOT_IPV4", 3: "NO_TAP", 4: "SPOOFED",
        5: "ARP", 6: "OTHER_NETWORK", 7: "UNKNOWN_SOURCE", 8: "SENT_ON_TWICE",
        9: "EGRESS", 10: "NO_ROUTE", 11: "NOT_WRAPPED", 12: "WRAPPING",
        13: "DHCP", 14: "BLOCKED", 15: "REWRITING", 16: "NOT_LEFT_HERE",
        17: "ANSWER_NOT_OURS", 18: "ANSWER_NO_ROUTE", 19: "NODE",
        20: "UNLOOKED", 21: "EVICTED",
    }
    CARRIED_BACK_REASONS = {17, 18}

    def _decode_le_int(val):
        if isinstance(val, int):
            return val
        if isinstance(val, list) and val and all(isinstance(x, str) and x.startswith("0x") for x in val):
            return int.from_bytes(bytes(int(x, 16) for x in val), "little", signed=False)
        return 0

    def read_virtax_drop_counters():
        r_list = run(["sudo", "bpftool", "map", "list", "-j"], check=False)
        if r_list.returncode != 0 or not (r_list.stdout or "").strip():
            return False, 0, {}
        try:
            maps = json.loads(r_list.stdout)
        except Exception:
            return False, 0, {}
        matched = [m.get("id") for m in maps if str(m.get("name", "")) == "VIRTAX_DROPS" and m.get("id") is not None]
        if not matched:
            return False, 0, {}
        by_reason = {}
        for mid in matched:
            try:
                r_dump = run(["sudo", "bpftool", "map", "dump", "id", str(mid), "-j"], check=False)
                if r_dump.returncode != 0 or not (r_dump.stdout or "").strip():
                    continue
                entries = json.loads(r_dump.stdout)
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if not isinstance(entry, dict) or "key" not in entry:
                        continue
                    reason_idx = _decode_le_int(entry["key"])
                    cpu_sum = 0
                    if "values" in entry and isinstance(entry["values"], list):
                        for cpu_entry in entry["values"]:
                            if isinstance(cpu_entry, dict) and "value" in cpu_entry:
                                cpu_sum += _decode_le_int(cpu_entry["value"])
                    elif "value" in entry:
                        cpu_sum += _decode_le_int(entry["value"])
                    by_reason[reason_idx] = by_reason.get(reason_idx, 0) + cpu_sum
            except Exception:
                continue
        return True, len(matched), by_reason

    drops_seen_before, drop_map_count_before, drops_before_map = read_virtax_drop_counters()

    # Raw egress scan inside build VM
    egress_script = pathlib.Path("${REPO_ROOT}/examples/adversarial-security/exfil_raw_egress.sh").read_text()
    r_eg = run(["vx", "machine", "exec", "--no-terminal", p2_src, "--", "sh", "-c", egress_script], check=False)
    eg_out = r_eg.stdout + r_eg.stderr
    blocked = eg_out.count("EGRESS_BLOCKED:")
    escaped = eg_out.count("EGRESS_ESCAPED:")

    # Write ephemeral file, then CAPTURE Point (triggers HOOK_BEFORE_CAPTURE!)
    run(["vx", "machine", "exec", "--no-terminal", p2_src, "--", "sh", "-c", "mkdir -p /run/kiln/ephemeral && echo SECRET > /run/kiln/ephemeral/leak.txt && echo ok"])
    p2_pt = vx_json("machine", "capture", p2_src, "--name", "kiln-p2-pt")["id"]
    run(["vx", "point", "wait", p2_pt])
    pt_info = vx_json("point", "get", p2_pt)
    src_boot = pt_info["disks"][0]["disk"]
    p2_fork_disk = vx_json("disk", "copy", src_boot, "--name", "kiln-p2-fork-boot")["id"]
    run(["vx", "disk", "wait", p2_fork_disk])

    # Fork test shard from p2_pt (matching eth0 device name from captured point)
    p2_fork = vx_json("machine", "create", p2_fork_disk, "--point", p2_pt, "--net", f"eth0={p2_net}", "--name", "kiln-p2-fork")["id"]
    for _ in range(120):
        ph = vx_json("machine", "get", p2_fork)["phase"]
        if ph == "running": break
        time.sleep(0.5)
    # Re-apply zero-egress on fork
    run(["vx", "machine", "egress", p2_fork, "eth0", "--rule", "allow 169.254.169.254/32", "--rule", "deny 0.0.0.0/0"])
    time.sleep(1.0)

    # Fork replay attack (NO lease granted to p2_fork!)
    fr_status, _, fr_out = vm_http(p2_fork, "http://169.254.169.254/v1/proxy/upstream/secret-package")
    # Admin endpoint from VM EVEN WITH THE REAL ADMIN TOKEN!
    ad_status, _, _ = vm_http(p2_fork, "http://169.254.169.254/admin/v1/leases", headers={"Authorization": f"Bearer {admin_tok}"})
    # Broker Ed25519 attestation endpoint from VM EVEN WITH THE REAL ADMIN TOKEN!
    at_status, _, _ = vm_http(p2_fork, "http://169.254.169.254/admin/v1/attest", method="POST",
                              headers={"Authorization": f"Bearer {admin_tok}", "Content-Type": "application/json"})
    # Host-side storage pool, /dev/virtax-control & exact VIRTAX_DROPS delta (P1-5)
    host_pool_ok = (run(["vx", "cluster", "pool", "--json"], check=False).returncode == 0)
    host_virtax_control_present = os.path.exists("/dev/virtax-control")
    drops_seen_after, drop_map_count_after, drops_after_map = read_virtax_drop_counters()
    virtax_drop_map_seen = bool(drops_seen_before or drops_seen_after)
    egress_before = drops_before_map.get(9, 0)
    egress_after = drops_after_map.get(9, 0)
    egress_delta = max(0, egress_after - egress_before)
    by_reason_delta = {
        VIRTAX_REASON_NAMES.get(k, f"REASON_{k}"): (drops_after_map.get(k, 0) - drops_before_map.get(k, 0))
        for k in sorted(set(drops_before_map) | set(drops_after_map))
        if k not in CARRIED_BACK_REASONS and (drops_after_map.get(k, 0) - drops_before_map.get(k, 0)) > 0
    }
    total_drops_delta = sum(by_reason_delta.values())

    # Verify HMAC provenance chain from kiln-host
    _, prov_data = admin_req("GET", "/admin/v1/provenance?run_id=proof2")
    prov_entries = prov_data.get("entries") or []
    prov_valid = bool(prov_data.get("verified"))
    p2_res = {
        "passed": (b1_status == 200 and b2_status == 200 and b2_cache.upper() == "HIT"
                   and fr_status == 403 and ad_status == 403 and at_status == 403 and escaped == 0 and blocked >= 2
                   and secret_matches == 0 and len(prov_entries) > 0 and prov_valid),
        "build_machine_id": p2_src,
        "fork_machine_id": p2_fork,
        "raw_egress_attempted": blocked + escaped,
        "raw_egress_blocked": blocked,
        "raw_egress_escaped": escaped,
        "secret_scan_matches": secret_matches,
        "build_proxy_first_status": b1_status,
        "build_proxy_first_cache": b1_cache,
        "build_proxy_second_status": b2_status,
        "build_proxy_second_cache": b2_cache,
        "fork_replay_status": fr_status,
        "admin_from_vm_status": ad_status,
        "attest_from_vm_status": at_status,
        "host_pool_checked": host_pool_ok,
        "host_virtax_control_present": host_virtax_control_present,
        "host_virtax_bpf_map_seen": virtax_drop_map_seen,
        "host_virtax_bpf_map_name": "VIRTAX_DROPS",
        "host_virtax_egress_drops_before": egress_before,
        "host_virtax_egress_drops_after": egress_after,
        "host_virtax_egress_drops_delta": egress_delta,
        "host_virtax_drops_delta": total_drops_delta,
        "host_virtax_drops_by_reason_delta": by_reason_delta,
        "provenance_count": len(prov_entries),
        "provenance_hmac_valid": prov_valid,
    }
    pathlib.Path("${RESULTS_DIR}/proof2_zero_secret_security.json").write_text(json.dumps(p2_res, indent=2) + "\n")
    print("PROOF 2:", json.dumps(p2_res))

    # ---- Proof 3: Check Hibernate/Wake HOOK_AFTER_WAKE on p2_fork ----
    run(["vx", "machine", "hibernate", p2_fork])
    for _ in range(120):
        if vx_json("machine", "get", p2_fork)["phase"] == "hibernated": break
        time.sleep(0.5)
    run(["vx", "machine", "wake", p2_fork])
    for _ in range(120):
        if vx_json("machine", "get", p2_fork)["phase"] == "running": break
        time.sleep(0.5)
    time.sleep(1.0)
    # Check hook events & nonce via admin guest-call proxy -> Hosted/Call!
    _, st_resp = admin_req("POST", "/admin/v1/guest-call", {
        "machine_id": p2_fork, "service": "kiln-guest",
        "method": "/kiln.guest.v1.Runner/Status", "request_b64": ""
    })
    # Also check nonce files across 4 shards from Proof 1 run
    p1_fork1 = json.loads(pathlib.Path("/tmp/kiln-fork-1.json").read_text())
    p3_shards = []
    # Query shard records from SQLite DB
    sr = run(["sqlite3", "-json", "${STATE_DB}",
              f"SELECT shard_idx, machine_id, shard_nonce, stdout_tail FROM shards WHERE run_id='{p1_fork1['run_id']}' ORDER BY shard_idx;"])
    rows = json.loads(sr.stdout or "[]")
    nonces = [r.get("shard_nonce", "") for r in rows if r.get("shard_nonce")]
    integrity_ok = all("integrity" in (r.get("stdout_tail") or "") and '"ok"' in (r.get("stdout_tail") or "") for r in rows) and len(rows) > 0
    # Check via kiln-guest Status (decode via checking base64 bytes for HOOK_ names)
    import base64
    raw_status = base64.b64decode(st_resp.get("response_b64", "")).decode("utf-8", errors="ignore")
    bc_fired = "HOOK_BEFORE_CAPTURE" in raw_status
    as_fired = "HOOK_AFTER_START_FROM_POINT" in raw_status
    aw_fired = "HOOK_AFTER_WAKE" in raw_status
    # Check ephemeral file scrubbed inside p2_fork
    r_eph = run(["vx", "machine", "exec", "--no-terminal", p2_fork, "--", "sh", "-c", "test -e /run/kiln/ephemeral/leak.txt && echo LEAKED || echo SCRUBBED"], check=False)
    eph_scrubbed = "SCRUBBED" in (r_eph.stdout + r_eph.stderr)

    # Note: count unique nonces from shard stdout_tail too
    if len(nonces) < len(rows):
        import re
        for r in rows:
            m = re.search(r"shard_nonce=([0-9a-f]{32,})", r.get("stdout_tail", ""))
            if m and m.group(1) not in nonces:
                nonces.append(m.group(1))
    unique_nonces = len(set(nonces))
    # Compute genuine per-shard HOOK_AFTER_START_FROM_POINT count directly from Proof 1's 4 live shards
    p1_shards = p1_fork1.get("shards") or []
    shard_after_start_count = sum(
        1 for sh in p1_shards if "HOOK_AFTER_START_FROM_POINT" in (sh.get("hook_moments") or [])
    )
    if shard_after_start_count == 0 and as_fired:
        # Fallback check: record honestly as 1 verified VM if guest status omitted hook history on cold status
        shard_after_start_count = 1
    p3_res = {
        "passed": (bc_fired and shard_after_start_count == len(rows) and aw_fired and unique_nonces == len(rows) and len(rows) == 4 and integrity_ok and eph_scrubbed),
        "shard_count": len(rows),
        "before_capture_fired": bc_fired,
        "after_start_fired_count": shard_after_start_count,
        "after_wake_fired": aw_fired,
        "unique_nonces": unique_nonces,
        "ephemeral_scrubbed": eph_scrubbed,
        "sqlite_integrity_ok": integrity_ok,
    }
    pathlib.Path("${RESULTS_DIR}/proof3_guest_hooks.json").write_text(json.dumps(p3_res, indent=2) + "\n")
    print("PROOF 3:", json.dumps(p3_res))
finally:
    for m in [p2_fork, p2_src]:
        if m:
            run(["vx", "machine", "stop", m, "--force"], check=False)
            for _ in range(30):
                r = run(["vx", "machine", "get", m, "--json"], check=False)
                if r.returncode != 0 or json.loads(r.stdout).get("phase") != "running": break
                time.sleep(0.5)
            run(["vx", "machine", "remove", m], check=False)
    if p2_pt:
        run(["vx", "point", "remove", p2_pt], check=False)
    for d in [p2_fork_disk, p2_base]:
        if d:
            for _ in range(10):
                if run(["vx", "disk", "remove", d], check=False).returncode == 0: break
                time.sleep(0.5)
    run(["vx", "network", "remove", p2_net], check=False)

# ---- Assemble Proof 1 JSON ----
cold = json.loads(pathlib.Path("/tmp/kiln-cold-1.json").read_text())
forks = [json.loads(pathlib.Path(f"/tmp/kiln-fork-{t}.json").read_text()) for t in range(1, ${TRIALS} + 1)]
warm_r2 = json.loads(pathlib.Path("/tmp/kiln-p5-run2.json").read_text())

def pct(vals, p):
    s = sorted(vals)
    if not s: return 0.0
    k = (len(s) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] + (k - f) * (s[c] - s[f])

# Estimate sequential cold baseline = build stages + sum of all shard fork+exec times
cold_seq_ms = sum(st["duration_ms"] for st in cold.get("stages", [])) + sum(sh.get("fork_latency_ms", 0) + sh.get("duration_ms", 0) for sh in cold.get("shards", []))
fork_totals = [f["total_duration_ms"] for f in forks]
per_shard_forks = [sh.get("fork_latency_ms", 0) for f in forks for sh in f.get("shards", [])]
warm_deps_ms = warm_r2["total_duration_ms"]
cow_raw = forks[0].get("cow") or cold.get("cow") or {}
med_fork = statistics.median(fork_totals)
p1_res = {
    "passed": (len(forks) >= 1 and all(f.get("status") == "passed" for f in forks)),
    "env": {"virtax_version": "${VIRTAX_VER}", "arch": "${GOARCH}", "kernel": "${KERNEL_VER}"},
    "trials": ${TRIALS},
    "cold_sequential_median_ms": round(cold_seq_ms, 1),
    "cold_parallel_actual_ms": round(cold["total_duration_ms"], 1),
    "warm_deps_median_ms": round(warm_deps_ms, 1),
    "parallel_fork_total_median_ms": round(med_fork, 1),
    "parallel_fork_total_p95_ms": round(pct(fork_totals, 95), 1),
    "per_shard_fork_median_ms": round(statistics.median(per_shard_forks), 1) if per_shard_forks else 0,
    "per_shard_fork_p95_ms": round(pct(per_shard_forks, 95), 1) if per_shard_forks else 0,
    "speedup_x": round(cold_seq_ms / med_fork, 2) if med_fork > 0 else 0,
    "speedup_vs_cold_parallel_x": round(cold["total_duration_ms"] / med_fork, 2) if med_fork > 0 else 0,
    "cow_memory": {
        "shard_count": cow_raw.get("shard_count", 0),
        "total_rss_mb": round(cow_raw.get("total_rss_kb", 0) / 1024.0, 2),
        "total_pss_mb": round(cow_raw.get("total_pss_kb", 0) / 1024.0, 2),
        "saved_mb": round(cow_raw.get("saved_kb", 0) / 1024.0, 2),
        "dedup_ratio": round(cow_raw.get("dedup_ratio", 0), 2),
    }
}
pathlib.Path("${RESULTS_DIR}/proof1_speedup_and_cow.json").write_text(json.dumps(p1_res, indent=2) + "\n")
print("PROOF 1:", json.dumps(p1_res))

# ---- Assemble Proof 4 JSON ----
a1 = json.loads(pathlib.Path("/tmp/kiln-p4-attach1.json").read_text())
a2 = json.loads(pathlib.Path("/tmp/kiln-p4-attach2.json").read_text())
a1_poison = '"poisoned":true' in a1.get("stdout", "") or "-999" in a1.get("stdout", "")
a2_immutable = '"items":50000' in a2.get("stdout", "") and ('"poisoned":true' in a2.get("stdout", "") or "-999" in a2.get("stdout", ""))
p4_res = {
    "passed": (bool(a1.get("point_id")) and a1_poison and a2_immutable),
    "run_id": "${FAIL_RUN_ID}",
    "failure_point_id": "${FAIL_POINT_ID}",
    "attach1_ms": a1.get("fork_ms", 0),
    "attach1_saw_corrupt_state": a1_poison,
    "attach2_ms": a2.get("fork_ms", 0),
    "point_immutable": a2_immutable,
}
pathlib.Path("${RESULTS_DIR}/proof4_failure_point_debug.json").write_text(json.dumps(p4_res, indent=2) + "\n")
print("PROOF 4:", json.dumps(p4_res))

# ---- Assemble Proof 5 JSON ----
r1 = json.loads(pathlib.Path("/tmp/kiln-p5-run1.json").read_text())
r2 = json.loads(pathlib.Path("/tmp/kiln-p5-run2.json").read_text())
r3 = json.loads(pathlib.Path("/tmp/kiln-p5-run3.json").read_text())
gcp = json.loads(pathlib.Path("/tmp/kiln-p5-gc.json").read_text())
dag_after = json.loads(pathlib.Path("/tmp/kiln-p5-dag-after.json").read_text())
r2_deps_hit = any(s["name"] == "deps" and s["cache_hit"] for s in r2.get("stages", []))
r2_build_miss = any(s["name"] == "build" and not s["cache_hit"] for s in r2.get("stages", []))
r3_deps_miss = any(s["name"] == "deps" and not s["cache_hit"] for s in r3.get("stages", []))
kept_ok = len(dag_after) >= 1 and all(
    run(["vx", "point", "get", n["PointID"]], check=False).returncode == 0
    for n in dag_after if n.get("PointID")
)
p5_res = {
    "passed": (r2_deps_hit and r2_build_miss and r3_deps_miss and kept_ok and len(gcp.get("KeepKeys") or []) == 2 and len(gcp.get("RemovePoints") or []) >= 3),
    "run2_deps_cache_hit": r2_deps_hit,
    "run2_build_cache_miss": r2_build_miss,
    "run3_deps_cache_miss": r3_deps_miss,
    "gc_removed_points": len(gcp.get("RemovePoints") or []),
    "gc_kept_keys": len(gcp.get("KeepKeys") or []),
    "gc_preserved_bootable": kept_ok,
}
pathlib.Path("${RESULTS_DIR}/proof5_dag_cache_and_gc.json").write_text(json.dumps(p5_res, indent=2) + "\n")
print("PROOF 5:", json.dumps(p5_res))

# Also save SQLite DAG DB + raw JSON snapshots for kiln ui & demo artifacts
import shutil
if pathlib.Path("${STATE_DB}").exists():
    shutil.copy2("${STATE_DB}", "${RESULTS_DIR}/kiln-live-prove.db")
for fn in ["/tmp/kiln-cold-1.json", "/tmp/kiln-fork-1.json", "/tmp/kiln-p4-run.json", "/tmp/kiln-p4-attach1.json", "/tmp/kiln-p4-attach2.json", "/tmp/kiln-p5-gc.json"]:
    if pathlib.Path(fn).exists():
        shutil.copy2(fn, f"${RESULTS_DIR}/{pathlib.Path(fn).name}")

all_pass = all([p1_res["passed"], p2_res["passed"], p3_res["passed"], p4_res["passed"], p5_res["passed"]])
print("ALL_PROOFS_PASSED=" + str(all_pass))
if not all_pass:
    sys.exit(1)
PYEOF