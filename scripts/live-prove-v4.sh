#!/usr/bin/env bash
# Executes Proof 11 on real Virtax KVM (v0.4.4 feature branch):
#   (a) Live PostgreSQL 16 VACUUM (FREEZE, ANALYZE) CoW hint-bit A/B benchmark
#   (b) Live quiesce.sh skip-if-clean verification (dirty -> sync=1, clean -> sync=0)
#   (c) Timed stock-Virtax PG16+Valkey hibernate/wake verification
#   (d) WhoIs spoofed-header (X-Forwarded-For / X-Real-IP) isolation check (HTTP 403)
#   (e) v0.1.22 readiness probes (informational guest machine_id check + opt-in VIRTAX_CHECK_2198=1)
#   (f) Strict finally cleanup of all VMs, disks, networks, and temporary Points
#
# Writes honest JSON artifact to ${KILN_RESULTS_DIR:-results/}/proof11_pg_vacuum_freeze_ab.json.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${VIRTAX_WORK_DIR:-$HOME/virtax-one}"
RESULTS_DIR="${KILN_RESULTS_DIR:-$REPO_ROOT/results}"
V2_SESSION="${KILN_V2_SESSION:-/tmp/kiln-v2-session.env}"
P11_DB_UNFROZEN="/tmp/kiln-p11-unfrozen.db"
P11_DB_FROZEN="/tmp/kiln-p11-frozen.db"
PG_CFG_TMP="/tmp/kiln-p11-pg-valkey.toml"
P11_SEED_ROWS="${KILN_P11_SEED_ROWS:-250000}"
P11_WARM_KEYS="${KILN_P11_WARM_KEYS:-10000}"
P11_SHARDS="${KILN_P11_SHARDS:-4}"

if [ -f "$WORK_DIR/virtax.env" ]; then
  # shellcheck disable=SC1091
  source "$WORK_DIR/virtax.env"
fi
if [ -f "$V2_SESSION" ]; then
  # shellcheck disable=SC1090
  source "$V2_SESSION"
fi

cleanup_v4() {
  rm -f "$PG_CFG_TMP" \
    "$P11_DB_UNFROZEN" "$P11_DB_UNFROZEN-wal" "$P11_DB_UNFROZEN-shm" \
    "$P11_DB_FROZEN" "$P11_DB_FROZEN-wal" "$P11_DB_FROZEN-shm" \
    /tmp/kiln-p11-build-unfrozen.json /tmp/kiln-p11-build-frozen.json 2>/dev/null || \
    sudo -n rm -f "$PG_CFG_TMP" \
    "$P11_DB_UNFROZEN" "$P11_DB_UNFROZEN-wal" "$P11_DB_UNFROZEN-shm" \
    "$P11_DB_FROZEN" "$P11_DB_FROZEN-wal" "$P11_DB_FROZEN-shm" \
    /tmp/kiln-p11-build-unfrozen.json /tmp/kiln-p11-build-frozen.json 2>/dev/null || true
  if [ "${KILN_KEEP_V2_SESSION:-0}" != "1" ]; then
    rm -f "$V2_SESSION" 2>/dev/null || sudo -n rm -f "$V2_SESSION" 2>/dev/null || true
  fi
}
trap cleanup_v4 EXIT

export PATH="$HOME/.local/bin:/usr/local/go/bin:$HOME/go/bin:$PATH"
mkdir -p "$RESULTS_DIR"
rm -f "$P11_DB_UNFROZEN" "$P11_DB_UNFROZEN-wal" "$P11_DB_UNFROZEN-shm" \
  "$P11_DB_FROZEN" "$P11_DB_FROZEN-wal" "$P11_DB_FROZEN-shm"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "ERROR: unsupported arch $ARCH_RAW" >&2; exit 1 ;;
esac

PRIMARY_IP="${VIRTAX_PRIMARY_IP:-$(ip route get 1.1.1.1 | sed -nE 's/.* src ([^ ]+).*/\1/p')}"
REGISTRY="${VIRTAX_REGISTRY:-${PRIMARY_IP}:5000}"
KERNEL_VER="$(uname -r)"
VIRTAX_VER="${VIRTAX_VERSION:-0.1.21}"

KILN_BIN="$REPO_ROOT/dist/${GOARCH}/kiln"
ORDERSVC_BIN="$REPO_ROOT/dist/${GOARCH}/ordersvc"

if [ ! -x "$KILN_BIN" ] || [ ! -x "$ORDERSVC_BIN" ]; then
  echo "=== Building kiln & ordersvc for linux/${GOARCH} ==="
  mkdir -p "$REPO_ROOT/dist/${GOARCH}"
  if [ ! -x "$KILN_BIN" ]; then
    (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "$KILN_BIN" ./cmd/kiln)
  fi
  if [ ! -x "$ORDERSVC_BIN" ]; then
    (cd "$REPO_ROOT/examples/pg-valkey-ci/app" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "$ORDERSVC_BIN" .)
  fi
fi

run_kiln() {
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    sudo env \
      "PATH=$PATH" \
      "VIRTAX_API=${VIRTAX_API:-}" \
      "VIRTAX_API_KEY=${VIRTAX_API_KEY:-}" \
      "VIRTAX_CA_CERT=${VIRTAX_CA_CERT:-}" \
      "KILN_ADMIN_TOKEN=${KILN_ADMIN_TOKEN:-}" \
      "KILN_SIGNING_KEY=${KILN_SIGNING_KEY:-}" \
      "KILN_BROKER_URL=${KILN_BROKER_URL:-http://169.254.169.254}" \
      "KILN_STATE_DB=${KILN_STATE_DB:-$P11_DB_UNFROZEN}" \
      "KILN_VIRTAX_VERSION=${KILN_VIRTAX_VERSION:-v$VIRTAX_VER}" \
      "$KILN_BIN" "$@"
  else
    KILN_VIRTAX_VERSION="${KILN_VIRTAX_VERSION:-v$VIRTAX_VER}" "$KILN_BIN" "$@"
  fi
}

echo "=== [kiln live-prove-v4] Proof 11 arch=${GOARCH} kernel=${KERNEL_VER} virtax=${VIRTAX_VER} rows=${P11_SEED_ROWS} shards=${P11_SHARDS} ==="

CRANE="$(command -v crane || true)"
if [ -z "$CRANE" ] && [ -x /var/tmp/virtax-registry/crane ]; then
  CRANE="/var/tmp/virtax-registry/crane"
fi
if [ -z "$CRANE" ]; then
  CRANE="${HOME}/go/bin/crane"
fi

PG_IMG_TAG="${REGISTRY}/kiln/pg-valkey-base:dev"
PG_DIGEST="$("$CRANE" digest --insecure "$PG_IMG_TAG" 2>/dev/null || true)"
if [ -z "$PG_DIGEST" ]; then
  echo "=== PG16+Valkey image not found in ${REGISTRY}; building & pushing ==="
  DOCKER_BIN="docker"
  if ! docker info >/dev/null 2>&1; then
    DOCKER_BIN="sudo docker"
  fi
  PG_TAR="/tmp/kiln-p11-pg-valkey-base.tar"
  rm -f "$PG_TAR"
  $DOCKER_BIN build -t kiln/pg-valkey-base:dev -f "$REPO_ROOT/examples/pg-valkey-ci/Dockerfile.base" "$REPO_ROOT/examples/pg-valkey-ci" 2>&1 | tee /tmp/kiln-live-p11-docker.log
  $DOCKER_BIN save kiln/pg-valkey-base:dev -o "$PG_TAR"
  "$CRANE" push --insecure "$PG_TAR" "$PG_IMG_TAG"
  rm -f "$PG_TAR"
  PG_DIGEST="$("$CRANE" digest --insecure "$PG_IMG_TAG")"
fi
PG_IMG_REF="${PG_IMG_TAG}@${PG_DIGEST}"
echo "Using PG16+Valkey image: ${PG_IMG_REF}"

if ! vx registry-credential list --registry "${REGISTRY}" --json 2>/dev/null | jq -e '.credentials | length > 0' >/dev/null 2>&1; then
  printf '%s' "kiln-local" | vx registry-credential create "${REGISTRY}" --username kiln --password-stdin --name kiln-local-reg
fi

PG_EX_DIR="$REPO_ROOT/examples/pg-valkey-ci"
sed "s|base_image = \"kiln/pg-valkey-base:dev\"|base_image = \"${PG_IMG_REF}\"|" "$PG_EX_DIR/kiln.toml" > "$PG_CFG_TMP"

echo "=== Proof 11a-build (Arm A unfrozen): SEED_ROWS=${P11_SEED_ROWS}, PRE_CHECKPOINT=1, SKIP_POST_SEED_HEALTH=1, VACUUM_FREEZE=0 ==="
KILN_STATE_DB="$P11_DB_UNFROZEN" run_kiln run -f "$PG_CFG_TMP" --work-dir "$PG_EX_DIR" --state-db "$P11_DB_UNFROZEN" \
  --no-cache --skip-shards \
  --inject-file "bin/ordersvc=${ORDERSVC_BIN}" \
  --env "SEED_ROWS=${P11_SEED_ROWS}" \
  --env "WARM_KEYS=${P11_WARM_KEYS}" \
  --env "KILN_PG_PRE_CHECKPOINT=1" \
  --env "KILN_PG_SKIP_POST_SEED_HEALTH=1" \
  --env "KILN_PG_VACUUM_FREEZE=0" \
  --json-out /tmp/kiln-p11-build-unfrozen.json 2>&1 | tee /tmp/kiln-live-p11-build-unfrozen.log

echo "=== Proof 11a-build (Arm B frozen): SEED_ROWS=${P11_SEED_ROWS}, PRE_CHECKPOINT=1, SKIP_POST_SEED_HEALTH=1, VACUUM_FREEZE=1 ==="
KILN_STATE_DB="$P11_DB_FROZEN" run_kiln run -f "$PG_CFG_TMP" --work-dir "$PG_EX_DIR" --state-db "$P11_DB_FROZEN" \
  --no-cache --skip-shards \
  --inject-file "bin/ordersvc=${ORDERSVC_BIN}" \
  --env "SEED_ROWS=${P11_SEED_ROWS}" \
  --env "WARM_KEYS=${P11_WARM_KEYS}" \
  --env "KILN_PG_PRE_CHECKPOINT=1" \
  --env "KILN_PG_SKIP_POST_SEED_HEALTH=1" \
  --env "KILN_PG_VACUUM_FREEZE=1" \
  --json-out /tmp/kiln-p11-build-frozen.json 2>&1 | tee /tmp/kiln-live-p11-build-frozen.log

python3 - <<PYEOF 2>&1 | tee /tmp/kiln-live-p11.log
import base64
import concurrent.futures
import json
import os
import pathlib
import re
import statistics
import subprocess
import sys
import time
import urllib.request

N = int("${P11_SHARDS}")
SEED_ROWS = int("${P11_SEED_ROWS}")
WARM_KEYS = int("${P11_WARM_KEYS}")
DB_UNFROZEN = "${P11_DB_UNFROZEN}"
DB_FROZEN = "${P11_DB_FROZEN}"
ADMIN_TOK = "${KILN_ADMIN_TOKEN:-}"
CHECK_2198 = "${VIRTAX_CHECK_2198:-0}" == "1"
PG_PATH = "/usr/local/bin:/usr/lib/postgresql/16/bin:/usr/bin:/bin"
SCAN_SQL = "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT count(*), sum(length(note)) FROM ledger_entries;"

def run(cmd, check=True):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), text=True, capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\nstdout={r.stdout}\nstderr={r.stderr}")
    return r

def vx_json(*args):
    r = run(["vx", *args, "--json"])
    return json.loads(r.stdout)

def admin_req(method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        f"http://169.254.169.254{path}",
        data=data,
        method=method,
        headers={"Authorization": f"Bearer {ADMIN_TOK}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode())

def query_dag_nodes(db_path):
    r = run(["sqlite3", "-json", db_path, "SELECT stage_name, point_id, boot_disk_id, created_at FROM dag_nodes ORDER BY created_at DESC;"], check=False)
    if r.returncode != 0:
        r = run(["sudo", "sqlite3", "-json", db_path, "SELECT stage_name, point_id, boot_disk_id, created_at FROM dag_nodes ORDER BY created_at DESC;"], check=False)
    if r.returncode != 0 or not (r.stdout or "").strip():
        return []
    return json.loads(r.stdout)

def find_build_node(nodes):
    for n in nodes:
        if n.get("stage_name") == "build" and n.get("point_id") and n.get("boot_disk_id"):
            return n["point_id"], n["boot_disk_id"]
    raise RuntimeError(f"build node with point_id/boot_disk_id not found: {nodes}")

PROC_SAMPLER = r'''
import json, os, sys
target_pids = json.loads(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] else None
want = set(int(p) for p in target_pids) if target_pids is not None else None
out = {}
for name in os.listdir("/proc"):
    if not name.isdigit():
        continue
    pid = int(name)
    if want is not None and pid not in want:
        continue
    pdir = f"/proc/{pid}"
    try:
        cmdline = open(f"{pdir}/cmdline", "rb").read()
        if b"virtax-vmm" not in cmdline:
            continue
        maps = open(f"{pdir}/maps", "rb").read()
        if b"/dev/virtax-memory" not in maps:
            continue
        smaps = {}
        for line in open(f"{pdir}/smaps_rollup", "r"):
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip()
            if k in ("Rss", "Pss", "Private_Dirty", "Private_Clean", "Shared_Clean", "Shared_Dirty"):
                smaps[k] = int(v.strip().split()[0])
        stat_raw = open(f"{pdir}/stat", "r").read()
        fields = stat_raw.rsplit(")", 1)[1].split()
        minflt = int(fields[7])
        out[str(pid)] = {"smaps_kb": smaps, "minflt": minflt}
    except (FileNotFoundError, PermissionError, ProcessLookupError, ValueError, IndexError):
        continue
print(json.dumps(out))
'''

def sample_vmms(pids=None):
    arg = json.dumps(pids) if pids is not None else ""
    r = run(["sudo", "python3", "-c", PROC_SAMPLER, arg])
    return json.loads(r.stdout)

def aggregate_sample(raw):
    keys = ("Rss", "Pss", "Private_Dirty", "Private_Clean", "Shared_Clean", "Shared_Dirty")
    totals_kb = {k: sum(int(v["smaps_kb"].get(k, 0)) for v in raw.values()) for k in keys}
    total_minflt = sum(int(v["minflt"]) for v in raw.values())
    rss = totals_kb["Rss"]
    pss = totals_kb["Pss"]
    return {
        "vmm_count": len(raw),
        "rss_mb": round(rss / 1024.0, 2),
        "pss_mb": round(pss / 1024.0, 2),
        "private_dirty_mb": round(totals_kb["Private_Dirty"] / 1024.0, 2),
        "private_clean_mb": round(totals_kb["Private_Clean"] / 1024.0, 2),
        "shared_clean_mb": round(totals_kb["Shared_Clean"] / 1024.0, 2),
        "shared_dirty_mb": round(totals_kb["Shared_Dirty"] / 1024.0, 2),
        "total_minflt": total_minflt,
        "dedup_ratio": round(rss / pss, 2) if pss > 0 else 0.0,
    }

def wait_phase(vm_id, want_phase, timeout_s=90):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        r = run(["vx", "machine", "get", vm_id, "--json"], check=False)
        if r.returncode == 0:
            ph = json.loads(r.stdout).get("phase", "")
            if ph == want_phase:
                return
        time.sleep(0.25)
    raise RuntimeError(f"VM {vm_id} did not reach phase {want_phase} within {timeout_s}s")

def stop_and_remove_vms(vms):
    for vm in vms:
        run(["vx", "machine", "stop", vm, "--force"], check=False)
    for vm in vms:
        for _ in range(40):
            r = run(["vx", "machine", "get", vm, "--json"], check=False)
            if r.returncode != 0 or json.loads(r.stdout).get("phase") != "running":
                break
            time.sleep(0.5)
        run(["vx", "machine", "remove", vm], check=False)

def remove_disks(disks):
    seen = set()
    for d in disks:
        if not d or d in seen:
            continue
        seen.add(d)
        for _ in range(12):
            if run(["vx", "disk", "remove", d], check=False).returncode == 0:
                break
            time.sleep(0.5)

def remove_points(points):
    seen = set()
    for pt in points:
        if not pt or pt in seen:
            continue
        seen.add(pt)
        run(["vx", "point", "remove", pt], check=False)

def vm_exec(mid, sh_cmd, check=False):
    return run(["vx", "machine", "exec", "--no-terminal", mid, "--", "sh", "-c", sh_cmd], check=check)

def vm_http(mid, url, method="GET", headers=None):
    hdrs = " ".join([f'--header="{k}: {v}"' for k, v in (headers or {}).items()])
    post = '--post-data="{}" ' if method.upper() == "POST" else ""
    cmd = f'wget -S -O /tmp/p11_b -T 8 {post}{hdrs} "{url}" 2>&1; echo "===BODY==="; cat /tmp/p11_b 2>/dev/null || true'
    r = vm_exec(mid, cmd, check=False)
    out = r.stdout + r.stderr
    status = 0
    for line in out.splitlines():
        ls = line.strip()
        if ls.startswith("HTTP/"):
            parts = ls.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
    body = out.split("===BODY===", 1)[1].strip() if "===BODY===" in out else ""
    return status, body, out

def run_pg_scan(vm_id):
    cmd = f'su -s /bin/sh postgres -c "PATH={PG_PATH} psql -U postgres -d kiln -tAq -c \'{SCAN_SQL}\'"'
    r = vm_exec(vm_id, cmd, check=True)
    raw = (r.stdout or "").strip()
    data = json.loads(raw)
    root = data[0]
    plan = root["Plan"]
    return {
        "exec_ms": float(root.get("Execution Time", 0.0)),
        "shared_dirtied": int(plan.get("Shared Dirtied Blocks", 0)),
        "shared_hit": int(plan.get("Shared Hit Blocks", 0)),
        "shared_read": int(plan.get("Shared Read Blocks", 0)),
        "shared_written": int(plan.get("Shared Written Blocks", 0)),
        "actual_rows": int(plan.get("Actual Rows", 0)),
    }

def decode_proto_string_field1(raw_bytes):
    if not raw_bytes or raw_bytes[0] != 0x0A:
        return ""
    idx = 1
    length = 0
    shift = 0
    while idx < len(raw_bytes):
        b = raw_bytes[idx]
        idx += 1
        length |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    if idx + length > len(raw_bytes):
        return ""
    return raw_bytes[idx:idx + length].decode("utf-8", errors="ignore")

def pct_reduction(unfrozen_val, frozen_val):
    if unfrozen_val <= 0:
        return 0.0
    return round(((unfrozen_val - frozen_val) / unfrozen_val) * 100.0, 2)

unfrozen_nodes = query_dag_nodes(DB_UNFROZEN)
frozen_nodes = query_dag_nodes(DB_FROZEN)
unfrozen_pt, unfrozen_disk = find_build_node(unfrozen_nodes)
frozen_pt, frozen_disk = find_build_node(frozen_nodes)

build_a_json = json.loads(pathlib.Path("/tmp/kiln-p11-build-unfrozen.json").read_text())
build_b_json = json.loads(pathlib.Path("/tmp/kiln-p11-build-frozen.json").read_text())
build_a_ms = float(build_a_json.get("total_duration_ms", 0))
build_b_ms = float(build_b_json.get("total_duration_ms", 0))

created_vms = []
created_disks = []
created_nets = []
dag_points = [n.get("point_id") for n in (unfrozen_nodes + frozen_nodes) if n.get("point_id")]
dag_disks = [n.get("boot_disk_id") for n in (unfrozen_nodes + frozen_nodes) if n.get("boot_disk_id")]

def run_arm(label, build_pt, build_disk, build_ms, keep_alive=False):
    baseline_pids = set(int(p) for p in sample_vmms().keys())
    net_id = vx_json("network", "create", "--name", f"kiln-p11-{label}-net")["id"]
    created_nets.append(net_id)
    arm_disks = []
    arm_vms = []
    try:
        for i in range(N):
            d = vx_json("disk", "copy", build_disk, "--name", f"kiln-p11-{label}-d{i}")["id"]
            run(["vx", "disk", "wait", d])
            arm_disks.append(d)
            created_disks.append(d)
        for i in range(N):
            vm = vx_json("machine", "create", arm_disks[i], "--point", build_pt, "--net", f"eth0={net_id}", "--name", f"kiln-p11-{label}-s{i}")["id"]
            arm_vms.append(vm)
            created_vms.append(vm)
        for vm in arm_vms:
            wait_phase(vm, "running")
        for vm in arm_vms:
            run(["vx", "machine", "egress", vm, "eth0", "--rule", "allow 169.254.169.254/32", "--rule", "deny 0.0.0.0/0"])
        time.sleep(1.5)

        after_map = sample_vmms()
        arm_pids = sorted(set(int(p) for p in after_map.keys()) - baseline_pids)
        if len(arm_pids) != N:
            raise RuntimeError(f"arm {label}: expected {N} new virtax-vmm PIDs, got {len(arm_pids)} ({arm_pids})")

        idle_raw = sample_vmms(arm_pids)
        idle = aggregate_sample(idle_raw)

        with concurrent.futures.ThreadPoolExecutor(max_workers=N) as ex:
            scan1 = list(ex.map(run_pg_scan, arm_vms))
        with concurrent.futures.ThreadPoolExecutor(max_workers=N) as ex:
            scan2 = list(ex.map(run_pg_scan, arm_vms))

        post_raw = sample_vmms(arm_pids)
        post = aggregate_sample(post_raw)

        arm_res = {
            "label": label,
            "build_point_id": build_pt,
            "build_disk_id": build_disk,
            "build_duration_ms": round(build_ms, 1),
            "shard_count": N,
            "vmm_pids": arm_pids,
            "idle": idle,
            "post_scan": post,
            "dedup_ratio_idle": idle["dedup_ratio"],
            "dedup_ratio_post_scan": post["dedup_ratio"],
            "delta_private_dirty_mb": round(post["private_dirty_mb"] - idle["private_dirty_mb"], 2),
            "delta_pss_mb": round(post["pss_mb"] - idle["pss_mb"], 2),
            "delta_rss_mb": round(post["rss_mb"] - idle["rss_mb"], 2),
            "delta_minflt": post["total_minflt"] - idle["total_minflt"],
            "shared_dirtied_pages": sum(s["shared_dirtied"] for s in scan1),
            "scan2_shared_dirtied_pages": sum(s["shared_dirtied"] for s in scan2),
            "shared_hit_pages_scan1": sum(s["shared_hit"] for s in scan1),
            "shared_read_pages_scan1": sum(s["shared_read"] for s in scan1),
            "scan1_ms": round(statistics.median([s["exec_ms"] for s in scan1]), 2),
            "scan2_ms": round(statistics.median([s["exec_ms"] for s in scan2]), 2),
            "scan1_per_shard_ms": [round(s["exec_ms"], 2) for s in scan1],
            "scan2_per_shard_ms": [round(s["exec_ms"], 2) for s in scan2],
        }
        return arm_res, arm_vms, arm_disks, net_id
    except Exception:
        stop_and_remove_vms(arm_vms)
        for vm in arm_vms:
            if vm in created_vms:
                created_vms.remove(vm)
        remove_disks(arm_disks)
        for d in arm_disks:
            if d in created_disks:
                created_disks.remove(d)
        run(["vx", "network", "remove", net_id], check=False)
        if net_id in created_nets:
            created_nets.remove(net_id)
        raise

try:
    print("=== Proof 11a: Running Arm A (unfrozen) ===")
    arm_a, a_vms, a_disks, a_net = run_arm("unfrozen", unfrozen_pt, unfrozen_disk, build_a_ms, keep_alive=False)
    print("ARM A:", json.dumps(arm_a))
    stop_and_remove_vms(a_vms)
    for vm in a_vms:
        created_vms.remove(vm)
    remove_disks(a_disks)
    for d in a_disks:
        created_disks.remove(d)
    run(["vx", "network", "remove", a_net], check=False)
    created_nets.remove(a_net)

    print("=== Proof 11a: Running Arm B (VACUUM FREEZE, ANALYZE) ===")
    arm_b, b_vms, b_disks, b_net = run_arm("frozen", frozen_pt, frozen_disk, build_b_ms, keep_alive=True)
    print("ARM B:", json.dumps(arm_b))

    s0 = b_vms[0]
    s1 = b_vms[1] if len(b_vms) > 1 else b_vms[0]

    # (b) Live quiesce.sh skip-if-clean on Arm B shard 1
    print("=== Proof 11b: Live quiesce.sh skip-if-clean ===")
    mut_cmd = (
        f'su -s /bin/sh postgres -c "PATH={PG_PATH} psql -U postgres -d kiln -v ON_ERROR_STOP=1 '
        '-c \'UPDATE service_state SET updated_at = NOW() WHERE id = 1;\'" >/dev/null && '
        '(valkey-cli -h 127.0.0.1 -p 6379 SET kiln:p11:dirty 1 >/dev/null 2>&1 || '
        'redis-cli -h 127.0.0.1 -p 6379 SET kiln:p11:dirty 1 >/dev/null) && '
        'rm -f /run/kiln/pg_quiesced_lsn /tmp/kiln-quiesce/pg_quiesced_lsn'
    )
    vm_exec(s1, mut_cmd, check=True)
    t0 = time.monotonic()
    q_dirty_r = vm_exec(s1, "cd /workspace && sh /workspace/scripts/quiesce.sh", check=True)
    q_dirty_ms = round((time.monotonic() - t0) * 1000.0, 1)
    q_dirty_out = (q_dirty_r.stdout or "").strip()

    t1 = time.monotonic()
    q_clean_r = vm_exec(s1, "cd /workspace && sh /workspace/scripts/quiesce.sh", check=True)
    q_clean_ms = round((time.monotonic() - t1) * 1000.0, 1)
    q_clean_out = (q_clean_r.stdout or "").strip()

    if "pg=stopped" in q_dirty_out:
        diag = vm_exec(s1, f'pwd; ls -la /workspace/data/pgdata/PG_VERSION /workspace/data/pgdata/postmaster.pid 2>&1; su -s /bin/sh postgres -c "PATH={PG_PATH} pg_isready -U postgres" 2>&1 || true; su -s /bin/sh postgres -c "PATH={PG_PATH} pg_ctl -D /workspace/data/pgdata status" 2>&1 || true', check=False)
        print("QUIESCE DIAG:", (diag.stdout + diag.stderr).strip())

    quiesce_res = {
        "passed": (
            "pg=checkpoint(" in q_dirty_out
            and "valkey=save(" in q_dirty_out
            and "sync=1" in q_dirty_out
            and "pg=skip-clean(" in q_clean_out
            and "valkey=skip-clean(dirty=0)" in q_clean_out
            and "sync=0" in q_clean_out
        ),
        "dirty_ms": q_dirty_ms,
        "dirty_output": q_dirty_out,
        "clean_ms": q_clean_ms,
        "clean_output": q_clean_out,
    }
    print("PROOF 11b QUIESCE:", json.dumps(quiesce_res))

    # (c) Timed stock-Virtax PG16+Valkey hibernate/wake on Arm B shard 0
    print("=== Proof 11c: Timed PG16+Valkey hibernate/wake ===")
    h_pre_st, h_pre_body, _ = vm_http(s0, "http://127.0.0.1:8081/health")
    h_pre = json.loads(h_pre_body) if h_pre_body.startswith("{") else {}
    nonce_before = (vm_exec(s0, "cat /run/kiln/shard_nonce 2>/dev/null || cat /workspace/.kiln/shard_nonce 2>/dev/null || true", check=True).stdout or "").strip()

    t_hib = time.monotonic()
    run(["vx", "machine", "hibernate", s0])
    wait_phase(s0, "hibernated")
    hibernate_ms = round((time.monotonic() - t_hib) * 1000.0, 1)

    t_wake = time.monotonic()
    run(["vx", "machine", "wake", s0])
    wait_phase(s0, "running")
    wake_ms = round((time.monotonic() - t_wake) * 1000.0, 1)
    time.sleep(1.0)

    h_post_st, h_post_body, _ = vm_http(s0, "http://127.0.0.1:8081/health")
    h_post = json.loads(h_post_body) if h_post_body.startswith("{") else {}
    i_post_st, i_post_body, _ = vm_http(s0, "http://127.0.0.1:8081/integrity")
    i_post = json.loads(i_post_body) if i_post_body.startswith("{") else {}
    nonce_after = (vm_exec(s0, "cat /run/kiln/shard_nonce 2>/dev/null || cat /workspace/.kiln/shard_nonce 2>/dev/null || true", check=True).stdout or "").strip()

    _, st_resp = admin_req("POST", "/admin/v1/guest-call", {
        "machine_id": s0, "service": "kiln-guest",
        "method": "/kiln.guest.v1.Runner/Status", "request_b64": "",
    })
    raw_status_bytes = base64.b64decode(st_resp.get("response_b64", ""))
    raw_status_str = raw_status_bytes.decode("utf-8", errors="ignore")
    after_wake_fired = "HOOK_AFTER_WAKE" in raw_status_str

    hib_res = {
        "passed": (
            h_pre_st == 200 and h_pre.get("ok") is True
            and h_post_st == 200 and h_post.get("ok") is True
            and i_post_st == 200 and i_post.get("ok") is True and i_post.get("integrity") == "ok"
            and h_pre.get("redis_keys") == h_post.get("redis_keys")
            and bool(nonce_before) and nonce_before == nonce_after
            and after_wake_fired
        ),
        "hibernate_ms": hibernate_ms,
        "wake_ms": wake_ms,
        "health_ok": bool(h_post.get("ok") is True),
        "integrity": i_post.get("integrity", ""),
        "redis_keys_before": h_pre.get("redis_keys", -1),
        "redis_keys_after": h_post.get("redis_keys", -1),
        "shard_nonce_intact": bool(nonce_before) and nonce_before == nonce_after,
        "after_wake_hook_fired": after_wake_fired,
    }
    print("PROOF 11c HIBERNATE:", json.dumps(hib_res))

    # (d) 4-line WhoIs spoofed-header check (build_vm_ip = leased s1 -> spoofed from unleased s0)
    print("=== Proof 11d: WhoIs spoofed-header isolation check ===")
    admin_req("POST", "/admin/v1/leases", {
        "machine_id": s1, "phase": "build", "run_id": "proof11-whois",
        "allowed_upstreams": ["upstream"], "allow_cas_read": True, "allow_cas_write": False, "ttl_sec": 120,
    })
    ip_out = (vm_exec(s1, "ip -4 -o addr show dev eth0 2>/dev/null || hostname -i", check=True).stdout or "").strip()
    m_ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", ip_out)
    build_vm_ip = m_ip.group(1) if m_ip else ""
    s1_status, _, _ = vm_http(s1, "http://169.254.169.254/v1/proxy/upstream/secret-package")
    spoof_status, _, _ = vm_http(
        s0,
        "http://169.254.169.254/v1/proxy/upstream/secret-package",
        headers={"X-Forwarded-For": build_vm_ip, "X-Real-IP": build_vm_ip},
    )
    whois_res = {
        "passed": (bool(build_vm_ip) and s1_status == 200 and spoof_status == 403),
        "leased_vm_id": s1,
        "unleased_vm_id": s0,
        "build_vm_ip": build_vm_ip,
        "leased_status": s1_status,
        "spoofed_header_status": spoof_status,
    }
    print("PROOF 11d WHOIS:", json.dumps(whois_res))

    # (e) v0.1.22+ readiness & upstream regression verification (cb55571 + #2198)
    guest_mid = decode_proto_string_field1(raw_status_bytes)
    if CHECK_2198:
        print("=== Proof 11e: Live #2198 verification (HookAnswer.done=false excluded from ToldAnswer.answered) ===")
        vm_exec(s1, "(echo '#!/bin/sh'; echo 'exit 1') > /workspace/scripts/quiesce.sh && chmod +x /workspace/scripts/quiesce.sh", check=True)
        pt2198 = ""
        capture_err = ""
        try:
            pt2198 = vx_json("machine", "capture", s1, "--name", "kiln-p11-check2198")["id"]
            dag_points.append(pt2198)
            run(["vx", "point", "wait", pt2198], check=False)
        except Exception as exc:
            capture_err = str(exc)
        time.sleep(0.5)
        _, s1_st_resp = admin_req("POST", "/admin/v1/guest-call", {
            "machine_id": s1, "service": "kiln-guest",
            "method": "/kiln.guest.v1.Runner/Status", "request_b64": "",
        })
        s1_raw_str = base64.b64decode(s1_st_resp.get("response_b64", "")).decode("utf-8", errors="ignore")
        hook_returned_done_false = "quiesce/scrub error" in s1_raw_str
        j_r = run(["sudo", "journalctl", "-u", "virtax-worker", "--since", "-90s", "--no-pager"], check=False)
        j_lines = (j_r.stdout or "").splitlines()
        matched_line = ""
        for line in reversed(j_lines):
            if s1 in line and "HOOK_BEFORE_CAPTURE" in line and "the guest services were told" in line:
                matched_line = line
                break
        if matched_line:
            answered_part = matched_line.split("answered=", 1)[-1].split(" ", 1)[0] if "answered=" in matched_line else ""
            worker_excluded_failed_service = ("answered=[]" in matched_line) and ("kiln-guest" not in answered_part)
        else:
            worker_excluded_failed_service = False
        check_2198_res = {
            "skipped": False,
            "passed": bool(hook_returned_done_false and worker_excluded_failed_service),
            "machine_id": s1,
            "point_id": pt2198,
            "hook_returned_done_false": hook_returned_done_false,
            "worker_excluded_failed_service": worker_excluded_failed_service,
            "worker_log_line": matched_line[:240],
        }
        if capture_err:
            check_2198_res["capture_err"] = capture_err[:240]
        if not check_2198_res["passed"]:
            print("CHECK_2198_DIAG s1_status_has_quiesce_err:", hook_returned_done_false, "matched_line:", matched_line)
            for l in j_lines[-20:]:
                if s1 in l or "guest service" in l:
                    print("CHECK_2198_J:", l)
    else:
        check_2198_res = {"skipped": True, "reason": "opt-in for v0.1.22+"}
    readiness = {
        "virtax_version": "${VIRTAX_VER}",
        "guest_reported_machine_id": guest_mid,
        "expected_fork_machine_id": s0,
        "guest_reported_machine_id_matches_fork": (guest_mid == s0),
        "check_2198": check_2198_res,
    }
    print("PROOF 11e READINESS:", json.dumps(readiness))

    p11_res = {
        "passed": (
            quiesce_res["passed"]
            and hib_res["passed"]
            and whois_res["passed"]
            and arm_a["idle"]["vmm_count"] == N
            and arm_b["idle"]["vmm_count"] == N
            and arm_a["scan1_ms"] > 0
            and arm_b["scan1_ms"] > 0
            and arm_a["shared_dirtied_pages"] > 0
            and arm_b["shared_dirtied_pages"] == 0
            and arm_b["delta_private_dirty_mb"] < arm_a["delta_private_dirty_mb"]
            and (
                not CHECK_2198
                or (
                    readiness["guest_reported_machine_id_matches_fork"] is True
                    and readiness["check_2198"]["passed"] is True
                )
            )
        ),
        "env": {"virtax_version": "${VIRTAX_VER}", "arch": "${GOARCH}", "kernel": "${KERNEL_VER}"},
        "workload": "postgresql-16 + valkey (VACUUM FREEZE, ANALYZE CoW hint-bit A/B)",
        "seed_rows": SEED_ROWS,
        "warm_keys": WARM_KEYS,
        "shard_count": N,
        "unfrozen": arm_a,
        "frozen": arm_b,
        "comparison": {
            "private_dirty_reduction_pct": pct_reduction(arm_a["delta_private_dirty_mb"], arm_b["delta_private_dirty_mb"]),
            "pss_delta_reduction_pct": pct_reduction(arm_a["delta_pss_mb"], arm_b["delta_pss_mb"]),
            "minflt_reduction_pct": pct_reduction(arm_a["delta_minflt"], arm_b["delta_minflt"]),
            "shared_dirtied_reduction_pct": pct_reduction(arm_a["shared_dirtied_pages"], arm_b["shared_dirtied_pages"]),
            "delta_private_dirty_saved_mb": round(arm_a["delta_private_dirty_mb"] - arm_b["delta_private_dirty_mb"], 2),
            "delta_pss_saved_mb": round(arm_a["delta_pss_mb"] - arm_b["delta_pss_mb"], 2),
            "delta_minflt_saved": arm_a["delta_minflt"] - arm_b["delta_minflt"],
            "shared_dirtied_saved_pages": arm_a["shared_dirtied_pages"] - arm_b["shared_dirtied_pages"],
        },
        "quiesce_skip_clean": quiesce_res,
        "hibernate_wake": hib_res,
        "whois_spoof_check": whois_res,
        "v0122_readiness": readiness,
    }
    pathlib.Path("${RESULTS_DIR}/proof11_pg_vacuum_freeze_ab.json").write_text(json.dumps(p11_res, indent=2) + "\n")
    print("PROOF 11:", json.dumps(p11_res))
    if not p11_res["passed"]:
        sys.exit(1)
finally:
    print("=== Proof 11f: Cleaning up all Proof 11 VMs, disks, networks, and temporary Points ===")
    stop_and_remove_vms(created_vms)
    remove_points(dag_points)
    remove_disks(created_disks + dag_disks)
    for net in created_nets:
        run(["vx", "network", "remove", net], check=False)
PYEOF

echo "=== PROOF 11 COMPLETE ==="
