#!/usr/bin/env bash
# Executes v2.0 live proof suites (Proofs 6, 7, 8) against the already-bootstrapped
# Virtax v0.1.21 single-node cluster running kiln-host + kiln-guest from live-prove.sh.
#
# Writes honest JSON artifacts to ${KILN_RESULTS_DIR:-results/}:
#   - proof6_ebpf_flight_recorder.json
#   - forensic-report-sample.html
#   - forensic-pr-comment.md
#   - proof7_pg_valkey_scaling.json
#   - proof8_flake_and_bisect.json
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${VIRTAX_WORK_DIR:-$HOME/virtax-one}"
RESULTS_DIR="${KILN_RESULTS_DIR:-$REPO_ROOT/results}"
V2_SESSION="${KILN_V2_SESSION:-/tmp/kiln-v2-session.env}"
PG_DB="${KILN_PG_STATE_DB:-/tmp/kiln-pg-valkey.db}"
P8_DB="${KILN_P8_STATE_DB:-/tmp/kiln-p8-flake.db}"
SEED_ROWS="${KILN_PG_SEED_ROWS:-100000}"
WARM_KEYS="${KILN_PG_WARM_KEYS:-10000}"

if [ -f "$WORK_DIR/virtax.env" ]; then
  # shellcheck disable=SC1091
  source "$WORK_DIR/virtax.env"
fi
if [ -f "$V2_SESSION" ]; then
  # shellcheck disable=SC1090
  source "$V2_SESSION"
fi
if [ "${KILN_KEEP_V2_SESSION:-0}" != "1" ]; then
  trap 'rm -f "$V2_SESSION"' EXIT
fi

export PATH="$HOME/.local/bin:/usr/local/go/bin:$HOME/go/bin:$PATH"
mkdir -p "$RESULTS_DIR"
rm -f "$PG_DB" "$PG_DB-wal" "$PG_DB-shm" "$P8_DB" "$P8_DB-wal" "$P8_DB-shm"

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
      "KILN_BROKER_URL=${KILN_BROKER_URL:-http://169.254.169.254}" \
      "KILN_STATE_DB=${KILN_STATE_DB:-$PG_DB}" \
      "$KILN_BIN" "$@"
  else
    "$KILN_BIN" "$@"
  fi
}

echo "=== [kiln live-prove-v2] arch=${GOARCH} kernel=${KERNEL_VER} ip=${PRIMARY_IP} registry=${REGISTRY} ==="

# ------------------------------------------------------------------------------
# Proof 6: In-Guest Kernel eBPF Flight Recorder + Forensic Diff + HTML/PR Report
# ------------------------------------------------------------------------------
echo "=== Proof 6: In-Guest Kernel eBPF Flight Recorder + Forensic Diff ==="
python3 - <<PYEOF 2>&1 | tee /tmp/kiln-live-p6.log
import json, pathlib, subprocess, sys, time

def run(cmd, check=True):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), text=True, capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\nstdout={r.stdout}\nstderr={r.stderr}")
    return r

def vx_json(*args):
    r = run(["vx", *args, "--json"])
    return json.loads(r.stdout)

p6_net = vx_json("network", "create", "--name", "kiln-p6-net")["id"]
p6_base = vx_json("disk", "from-image", "docker.io/library/alpine:3.21", "--architecture", "${VX_ARCH}", "--name", "kiln-p6-base")["id"]
run(["vx", "disk", "wait", p6_base])
p6_vm = None
p6_pt_a = None
p6_pt_b = None
try:
    p6_vm = json.loads(
        run(["vx", "machine", "create", p6_base, "--name", "kiln-p6-ebpf",
             "--cpus", "1", "--memory", "512M",
             "--net", f"eth0={p6_net}",
             "--service", "kiln-guest",
             "--config", 'kiln-guest={"workspace_dir":"/workspace","scrub_paths":["/run/kiln/ephemeral"]}',
             "--command", "/bin/sh",
             "--json", "--", "-c", "mkdir -p /workspace /run/kiln/ephemeral && exec sleep 3600"]).stdout
    )["id"]
    for _ in range(120):
        if vx_json("machine", "get", p6_vm)["phase"] == "running":
            break
        time.sleep(0.5)
    run(["vx", "machine", "egress", p6_vm, "eth0", "--rule", "deny 0.0.0.0/0"])
    time.sleep(2.0)

    # Capture clean baseline Point A (persists clean flight_recorder.jsonl via HOOK_BEFORE_CAPTURE)
    p6_pt_a = vx_json("machine", "capture", p6_vm, "--name", "kiln-p6-pt-a")["id"]
    run(["vx", "point", "wait", p6_pt_a])

    # Trigger execve, file write, blocked outbound connect(), and fatal signal (SIGABRT)
    run(["vx", "machine", "exec", "--no-terminal", p6_vm, "--", "/bin/echo", "kiln-ebpf-exec-marker"], check=False)
    run(["vx", "machine", "exec", "--no-terminal", p6_vm, "--", "sh", "-c",
         "echo CORRUPTED_DATA > /workspace/corrupt.dat && sync"], check=False)
    run(["vx", "machine", "exec", "--no-terminal", p6_vm, "--", "sh", "-c",
         "wget -T 2 -O /dev/null http://1.1.1.1/ 2>&1 || true"], check=False)
    run(["vx", "machine", "exec", "--no-terminal", p6_vm, "--", "sh", "-c",
         "sh -c 'kill -ABRT \$\$' || true"], check=False)
    time.sleep(1.0)

    # Capture faulted Point B (persists flight_recorder.jsonl with captured kernel events)
    p6_pt_b = vx_json("machine", "capture", p6_vm, "--name", "kiln-p6-pt-b")["id"]
    run(["vx", "point", "wait", p6_pt_b])

    # Run kiln diff to compare Point A vs Point B and generate HTML + PR Markdown reports
    kiln_env_prefix = []
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
        kiln_env_prefix = ["sudo", "env",
                           f"PATH={run('echo $PATH').stdout.strip()}",
                           "VIRTAX_API=${VIRTAX_API:-}",
                           "VIRTAX_API_KEY=${VIRTAX_API_KEY:-}",
                           "VIRTAX_CA_CERT=${VIRTAX_CA_CERT:-}",
                           "KILN_ADMIN_TOKEN=${KILN_ADMIN_TOKEN:-}",
                           "KILN_SIGNING_KEY=${KILN_SIGNING_KEY:-}",
                           "KILN_BROKER_URL=${KILN_BROKER_URL:-http://169.254.169.254}"]
    diff_cmd = kiln_env_prefix + [
        "${KILN_BIN}", "diff", p6_pt_a, p6_pt_b,
        "--workspace", "/workspace",
        "--max-events", "1024",
        "--html-out", "${RESULTS_DIR}/forensic-report-sample.html",
        "--md-out", "${RESULTS_DIR}/forensic-pr-comment.md",
        "--json-out", "/tmp/kiln-p6-diff.json",
    ]
    dr = run(diff_cmd, check=False)
    if dr.returncode != 0:
        print("kiln diff stderr:", dr.stderr, file=sys.stderr)
        print("kiln diff stdout:", dr.stdout, file=sys.stderr)
        raise RuntimeError(f"kiln diff exited {dr.returncode}")

    diff = json.loads(pathlib.Path("/tmp/kiln-p6-diff.json").read_text())
    ebpf_b = diff.get("ebpf_b") or {}
    events_b = ebpf_b.get("events") or []
    causal = diff.get("causal_diff") or {}

    def count_kind(evs, kinds):
        return sum(1 for e in evs if str(e.get("kind", "")).upper() in kinds)

    exec_count = count_kind(events_b, {"EXECVE"})
    write_count = count_kind(events_b, {"FILE_WRITE"})
    connect_count = count_kind(events_b, {"CONNECT", "CONNECT_ATTEMPT", "CONNECT_RESULT"})
    blocked_connect_count = sum(1 for e in events_b if str(e.get("kind", "")).upper() == "CONNECT_RESULT" and int(e.get("ret", 0)) < 0)
    signal_count = count_kind(events_b, {"SIGNAL", "KILL"})
    corrupt_added = any("corrupt.dat" in str(f.get("path", "")) for f in (diff.get("files_added") or []))
    corrupt_ebpf_write = any("corrupt.dat" in str(e.get("path_or_addr", "")) for e in (causal.get("added_file_writes") or []))
    html_ok = pathlib.Path("${RESULTS_DIR}/forensic-report-sample.html").exists() and pathlib.Path("${RESULTS_DIR}/forensic-report-sample.html").stat().st_size > 500
    md_ok = pathlib.Path("${RESULTS_DIR}/forensic-pr-comment.md").exists() and pathlib.Path("${RESULTS_DIR}/forensic-pr-comment.md").stat().st_size > 100
    prog_ids = ebpf_b.get("bpf_prog_ids") or []
    ebpf_active = bool(ebpf_b.get("ebpf_active"))
    ebpf_error = str(ebpf_b.get("ebpf_error") or "")

    p6_res = {
        "passed": (
            ebpf_active and len(prog_ids) >= 3
            and exec_count >= 1 and write_count >= 1 and connect_count >= 1 and signal_count >= 1
            and corrupt_added and corrupt_ebpf_write and html_ok and md_ok
        ),
        "point_a": p6_pt_a,
        "point_b": p6_pt_b,
        "ebpf_active": ebpf_active,
        "ebpf_error": ebpf_error,
        "bpf_prog_ids": prog_ids,
        "kernel_release": ebpf_b.get("kernel_release", ""),
        "total_captured": ebpf_b.get("total_captured", len(events_b)),
        "dropped_events": ebpf_b.get("dropped_events", 0),
        "execve_events": exec_count,
        "file_write_events": write_count,
        "connect_events": connect_count,
        "blocked_connect_errnos": blocked_connect_count,
        "signal_events": signal_count,
        "added_execs_diff": len(causal.get("added_execs") or []),
        "added_file_writes_diff": len(causal.get("added_file_writes") or []),
        "blocked_connects_diff": len(causal.get("blocked_connects") or []),
        "signals_diff": len(causal.get("signals") or []),
        "corrupt_file_detected": corrupt_added,
        "corrupt_ebpf_write_detected": corrupt_ebpf_write,
        "forensic_html_bytes": pathlib.Path("${RESULTS_DIR}/forensic-report-sample.html").stat().st_size if html_ok else 0,
        "forensic_md_bytes": pathlib.Path("${RESULTS_DIR}/forensic-pr-comment.md").stat().st_size if md_ok else 0,
    }
    pathlib.Path("${RESULTS_DIR}/proof6_ebpf_flight_recorder.json").write_text(json.dumps(p6_res, indent=2) + "\n")
    print("PROOF 6:", json.dumps(p6_res))
    if not p6_res["passed"]:
        print("PROOF 6 DEBUG events sample:", json.dumps(events_b[:15], indent=2))
        sys.exit(1)
finally:
    if p6_vm:
        run(["vx", "machine", "stop", p6_vm, "--force"], check=False)
        for _ in range(30):
            r = run(["vx", "machine", "get", p6_vm, "--json"], check=False)
            if r.returncode != 0 or json.loads(r.stdout).get("phase") != "running":
                break
            time.sleep(0.5)
        run(["vx", "machine", "remove", p6_vm], check=False)
    for pt in [p6_pt_b, p6_pt_a]:
        if pt:
            run(["vx", "point", "remove", pt], check=False)
    for _ in range(10):
        if run(["vx", "disk", "remove", p6_base], check=False).returncode == 0:
            break
        time.sleep(0.5)
    run(["vx", "network", "remove", p6_net], check=False)
PYEOF

# ------------------------------------------------------------------------------
# Proof 7: Real PostgreSQL 16 + Valkey + ordersvc & 1->2->4->8->16 Scaling Curve
# ------------------------------------------------------------------------------
echo "=== Proof 7: Building & Pushing PG16 + Valkey base image to ${REGISTRY} ==="
CRANE="$(command -v crane || true)"
if [ -z "$CRANE" ] && [ -x /var/tmp/virtax-registry/crane ]; then
  CRANE="/var/tmp/virtax-registry/crane"
fi
if [ -z "$CRANE" ]; then
  CRANE="${HOME}/go/bin/crane"
fi

DOCKER_BIN="docker"
if ! docker info >/dev/null 2>&1; then
  DOCKER_BIN="sudo docker"
fi

PG_IMG_TAG="${REGISTRY}/kiln/pg-valkey-base:dev"
PG_TAR="/tmp/kiln-pg-valkey-base.tar"
rm -f "$PG_TAR"
$DOCKER_BIN build -t kiln/pg-valkey-base:dev -f "$REPO_ROOT/examples/pg-valkey-ci/Dockerfile.base" "$REPO_ROOT/examples/pg-valkey-ci" 2>&1 | tee /tmp/kiln-live-p7-docker.log
$DOCKER_BIN save kiln/pg-valkey-base:dev -o "$PG_TAR"
"$CRANE" push --insecure "$PG_TAR" "$PG_IMG_TAG"
rm -f "$PG_TAR"
PG_DIGEST="$("$CRANE" digest --insecure "$PG_IMG_TAG")"
PG_IMG_REF="${PG_IMG_TAG}@${PG_DIGEST}"
echo "Published PG16+Valkey image: ${PG_IMG_REF}"

# Register the local crane registry so Virtax v0.1.20 worker/images/reach.go permits
# pulling from the private host IP (known registry skips public-IP restriction).
if ! vx registry-credential list --registry "${REGISTRY}" --json 2>/dev/null | jq -e '.credentials | length > 0' >/dev/null 2>&1; then
  printf '%s' "kiln-local" | vx registry-credential create "${REGISTRY}" --username kiln --password-stdin --name kiln-local-reg
fi

PG_EX_DIR="$REPO_ROOT/examples/pg-valkey-ci"
PG_CFG_TMP="/tmp/kiln-pg-valkey.toml"
sed "s|base_image = \"kiln/pg-valkey-base:dev\"|base_image = \"${PG_IMG_REF}\"|" "$PG_EX_DIR/kiln.toml" > "$PG_CFG_TMP"

echo "=== Proof 7a: Cold uncached PG16 + Valkey baseline (N=1) ==="
export KILN_STATE_DB="$PG_DB"
run_kiln run -f "$PG_CFG_TMP" --work-dir "$PG_EX_DIR" --state-db "$PG_DB" \
  --no-cache --shards 1 \
  --inject-file "bin/ordersvc=${ORDERSVC_BIN}" \
  --env "SEED_ROWS=${SEED_ROWS}" \
  --env "WARM_KEYS=${WARM_KEYS}" \
  --json-out /tmp/kiln-p7-cold.json 2>&1 | tee /tmp/kiln-live-p7-cold.log

echo "=== Proof 7b: Warm CoW scaling curve sweep (N=1, 2, 4, 8, 16) ==="
SCALING_OK_COUNTS=""
for N in 1 2 4 8 16; do
  echo "--- Scaling Sweep N=${N} ---"
  if run_kiln run -f "$PG_CFG_TMP" --work-dir "$PG_EX_DIR" --state-db "$PG_DB" \
    --shards "$N" \
    --inject-file "bin/ordersvc=${ORDERSVC_BIN}" \
    --json-out "/tmp/kiln-p7-n${N}.json" 2>&1 | tee "/tmp/kiln-live-p7-n${N}.log"; then
    SCALING_OK_COUNTS="${SCALING_OK_COUNTS} ${N}"
  else
    echo "WARNING: N=${N} failed on this runner"
    if [ "$N" -eq 16 ]; then
      echo "--- Retrying fallback N=12 ---"
      if run_kiln run -f "$PG_CFG_TMP" --work-dir "$PG_EX_DIR" --state-db "$PG_DB" \
        --shards 12 \
        --inject-file "bin/ordersvc=${ORDERSVC_BIN}" \
        --json-out "/tmp/kiln-p7-n12.json" 2>&1 | tee "/tmp/kiln-live-p7-n12.log"; then
        SCALING_OK_COUNTS="${SCALING_OK_COUNTS} 12"
      fi
    fi
  fi
done

echo "Completed scaling counts:${SCALING_OK_COUNTS}"

python3 - <<PYEOF
import json, pathlib, statistics, sys

cold = json.loads(pathlib.Path("/tmp/kiln-p7-cold.json").read_text())
cold_stage_ms = sum(float(st.get("duration_ms", 0)) for st in (cold.get("stages") or []))
cold_shards = cold.get("shards") or []
cold_shard_ms = sum(float(sh.get("fork_latency_ms", 0)) + float(sh.get("duration_ms", 0)) for sh in cold_shards)
cold_single_ms = float(cold.get("total_duration_ms", 0))
cold_seq_per_shard_ms = cold_stage_ms + cold_shard_ms

counts = [int(x) for x in "${SCALING_OK_COUNTS}".split() if x.strip()]
points = []
for n in counts:
    p = pathlib.Path(f"/tmp/kiln-p7-n{n}.json")
    if not p.exists():
        continue
    d = json.loads(p.read_text())
    if d.get("status") != "passed":
        continue
    wall_ms = float(d.get("total_duration_ms", 0))
    cold_seq_est_ms = cold_stage_ms + n * cold_shard_ms
    cold_matrix_est_ms = n * cold_single_ms
    cow = d.get("cow") or {}
    rss_mb = float(cow.get("total_rss_kb", 0)) / 1024.0
    pss_mb = float(cow.get("total_pss_kb", 0)) / 1024.0
    saved_mb = float(cow.get("saved_kb", 0)) / 1024.0
    dedup = float(cow.get("dedup_ratio", 0))
    fork_lats = [float(sh.get("fork_latency_ms", 0)) for sh in (d.get("shards") or [])]
    points.append({
        "shards": n,
        "wall_ms": round(wall_ms, 1),
        "cold_seq_est_ms": round(cold_seq_est_ms, 1),
        "cold_matrix_est_ms": round(cold_matrix_est_ms, 1),
        "speedup_x": round(cold_seq_est_ms / wall_ms, 2) if wall_ms > 0 else 0,
        "speedup_vs_matrix_x": round(cold_matrix_est_ms / wall_ms, 2) if wall_ms > 0 else 0,
        "rss_mb": round(rss_mb, 2),
        "pss_mb": round(pss_mb, 2),
        "saved_mb": round(saved_mb, 2),
        "dedup_ratio": round(dedup, 2),
        "fork_median_ms": round(statistics.median(fork_lats), 1) if fork_lats else 0,
    })

max_shards = max((pt["shards"] for pt in points), default=0)
p7_res = {
    "passed": (cold.get("status") == "passed" and len(points) >= 4 and max_shards >= 8),
    "env": {"virtax_version": "${VIRTAX_VER}", "arch": "${GOARCH}", "kernel": "${KERNEL_VER}"},
    "workload": "postgresql-16 + valkey + ordersvc (100k rows, 10k warmed keys)",
    "seed_rows": int("${SEED_ROWS}"),
    "warm_keys": int("${WARM_KEYS}"),
    "cold_stage_ms": round(cold_stage_ms, 1),
    "cold_shard_ms": round(cold_shard_ms, 1),
    "cold_single_ms": round(cold_single_ms, 1),
    "cold_seq_per_shard_ms": round(cold_seq_per_shard_ms, 1),
    "points": points,
}
pathlib.Path("${RESULTS_DIR}/proof7_pg_valkey_scaling.json").write_text(json.dumps(p7_res, indent=2) + "\n")
print("PROOF 7:", json.dumps(p7_res))
if not p7_res["passed"]:
    sys.exit(1)
PYEOF

# ------------------------------------------------------------------------------
# Proof 8: kiln flake-check --runs 8 + kiln bisect (O(log2 N))
# ------------------------------------------------------------------------------
echo "=== Proof 8: kiln flake-check --runs 8 + kiln bisect ==="
BUILD_INFO="$(sudo sqlite3 -json "$PG_DB" "SELECT point_id, boot_disk_id FROM dag_nodes WHERE stage_name='build' AND is_failure=0 ORDER BY created_at DESC LIMIT 1;" 2>/dev/null || sqlite3 -json "$PG_DB" "SELECT point_id, boot_disk_id FROM dag_nodes WHERE stage_name='build' AND is_failure=0 ORDER BY created_at DESC LIMIT 1;")"
BUILD_PT="$(echo "$BUILD_INFO" | jq -r '.[0].point_id // empty')"
BUILD_DISK="$(echo "$BUILD_INFO" | jq -r '.[0].boot_disk_id // empty')"
if [ -z "$BUILD_PT" ] || [ -z "$BUILD_DISK" ]; then
  echo "ERROR: could not locate warm PG16+Valkey build Point in $PG_DB" >&2
  exit 1
fi
echo "Using warm PG16+Valkey build point=$BUILD_PT disk=$BUILD_DISK"

set +e
run_kiln flake-check -f "$PG_CFG_TMP" --work-dir "$PG_EX_DIR" --state-db "$P8_DB" \
  --runs 8 --base-point "$BUILD_PT" --base-disk "$BUILD_DISK" \
  --cmd "sh /workspace/scripts/flaky_test.sh" \
  --json-out /tmp/kiln-p8-flake.json 2>&1 | tee /tmp/kiln-live-p8-flake.log
FLAKE_RC=$?
set -e
echo "flake-check exit code: $FLAKE_RC"

python3 - <<PYEOF
import json, pathlib
cands = []
for i in range(8):
    policy = "v1-ok\n" if i < 5 else "v2-REGRESSION\n"
    cands.append({
        "commit_id": f"c{i}",
        "description": "clean policy" if i < 5 else "introduced regression policy",
        "overlay_files": {
            "app/version_policy.txt": policy,
        },
    })
pathlib.Path("/tmp/kiln-p8-cands.json").write_text(json.dumps(cands, indent=2) + "\n")
PYEOF

run_kiln bisect -f "$PG_CFG_TMP" \
  --base-point "$BUILD_PT" --base-disk "$BUILD_DISK" \
  --candidates /tmp/kiln-p8-cands.json \
  --cmd "sh /workspace/scripts/bisect_test.sh" \
  --workspace /workspace \
  --json-out /tmp/kiln-p8-bisect.json 2>&1 | tee /tmp/kiln-live-p8-bisect.log

LAST_GOOD_PT="$(jq -r '.last_good_point_id // empty' /tmp/kiln-p8-bisect.json)"
FIRST_BAD_PT="$(jq -r '.first_bad_point_id // empty' /tmp/kiln-p8-bisect.json)"
FLAKE_FAIL_PT="$(jq -r '.failure_point_id // empty' /tmp/kiln-p8-flake.json)"
BISECT_DIFF_OK="false"
if [ -n "$LAST_GOOD_PT" ] && [ -n "$FIRST_BAD_PT" ]; then
  if run_kiln diff "$LAST_GOOD_PT" "$FIRST_BAD_PT" \
    --workspace /workspace \
    --health-url "http://127.0.0.1:8081/version" \
    --json-out /tmp/kiln-p8-bisect-diff.json 2>&1 | tee /tmp/kiln-live-p8-diff.log; then
    BISECT_DIFF_OK="true"
  fi
fi

python3 - <<PYEOF
import json, pathlib, subprocess, sys

flake = json.loads(pathlib.Path("/tmp/kiln-p8-flake.json").read_text())
bisect = json.loads(pathlib.Path("/tmp/kiln-p8-bisect.json").read_text())
bdiff_path = pathlib.Path("/tmp/kiln-p8-bisect-diff.json")
bdiff = json.loads(bdiff_path.read_text()) if bdiff_path.exists() else {}

policy_changed = any("version_policy.txt" in str(f.get("path", "")) for f in (bdiff.get("files_modified") or []))
flake_total = int(flake.get("total_runs", 0))
flake_passed = int(flake.get("passed_runs", 0))
flake_failed = int(flake.get("failed_runs", 0))
flake_cow = flake.get("cow") or {}

p8_res = {
    "passed": (
        flake_total == 8
        and bisect.get("first_bad_commit") == "c5"
        and bisect.get("last_good_commit") == "c4"
        and int(bisect.get("forks_executed", 99)) <= 4
        and policy_changed
    ),
    "flake_reproduced_both": (flake_passed > 0 and flake_failed > 0),
    "flake_total_runs": flake_total,
    "flake_passed_runs": flake_passed,
    "flake_failed_runs": flake_failed,
    "flake_rate": round(float(flake.get("flake_rate", 0)), 4),
    "wilson_low_95": round(float(flake.get("wilson_low_95", 0)), 4),
    "wilson_high_95": round(float(flake.get("wilson_high_95", 0)), 4),
    "flake_wall_ms": round(float(flake.get("total_wall_ms", 0)), 1),
    "flake_median_fork_ms": round(float(flake.get("median_fork_ms", 0)), 1),
    "flake_failure_point_id": flake.get("failure_point_id", ""),
    "flake_cow_dedup_ratio": round(float(flake_cow.get("dedup_ratio", 0)), 2),
    "flake_cow_rss_mb": round(float(flake_cow.get("total_rss_kb", 0)) / 1024.0, 2),
    "flake_cow_pss_mb": round(float(flake_cow.get("total_pss_kb", 0)) / 1024.0, 2),
    "bisect_total_candidates": int(bisect.get("total_candidates", 0)),
    "bisect_forks_executed": int(bisect.get("forks_executed", 0)),
    "bisect_last_good_commit": bisect.get("last_good_commit", ""),
    "bisect_first_bad_commit": bisect.get("first_bad_commit", ""),
    "bisect_wall_ms": round(float(bisect.get("total_wall_ms", 0)), 1),
    "bisect_last_good_point_id": bisect.get("last_good_point_id", ""),
    "bisect_first_bad_point_id": bisect.get("first_bad_point_id", ""),
    "bisect_diff_policy_changed": policy_changed,
}
pathlib.Path("${RESULTS_DIR}/proof8_flake_and_bisect.json").write_text(json.dumps(p8_res, indent=2) + "\n")
print("PROOF 8:", json.dumps(p8_res))

# Clean up Proof 8 temporary frozen Points
for pt in [p8_res["flake_failure_point_id"], p8_res["bisect_last_good_point_id"], p8_res["bisect_first_bad_point_id"]]:
    if pt:
        subprocess.run(["vx", "point", "remove", pt], capture_output=True)

if not p8_res["passed"]:
    sys.exit(1)
PYEOF

# Copy raw Proof 6/7/8 JSON snapshots + PG DB for diagnostics / demo
for fn in /tmp/kiln-p6-diff.json /tmp/kiln-p7-cold.json /tmp/kiln-p7-n*.json /tmp/kiln-p8-flake.json /tmp/kiln-p8-bisect.json /tmp/kiln-p8-bisect-diff.json; do
  if [ -f "$fn" ]; then
    cp "$fn" "$RESULTS_DIR/$(basename "$fn")"
  fi
done
rm -f "$PG_CFG_TMP" /tmp/kiln-p8-cands.json
echo "=== ALL v2 LIVE PROOFS (6, 7, 8) PASSED ==="
