#!/usr/bin/env bash
# Executes Proof 12 on real Virtax KVM (feat/v0.5.0-proof12-positioning):
#   Userspace post-fork PRNG & entropy isolation across forked PostgreSQL 16 + Valkey + ordersvc VMs
#   via HOOK_AFTER_START_FROM_POINT (post_fork_cmds) + Linux RNDRESEEDCRNG + pg_terminate_backend +
#   userspace setseed() + /dev/urandom & Go crypto/rand isolation (ZERO custom PostgreSQL C extensions).
#
#   Arm A (control, no post_fork_cmds): reproduces real PG16 pooled-backend PRNG twin-collision
#     (pre_fork_backend_reused == N, unique_pg_random_sequences == 1).
#   Arm B (reseeded, post_fork_cmds = ["sh /workspace/scripts/post_fork_reseed.sh"]):
#     recycles N/N pre-fork backends (pre_fork_backend_reused == 0) and achieves N/N unique natural
#     random(), setseed() random(), gen_random_uuid(), /dev/urandom, Go crypto/rand, and shard_nonce
#     with 0 custom PostgreSQL C extensions and full PG16 + Valkey integrity.
#
# Writes honest JSON artifact to ${KILN_RESULTS_DIR:-results/}/proof12_post_fork_prng_isolation.json.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${VIRTAX_WORK_DIR:-$HOME/virtax-one}"
RESULTS_DIR="${KILN_RESULTS_DIR:-$REPO_ROOT/results}"
V2_SESSION="${KILN_V2_SESSION:-/tmp/kiln-v2-session.env}"
P12_DB_CONTROL="/tmp/kiln-p12-control.db"
P12_DB_RESEED="/tmp/kiln-p12-reseed.db"
CFG_CONTROL="/tmp/kiln-p12-control.toml"
CFG_RESEED="/tmp/kiln-p12-reseed.toml"
P12_SEED_ROWS="${KILN_P12_SEED_ROWS:-1000}"
P12_WARM_KEYS="${KILN_P12_WARM_KEYS:-100}"
P12_SHARDS="${KILN_P12_SHARDS:-4}"

if [ -f "$WORK_DIR/virtax.env" ]; then
  # shellcheck disable=SC1091
  source "$WORK_DIR/virtax.env"
fi
if [ -f "$V2_SESSION" ]; then
  # shellcheck disable=SC1090
  source "$V2_SESSION"
fi

cleanup_v5() {
  rm -f "$CFG_CONTROL" "$CFG_RESEED" \
    "$P12_DB_CONTROL" "$P12_DB_CONTROL-wal" "$P12_DB_CONTROL-shm" \
    "$P12_DB_RESEED" "$P12_DB_RESEED-wal" "$P12_DB_RESEED-shm" \
    /tmp/kiln-p12-build-control.json /tmp/kiln-p12-build-reseed.json 2>/dev/null || \
    sudo -n rm -f "$CFG_CONTROL" "$CFG_RESEED" \
    "$P12_DB_CONTROL" "$P12_DB_CONTROL-wal" "$P12_DB_CONTROL-shm" \
    "$P12_DB_RESEED" "$P12_DB_RESEED-wal" "$P12_DB_RESEED-shm" \
    /tmp/kiln-p12-build-control.json /tmp/kiln-p12-build-reseed.json 2>/dev/null || true
  if [ "${KILN_KEEP_V2_SESSION:-0}" != "1" ]; then
    rm -f "$V2_SESSION" 2>/dev/null || sudo -n rm -f "$V2_SESSION" 2>/dev/null || true
  fi
}
trap cleanup_v5 EXIT

export PATH="$HOME/.local/bin:/usr/local/go/bin:$HOME/go/bin:$PATH"
mkdir -p "$RESULTS_DIR"
rm -f "$P12_DB_CONTROL" "$P12_DB_CONTROL-wal" "$P12_DB_CONTROL-shm" \
  "$P12_DB_RESEED" "$P12_DB_RESEED-wal" "$P12_DB_RESEED-shm"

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
      "KILN_STATE_DB=${KILN_STATE_DB:-$P12_DB_CONTROL}" \
      "KILN_VIRTAX_VERSION=${KILN_VIRTAX_VERSION:-v$VIRTAX_VER}" \
      "$KILN_BIN" "$@"
  else
    KILN_VIRTAX_VERSION="${KILN_VIRTAX_VERSION:-v$VIRTAX_VER}" "$KILN_BIN" "$@"
  fi
}

echo "=== [kiln live-prove-v5] Proof 12 arch=${GOARCH} kernel=${KERNEL_VER} virtax=${VIRTAX_VER} rows=${P12_SEED_ROWS} shards=${P12_SHARDS} ==="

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
  PG_TAR="/tmp/kiln-p12-pg-valkey-base.tar"
  rm -f "$PG_TAR"
  $DOCKER_BIN build -t kiln/pg-valkey-base:dev -f "$REPO_ROOT/examples/pg-valkey-ci/Dockerfile.base" "$REPO_ROOT/examples/pg-valkey-ci" 2>&1 | tee /tmp/kiln-live-p12-docker.log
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
sed "s|base_image = \"kiln/pg-valkey-base:dev\"|base_image = \"${PG_IMG_REF}\"|" "$PG_EX_DIR/kiln.toml" > "$CFG_CONTROL"
awk '
  { print }
  $0 == "workspace = \"/workspace\"" {
    print "post_fork_cmds = ["
    print "  \"sh /workspace/scripts/post_fork_reseed.sh\""
    print "]"
  }
' "$CFG_CONTROL" > "$CFG_RESEED"

echo "=== Proof 12a-build (Arm A control, no post_fork_cmds): SEED_ROWS=${P12_SEED_ROWS}, WARM_PRNG=1 ==="
KILN_STATE_DB="$P12_DB_CONTROL" run_kiln run -f "$CFG_CONTROL" --work-dir "$PG_EX_DIR" --state-db "$P12_DB_CONTROL" \
  --no-cache --skip-shards \
  --inject-file "bin/ordersvc=${ORDERSVC_BIN}" \
  --env "SEED_ROWS=${P12_SEED_ROWS}" \
  --env "WARM_KEYS=${P12_WARM_KEYS}" \
  --env "KILN_PG_PRE_CHECKPOINT=1" \
  --env "KILN_PG_SKIP_POST_SEED_HEALTH=1" \
  --env "KILN_PG_VACUUM_FREEZE=1" \
  --env "KILN_PG_WARM_PRNG=1" \
  --json-out /tmp/kiln-p12-build-control.json 2>&1 | tee /tmp/kiln-live-p12-build-control.log

echo "=== Proof 12b-build (Arm B reseeded, post_fork_cmds set): SEED_ROWS=${P12_SEED_ROWS}, WARM_PRNG=1 ==="
KILN_STATE_DB="$P12_DB_RESEED" run_kiln run -f "$CFG_RESEED" --work-dir "$PG_EX_DIR" --state-db "$P12_DB_RESEED" \
  --no-cache --skip-shards \
  --inject-file "bin/ordersvc=${ORDERSVC_BIN}" \
  --env "SEED_ROWS=${P12_SEED_ROWS}" \
  --env "WARM_KEYS=${P12_WARM_KEYS}" \
  --env "KILN_PG_PRE_CHECKPOINT=1" \
  --env "KILN_PG_SKIP_POST_SEED_HEALTH=1" \
  --env "KILN_PG_VACUUM_FREEZE=1" \
  --env "KILN_PG_WARM_PRNG=1" \
  --json-out /tmp/kiln-p12-build-reseed.json 2>&1 | tee /tmp/kiln-live-p12-build-reseed.log

python3 - <<PYEOF 2>&1 | tee /tmp/kiln-live-p12.log
import base64
import concurrent.futures
import json
import pathlib
import re
import shlex
import subprocess
import sys
import time
import urllib.request

N = int("${P12_SHARDS}")
SEED_ROWS = int("${P12_SEED_ROWS}")
WARM_KEYS = int("${P12_WARM_KEYS}")
DB_CONTROL = "${P12_DB_CONTROL}"
DB_RESEED = "${P12_DB_RESEED}"
ADMIN_TOK = "${KILN_ADMIN_TOKEN:-}"
PG_PATH = "/usr/local/bin:/usr/lib/postgresql/16/bin:/usr/bin:/bin"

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

def vm_http(mid, url, method="GET"):
    post = '--post-data="{}" ' if method.upper() == "POST" else ""
    cmd = f'wget -S -O /tmp/p12_b -T 12 {post}"{url}" 2>&1; echo "===BODY==="; cat /tmp/p12_b 2>/dev/null || true'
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

def guest_status_str(mid):
    _, st_resp = admin_req("POST", "/admin/v1/guest-call", {
        "machine_id": mid,
        "service": "kiln-guest",
        "method": "/kiln.guest.v1.Runner/Status",
        "request_b64": "",
    })
    raw = base64.b64decode(st_resp.get("response_b64", ""))
    return raw.decode("utf-8", errors="ignore")

def nonce_to_seed(nonce_hex):
    s = (nonce_hex or "")[:6].lower()
    if len(s) < 6:
        raise RuntimeError(f"shard_nonce too short for setseed: {nonce_hex!r}")
    val = (int(s, 16) / 16777215.0) * 1.999998 - 0.999999
    return f"{val:.6f}"

def probe_json(vm_id, path):
    st, body, out = vm_http(vm_id, f"http://127.0.0.1:8081{path}")
    if st != 200 or not body.startswith("{"):
        raise RuntimeError(f"VM {vm_id} {path} failed: status={st} body={body!r} out={out[-400:]!r}")
    return json.loads(body)

def rand_tuple(probe):
    vals = probe.get("pg_random") or []
    return tuple(round(float(x), 15) for x in vals)

ctrl_nodes = query_dag_nodes(DB_CONTROL)
reseed_nodes = query_dag_nodes(DB_RESEED)
ctrl_pt, ctrl_disk = find_build_node(ctrl_nodes)
reseed_pt, reseed_disk = find_build_node(reseed_nodes)

build_ctrl_ms = float(json.loads(pathlib.Path("/tmp/kiln-p12-build-control.json").read_text()).get("total_duration_ms", 0))
build_reseed_ms = float(json.loads(pathlib.Path("/tmp/kiln-p12-build-reseed.json").read_text()).get("total_duration_ms", 0))

created_vms = []
created_disks = []
created_nets = []
dag_points = [n.get("point_id") for n in (ctrl_nodes + reseed_nodes) if n.get("point_id")]
dag_disks = [n.get("boot_disk_id") for n in (ctrl_nodes + reseed_nodes) if n.get("boot_disk_id")]

def run_arm(label, build_pt, build_disk, build_ms, check_seeded=False):
    net_id = vx_json("network", "create", "--name", f"kiln-p12-{label}-net")["id"]
    created_nets.append(net_id)
    arm_disks = []
    arm_vms = []
    try:
        for i in range(N):
            d = vx_json("disk", "copy", build_disk, "--name", f"kiln-p12-{label}-d{i}")["id"]
            run(["vx", "disk", "wait", d])
            arm_disks.append(d)
            created_disks.append(d)
        for i in range(N):
            vm = vx_json("machine", "create", arm_disks[i], "--point", build_pt, "--net", f"eth0={net_id}", "--name", f"kiln-p12-{label}-s{i}")["id"]
            arm_vms.append(vm)
            created_vms.append(vm)
        for vm in arm_vms:
            wait_phase(vm, "running")
        for vm in arm_vms:
            run(["vx", "machine", "egress", vm, "eth0", "--rule", "allow 169.254.169.254/32", "--rule", "deny 0.0.0.0/0"])
        time.sleep(1.0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=N) as ex:
            statuses = list(ex.map(guest_status_str, arm_vms))
        with concurrent.futures.ThreadPoolExecutor(max_workers=N) as ex:
            probes = list(ex.map(lambda vm: probe_json(vm, "/prng-probe"), arm_vms))

        pre_pids = [int(p.get("pre_fork_pg_pid") or 0) for p in probes]
        pre_fork_pid = pre_pids[0] if pre_pids and all(x == pre_pids[0] and x > 0 for x in pre_pids) else (pre_pids[0] if pre_pids else 0)
        obs_pids = [int(p.get("pg_backend_pid") or 0) for p in probes]
        reused = sum(1 for pid in obs_pids if pre_fork_pid > 0 and pid == pre_fork_pid)

        rand_seqs = [rand_tuple(p) for p in probes]
        uuids = [p.get("pg_uuid", "") for p in probes]
        urandoms = [p.get("urandom_hex", "") for p in probes]
        tokens = [p.get("app_crypto_hex", "") for p in probes]
        nonces = [p.get("shard_nonce", "") for p in probes]
        attempts = [int(p.get("attempts") or 0) for p in probes]

        crng_reseeded_count = sum(1 for s in statuses if "crng_reseeded=true" in s)
        post_fork_hook_ok_count = sum(1 for s in statuses if "post_fork pg_terminated=" in s)
        pg_terminated_total = sum(int((p.get("post_fork_reseed") or {}).get("pg_terminated") or 0) for p in probes)
        hook_samples = re.findall(r"gen=\\d+[^\\x00-\\x1f]{0,220}", statuses[0]) if statuses else []

        seeded_seqs = []
        all_health_ok = False
        all_integrity_ok = False
        custom_pg_c_extensions = -1
        if check_seeded:
            if post_fork_hook_ok_count < N or pg_terminated_total < N:
                print(f"DIAG statuses[0] printable: {re.findall(r'[\\x20-\\x7e]{4,}', statuses[0]) if statuses else []}")
                print(f"DIAG probes[0]: {json.dumps(probes[0] if probes else {})}")
            def run_seeded(vm_probe):
                vm, p = vm_probe
                seed = nonce_to_seed(p.get("shard_nonce", ""))
                return probe_json(vm, f"/prng-probe?seed={seed}")
            with concurrent.futures.ThreadPoolExecutor(max_workers=N) as ex:
                s_probes = list(ex.map(run_seeded, zip(arm_vms, probes)))
            seeded_seqs = [rand_tuple(p) for p in s_probes]
            with concurrent.futures.ThreadPoolExecutor(max_workers=N) as ex:
                healths = list(ex.map(lambda vm: probe_json(vm, "/health"), arm_vms))
            with concurrent.futures.ThreadPoolExecutor(max_workers=N) as ex:
                integrities = list(ex.map(lambda vm: probe_json(vm, "/integrity"), arm_vms))
            all_health_ok = all(h.get("ok") is True for h in healths)
            all_integrity_ok = all(it.get("ok") is True and it.get("integrity") == "ok" for it in integrities)
            ext_sql = "SELECT count(*) FROM pg_extension WHERE extname <> 'plpgsql';"
            ext_r = vm_exec(
                arm_vms[0],
                f"echo {shlex.quote(ext_sql)} | su -s /bin/sh postgres -c 'PATH={PG_PATH} psql -U postgres -d kiln -tA -v ON_ERROR_STOP=1'",
                check=True,
            )
            custom_pg_c_extensions = int((ext_r.stdout or "").strip() or "0")

        res = {
            "label": label,
            "build_point_id": build_pt,
            "build_disk_id": build_disk,
            "build_duration_ms": round(build_ms, 1),
            "shard_count": N,
            "pre_fork_pg_pid": pre_fork_pid,
            "observed_pg_pids": obs_pids,
            "pre_fork_backend_reused": reused,
            "probe_attempts": attempts,
            "unique_pg_random_sequences": len(set(s for s in rand_seqs if len(s) == 3)),
            "unique_setseed_sequences": len(set(s for s in seeded_seqs if len(s) == 3)) if check_seeded else 0,
            "unique_pg_uuids": len(set(u for u in uuids if u)),
            "unique_urandom_hex": len(set(u for u in urandoms if u)),
            "unique_app_tokens": len(set(t for t in tokens if t)),
            "unique_shard_nonces": len(set(n for n in nonces if n)),
            "crng_reseeded_count": crng_reseeded_count,
            "post_fork_hook_ok_count": post_fork_hook_ok_count,
            "pg_terminated_total": pg_terminated_total,
            "hook_detail_samples": hook_samples,
            "sample_pg_random": [list(s) for s in rand_seqs],
        }
        if check_seeded:
            res["all_health_ok"] = all_health_ok
            res["all_integrity_ok"] = all_integrity_ok
            res["custom_pg_c_extensions"] = custom_pg_c_extensions
            res["sample_setseed_random"] = [list(s) for s in seeded_seqs]
        return res
    finally:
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

try:
    print("=== Proof 12a: Running Arm A (control, no post_fork_cmds) ===")
    arm_a = run_arm("control", ctrl_pt, ctrl_disk, build_ctrl_ms, check_seeded=False)
    print("ARM A:", json.dumps(arm_a))

    print("=== Proof 12b: Running Arm B (userspace post_fork_cmds reseed) ===")
    arm_b = run_arm("reseed", reseed_pt, reseed_disk, build_reseed_ms, check_seeded=True)
    print("ARM B:", json.dumps(arm_b))

    p12_res = {
        "passed": (
            arm_a["pre_fork_pg_pid"] > 0
            and arm_a["pre_fork_backend_reused"] == N
            and arm_a["unique_pg_random_sequences"] == 1
            and arm_b["pre_fork_pg_pid"] > 0
            and arm_b["pre_fork_backend_reused"] == 0
            and arm_b["unique_pg_random_sequences"] == N
            and arm_b["unique_setseed_sequences"] == N
            and arm_b["unique_pg_uuids"] == N
            and arm_b["unique_urandom_hex"] == N
            and arm_b["unique_app_tokens"] == N
            and arm_b["unique_shard_nonces"] == N
            and arm_b["post_fork_hook_ok_count"] == N
            and arm_b["pg_terminated_total"] >= N
            and arm_b["all_health_ok"] is True
            and arm_b["all_integrity_ok"] is True
            and arm_b["custom_pg_c_extensions"] == 0
        ),
        "env": {"virtax_version": "${VIRTAX_VER}", "arch": "${GOARCH}", "kernel": "${KERNEL_VER}"},
        "mechanism": "HOOK_AFTER_START_FROM_POINT post_fork_cmds + RNDRESEEDCRNG + pg_terminate_backend + userspace setseed() (zero custom PG C extensions)",
        "seed_rows": SEED_ROWS,
        "warm_keys": WARM_KEYS,
        "shard_count": N,
        "control": arm_a,
        "reseeded": arm_b,
    }
    pathlib.Path("${RESULTS_DIR}/proof12_post_fork_prng_isolation.json").write_text(json.dumps(p12_res, indent=2) + "\n")
    print("PROOF 12:", json.dumps(p12_res))
    if not p12_res["passed"]:
        sys.exit(1)
finally:
    print("=== Proof 12f: Cleaning up all Proof 12 temporary Points, disks, and networks ===")
    stop_and_remove_vms(created_vms)
    remove_points(dag_points)
    remove_disks(created_disks + dag_disks)
    for net in created_nets:
        run(["vx", "network", "remove", net], check=False)
PYEOF

echo "=== PROOF 12 COMPLETE ==="
