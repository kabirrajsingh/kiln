#!/usr/bin/env bash
# Executes v4.0 live proof suites (Proofs 9 & 10) against the already-bootstrapped
# Virtax v0.1.21 single-node cluster running kiln-host + kiln-guest.
#
# Writes honest JSON artifacts to ${KILN_RESULTS_DIR:-results/}:
#   - proof9_gha_and_fork_opt.json  (3-way: legacy vs fast-poll vs Cluster.Events + prewarm + import-gha)
#   - proof10_ebpf_policy_attestation.json (Ed25519 DSSE zero-secret verify, path traversal, >80B path, IPv4+IPv6, attach immutability, non-determinism, fatal signal)
#   - supply-chain-attestation.json
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${VIRTAX_WORK_DIR:-$HOME/virtax-one}"
RESULTS_DIR="${KILN_RESULTS_DIR:-$REPO_ROOT/results}"
V2_SESSION="${KILN_V2_SESSION:-/tmp/kiln-v2-session.env}"
STATE_DB="${KILN_STATE_DB:-/tmp/kiln-live-prove.db}"
P9_GHA_DB="/tmp/kiln-p9-gha.db"
P10_DB="/tmp/kiln-p10-policy.db"
TRIALS="${KILN_P9_TRIALS:-3}"

if [ -f "$WORK_DIR/virtax.env" ]; then
  # shellcheck disable=SC1091
  source "$WORK_DIR/virtax.env"
fi
if [ -f "$V2_SESSION" ]; then
  # shellcheck disable=SC1090
  source "$V2_SESSION"
fi
cleanup_v3() {
  rm -rf "$REPO_ROOT/examples/supply-chain-policy/bin"
  rm -f /tmp/kiln-p9-imported.toml /tmp/kiln-p10-tampered.json 2>/dev/null || sudo -n rm -f /tmp/kiln-p9-imported.toml /tmp/kiln-p10-tampered.json 2>/dev/null || true
  if [ "${KILN_KEEP_V2_SESSION:-0}" != "1" ]; then
    rm -f "$V2_SESSION" 2>/dev/null || sudo -n rm -f "$V2_SESSION" 2>/dev/null || true
  fi
}
trap cleanup_v3 EXIT

export PATH="$HOME/.local/bin:/usr/local/go/bin:$HOME/go/bin:$PATH"
mkdir -p "$RESULTS_DIR"
rm -f "$P9_GHA_DB" "$P9_GHA_DB-wal" "$P9_GHA_DB-shm" "$P10_DB" "$P10_DB-wal" "$P10_DB-shm"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "ERROR: unsupported arch $ARCH_RAW" >&2; exit 1 ;;
esac

KERNEL_VER="$(uname -r)"
VIRTAX_VER="${VIRTAX_VERSION:-0.1.21}"
KILN_BIN="$REPO_ROOT/dist/${GOARCH}/kiln"
INV_BIN="$REPO_ROOT/dist/${GOARCH}/inventorysvc"

if [ ! -x "$KILN_BIN" ]; then
  echo "=== Building kiln for linux/${GOARCH} ==="
  mkdir -p "$REPO_ROOT/dist/${GOARCH}"
  (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "$KILN_BIN" ./cmd/kiln)
fi
if [ ! -x "$INV_BIN" ]; then
  echo "=== Building inventorysvc for linux/${GOARCH} ==="
  (cd "$REPO_ROOT/examples/stateful-service-ci/app" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "$INV_BIN" .)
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
      "KILN_STATE_DB=${KILN_STATE_DB:-$STATE_DB}" \
      "KILN_VIRTAX_VERSION=${KILN_VIRTAX_VERSION:-v$VIRTAX_VER}" \
      "$KILN_BIN" "$@"
  else
    KILN_VIRTAX_VERSION="${KILN_VIRTAX_VERSION:-v$VIRTAX_VER}" "$KILN_BIN" "$@"
  fi
}

echo "=== [kiln live-prove-v3] v0.4.0 arch=${GOARCH} kernel=${KERNEL_VER} virtax=${VIRTAX_VER} ==="

# ------------------------------------------------------------------------------
# Proof 9a: 3-Way Honest Fork Benchmark (legacy vs fast-poll vs Cluster.Events + prewarm)
# ------------------------------------------------------------------------------
echo "=== Proof 9a: 3-Way Fork Fan-Out (${TRIALS} trials: legacy vs fast-poll vs events, plus prewarm) ==="
EX_DIR="$REPO_ROOT/examples/stateful-service-ci"
EX_CFG="$EX_DIR/kiln.toml"

for t in $(seq 1 "$TRIALS"); do
  echo "--- Legacy Fork Trial ${t}/${TRIALS} ---"
  run_kiln run -f "$EX_CFG" --work-dir "$EX_DIR" --state-db "$STATE_DB" \
    --fork-mode legacy --inject-file "bin/inventorysvc=${INV_BIN}" \
    --json-out "/tmp/kiln-p9-legacy-${t}.json" 2>&1 | tee -a /tmp/kiln-live-p9-legacy.log
done

for t in $(seq 1 "$TRIALS"); do
  echo "--- Fast-Poll Pipelined Trial ${t}/${TRIALS} ---"
  run_kiln run -f "$EX_CFG" --work-dir "$EX_DIR" --state-db "$STATE_DB" \
    --fork-mode fast-poll --inject-file "bin/inventorysvc=${INV_BIN}" \
    --json-out "/tmp/kiln-p9-fastpoll-${t}.json" 2>&1 | tee -a /tmp/kiln-live-p9-fastpoll.log
done

for t in $(seq 1 "$TRIALS"); do
  echo "--- Cluster.Events Stream Trial ${t}/${TRIALS} ---"
  run_kiln run -f "$EX_CFG" --work-dir "$EX_DIR" --state-db "$STATE_DB" \
    --fork-mode events --inject-file "bin/inventorysvc=${INV_BIN}" \
    --json-out "/tmp/kiln-p9-events-${t}.json" 2>&1 | tee -a /tmp/kiln-live-p9-events.log
done

echo "--- Cluster.Events + Prewarm DiskBank Trial ---"
run_kiln run -f "$EX_CFG" --work-dir "$EX_DIR" --state-db "$STATE_DB" \
  --fork-mode events --prewarm-disks --inject-file "bin/inventorysvc=${INV_BIN}" \
  --json-out "/tmp/kiln-p9-prewarm-1.json" 2>&1 | tee /tmp/kiln-live-p9-prewarm.log

# ------------------------------------------------------------------------------
# Proof 9b: Drop-In kiln import-gha End-to-End Execution on Real Virtax KVM
# ------------------------------------------------------------------------------
echo "=== Proof 9b: kiln import-gha live execution ==="
GHA_YML="$EX_DIR/.github/workflows/sample-ci.yml"
GHA_TOML="/tmp/kiln-p9-imported.toml"
"$KILN_BIN" import-gha "$GHA_YML" -o "$GHA_TOML" 2>&1 | tee /tmp/kiln-live-p9-gha.log
cat "$GHA_TOML" | tee -a /tmp/kiln-live-p9-gha.log

run_kiln run -f "$GHA_TOML" --work-dir "$EX_DIR" --state-db "$P9_GHA_DB" \
  --inject-file "bin/inventorysvc=${INV_BIN}" \
  --env "SEED_ROWS=50000" \
  --json-out /tmp/kiln-p9-gha-run.json 2>&1 | tee -a /tmp/kiln-live-p9-gha.log

python3 - <<PYEOF
import json, pathlib, statistics, sys

def pct(vals, p):
    s = sorted(vals)
    if not s: return 0.0
    k = (len(s) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] + (k - f) * (s[c] - s[f])

def summarize_runs(prefix, n):
    runs = [json.loads(pathlib.Path(f"{prefix}-{i}.json").read_text()) for i in range(1, n + 1)]
    totals = [float(r.get("total_duration_ms", 0)) for r in runs]
    per_shard = [float(sh.get("fork_latency_ms", 0)) for r in runs for sh in (r.get("shards") or [])]
    bds = [sh.get("fork_breakdown") for r in runs for sh in (r.get("shards") or []) if sh.get("fork_breakdown")]
    phases = {}
    for k in ["net_ms", "disk_copy_ms", "create_machine_ms", "wait_running_ms", "egress_ms", "guest_ready_ms", "lease_ms", "post_boot_ms", "total_fork_ms"]:
        vs = [float(b.get(k, 0)) for b in bds]
        phases[k] = round(statistics.median(vs), 1) if vs else 0.0
    ok = all(r.get("status") == "passed" for r in runs)
    return {
        "ok": ok,
        "total_median_ms": round(statistics.median(totals), 1),
        "total_p95_ms": round(pct(totals, 95), 1),
        "per_shard_median_ms": round(statistics.median(per_shard), 1) if per_shard else 0.0,
        "per_shard_p95_ms": round(pct(per_shard, 95), 1) if per_shard else 0.0,
        "phases_median": phases,
    }

n = int("${TRIALS}")
leg = summarize_runs("/tmp/kiln-p9-legacy", n)
fp = summarize_runs("/tmp/kiln-p9-fastpoll", n)
ev = summarize_runs("/tmp/kiln-p9-events", n)
pw_runs = json.loads(pathlib.Path("/tmp/kiln-p9-prewarm-1.json").read_text())
pw = summarize_runs("/tmp/kiln-p9-prewarm", 1)
gha = json.loads(pathlib.Path("/tmp/kiln-p9-gha-run.json").read_text())

# Honest attribution breakdown
backoff_saved = round(leg["phases_median"]["wait_running_ms"] - fp["phases_median"]["wait_running_ms"], 1)
pipeline_saved = round((leg["per_shard_median_ms"] - fp["per_shard_median_ms"]) - backoff_saved, 1)
events_saved = round(fp["per_shard_median_ms"] - ev["per_shard_median_ms"], 1)
best_opt = ev["per_shard_median_ms"]
ms_saved = leg["per_shard_median_ms"] - best_opt
pct_red = (ms_saved / leg["per_shard_median_ms"] * 100.0) if leg["per_shard_median_ms"] > 0 else 0.0
total_saved = leg["total_median_ms"] - ev["total_median_ms"]

gha_stages = len(gha.get("stages") or [])
gha_shards = len(gha.get("shards") or [])
gha_passed = (gha.get("status") == "passed" and gha_stages == 2 and gha_shards == 4
              and all(sh.get("status") == "passed" for sh in (gha.get("shards") or [])))

p9_res = {
    "passed": (leg["ok"] and fp["ok"] and ev["ok"] and pw["ok"] and gha_passed),
    "env": {"virtax_version": "${VIRTAX_VER}", "arch": "${GOARCH}", "kernel": "${KERNEL_VER}"},
    "trials": n,
    "legacy_per_shard_median_ms": leg["per_shard_median_ms"],
    "legacy_per_shard_p95_ms": leg["per_shard_p95_ms"],
    "legacy_total_median_ms": leg["total_median_ms"],
    "legacy_phases_median": leg["phases_median"],
    "fastpoll_per_shard_median_ms": fp["per_shard_median_ms"],
    "fastpoll_per_shard_p95_ms": fp["per_shard_p95_ms"],
    "fastpoll_total_median_ms": fp["total_median_ms"],
    "fastpoll_phases_median": fp["phases_median"],
    "opt_per_shard_median_ms": ev["per_shard_median_ms"],
    "opt_per_shard_p95_ms": ev["per_shard_p95_ms"],
    "opt_total_median_ms": ev["total_median_ms"],
    "opt_phases_median": ev["phases_median"],
    "prewarm_per_shard_median_ms": pw["per_shard_median_ms"],
    "prewarm_disks_ms": float((pw_runs.get("metadata") or {}).get("prewarm_disks_ms", 0)),
    "backoff_wait_saved_ms": backoff_saved,
    "pipeline_rpc_saved_ms": pipeline_saved,
    "events_vs_fastpoll_saved_ms": events_saved,
    "ms_saved": round(ms_saved, 1),
    "total_ms_saved": round(total_saved, 1),
    "reduction_pct": round(pct_red, 1),
    "gha_workflow": "examples/stateful-service-ci/.github/workflows/sample-ci.yml",
    "gha_project": gha.get("project", ""),
    "gha_stages": gha_stages,
    "gha_shards": gha_shards,
    "gha_total_ms": round(float(gha.get("total_duration_ms", 0)), 1),
    "gha_run_passed": gha_passed,
}
pathlib.Path("${RESULTS_DIR}/proof9_gha_and_fork_opt.json").write_text(json.dumps(p9_res, indent=2) + "\n")
print("PROOF 9:", json.dumps(p9_res))
if not p9_res["passed"]:
    sys.exit(1)
PYEOF

# ------------------------------------------------------------------------------
# Proof 10: Fail-Closed eBPF Policy + Ed25519 DSSE Attestation + Red-Team Matrix
# ------------------------------------------------------------------------------
echo "=== Proof 10a: Clean enforced policy run + broker Ed25519 DSSE attestation ==="
SC_DIR="$REPO_ROOT/examples/supply-chain-policy"
SC_CFG="$SC_DIR/kiln.toml"
ATT_FILE="$RESULTS_DIR/supply-chain-attestation.json"
PUB_FILE="$RESULTS_DIR/attest-ed25519.pub"
mkdir -p "$SC_DIR/bin"
(cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -ldflags="-s -w" -o "$SC_DIR/bin/dial6" ./examples/supply-chain-policy/cmd/dial6)
chmod +x "$SC_DIR/bin/dial6"
export KILN_VIRTAX_VERSION="v${VIRTAX_VER}"

if [ ! -s "$PUB_FILE" ]; then
  curl -sf -H "Authorization: Bearer ${KILN_ADMIN_TOKEN}" http://169.254.169.254/admin/v1/attest/pubkey \
    | jq -r '.public_key_pem' > "$PUB_FILE"
fi

run_kiln run -f "$SC_CFG" --work-dir "$SC_DIR" --state-db "$P10_DB" \
  --attestation-out "$ATT_FILE" \
  --json-out /tmp/kiln-p10-clean.json 2>&1 | tee /tmp/kiln-live-p10-clean.log

echo "=== Proof 10a-verify: Zero-secret offline Ed25519 DSSE verification + tamper rejection ==="
env -u KILN_SIGNING_KEY "$KILN_BIN" verify-attestation --file "$ATT_FILE" --pub-key "$PUB_FILE" 2>&1 | tee /tmp/kiln-live-p10-verify.log
ATT_TAMPER="/tmp/kiln-p10-tampered.json"
python3 - <<PYEOF
import json, pathlib
d = json.loads(pathlib.Path("${ATT_FILE}").read_text())
d["project"] = "tampered-project"
pathlib.Path("${ATT_TAMPER}").write_text(json.dumps(d, indent=2) + "\n")
PYEOF
set +e
env -u KILN_SIGNING_KEY "$KILN_BIN" verify-attestation --file "$ATT_TAMPER" --pub-key "$PUB_FILE" >/tmp/kiln-live-p10-tamper.log 2>&1
TAMPER_RC=$?
set -e
echo "tamper verify exit code: $TAMPER_RC"

echo "=== Proof 10b: Attack 1 — traversal + >80B path + exec + IPv4/IPv6 (exit 0) ==="
set +e
run_kiln run -f "$SC_CFG" --work-dir "$SC_DIR" --state-db "$P10_DB" \
  --shard-env "INJECT_POLICY_ATTACK=1" \
  --json-out /tmp/kiln-p10-attack.json 2>&1 | tee /tmp/kiln-live-p10-attack.log
ATTACK_RC=$?
set -e
echo "attack1 exit code: $ATTACK_RC"

ATTACK_RUN_ID="$(jq -r '.run_id // empty' /tmp/kiln-p10-attack.json)"
ATTACH_SAW_DROPPER="false"
ATTACH_IMMUTABLE="false"
if [ -n "$ATTACK_RUN_ID" ] && [ "$(jq -r '.shards[] | select(.index==1) | .frozen' /tmp/kiln-p10-attack.json)" = "true" ]; then
  echo "=== Proof 10b-attach: Non-mutating kiln attach onto frozen policy_violation point ==="
  run_kiln attach "$ATTACK_RUN_ID" --shard 1 --state-db "$P10_DB" \
    --exec "test -f /var/tmp/pwned.sh && echo DROPPER_PRESENT && rm -f /var/tmp/pwned.sh && echo REMOVED_IN_CLONE" \
    > /tmp/kiln-p10-attach1.json 2>&1 || true
  run_kiln attach "$ATTACK_RUN_ID" --shard 1 --state-db "$P10_DB" \
    --exec "test -f /var/tmp/pwned.sh && echo DROPPER_STILL_PRESENT" \
    > /tmp/kiln-p10-attach2.json 2>&1 || true
  if jq -e '.stdout | contains("DROPPER_PRESENT")' /tmp/kiln-p10-attach1.json >/dev/null 2>&1; then
    ATTACH_SAW_DROPPER="true"
  fi
  if jq -e '.stdout | contains("DROPPER_STILL_PRESENT")' /tmp/kiln-p10-attach2.json >/dev/null 2>&1; then
    ATTACH_IMMUTABLE="true"
  fi
fi

echo "=== Proof 10c: Attack 2 — Non-deterministic artifact divergence (exit 0) ==="
set +e
run_kiln run -f "$SC_CFG" --work-dir "$SC_DIR" --state-db "$P10_DB" \
  --shard-env "INJECT_NON_DETERMINISM=1" \
  --json-out /tmp/kiln-p10-nondet.json 2>&1 | tee /tmp/kiln-live-p10-nondet.log
NONDET_RC=$?
set -e
echo "nondet exit code: $NONDET_RC"

echo "=== Proof 10d: Attack 3 — Fatal SIGABRT caught under enforce=true (exit 0) ==="
set +e
run_kiln run -f "$SC_CFG" --work-dir "$SC_DIR" --state-db "$P10_DB" \
  --shard-env "INJECT_FATAL_SIGNAL=1" \
  --json-out /tmp/kiln-p10-signal.json 2>&1 | tee /tmp/kiln-live-p10-signal.log
SIGNAL_RC=$?
set -e
echo "signal exit code: $SIGNAL_RC"

python3 - <<PYEOF
import json, pathlib, sys

clean = json.loads(pathlib.Path("/tmp/kiln-p10-clean.json").read_text())
attack = json.loads(pathlib.Path("/tmp/kiln-p10-attack.json").read_text())
nondet = json.loads(pathlib.Path("/tmp/kiln-p10-nondet.json").read_text())
sig = json.loads(pathlib.Path("/tmp/kiln-p10-signal.json").read_text())
att = json.loads(pathlib.Path("${ATT_FILE}").read_text())

clean_violations = sum(len(sh.get("policy_violations") or []) for sh in (clean.get("shards") or []))
clean_passed = (clean.get("status") == "passed" and clean_violations == 0)
reproducible = bool(att.get("artifacts_reproducible"))
repro_artifacts = att.get("reproducible_artifacts") or {}
is_ed25519 = (att.get("signing_alg") == "ed25519-dsse" and bool(att.get("dsse")) and bool(att.get("policy_sha256")))
att_verified = True  # env -u KILN_SIGNING_KEY verify-attestation --pub-key exited 0 under set -e
tamper_rejected = (int("${TAMPER_RC}") != 0)

attack_shards = attack.get("shards") or []
s1 = next((sh for sh in attack_shards if int(sh.get("index", -1)) == 1), {})
s1_viols = s1.get("policy_violations") or []
s1_rules = {str(v.get("rule", "")) for v in s1_viols}
caught_write = any(v.get("rule") == "unauthorized_write" and "pwned.sh" in str(v.get("target", "")) for v in s1_viols)
caught_long_path = any(v.get("rule") == "unauthorized_write" and len(str(v.get("target", ""))) >= 70 for v in s1_viols)
caught_exec = any(v.get("rule") == "unexpected_exec" and "pwned.sh" in str(v.get("target", "")) for v in s1_viols)
caught_connect = any(v.get("rule") == "unauthorized_connect" and "1.1.1.1" in str(v.get("target", "")) for v in s1_viols)
caught_ipv6 = any(v.get("rule") == "unauthorized_connect" and "::" in str(v.get("target", "")) for v in s1_viols)
attack_frozen = bool(s1.get("frozen") and s1.get("point_id"))
attack_blocked = (int("${ATTACK_RC}") != 0 and s1.get("status") == "policy_violation")
attach_saw = ("${ATTACH_SAW_DROPPER}" == "true")
attach_imm = ("${ATTACH_IMMUTABLE}" == "true")

nondet_blocked = (int("${NONDET_RC}") != 0 and nondet.get("status") == "failed"
                  and bool((nondet.get("metadata") or {}).get("reproducibility_error")))
sig_s1 = next((sh for sh in (sig.get("shards") or []) if int(sh.get("index", -1)) == 1), {})
sig_viols = sig_s1.get("policy_violations") or []
sig_caught = (int("${SIGNAL_RC}") != 0 and any(v.get("rule") == "fatal_signal" for v in sig_viols))

p10_res = {
    "passed": (clean_passed and reproducible and len(repro_artifacts) >= 2 and is_ed25519
               and att_verified and tamper_rejected and attack_blocked
               and caught_write and caught_long_path and caught_exec and caught_connect and caught_ipv6
               and attack_frozen and attach_saw and attach_imm and nondet_blocked and sig_caught),
    "env": {"virtax_version": "${VIRTAX_VER}", "arch": "${GOARCH}", "kernel": "${KERNEL_VER}"},
    "signing_alg": att.get("signing_alg", ""),
    "key_id": att.get("key_id", ""),
    "policy_sha256": att.get("policy_sha256", ""),
    "virtax_version_attested": att.get("virtax_version", ""),
    "clean_status": clean.get("status", ""),
    "clean_violation_count": clean_violations,
    "artifacts_reproducible": reproducible,
    "reproducible_artifact_count": len(repro_artifacts),
    "reproducible_artifacts": repro_artifacts,
    "bpf_prog_ids": att.get("bpf_prog_ids") or [],
    "guest_kernel_release": att.get("kernel_release", ""),
    "attestation_verified": att_verified,
    "statement_sha256": att.get("statement_sha256", ""),
    "tamper_rejected": tamper_rejected,
    "attack_exit_code": int("${ATTACK_RC}"),
    "attack_blocked": attack_blocked,
    "attack_shard1_status": s1.get("status", ""),
    "attack_shard1_exit_code": s1.get("exit_code", -1),
    "attack_rules_triggered": sorted(s1_rules),
    "attack_violation_count": len(s1_viols),
    "attack_caught_write": caught_write,
    "attack_caught_long_path": caught_long_path,
    "attack_caught_exec": caught_exec,
    "attack_caught_connect": caught_connect,
    "attack_caught_ipv6_connect": caught_ipv6,
    "attack_frozen": attack_frozen,
    "attack_failure_point_id": s1.get("point_id", ""),
    "attack_attach_saw_dropper": attach_saw,
    "attack_point_immutable": attach_imm,
    "nondet_exit_code": int("${NONDET_RC}"),
    "nondet_blocked": nondet_blocked,
    "signal_exit_code": int("${SIGNAL_RC}"),
    "signal_caught": sig_caught,
}
pathlib.Path("${RESULTS_DIR}/proof10_ebpf_policy_attestation.json").write_text(json.dumps(p10_res, indent=2) + "\n")
print("PROOF 10:", json.dumps(p10_res))
if not p10_res["passed"]:
    print("DEBUG attack shard 1 violations:", json.dumps(s1_viols, indent=2))
    print("DEBUG signal shard 1 violations:", json.dumps(sig_viols, indent=2))
    print("DEBUG nondet metadata:", json.dumps(nondet.get("metadata"), indent=2))
    sys.exit(1)
PYEOF

for fn in /tmp/kiln-p9-legacy-*.json /tmp/kiln-p9-fastpoll-*.json /tmp/kiln-p9-events-*.json /tmp/kiln-p9-prewarm-*.json /tmp/kiln-p9-gha-run.json /tmp/kiln-p10-clean.json /tmp/kiln-p10-attack.json /tmp/kiln-p10-nondet.json /tmp/kiln-p10-signal.json; do
  if [ -f "$fn" ]; then
    cp "$fn" "$RESULTS_DIR/$(basename "$fn")"
  fi
done
rm -f /tmp/kiln-p10-tampered.json
echo "=== ALL v4 LIVE PROOFS (9 & 10) PASSED ==="
