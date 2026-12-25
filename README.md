# kiln

[![Unit Tests & Cross-Build](https://github.com/kabirrajsingh/kiln/actions/workflows/unit.yml/badge.svg)](https://github.com/kabirrajsingh/kiln/actions/workflows/unit.yml)
[![Live E2E Proofs on Real Virtax v0.1.20 (x86_64 KVM)](https://github.com/kabirrajsingh/kiln/actions/workflows/live.yml/badge.svg)](https://github.com/kabirrajsingh/kiln/actions/workflows/live.yml)

**Build once. Fork live PostgreSQL 16 + Valkey + app RAM across *N* isolated [Virtax](https://virtax.dev) microVMs. Trace every shard from inside the guest kernel with zero-BTF eBPF. Freeze, diff, bisect, flake-check, and interactively attach to failures without mutating evidence.**

`kiln v3.0` (`v0.3.0`) is a fork-tree CI/CD, chaos-repro, kernel-forensics, and supply-chain-policy engine built natively on **Virtax `v0.1.20`** with **zero patches to `boxd-sh/virtax`**. It uses all four Virtax primitives (`Machine`, `Disk`, `Network` with eBPF zero-egress rules, and `Point` + `Pin`), both native extension mechanisms (`[[cluster.host_services]]` and `[[cluster.guest_services]]` with all three lifecycle hooks), Virtax Secret Stores, Registry Credentials, and a direct Go gRPC Control API client.

Built for the **Virtax Holiday Hackathon** (December 21, 2026 – January 2, 2027). Everything in this repository was written during the hackathon.

> **Narrated Demo Video (`v0.3.0`, 1080p H.264 + AAC stereo):** [`demo/kiln-demo-v3.mp4`](demo/kiln-demo-v3.mp4) (also attached to the [`v0.3.0` GitHub Release](https://github.com/kabirrajsingh/kiln/releases/tag/v0.3.0)) · **Sample zero-CDN forensic HTML report:** [`docs/forensic-report-sample.html`](docs/forensic-report-sample.html) · **Sample PR comment:** [`docs/forensic-pr-comment.md`](docs/forensic-pr-comment.md) · **Signed HMAC attestation:** [`docs/supply-chain-attestation.json`](docs/supply-chain-attestation.json)

### Verify in 60 Seconds (No Cluster Required)

```bash
go test -race ./...
python3 scripts/generate-results-table.py --check
python3 scripts/generate-charts.py --check
jq '{project, policy_enforced, policy_passed, artifacts_reproducible, statement_sha256}' docs/supply-chain-attestation.json
```

---

## Architecture

![kiln v3.0 End-to-End Architecture](docs/architecture.svg)

---

## Live Results (Measured on Real Virtax `v0.1.20`, `x86_64` KVM)

Every figure below is generated strictly from raw machine JSON under [`results/`](results/) by [`scripts/generate-results-table.py`](scripts/generate-results-table.py) and [`scripts/generate-charts.py`](scripts/generate-charts.py), and enforced in CI with `--check`. Measured on real `x86_64` KVM (`ubuntu-26.04`, 4 vCPU, 15 GiB RAM, kernel `7.0.0-1024-azure`) in [CI run `51825199049`](https://github.com/kabirrajsingh/kiln/actions/runs/51825199049).

<!-- KILN_RESULTS_START -->
**Environment:** Virtax `0.1.20` · `amd64` · kernel `7.0.0-1024-azure` · trials: `3`

| Proof | Metric | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| 1. Fork Speedup | Cold uncached run (4 parallel shards) | 7.77 s (4.90x slower than warm fork) | PASS |
| 1. Fork Speedup | Cold sequential baseline (synthesized from 1 run) | 11.17 s (7.04x slower than warm fork) | PASS |
| 1. Fork Speedup | Warm-deps build-only (1 run, shards skipped) | 1.89 s | PASS |
| 1. Fork Speedup | 4-shard parallel fork from Build Point (median / p95) | 1.59 s / 1.59 s | PASS |
| 1. Fork Latency | Per-shard fork-to-ready (median / p95) | 604 ms / 686 ms | PASS |
| 1. CoW Memory | Sum(RSS) vs Sum(PSS) across 4 live VMMs | 184.7 MiB RSS vs 62.3 MiB PSS (**2.96x** dedup, 122.4 MiB saved) | PASS |
| 2. Zero-Secret Security | Raw egress blocked / Secret scan leaks / Build proxy / Fork replay / Admin escalation / HMAC chain | 3/3 blocked · 0 leaks · build `200` (`MISS`) → `200` (`HIT`) · fork replay `403` · admin `403` · HMAC `True` (3 entries) | PASS |
| 3. Guest Hooks | `before-capture` / `after-start-from-point` / `after-wake` / unique nonces / SQLite integrity | `True` · `4/4` · `True` · `4/4` nonces · ephemeral scrubbed `True` · integrity `True` | PASS |
| 4. Failure Point Debug | Freeze + time-travel `kiln attach` #1 & immutability check #2 | attach #1 `258 ms` (poisoned=`True`) · attach #2 `259 ms` (immutable=`True`) | PASS |
| 5. DAG Cache & Safe GC | Code-only deps hit / Deps invalidation / Lineage-safe GC | deps hit=`True` · invalidation=`True` · removed `3` points · kept `2` keys (leaf + CoW ancestor) bootable=`True` | PASS |
| 6. In-Guest eBPF Flight Recorder | Zero-BTF `raw_tracepoint` probes (`sys_enter`, `sys_exit`, `signal_generate`) + `kiln diff` | active=`True` · prog IDs `[2, 3, 4]` · execve `7` · writes `12` · connect `2` (neg-errno `1`) · signals `6` · corrupt file detected=`True` | PASS |
| 7. PG16 + Valkey Scaling | 1→16-shard CoW curve (`100000` rows, `10000` warm keys) | speedup `1→11.5x, 2→9.6x, 4→6.0x, 8→4.2x, 16→2.9x` · at N=16: 14.96 s wall, 570.3 MiB RSS vs 148.8 MiB PSS (**3.83x** dedup, 421.5 MiB saved) | PASS |
| 8. Flake-Check & Bisect | `kiln flake-check --runs 8` + binary-search `kiln bisect` (8 commits) | flake `5/8` failed (CI95 `[0.31, 0.86]`, 2.11 s, dedup `3.29x`) · bisect `c5` in `3` probes (policy diff=`True`) | PASS |
| 9. GHA Import & Fork Opt | `kiln import-gha` live run + legacy vs pipelined fork (3 trials) | per-shard `815 ms` → `648 ms` (`167 ms` / `20.5%`) · imported `2` stages / `4` shards passed=`True` | PASS |
| 10. eBPF Policy & Attestation | Declarative `[policy]` enforcement + reproducible artifacts + HMAC attestation | clean violations=`0` · reproducible=`True` (`2` files) · HMAC verify=`True` · tamper rejected=`True` · attack blocked=`True` (write=`True`, exec=`True`, connect=`True`, frozen=`True`) | PASS |
<!-- KILN_RESULTS_END -->

### PostgreSQL 16 + Valkey CoW Scaling Curve (Proof 7)

![PG16 + Valkey CoW Scaling Curve](docs/scaling-curve.svg)

> **Reading the two speedup baselines honestly:** The chart above plots the conservative single-pipeline sequential baseline (`cold_stage + N * cold_shard`: boot and seed PG16+Valkey once, then run shards sequentially), which falls from **11.5x** (`N=1`) to **2.9x** (`N=16`) strictly because GitHub Actions `ubuntu-26.04` has **4 physical vCPUs** shared across 16 concurrent `2-vCPU` PG16+Valkey microVMs. Compared against *N* isolated CI matrix jobs that each boot and seed PostgreSQL 16 + Valkey from cold (`N * 20.30 s` — `cold_single_ms` includes `1.29 s` of per-run base-disk creation, delta push, and teardown beyond `cold_stage + cold_shard = 19.01 s`, recorded in [`results/proof7_pg_valkey_scaling.json`](results/proof7_pg_valkey_scaling.json)), warm CoW forking hits **12.3x (`N=1`) → 18.8x (`N=2`) → 20.4x (`N=4`) → 22.3x (`N=8`) → 21.7x (`N=16`)**. Meanwhile, CoW memory deduplication scales monotonically to **3.83x** (`570.3 MiB` Sum(RSS) vs `148.8 MiB` Sum(PSS), saving **421.5 MiB** across 16 live database VMs).

### Fork Fan-Out Optimization: Legacy Serial vs Pipelined (Proof 9)

![Fork Fan-Out Optimization](docs/fork-optimization.svg)

---

## Deep Engineering Highlights (v3.0)

### 1. Pipelined Fork Fan-Out Optimization & Drop-In `kiln import-gha` (Proof 9)
Profiling per-shard startup with `telemetry.ForkBreakdown` (`net_ms`, `disk_copy_ms`, `create_machine_ms`, `wait_running_ms`, `egress_ms`, `guest_ready_ms`, `lease_ms`, `post_boot_ms`) exposed serial RPC waits and coarse `50ms → 500ms` polling backoff.
- **Pipelined control-plane fan-out:** `CreateNetwork` now executes concurrently with `CopyDisk + WaitDiskReady`; after boot, `SetEgress`, `waitGuestReadyFast`, and `GrantLease` overlap strictly fail-closed before `RunStep` executes.
- **Honest optimization attribution (`-167 ms` total):** In CI run `51825199049`, median per-shard fork latency dropped from **815 ms → 648 ms (-167 ms / -20.5%)** and 4-shard total wall time dropped from **1712 ms → 1601 ms (-111 ms)**. **`-155 ms` (`92.8%`) came from burst polling backoff (`wait_running_ms: 762 → 607 ms`)**, while **`-12 ms` (`7.2%`) came from concurrent RPC pipelining** (`CreateNetwork || CopyDisk` and `SetEgress || waitGuestReadyFast || GrantLease`). Replacing polling with event-driven Virtax `Cluster.Events` streaming is planned next in `v0.4.0`.
- **End-to-end GitHub Actions migration:** `kiln import-gha` converted [`examples/stateful-service-ci/.github/workflows/sample-ci.yml`](examples/stateful-service-ci/.github/workflows/sample-ci.yml) directly to `kiln.toml` (defaulting `512MiB` memory and `/run/kiln/ephemeral` scrubbing) and executed both cached stages and all 4 parallel shards live on Virtax KVM unmodified in **5.45 s**.

### 2. Declarative `[policy]` eBPF Runtime Enforcement & HMAC Supply-Chain Attestation (Proof 10)
[`examples/supply-chain-policy/`](examples/supply-chain-policy/) turns the zero-BTF guest eBPF Flight Recorder into a hard CI security gate:
- **Runtime policy evaluation (`internal/policy/`):** Subtracts each shard's pre-step baseline ring buffer from post-step events and enforces `unexpected_exec`, `unauthorized_write`, `unauthorized_connect`, and `fatal_signal` allowlists/CIDRs.
- **Catching silent exit-0 compromises:** When `INJECT_POLICY_ATTACK=1` causes shard 1 to write and execute `/var/tmp/pwned.sh` and connect to `1.1.1.1:80` while returning **exit code `0`**, `kiln` flags **4 violations** across all 3 rules, marks shard 1 `policy_violation`, freezes it into an immutable Failure Point (`pnt_f667401c4a5a4e95fbae`), and exits **`1`** (blocking CI).
- **Reproducible artifacts & signed attestation:** `CollectArtifacts` hashes `dist/**` across all 4 parallel shards (`dist/manifest.txt`, `dist/release.bin`), asserts bit-identical SHA-256 digests, and emits a canonical HMAC-SHA256-signed [`docs/supply-chain-attestation.json`](docs/supply-chain-attestation.json) bound to Merkle stage keys, BPF prog IDs, guest kernel, and provenance chain head. `kiln verify-attestation` verifies genuine statements and rejects tampered payloads.

### 3. Zero-BTF, Zero-CGO In-Guest Kernel eBPF Flight Recorder (Proof 6)
Virtax `v0.1.20`'s guest kernel (`6.18.66`) enables `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT_DEFAULT_ON`, `CONFIG_TRACEPOINTS`, `CONFIG_BPF_EVENTS`, and `BPF_MAP_TYPE_RINGBUF`, but compiles with **`CONFIG_DEBUG_INFO_NONE=y`** (no `/sys/kernel/btf/vmlinux` and no `CONFIG_FTRACE_SYSCALLS`). Instead of shipping a stub or requiring kernel patches, `kiln-guest` assembles three **pure-Go, zero-CGO eBPF `raw_tracepoint` programs** directly via `cilium/ebpf/asm` for both `amd64` and `arm64`:
- `kiln_sys_enter` (`raw_tracepoint/sys_enter`): captures `execve`/`execveat`, write-flagged `openat` (plus legacy `open`/`creat` on `amd64` for musl/BusyBox compatibility, filtering `/proc/` noise and zeroing reused ringbuf slots before `bpf_probe_read_user_str`), IPv4 `connect` attempts (stashed in a 4096-entry hash map keyed by `pid_tgid`), and non-zero `kill`/`tgkill`.
- `kiln_sys_exit` (`raw_tracepoint/sys_exit`): joins pending connects by `pid_tgid` and emits signed kernel return codes (`CONNECT_RESULT`, e.g., `ret = -512 (ERESTARTSYS)` when silent zero-egress packet drop is interrupted by `wget -T 2`'s `SIGALRM`).
- `kiln_sig_gen` (`raw_tracepoint/signal_generate`): records fatal signals (`SIGINT`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGKILL`, `SIGSEGV`, `SIGALRM`, `SIGTERM`) without dereferencing `task_struct`.

On `HOOK_BEFORE_CAPTURE`, `kiln-guest` atomically checkpoints the ring buffer to `/run/kiln/flight_recorder.jsonl` so the entire kernel trace freezes inside the immutable Virtax Point. Verified live in Proof 6 on kernel `6.18.66`: BPF prog IDs `[2, 3, 4]`, `27` events (`7` execve + `12` file_write including `/workspace/corrupt.dat` via `SYS_open` + `2` connect + `6` signal), `0` dropped.

### 4. Real Multi-Service Stateful Workload: PostgreSQL 16 + Valkey + `ordersvc` (Proof 7)
[`examples/pg-valkey-ci/`](examples/pg-valkey-ci/) runs real **PostgreSQL 16** (`100,000` seeded rows across accounts, products, orders, and ledger entries), **Valkey** (or Redis fallback, `10,000` warmed keys), and a pure-Go API (`ordersvc` with `lib/pq` and a zero-dependency RESP2 TCP client).
- `HOOK_BEFORE_CAPTURE` runs `CHECKPOINT;` on PostgreSQL 16, `SAVE` on Valkey, scrubs `/run/kiln/ephemeral`, and flushes the eBPF checkpoint within Virtax's 5 s hook cutoff.
- `HOOK_AFTER_START_FROM_POINT` generates a unique 256-bit `/run/kiln/shard_nonce`, attempts a non-fatal entropy stir to `/dev/urandom`, and stamps the new generation onto subsequent eBPF events.
- Every shard independently executes 25 ACID order transactions, destructively deletes an entire product category (+ dependent ledger rows & cache keys), and asserts row-level & cache consistency.

### 5. `kiln flake-check` & `kiln bisect` (Proof 8)
- **`kiln flake-check --runs 8`:** Forks 8 isolated microVMs simultaneously from the exact same warm PG16 + Valkey Point, executes a deterministic nonce-driven concurrency race check, computes the exact **95% Wilson score confidence interval**, measures live CoW RSS/PSS dedup, and freezes the first failing shard into an immutable Failure Point.
- **`kiln bisect`:** Performs monotonic lower-bound binary search (`O(log2 N)`) across candidate commit overlays by applying `ApplyDelta(resetDir=false)` onto fresh CoW clones of the warm Build Point, retaining only the final last-known-good and first-known-bad Points for immediate `kiln diff` verification.

### 6. Interactive Streaming PTY `kiln attach`, Forensic `kiln diff`, & Zero-CDN Reports
- **`kiln attach <run-id> --shard N`:** Auto-detects interactive TTYs (or `--pty`) to open a live streaming terminal (`golang.org/x/term` raw mode + `SIGWINCH` resize + signal forwarding via Virtax `Exec` stream) inside a disposable CoW clone of the frozen Failure Point, leaving the original Point untouched. `--exec "..."` continues to return structured JSON for automation.
- **`kiln diff <point-A> <point-B>`:** Boots parallel zero-egress clones of two immutable Points, diffs workspace SHA-256 manifests (`while IFS= read -r ... sha256sum`, skipping empty streams) and eBPF flight logs (`added_execs`, `added_file_writes`, `blocked_connects`, `signals`), and emits:
  - A **self-contained zero-CDN forensic HTML report** (`default-src 'none'` single-file offline CSP with inline style/script, `html/template` escaping, interactive `ALL/EXECVE/FILE_WRITE/CONNECT/SIGNAL` filters and live search using `dataset` + `hidden`, zero `innerHTML`, zero external URLs).
  - A **GitHub PR summary Markdown comment** ready for CI posting.

---

## How Each Virtax Primitive Is Used

| Virtax Primitive / Extension | How `kiln` Uses It |
| :--- | :--- |
| **`Machine` (OCI KVM microVM)** | Builder VMs, up to 16 concurrent CoW shards, `flake-check`/`bisect` probes, parallel `diff` clones, and disposable `attach` PTY debug clones. |
| **`Disk` (CoW block storage)** | Base OCI images cloned lazily per stage/shard; every forked VM receives an independent writable copy-on-write boot disk. |
| **`Network` + eBPF egress rules** | Fresh private network per VM; explicit `ACTION_ALLOW 169.254.169.254/32` then `ACTION_DENY 0.0.0.0/0` blocks raw internet egress (fail-closed on every fork). |
| **`Point` + `Pin`** | Content-addressed Merkle prefix cache (`deps` → `build`) pinned on workers, immutable Failure Points frozen on exit ≠ 0, and bisect good/bad Points. |
| **`[[cluster.host_services]]` (`kiln-host`)** | Listens on `169.254.169.254:80`, calls `virtax.cluster.Hosted/WhoIs`, enforces per-`machine_id` phase leases (forked VMs lose parent leases immediately), serves SHA-256 CAS, injects secrets from Virtax Secret Stores only on outbound requests, hard-blocks `/admin/v1/*` from all VMs, and maintains an HMAC-SHA256 provenance chain. |
| **`[[cluster.guest_services]]` (`kiln-guest`)** | Implements `virtax.init.Guest` (`Configure` + `before-capture`, `after-start-from-point`, `after-wake`) with a 4 s internal budget under `virtax-init`'s 5 s `HOOK_WAIT`, runs the zero-BTF eBPF Flight Recorder, and serves `kiln.guest.v1.Runner` RPCs (`Status`, `ApplyDelta`, `RunStep`, `CollectArtifacts`, `Quiesce`, `GetFlightLog`). |
| **Virtax Secret Stores & Registry Credentials** | Secret Stores hold `KILN_ADMIN_TOKEN`, `KILN_UPSTREAM_TOKEN`, and `KILN_SIGNING_KEY` solely for `kiln-host`; Registry Credentials authorize pulling the custom PG16+Valkey image from the local private OCI registry (`worker/images/reach.go`). |

---

## Quickstart & Commands

```bash
# Build static zero-CGO binaries for linux/amd64 or linux/arm64
CGO_ENABLED=0 go build -o dist/kiln ./cmd/kiln
CGO_ENABLED=0 go build -o dist/kiln-host ./cmd/kiln-host
CGO_ENABLED=0 go build -o dist/kiln-guest ./cmd/kiln-guest

# Import an existing GitHub Actions workflow into kiln.toml
./dist/kiln import-gha examples/stateful-service-ci/.github/workflows/sample-ci.yml -o kiln.toml

# Run a pipeline (with optional --legacy-fork A/B mode and signed --attestation-out)
./dist/kiln run -f examples/pg-valkey-ci/kiln.toml --work-dir examples/pg-valkey-ci --shards 8
./dist/kiln run -f examples/supply-chain-policy/kiln.toml --work-dir examples/supply-chain-policy \
  --attestation-out supply-chain-attestation.json
./dist/kiln verify-attestation --file supply-chain-attestation.json

# Interactive streaming PTY attach (or non-interactive --exec) to a frozen Failure Point
./dist/kiln attach <run-id> --shard 2
./dist/kiln attach <run-id> --shard 2 --exec "wget -qO- http://127.0.0.1:8081/health"

# Reproduce flaky race conditions & measure Wilson 95% CI across simultaneous CoW forks
./dist/kiln flake-check -f examples/pg-valkey-ci/kiln.toml --runs 8 --cmd "sh /workspace/scripts/flaky_test.sh"

# Binary-search regression commits against a warm Point in O(log2 N) probes
./dist/kiln bisect -f examples/pg-valkey-ci/kiln.toml --base-point <pt> --base-disk <dsk> \
  --candidates candidates.json --cmd "sh /workspace/scripts/bisect_test.sh"

# Forensic diff two Points + emit offline HTML & PR Markdown reports
./dist/kiln diff <point-A> <point-B> --workspace /workspace \
  --html-out forensic-report.html --md-out pr-comment.md --json-out diff.json
./dist/kiln report --diff diff.json --html-out report.html --md-out pr-comment.md

# Inspect the Merkle Point DAG, run CoW-lineage-safe GC, or launch the embedded web console
./dist/kiln dag
./dist/kiln gc --keep-recent 2 --keep-failures=true --keep-pinned=true --apply
./dist/kiln ui --addr 127.0.0.1:8088 --results-dir results
```

## Reproducing All 10 Live Proofs on Real Virtax `v0.1.20`

On any Ubuntu 24.04 / 26.04 host (`x86_64` or `arm64`) with `/dev/kvm`, kernel ≥ 6.17, passwordless `sudo`, Docker, and ≥ 86 GiB free disk:

```bash
bash scripts/bootstrap-virtax-one.sh   # installs Virtax v0.1.20 + vx + local crane OCI registry
KILN_WRITE_V2_SESSION=/tmp/kiln-v2-session.env bash scripts/live-prove.sh    # Proofs 1-5
KILN_V2_SESSION=/tmp/kiln-v2-session.env KILN_KEEP_V2_SESSION=1 bash scripts/live-prove-v2.sh # Proofs 6-8
KILN_V2_SESSION=/tmp/kiln-v2-session.env bash scripts/live-prove-v3.sh       # Proofs 9-10
python3 scripts/generate-results-table.py --check
python3 scripts/generate-charts.py --check
```

## Repository Layout

- `cmd/kiln/` — CLI (`run`, `attach`, `flake-check`, `bisect`, `diff`, `report`, `verify-attestation`, `dag`, `gc`, `import-gha`, `ui`, `status`)
- `cmd/kiln-host/`, `internal/broker/` — native Virtax host service egress proxy, leases, CAS, HMAC provenance ledger
- `cmd/kiln-guest/`, `internal/guest/` — native Virtax guest service, lifecycle hooks, entropy re-stir, zero-BTF `cilium/ebpf` Flight Recorder (`ebpf_*.go`), `Runner` RPCs
- `internal/virtaxclient/` — direct Go gRPC client for Virtax `v0.1.20` Control API with fast polling and streaming interactive PTY `ExecInteractive`
- `internal/policy/` — declarative `[policy]` eBPF runtime evaluator, reproducible multi-shard artifact verifier, HMAC-SHA256 attestation builder/verifier
- `internal/dag/` — Merkle file/spec hashing, pure-Go SQLite WAL store, CoW-lineage-safe GC
- `internal/pipeline/` — `kiln.toml` parser (`list`/`glob`/`env` sharding, `[policy]` config), GitHub Actions importer
- `internal/orchestrator/` — stage runner, pipelined parallel fork fan-out (`ForkBreakdown`), Failure Point freezing, PTY `attach`, `flake-check`, `bisect`, `diff`
- `internal/telemetry/` — `/proc/<vmm>/smaps_rollup` RSS/PSS CoW collector, zero-CDN forensic HTML & PR Markdown generator
- `internal/ui/` — zero-npm embedded web console (`go:embed`, strict CSP, XSS-safe)
- `examples/stateful-service-ci/` — HTTP + SQLite WAL microservice (50,000 seeded rows, 4 destructive shards, deterministic bug injection, sample GitHub Actions workflow)
- `examples/pg-valkey-ci/` — PostgreSQL 16 + Valkey + `ordersvc` multi-service CI workload (100,000 rows, 10,000 warmed keys, flaky & bisect scripts)
- `examples/supply-chain-policy/` — declarative eBPF `[policy]` enforcement & silent exit-0 attack reproducer with deterministic `dist/**` build
- `examples/adversarial-security/` — secret scan, raw egress probe, and fork-replay/admin-escalation tests
- `docs/` — generated `architecture.svg`, `scaling-curve.svg`, `fork-optimization.svg`, `forensic-report-sample.html`, `forensic-pr-comment.md`, `supply-chain-attestation.json`
- `proto/` & `gen/` — pinned Virtax `v0.1.20` + `kiln.guest.v1` protobuf definitions and generated Go stubs

## Known Limits & Design Trade-offs

- **Single-worker live proofs vs. multi-worker pin spread:** GitHub Actions `ubuntu-26.04` (`x86_64`) runs a single-node Virtax cluster (`ctl-0`, `worker-0`, `ingress-0`, 4 vCPUs, 15 GiB RAM). Point pinning and 16-VM CoW scaling are verified on `worker-0`; cross-worker pin fan-out requires a multi-worker bare-metal cluster.
- **4-vCPU contention on the 16-shard PG16+Valkey sweep:** At `N=16`, 16 live `2-vCPU` PG16+Valkey VMs compete on 4 physical cores, lifting wall-clock time from `1.65 s` (`N=1`) to `14.96 s` (`N=16`) — `2.90x` faster than single-pipeline sequential and `21.71x` faster than 16 cold matrix jobs (`22.31x` at `N=8`). On a 16–32-core CI runner, warm wall-clock stays near flat while CoW dedup keeps scaling.
- **Zero-BTF eBPF tradeoffs:** Because Virtax `v0.1.20` kernel `6.18.66` omits `CONFIG_DEBUG_INFO_BTF`, probes use `raw_tracepoint` + explicit `pt_regs` offsets (`amd64`/`arm64`) rather than CO-RE `fentry`/`task_struct` BTF reads. User-space pathname reads (`bpf_probe_read_user_str`) are non-sleepable and capture paths already paged in.
- **Worker-side `smaps_rollup` privilege boundary:** `kiln-host` runs unprivileged (`virtax-kiln-host`) by Virtax's design, so RSS/PSS CoW telemetry is collected host-side by `kiln` assuming a dedicated worker.
- **Static binaries:** `kiln`, `kiln-host`, `kiln-guest`, `inventorysvc`, and `ordersvc` are compiled with `CGO_ENABLED=0`.

## License

Apache-2.0 — see [`LICENSE`](LICENSE). What you build with `kiln` is yours.
