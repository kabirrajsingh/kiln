# kiln

[![Unit Tests & Cross-Build](https://github.com/kabirrajsingh/kiln/actions/workflows/unit.yml/badge.svg)](https://github.com/kabirrajsingh/kiln/actions/workflows/unit.yml)
[![Live E2E Proofs on Real Virtax v0.1.21 (x86_64 KVM)](https://github.com/kabirrajsingh/kiln/actions/workflows/live.yml/badge.svg)](https://github.com/kabirrajsingh/kiln/actions/workflows/live.yml)

**Build once. Fork live PostgreSQL 16 + Valkey + app RAM across *N* isolated [Virtax](https://virtax.dev) microVMs. Trace every shard from inside the guest kernel with zero-BTF eBPF. Enforce fail-closed runtime policies, emit broker-signed Ed25519 DSSE attestations, and interactively attach to frozen failures without mutating evidence.**

`kiln v0.4.3` is a fork-tree CI/CD, chaos-repro, kernel-forensics, and supply-chain-policy engine built natively on **Virtax `v0.1.21`** with **zero patches to `boxd-sh/virtax`**. It uses all four Virtax primitives (`Machine`, `Disk`, `Network` with eBPF zero-egress rules, and `Point` + `Pin`), event-driven `Cluster.Events` streaming, both native extension mechanisms (`[[cluster.host_services]]` and `[[cluster.guest_services]]` with all three lifecycle hooks), Virtax Secret Stores (including host-held Ed25519 signing keys), Registry Credentials, and a direct Go gRPC Control API client.

Built for the **Virtax Holiday Hackathon** (December 21, 2026 – January 2, 2027). Everything in this repository was written during the hackathon.

> **Live-Motion Narrated Demo (`v0.4.3` release, 1080p H.264 `yuv420p` + AAC stereo):** [`demo/kiln-demo-v4.1.mp4`](demo/kiln-demo-v4.1.mp4) (also attached to the [`v0.4.3` GitHub Release](https://github.com/kabirrajsingh/kiln/releases/tag/v0.4.3)) · **Interactive Portal:** [`kabirrajsingh.github.io/kiln`](https://kabirrajsingh.github.io/kiln/) · **Live Web Console:** [`kabirrajsingh.github.io/kiln/ui/`](https://kabirrajsingh.github.io/kiln/ui/) · **Zero-CDN forensic HTML report:** [`docs/forensic-report-sample.html`](docs/forensic-report-sample.html) · **PR comment:** [`docs/forensic-pr-comment.md`](docs/forensic-pr-comment.md) · **Ed25519 DSSE attestation:** [`docs/supply-chain-attestation.json`](docs/supply-chain-attestation.json) ([pubkey](docs/attest-ed25519.pub)) · **Upstream notes:** [`docs/UPSTREAM_NOTES.md`](docs/UPSTREAM_NOTES.md)

- **vs. host-TAP SNI firewalls (`virtax-sentry`):** Host-TAP filters only observe outbound packets; `kiln` layers Virtax host eBPF zero-egress (`VIRTAX_DROPS[EGRESS] +6`) + `kiln-host` identity-bound proxy + **in-guest zero-BTF eBPF syscall/file/signal forensics** + broker-signed Ed25519 DSSE, catching silent local compromises (path traversal, droppers, artifact drift, `SIGABRT`) alongside IPv4/IPv6 exfil.
- **vs. single-VM speculative/fork prototypes (`mitosis`):** Built directly on Virtax's Go gRPC Control API + native host/guest services (`CGO_ENABLED=0`), `kiln` targets production multi-service CI/CD — forking live PostgreSQL 16 + Valkey (`37.1x` vs cold matrix, `418.1 MiB` CoW saved across 16 VMs) at `456 ms` median via `Cluster.Events` with drop-in `kiln import-gha`, failure-point PTY attach, and offline verification.
- **Public live-KVM CI & upstream validation:** Every commit runs Proofs 1–10 live on stock Virtax `v0.1.21` inside public GitHub Actions `ubuntu-26.04` KVM runners (reproducible CI artifacts, not self-reported local logs), ships 10 verified [`v0.4.3`](https://github.com/kabirrajsingh/kiln/releases/tag/v0.4.3) release assets (`CGO_ENABLED=0` `linux/{amd64,arm64}` binaries + `SHA256SUMS.txt` + Ed25519 DSSE attestation), includes `v0.4.2`/`v0.4.3` LSN/dirty skip-if-clean PG16+Valkey quiesce & fail-closed scrub sync guards, and surfaced maintainer-confirmed upstream bug [`boxd-sh/virtax#2198`](https://github.com/boxd-sh/virtax/issues/2198) (`@laurci` reproduced on `main`, fix scheduled for the next Virtax release).

### Verify in 60 Seconds (No Cluster Required)

```bash
go test -race ./...
go run ./cmd/kiln verify-attestation --file docs/supply-chain-attestation.json --pub-key docs/attest-ed25519.pub
python3 scripts/generate-results-table.py --check
python3 scripts/generate-charts.py --check
```

---

## Architecture

![kiln v4.1 End-to-End Architecture](docs/architecture.svg)

---

## Live Results (Measured on Real Virtax `v0.1.21`, `x86_64` KVM)

Every figure below is generated strictly from raw machine JSON under [`results/`](results/) by [`scripts/generate-results-table.py`](scripts/generate-results-table.py) and [`scripts/generate-charts.py`](scripts/generate-charts.py), and enforced in CI with `--check`. Measured on real `x86_64` KVM (`ubuntu-26.04`, 4 vCPU, 15 GiB RAM, kernel `7.0.0-1021-aws`) in [CI run `51861693032`](https://github.com/kabirrajsingh/kiln/actions/runs/51861693032).

<!-- KILN_RESULTS_START -->
**Environment:** Virtax `0.1.21` · `amd64` · kernel `7.0.0-1021-aws` · trials: `3`

| Proof | Metric | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| 1. Fork Speedup | Cold uncached run (4 parallel shards) | 7.08 s (6.69x slower than warm fork) | PASS |
| 1. Fork Speedup | Cold sequential baseline (synthesized from 1 run) | 9.51 s (9.00x slower than warm fork) | PASS |
| 1. Fork Speedup | Warm-deps build-only (1 run, shards skipped) | 1.30 s | PASS |
| 1. Fork Speedup | 4-shard parallel fork from Build Point (median / p95) | 1.06 s / 1.07 s | PASS |
| 1. Fork Latency | Per-shard fork-to-ready (median / p95) | 443 ms / 479 ms | PASS |
| 1. CoW Memory | Sum(RSS) vs Sum(PSS) across 4 live VMMs | 181.1 MiB RSS vs 58.6 MiB PSS (**3.09x** dedup, 122.5 MiB saved) | PASS |
| 2. Zero-Secret Security | Raw egress blocked / Secret scan leaks / Build proxy / Fork replay / Admin & Attest escalation / HMAC chain | 3/3 blocked · 0 leaks · build `200` (`MISS`) → `200` (`HIT`) · fork replay `403` · admin `403` · attest `403` · host pool `True` · `VIRTAX_DROPS[EGRESS]` `+6` · HMAC `True` (3 entries) | PASS |
| 3. Guest Hooks | `before-capture` / `after-start-from-point` / `after-wake` / unique nonces / SQLite integrity | `True` · `4/4` · `True` · `4/4` nonces · ephemeral scrubbed `True` · integrity `True` | PASS |
| 4. Failure Point Debug | Freeze + time-travel `kiln attach` #1 & immutability check #2 | attach #1 `198 ms` (poisoned=`True`) · attach #2 `198 ms` (immutable=`True`) | PASS |
| 5. DAG Cache & Safe GC | Code-only deps hit / Deps invalidation / Lineage-safe GC | deps hit=`True` · invalidation=`True` · removed `3` points · kept `2` keys (leaf + CoW ancestor) bootable=`True` | PASS |
| 6. In-Guest eBPF Flight Recorder | Zero-BTF `raw_tracepoint` probes (`sys_enter`, `sys_exit`, `signal_generate`) + `kiln diff` | active=`True` · prog IDs `[2, 3, 4]` · execve `7` · writes `12` · connect `2` (neg-errno `1`) · signals `4` · corrupt file detected=`True` | PASS |
| 7. PG16 + Valkey Scaling | 1→16-shard CoW curve (`100000` rows, `10000` warm keys) | speedup `1→18.2x, 2→16.5x, 4→6.8x, 8→5.8x, 16→4.5x` · at N=16: 7.17 s wall, 567.8 MiB RSS vs 149.6 MiB PSS (**3.79x** dedup, 418.1 MiB saved) | PASS |
| 8. Flake-Check & Bisect | `kiln flake-check --runs 8` + binary-search `kiln bisect` (8 commits) | flake `4/8` failed (CI95 `[0.22, 0.78]`, 1.31 s, dedup `3.27x`) · bisect `c5` in `3` probes (policy diff=`True`) | PASS |
| 9. GHA Import & Fork Opt | `kiln import-gha` live run + 3-way fork latency (3 trials) | `783 ms` → `479 ms` (fast-poll) → `456 ms` (`-327 ms` / `41.8%` · prewarm `470 ms`) [backoff `-304 ms`, pipe `+0 ms`, events `-23 ms`] · imported `2` stages / `4` shards passed=`True` | PASS |
| 10. eBPF Policy & Attestation | Fail-closed `[policy]` + reproducible artifacts + `ed25519-dsse` attestation | clean violations=`0` · reproducible=`True` (`2` files) · verify=`True` · tamper rejected=`True` · attack blocked=`True` (write=`True`, exec=`True`, connect=`True`, frozen=`True` · long-path=`True` · ipv6=`True` · attach-imm=`True` · nondet-blocked=`True` · sig-caught=`True`) | PASS |
<!-- KILN_RESULTS_END -->

### PostgreSQL 16 + Valkey CoW Scaling Curve (Proof 7)

![PG16 + Valkey CoW Scaling Curve](docs/scaling-curve.svg)

> **Reading the two speedup baselines honestly:** The chart above plots the conservative single-pipeline sequential baseline (`cold_stage + N * cold_shard`: boot and seed PG16+Valkey once, then run shards sequentially), which falls from **18.2x** (`N=1`) to **4.5x** (`N=16`) strictly because GitHub Actions `ubuntu-26.04` has **4 physical vCPUs** shared across 16 concurrent `2-vCPU` PG16+Valkey microVMs. Compared against *N* isolated CI matrix jobs that each boot and seed PostgreSQL 16 + Valkey from cold (`N * 16.60 s` — `cold_single_ms` includes `0.39 s` of per-run base-disk creation, delta push, and teardown beyond `cold_stage + cold_shard = 16.21 s`, recorded in [`results/proof7_pg_valkey_scaling.json`](results/proof7_pg_valkey_scaling.json)), warm CoW forking hits **18.6x (`N=1`) → 31.7x (`N=2`) → 23.3x (`N=4`) → 32.0x (`N=8`) → 37.1x (`N=16`)**. Meanwhile, CoW memory deduplication scales monotonically to **3.79x** (`567.8 MiB` Sum(RSS) vs `149.6 MiB` Sum(PSS), saving **418.1 MiB** across 16 live database VMs).

### Fork Fan-Out Latency: Legacy vs Fast-Poll vs `Cluster.Events` (Proof 9)

![Fork Fan-Out Optimization](docs/fork-optimization.svg)

---

## Deep Engineering Highlights (v4.1)

### 1. Event-Driven `Cluster.Events`, DiskBank Prewarm & Drop-In `kiln import-gha` (Proof 9)
Profiling per-shard startup with `telemetry.ForkBreakdown` (`net_ms`, `disk_copy_ms`, `create_machine_ms`, `wait_running_ms`, `egress_ms`, `guest_ready_ms`, `lease_ms`, `post_boot_ms`) drove a transparent 3-way + prewarm comparison on Virtax `v0.1.21` (`CI 51861693032`):
- **Legacy serial + slow poll (`50→500 ms`):** `783 ms` per-shard median (`1370 ms` 4-shard total).
- **Pipelined + fast poll (`15→100 ms`):** `479 ms` (**`-304.5 ms` from polling backoff**; `~0 ms` RPC pipeline delta inside runner noise).
- **Event-driven `Cluster.Events` stream (default in `v0.4.x`):** `456 ms` (**`-23 ms` additional win over fast-poll**, total **`-327 ms` / `-41.8%`**, `1050 ms` 4-shard total). `virtaxclient` opens `Cluster.Events(Follow: true, Machine: id)` before initial `GetMachine` (race-free, intentionally never resuming with `after=<last_at>` per `boxd-sh/virtax#2176`) and falls back transparently to fast polling on stream EOF/`Unimplemented`. `diff`, `bisect`, and `flake-check` also adopt `waitGuestReadyFast`.
- **Optional `--prewarm-disks` DiskBank:** `470.5 ms` per-shard median (`2 ms` pre-copy overhead).
- **End-to-end GitHub Actions migration:** `kiln import-gha` (`ImportGHAReport`) supports `services:`, job/step `env:` & `working-directory:`, and `matrix.include`/`exclude`. It converted [`examples/stateful-service-ci/.github/workflows/sample-ci.yml`](examples/stateful-service-ci/.github/workflows/sample-ci.yml) unmodified and ran both cached stages + 4 parallel shards live on Virtax `v0.1.21` in **4.01 s**.

### 2. Fail-Closed `[policy]` eBPF Enforcement & Broker-Signed Ed25519 DSSE Attestation (Proof 10)
[`examples/supply-chain-policy/`](examples/supply-chain-policy/) hardens zero-BTF guest eBPF enforcement into a fail-closed CI supply-chain gate:
- **Fail-closed & traversal-proof policy engine (`internal/policy/`):** Rejects relative paths and raw `".."` traversal segments *before* `path.Clean`, gates evaluation strictly on `ev.GetSeq() > maxBaseSeq` (failing closed with `telemetry_inactive`, `telemetry_dropped`, or `telemetry_gap` if eBPF stops, drops events, or baseline fails), records per-shard `bpf_prog_ids`, and fails closed if `CollectArtifacts` fails or returns zero shards (`CheckReproducibleArtifactsStrict`).
- **Red-team matrix (all exit-0 compromises blocked with exit code `1`):**
  1. **Path traversal + `>80`-char path + exec + IPv4 + IPv4-mapped IPv6 (`INJECT_POLICY_ATTACK=1`):** Caught **7 violations** (`/workspace/../var/tmp/pwned.sh`, `>80`-char dropper proving `128 B` path buffer, exec, IPv4 `1.1.1.1:80` ×2, and **IPv4-mapped IPv6 `::ffff:1.1.1.1:80` ×2** via static `dial6`), froze shard 1 into `pnt_19eedb51e061aa69c2d2`, and verified via two `kiln attach` clones that `/var/tmp/pwned.sh` is preserved and immutable!
  2. **Non-deterministic build (`INJECT_NON_DETERMINISM=1`):** Shard 1 mutates `dist/release.bin` → blocked with exit `1`.
  3. **Fatal signal (`INJECT_FATAL_SIGNAL=1`):** Subshell `SIGABRT` returning exit `0` → caught (`fatal_signal`) and blocked with exit `1`.
- **Broker-held Ed25519 DSSE / in-toto v1 attestation (`POST /admin/v1/attest`):** Signing key `KILN_ATTEST_ED25519_KEY` lives strictly inside Virtax Secret Store / `kiln-host` (VM requests to `/admin/v1/attest` return **`403`** even with the real Bearer token!). `kiln verify-attestation` requires `--pub-key` by default (refusing untrusted embedded `public_key_pem` unless `--allow-self-signed` is explicitly passed) and broker `POST /admin/v1/attest` rejects forged `provenance_chain_head` values with HTTP `400`. Clean builds emit [`docs/supply-chain-attestation.json`](docs/supply-chain-attestation.json) bound to `policy_sha256`, `virtax_version: "v0.1.21 (8c7846ee18fee6db)"`, Merkle keys, per-shard BPF prog IDs, and provenance chain head. Judges verify it **offline with zero secrets** using [`docs/attest-ed25519.pub`](docs/attest-ed25519.pub); single-byte tampering exits `1`.
- **Host-TAP vs. in-guest defense in depth:** Pure host-TAP SNI firewalls stop outbound connections, but cannot observe local silent compromises inside a microVM. `kiln` layers Virtax host eBPF zero-egress (verified directly via `VIRTAX_DROPS[EGRESS]`: **`0 → 6 (+6)`** in Proof 2) + `kiln-host` identity-bound allowlist proxy + **in-guest zero-BTF eBPF syscall, file-write, and fatal-signal forensics** + broker-signed Ed25519 DSSE — catching path traversal, droppers, artifact drift, and `SIGABRT` alongside IPv4/IPv6 exfil.

### 3. Zero-BTF, Zero-CGO In-Guest Kernel eBPF Flight Recorder (Proof 6)
Virtax `v0.1.21`'s guest kernel (`6.18.66`) enables `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT_DEFAULT_ON`, `CONFIG_TRACEPOINTS`, `CONFIG_BPF_EVENTS`, and `BPF_MAP_TYPE_RINGBUF`, but compiles with **`CONFIG_DEBUG_INFO_NONE=y`** (no `/sys/kernel/btf/vmlinux` and no `CONFIG_FTRACE_SYSCALLS`). `kiln-guest` assembles three **pure-Go, zero-CGO eBPF `raw_tracepoint` programs** directly via `cilium/ebpf/asm` for both `amd64` and `arm64`:
- `kiln_sys_enter` (`raw_tracepoint/sys_enter`): captures `execve`/`execveat`, write-flagged `openat` + `openat2` (`437`) + legacy `open`/`creat` on `amd64` (128-byte path buffer, `192 B` record, filtering `/proc/` noise and zeroing reused ringbuf slots), `AF_INET` & `AF_INET6` `connect` + UDP `sendto` (`44`/`206`), and non-zero `kill`/`tgkill`.
- `kiln_sys_exit` (`raw_tracepoint/sys_exit`): joins 24-byte `pending_connects` by `pid_tgid` and emits signed kernel return codes (`CONNECT_RESULT`, e.g., `ret = -512 (ERESTARTSYS)` when silent zero-egress packet drop is interrupted by `wget -T 2`'s `SIGALRM`).
- `kiln_sig_gen` (`raw_tracepoint/signal_generate`): records fatal signals (`SIGINT`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGKILL`, `SIGSEGV`, `SIGALRM`, `SIGTERM`) without dereferencing `task_struct`.

On `HOOK_BEFORE_CAPTURE`, `kiln-guest` atomically checkpoints the ring buffer to `/run/kiln/flight_recorder.jsonl` so the entire kernel trace freezes inside the immutable Virtax Point. Verified live in Proof 6 on kernel `6.18.66`: BPF prog IDs `[2, 3, 4]`, `25` events (`7` execve + `12` file_write including `/workspace/corrupt.dat` via `SYS_open` + `2` connect + `4` signal), `0` dropped.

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
| **Virtax Secret Stores & Registry Credentials** | Secret Stores hold `KILN_ADMIN_TOKEN`, `KILN_UPSTREAM_TOKEN`, `KILN_SIGNING_KEY`, and `KILN_ATTEST_ED25519_KEY` solely for `kiln-host`; Registry Credentials authorize pulling the custom PG16+Valkey image from the local private OCI registry (`worker/images/reach.go`). |

---

## Quickstart & Commands

```bash
# Build static zero-CGO binaries for linux/amd64 or linux/arm64
CGO_ENABLED=0 go build -o dist/kiln ./cmd/kiln
CGO_ENABLED=0 go build -o dist/kiln-host ./cmd/kiln-host
CGO_ENABLED=0 go build -o dist/kiln-guest ./cmd/kiln-guest

# Import an existing GitHub Actions workflow into kiln.toml
./dist/kiln import-gha examples/stateful-service-ci/.github/workflows/sample-ci.yml -o kiln.toml

# Run a pipeline (default --fork-mode=events via Cluster.Events; optional --prewarm-disks)
./dist/kiln run -f examples/pg-valkey-ci/kiln.toml --work-dir examples/pg-valkey-ci --shards 8
./dist/kiln run -f examples/supply-chain-policy/kiln.toml --work-dir examples/supply-chain-policy \
  --attestation-out supply-chain-attestation.json
./dist/kiln verify-attestation --file supply-chain-attestation.json --pub-key docs/attest-ed25519.pub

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

## Reproducing All 10 Live Proofs on Real Virtax `v0.1.21`

On any Ubuntu 24.04 / 26.04 host (`x86_64` or `arm64`) with `/dev/kvm`, kernel ≥ 6.17, passwordless `sudo`, Docker, and ≥ 86 GiB free disk:

```bash
bash scripts/bootstrap-virtax-one.sh   # installs Virtax v0.1.21 + vx + local crane OCI registry
KILN_WRITE_V2_SESSION=/tmp/kiln-v2-session.env bash scripts/live-prove.sh    # Proofs 1-5
KILN_V2_SESSION=/tmp/kiln-v2-session.env KILN_KEEP_V2_SESSION=1 bash scripts/live-prove-v2.sh # Proofs 6-8
KILN_V2_SESSION=/tmp/kiln-v2-session.env bash scripts/live-prove-v3.sh       # Proofs 9-10
python3 scripts/generate-results-table.py --check
python3 scripts/generate-charts.py --check
```

## Repository Layout

- `cmd/kiln/` — CLI (`run`, `attach`, `flake-check`, `bisect`, `diff`, `report`, `verify-attestation`, `dag`, `gc`, `import-gha`, `ui`, `status`)
- `cmd/kiln-host/`, `internal/broker/` — native Virtax host service egress proxy, leases, CAS, HMAC provenance ledger, and Ed25519 DSSE `/admin/v1/attest` signer
- `cmd/kiln-guest/`, `internal/guest/` — native Virtax guest service, lifecycle hooks, entropy re-stir, zero-BTF `cilium/ebpf` Flight Recorder (`128 B` path, `AF_INET`/`AF_INET6`, `openat2`, `sendto`), `Runner` RPCs
- `internal/virtaxclient/` — direct Go gRPC client for Virtax `v0.1.21` Control API with `Cluster.Events` streaming (`events.go`), fast/legacy polling, and interactive PTY `ExecInteractive`
- `internal/policy/` — traversal-proof, seq-gated fail-closed `[policy]` evaluator, strict artifact verifier, Ed25519 DSSE / in-toto v1 & HMAC-SHA256 attestation
- `internal/dag/` — Merkle file/spec hashing, pure-Go SQLite WAL store, CoW-lineage-safe GC
- `internal/pipeline/` — `kiln.toml` parser (`list`/`glob`/`env` sharding, `[policy]` config), enhanced GitHub Actions importer (`services:`, `env:`, `working-directory:`, `matrix.include`/`exclude`)
- `internal/orchestrator/` — stage runner, `events`/`fast-poll`/`legacy` + `--prewarm-disks` fork fan-out, Failure Point freezing, PTY `attach`, `flake-check`, `bisect`, `diff`
- `internal/telemetry/` — `/proc/<vmm>/smaps_rollup` RSS/PSS CoW collector, zero-CDN forensic HTML (with Top Kernel Anomalies above the fold) & PR Markdown generator
- `internal/ui/` — zero-npm embedded web console (`go:embed`, strict CSP, XSS-safe) with policy violations, Ed25519 DSSE attestation card, fork phase breakdown, and PG16 scaling panel
- `examples/stateful-service-ci/` — HTTP + SQLite WAL microservice (50,000 seeded rows, 4 destructive shards, deterministic bug injection, sample GitHub Actions workflow)
- `examples/pg-valkey-ci/` — PostgreSQL 16 + Valkey + `ordersvc` multi-service CI workload (100,000 rows, 10,000 warmed keys, flaky & bisect scripts)
- `examples/supply-chain-policy/` — declarative eBPF `[policy]` enforcement & exit-0 red-team suite (traversal, `>80 B` path, exec, IPv4/IPv6, non-determinism, `SIGABRT`)
- `examples/adversarial-security/` — secret scan, raw egress probe, and fork-replay/admin-escalation tests
- `docs/` — `architecture.svg`, `scaling-curve.svg`, `fork-optimization.svg`, `forensic-report-sample.html`, `forensic-pr-comment.md`, `supply-chain-attestation.json`, `attest-ed25519.pub`, `UPSTREAM_NOTES.md`
- `proto/` & `gen/` — pinned Virtax `v0.1.20`–`v0.1.21` + `kiln.guest.v1` protobuf definitions and generated Go stubs

## Known Limits & Design Trade-offs

- **Single-worker live proofs vs. multi-worker pin spread:** GitHub Actions `ubuntu-26.04` (`x86_64`) runs a single-node Virtax cluster (`ctl-0`, `worker-0`, `ingress-0`, 4 vCPUs, 15 GiB RAM). Point pinning and 16-VM CoW scaling are verified on `worker-0`; cross-worker pin fan-out requires a multi-worker bare-metal cluster.
- **4-vCPU contention on the 16-shard PG16+Valkey sweep:** At `N=16`, 16 live `2-vCPU` PG16+Valkey VMs compete on 4 physical cores, lifting wall-clock time from `0.89 s` (`N=1`) to `7.17 s` (`N=16`) — `4.54x` faster than single-pipeline sequential and `37.05x` faster than 16 cold matrix jobs (`32.04x` at `N=8`). On a 16–32-core CI runner, warm wall-clock stays near flat while CoW dedup keeps scaling.
- **Zero-BTF eBPF & live `AF_INET6` verification:** Because Virtax `v0.1.21` kernel `6.18.66` omits `CONFIG_DEBUG_INFO_BTF`, probes use `raw_tracepoint` + explicit `pt_regs` offsets (`amd64`/`arm64`) rather than CO-RE `fentry`/`task_struct` BTF reads. The `AF_INET6` (`::ffff:1.1.1.1:80`), `openat2`, and `sendto` probes pass unit tests, load cleanly on Linux `6.18.66`, and are verified live end-to-end in CI Proof 10 via the static `dial6` probe (`attack_caught_ipv6_connect: true`, `7` violations).
- **Worker-side `smaps_rollup` privilege boundary:** `kiln-host` runs unprivileged (`virtax-kiln-host`) by Virtax's design, so RSS/PSS CoW telemetry is collected host-side by `kiln` assuming a dedicated worker.
- **Static binaries:** `kiln`, `kiln-host`, `kiln-guest`, `inventorysvc`, and `ordersvc` are compiled with `CGO_ENABLED=0`.

## License

Apache-2.0 — see [`LICENSE`](LICENSE). What you build with `kiln` is yours.
