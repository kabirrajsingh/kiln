# kiln

[![Unit Tests & Cross-Build](https://github.com/kabirrajsingh/kiln/actions/workflows/unit.yml/badge.svg)](https://github.com/kabirrajsingh/kiln/actions/workflows/unit.yml)
[![Live E2E Proofs on Real Virtax v0.1.21 (x86_64 KVM)](https://github.com/kabirrajsingh/kiln/actions/workflows/live.yml/badge.svg)](https://github.com/kabirrajsingh/kiln/actions/workflows/live.yml)

**Build once. Fork live PostgreSQL 16 + Valkey + app RAM across *N* isolated [Virtax](https://virtax.dev) microVMs. Trace every shard from inside the guest kernel with zero-BTF eBPF. Enforce fail-closed runtime policies, emit broker-signed Ed25519 DSSE attestations, and interactively attach to frozen failures without mutating evidence.**

`kiln v0.4.6` is a fork-tree CI/CD, chaos-repro, kernel-forensics, and supply-chain-policy engine built natively on **Virtax `v0.1.21`** with **zero patches to `boxd-sh/virtax`**. It uses all four Virtax primitives (`Machine`, `Disk`, `Network` with eBPF zero-egress rules, and `Point` + `Pin`), event-driven `Cluster.Events` streaming, both native extension mechanisms (`[[cluster.host_services]]` and `[[cluster.guest_services]]` with all three lifecycle hooks), Virtax Secret Stores (including host-held Ed25519 signing keys), Registry Credentials, and a direct Go gRPC Control API client.

Built for the **Virtax Holiday Hackathon** (December 21, 2026 – January 2, 2027). Everything in this repository was written during the hackathon.

> **Cohesive Narrated Demo (`v0.4.6` release, `2:28`, 1080p H.264 `yuv420p` + AAC stereo, `8.0 MiB`):** [`demo/kiln-demo-v4.5.mp4`](demo/kiln-demo-v4.5.mp4) (also attached to the [`v0.4.6` GitHub Release](https://github.com/kabirrajsingh/kiln/releases/tag/v0.4.6)) · **Interactive Portal:** [`kabirrajsingh.github.io/kiln`](https://kabirrajsingh.github.io/kiln/) · **Live Web Console:** [`kabirrajsingh.github.io/kiln/ui/`](https://kabirrajsingh.github.io/kiln/ui/) · **Zero-CDN forensic HTML report:** [`docs/forensic-report-sample.html`](docs/forensic-report-sample.html) · **PR comment:** [`docs/forensic-pr-comment.md`](docs/forensic-pr-comment.md) · **Ed25519 DSSE attestation:** [`docs/supply-chain-attestation.json`](docs/supply-chain-attestation.json) ([pubkey](docs/attest-ed25519.pub)) · **Upstream notes:** [`docs/UPSTREAM_NOTES.md`](docs/UPSTREAM_NOTES.md)

- **Full-stack layered security (host + in-guest + attestation):** Uniquely pairs **host-level Virtax eBPF zero-egress** (`VIRTAX_DROPS[EGRESS] +6`) + **identity-bound `kiln-host` proxy** (`WhoIs` `200` vs spoofed `403`) + **in-guest zero-BTF eBPF syscall/file/signal forensics** (`raw_tracepoint` on Linux `6.18.66`) + **fail-closed `[policy]`** + **broker-held Ed25519 DSSE / in-toto v1 attestation** — combining outbound network blocking with inside-VM compromise detection (path traversal, droppers, artifact drift, IPv4/IPv6 exfil, `SIGABRT`) and offline-verifiable provenance, beyond passive host-TAP packet counters or read-only external VMI.
- **Production multi-service CI/CD & stateful DB hygiene (zero custom PG C extensions):** Direct Go gRPC Control API + native host/guest services (`CGO_ENABLED=0` static `linux/{amd64,arm64}` binaries, `10/10` verified [`v0.4.6`](https://github.com/kabirrajsingh/kiln/releases/tag/v0.4.6) Release assets), live PostgreSQL 16 + Valkey forking (`33.4x` peak at `N=8` / `32.7x` at `N=16` vs cold matrix, `415.2 MiB` CoW saved across 16 VMs, `530.5 ms` median via `Cluster.Events`), Proof 11 `VACUUM (FREEZE)` CoW hint-bit elimination (`10,668 → 0` dirtied blocks, `-64.79%` `ΔPrivate_Dirty`, `-42.99%` `ΔPSS`, `6.16x` `scan1` with honest `scan2`: `49.70 vs 66.80 ms`), skip-if-clean `quiesce.sh` (`139.5 → 39.2 ms`, `3.56x`) with fail-closed scrub sync guards, PG16+Valkey hibernate/wake (`523.0 / 268.5 ms`), and native userspace post-fork PRNG/entropy isolation via `HOOK_AFTER_START_FROM_POINT` (`post_fork_cmds`, Linux `RNDRESEEDCRNG`, `pg_terminate_backend`, `setseed()` — zero custom PG C extensions).
- **Zero-install operator UX, public live-KVM CI & upstream validation:** Embedded Web UI (`/ui/`), interactive streaming PTY `kiln attach`, zero-CDN forensic HTML report, drop-in `kiln import-gha`, reproducible public GitHub Actions `ubuntu-26.04` KVM proofs on stock Virtax `v0.1.21` (zero patches, verifiable CI artifacts rather than self-reported local logs), and maintainer-confirmed upstream bug [`boxd-sh/virtax#2198`](https://github.com/boxd-sh/virtax/issues/2198) (`@laurci` reproduced on `main`, fix scheduled for the next Virtax release).

### Verify in 60 Seconds (No Cluster Required)

```bash
go test -race ./...
go run ./cmd/kiln verify-attestation --file docs/supply-chain-attestation.json --pub-key docs/attest-ed25519.pub
python3 scripts/generate-results-table.py --check
python3 scripts/generate-charts.py --check
```

---

## Architecture

![kiln v0.4.6 End-to-End Architecture](docs/architecture.svg)

---

## Live Results (Measured on Real Virtax `v0.1.21`, `x86_64` KVM)

Every figure below is generated strictly from raw machine JSON under [`results/`](results/) by [`scripts/generate-results-table.py`](scripts/generate-results-table.py) and [`scripts/generate-charts.py`](scripts/generate-charts.py), and enforced in CI with `--check`. Measured on real `x86_64` KVM (`ubuntu-26.04`, 4 vCPU, 15 GiB RAM, kernel `7.0.0-1024-azure`) in [CI run `51935841637`](https://github.com/kabirrajsingh/kiln/actions/runs/51935841637) (`main`, 11/11 PASS; raw `results/*.json` snapshot from [`51933245851`](https://github.com/kabirrajsingh/kiln/actions/runs/51933245851)).

<!-- KILN_RESULTS_START -->
**Environment:** Virtax `0.1.21` · `amd64` · kernel `7.0.0-1024-azure` · trials: `3`

| Proof | Metric | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| 1. Fork Speedup | Cold uncached run (4 parallel shards) | 8.66 s (7.44x slower than warm fork) | PASS |
| 1. Fork Speedup | Cold sequential baseline (synthesized from 1 run) | 11.46 s (9.84x slower than warm fork) | PASS |
| 1. Fork Speedup | Warm-deps build-only (1 run, shards skipped) | 2.35 s | PASS |
| 1. Fork Speedup | 4-shard parallel fork from Build Point (median / p95) | 1.16 s / 1.19 s | PASS |
| 1. Fork Latency | Per-shard fork-to-ready (median / p95) | 502 ms / 543 ms | PASS |
| 1. CoW Memory | Sum(RSS) vs Sum(PSS) across 4 live VMMs | 198.9 MiB RSS vs 65.0 MiB PSS (**3.06x** dedup, 133.9 MiB saved) | PASS |
| 2. Zero-Secret Security | Raw egress blocked / Secret scan leaks / Build proxy / Fork replay / Admin & Attest escalation / HMAC chain | 3/3 blocked · 0 leaks · build `200` (`MISS`) → `200` (`HIT`) · fork replay `403` · admin `403` · attest `403` · host pool `True` · `VIRTAX_DROPS[EGRESS]` `+6` · HMAC `True` (3 entries) | PASS |
| 3. Guest Hooks | `before-capture` / `after-start-from-point` / `after-wake` / unique nonces / SQLite integrity | `True` · `4/4` · `True` · `4/4` nonces · ephemeral scrubbed `True` · integrity `True` | PASS |
| 4. Failure Point Debug | Freeze + time-travel `kiln attach` #1 & immutability check #2 | attach #1 `183 ms` (poisoned=`True`) · attach #2 `197 ms` (immutable=`True`) | PASS |
| 5. DAG Cache & Safe GC | Code-only deps hit / Deps invalidation / Lineage-safe GC | deps hit=`True` · invalidation=`True` · removed `3` points · kept `2` keys (leaf + CoW ancestor) bootable=`True` | PASS |
| 6. In-Guest eBPF Flight Recorder | Zero-BTF `raw_tracepoint` probes (`sys_enter`, `sys_exit`, `signal_generate`) + `kiln diff` | active=`True` · prog IDs `[2, 3, 4]` · execve `7` · writes `12` · connect `2` (neg-errno `1`) · signals `13` · corrupt file detected=`True` | PASS |
| 7. PG16 + Valkey Scaling | 1→16-shard CoW curve (`100000` rows, `10000` warm keys) | speedup `1→15.5x, 2→13.6x, 4→8.4x, 8→5.7x, 16→3.8x` · at N=16: 11.84 s wall, 563.5 MiB RSS vs 148.2 MiB PSS (**3.80x** dedup, 415.2 MiB saved) | PASS |
| 8. Flake-Check & Bisect | `kiln flake-check --runs 8` + binary-search `kiln bisect` (8 commits) | flake `4/8` failed (CI95 `[0.22, 0.78]`, 1.81 s, dedup `3.28x`) · bisect `c5` in `3` probes (policy diff=`True`) | PASS |
| 9. GHA Import & Fork Opt | `kiln import-gha` live run + 3-way fork latency (3 trials) | `799 ms` → `582 ms` (fast-poll) → `530 ms` (`-268 ms` / `33.6%` · prewarm `538 ms`) [backoff `-208 ms`, pipe `-10 ms`, events `-51 ms`] · imported `2` stages / `4` shards passed=`True` | PASS |
| 10. eBPF Policy & Attestation | Fail-closed `[policy]` + reproducible artifacts + `ed25519-dsse` attestation | clean violations=`0` · reproducible=`True` (`2` files) · verify=`True` · tamper rejected=`True` · attack blocked=`True` (write=`True`, exec=`True`, connect=`True`, frozen=`True` · long-path=`True` · ipv6=`True` · attach-imm=`True` · nondet-blocked=`True` · sig-caught=`True`) | PASS |
| 11. PG16 `VACUUM (FREEZE)` A/B | `250000` rows × `4` shards + skip-clean quiesce + hib/wake + `WhoIs` | dirtied `10668→0` (`-100.0%`) · ΔPrivate_Dirty `116.80→41.12 MiB` (`-64.79%`) · ΔPSS `127.48→72.67 MiB` (`-42.99%`) · Δminflt `64921→45967` (`-29.20%`) · post-scan dedup `1.64x→2.43x` · scan1 `1888.93→306.67 ms` (`6.16x`) & scan2 `49.70 vs 66.80 ms` (`+17.10 ms`) · quiesce `139.5→39.2 ms` (`3.56x`) · hib/wake `523.0/268.5 ms` · `WhoIs` `200/403` · `v0.1.22` `cb55571` id-match=`False` | PASS |
<!-- KILN_RESULTS_END -->

### PostgreSQL 16 + Valkey CoW Scaling Curve (Proof 7)

![PG16 + Valkey CoW Scaling Curve](docs/scaling-curve.svg)

> **Reading the two speedup baselines honestly:** The chart above plots the conservative single-pipeline sequential baseline (`cold_stage + N * cold_shard`: boot and seed PG16+Valkey once, then run shards sequentially), which falls from **15.5x** (`N=1`) to **3.8x** (`N=16`) strictly because GitHub Actions `ubuntu-26.04` has **4 physical vCPUs** shared across 16 concurrent `2-vCPU` PG16+Valkey microVMs. Compared against *N* isolated CI matrix jobs that each boot and seed PostgreSQL 16 + Valkey from cold (`N * 24.19 s` — `cold_single_ms` includes `1.36 s` of per-run base-disk creation, delta push, and teardown beyond `cold_stage + cold_shard = 22.83 s`, recorded in [`results/proof7_pg_valkey_scaling.json`](results/proof7_pg_valkey_scaling.json)), warm CoW forking hits **16.4x (`N=1`) → 27.2x (`N=2`) → 30.0x (`N=4`) → 33.4x (`N=8`) → 32.7x (`N=16`, `387.1 s → 11.8 s`)**. Meanwhile, CoW memory deduplication scales monotonically to **3.80x** (`563.5 MiB` Sum(RSS) vs `148.2 MiB` Sum(PSS), saving **415.2 MiB** across 16 live database VMs).

### PostgreSQL 16 `VACUUM (FREEZE)` CoW Hint-Bit A/B (Proof 11)

![PG16 VACUUM FREEZE CoW Hint-Bit A/B](docs/vacuum-freeze-ab.svg)

> **Why unfrozen snapshots amplify CoW writes (measured live on `250,000` rows × `4` shards, [`results/proof11_pg_vacuum_freeze_ab.json`](results/proof11_pg_vacuum_freeze_ab.json)):** First full scans on an unfrozen PostgreSQL 16 table write tuple hint bits in place across shared buffers, triggering guest-to-host CoW page faults across every forked microVM. Running `VACUUM (FREEZE, ANALYZE);` once before capture eliminates **`10,668 → 0` (`-100.0%`)** shared dirtied blocks, cuts `ΔPrivate_Dirty` **`116.80 → 41.12 MiB` (`-64.79%`, `-75.68 MiB`)**, cuts `ΔPSS` **`127.48 → 72.67 MiB` (`-42.99%`, `-54.81 MiB`)**, cuts `Δminflt` **`64,921 → 45,967` (`-29.20%`, `-18,954`)**, and lifts post-scan CoW dedup **`1.64x → 2.43x`** (idle: `2.68x` vs `2.62x`). **Reporting both scans honestly:** `scan1_ms` drops **`1,888.93 → 306.67 ms` (`6.16x` faster)**, while repeat `scan2_ms` (after `scan1` already populated hint bits) is **`49.70 vs 66.80 ms` (`+17.10 ms`)**. Proof 11 also verifies LSN-aware skip-if-clean `quiesce.sh` (**`139.5 → 39.2 ms`, `3.56x` faster**), stock-Virtax PG16+Valkey hibernate/wake (**`523.0 ms` / `268.5 ms`**, `/health ok:true`, `/integrity:"ok"`, `10,000` Valkey keys and `shard_nonce` intact), spoofed-header `WhoIs` enforcement (leased `10.64.0.3` **`200`** vs spoofed `X-Forwarded-For` + `X-Real-IP` **`403`**), and the `v0.1.22` `cb55571` readiness probe (`guest_reported_machine_id_matches_fork=false` on stock `v0.1.21`, confirming parent-ID carryover fixed upstream in `cb55571`).

### Fork Fan-Out Latency: Legacy vs Fast-Poll vs `Cluster.Events` (Proof 9)

![Fork Fan-Out Optimization](docs/fork-optimization.svg)

---

## Deep Engineering Highlights (v0.4.6)

### 1. Event-Driven `Cluster.Events`, DiskBank Prewarm & Drop-In `kiln import-gha` (Proof 9)
Profiling per-shard startup with `telemetry.ForkBreakdown` (`net_ms`, `disk_copy_ms`, `create_machine_ms`, `wait_running_ms`, `egress_ms`, `guest_ready_ms`, `lease_ms`, `post_boot_ms`) drove a transparent 3-way + prewarm comparison on Virtax `v0.1.21` (`CI 51933245851`):
- **Legacy serial + slow poll (`50→500 ms`):** `799 ms` per-shard median (`1,474 ms` 4-shard total).
- **Pipelined + fast poll (`15→100 ms`):** `581.5 ms` (**`-207.5 ms` from polling backoff**, **`-10.0 ms` from RPC pipelining**).
- **Event-driven `Cluster.Events` stream (default in `v0.4.x`):** `530.5 ms` (**`-51.0 ms` additional win over fast-poll**, total **`-268.5 ms` / `-33.6%`**, `1,232 ms` 4-shard total). `virtaxclient` opens `Cluster.Events(Follow: true, Machine: id)` before initial `GetMachine` (race-free, intentionally never resuming with `after=<last_at>` per `boxd-sh/virtax#2176`) and falls back transparently to fast polling on stream EOF/`Unimplemented`. `diff`, `bisect`, and `flake-check` also adopt `waitGuestReadyFast`.
- **Optional `--prewarm-disks` DiskBank:** `538.0 ms` per-shard median (`3 ms` pre-copy overhead).
- **End-to-end GitHub Actions migration:** `kiln import-gha` (`ImportGHAReport`) supports `services:`, job/step `env:` & `working-directory:`, and `matrix.include`/`exclude`. It converted [`examples/stateful-service-ci/.github/workflows/sample-ci.yml`](examples/stateful-service-ci/.github/workflows/sample-ci.yml) unmodified and ran both cached stages + 4 parallel shards live on Virtax `v0.1.21` in **5.88 s**.

### 2. Fail-Closed `[policy]` eBPF Enforcement & Broker-Signed Ed25519 DSSE Attestation (Proof 10)
[`examples/supply-chain-policy/`](examples/supply-chain-policy/) hardens zero-BTF guest eBPF enforcement into a fail-closed CI supply-chain gate:
- **Fail-closed & traversal-proof policy engine (`internal/policy/`):** Rejects relative paths and raw `".."` traversal segments *before* `path.Clean`, gates evaluation strictly on `ev.GetSeq() > maxBaseSeq` (failing closed with `telemetry_inactive`, `telemetry_dropped`, or `telemetry_gap` if eBPF stops, drops events, or baseline fails), records per-shard `bpf_prog_ids`, and fails closed if `CollectArtifacts` fails or returns zero shards (`CheckReproducibleArtifactsStrict`).
- **Red-team matrix (all exit-0 compromises blocked with exit code `1`):**
  1. **Path traversal + `>80`-char path + exec + IPv4 + IPv4-mapped IPv6 (`INJECT_POLICY_ATTACK=1`):** Caught **7 violations** (`/workspace/../var/tmp/pwned.sh`, `>80`-char dropper proving `128 B` path buffer, exec, IPv4 `1.1.1.1:80` ×2, and **IPv4-mapped IPv6 `::ffff:1.1.1.1:80` ×2** via static `dial6`), froze shard 1 into `pnt_362c6a2919e967ca2ec6`, and verified via two `kiln attach` clones that `/var/tmp/pwned.sh` is preserved and immutable!
  2. **Non-deterministic build (`INJECT_NON_DETERMINISM=1`):** Shard 1 mutates `dist/release.bin` → blocked with exit `1`.
  3. **Fatal signal (`INJECT_FATAL_SIGNAL=1`):** Subshell `SIGABRT` returning exit `0` → caught (`fatal_signal`) and blocked with exit `1`.
- **Broker-held Ed25519 DSSE / in-toto v1 attestation (`POST /admin/v1/attest`):** Signing key `KILN_ATTEST_ED25519_KEY` lives strictly inside Virtax Secret Store / `kiln-host` (VM requests to `/admin/v1/attest` return **`403`** even with the real Bearer token!). `kiln verify-attestation` requires `--pub-key` by default (refusing untrusted embedded `public_key_pem` unless `--allow-self-signed` is explicitly passed) and broker `POST /admin/v1/attest` rejects forged `provenance_chain_head` values with HTTP `400`. Clean builds emit [`docs/supply-chain-attestation.json`](docs/supply-chain-attestation.json) bound to `policy_sha256`, `virtax_version: "v0.1.21 (8c7846ee18fee6db)"`, Merkle keys, per-shard BPF prog IDs, and provenance chain head. Judges verify it **offline with zero secrets** using [`docs/attest-ed25519.pub`](docs/attest-ed25519.pub); single-byte tampering exits `1`.
- **Host-TAP vs. in-guest defense in depth:** Pure host-TAP SNI firewalls stop outbound connections, but cannot observe local silent compromises inside a microVM. `kiln` layers Virtax host eBPF zero-egress (verified directly via `VIRTAX_DROPS[EGRESS]`: **`0 → 6 (+6)`** in Proof 2) + `kiln-host` identity-bound allowlist proxy + **in-guest zero-BTF eBPF syscall, file-write, and fatal-signal forensics** + broker-signed Ed25519 DSSE — catching path traversal, droppers, artifact drift, and `SIGABRT` alongside IPv4/IPv6 exfil.

### 3. Zero-BTF, Zero-CGO In-Guest Kernel eBPF Flight Recorder (Proof 6)
Virtax `v0.1.21`'s guest kernel (`6.18.66`) enables `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT_DEFAULT_ON`, `CONFIG_TRACEPOINTS`, `CONFIG_BPF_EVENTS`, and `BPF_MAP_TYPE_RINGBUF`, but compiles with **`CONFIG_DEBUG_INFO_NONE=y`** (no `/sys/kernel/btf/vmlinux` and no `CONFIG_FTRACE_SYSCALLS`). `kiln-guest` assembles three **pure-Go, zero-CGO eBPF `raw_tracepoint` programs** directly via `cilium/ebpf/asm` for both `amd64` and `arm64`:
- `kiln_sys_enter` (`raw_tracepoint/sys_enter`): captures `execve`/`execveat`, write-flagged `openat` + `openat2` (`437`) + legacy `open`/`creat` on `amd64` (128-byte path buffer, `192 B` record, filtering `/proc/` noise and zeroing reused ringbuf slots), `AF_INET` & `AF_INET6` `connect` + UDP `sendto` (`44`/`206`), and non-zero `kill`/`tgkill`.
- `kiln_sys_exit` (`raw_tracepoint/sys_exit`): joins 24-byte `pending_connects` by `pid_tgid` and emits signed kernel return codes (`CONNECT_RESULT`, e.g., `ret = -512 (ERESTARTSYS)` when silent zero-egress packet drop is interrupted by `wget -T 2`'s `SIGALRM`).
- `kiln_sig_gen` (`raw_tracepoint/signal_generate`): records fatal signals (`SIGINT`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGKILL`, `SIGSEGV`, `SIGALRM`, `SIGTERM`) without dereferencing `task_struct`.

On `HOOK_BEFORE_CAPTURE`, `kiln-guest` atomically checkpoints the ring buffer to `/run/kiln/flight_recorder.jsonl` so the entire kernel trace freezes inside the immutable Virtax Point. Verified live in Proof 6 on kernel `6.18.66`: BPF prog IDs `[2, 3, 4]`, `34` events (`7` execve + `12` file_write including `/workspace/corrupt.dat` via `SYS_open` + `2` connect + `13` signal), `0` dropped.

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

### 7. `VACUUM (FREEZE)` CoW Hint-Bit A/B, Skip-If-Clean Quiesce, Hibernate/Wake & `WhoIs` Hardening (Proof 11)
`scripts/live-prove-v4.sh` executes a strict non-vacuous A/B gate (`shared_dirtied_pages > 0` unfrozen and `== 0` frozen) across 4 live CoW shards (`250,000` rows, `10,000` warm Valkey keys), proving that `VACUUM (FREEZE, ANALYZE);` before capture removes hint-bit CoW write amplification completely (`10,668 → 0` dirtied blocks, `-64.79%` `ΔPrivate_Dirty`, `-42.99%` `ΔPSS`, `scan1 1,888.93 → 306.67 ms` / `6.16x`, repeat `scan2 49.70 vs 66.80 ms`). It also verifies LSN/dirty-aware `quiesce.sh` (`139.5 → 39.2 ms`, `3.56x`), stock-Virtax PG16+Valkey hibernate/wake (`523.0 / 268.5 ms`), spoofed `X-Forwarded-For` + `X-Real-IP` `WhoIs` rejection (`200` vs `403`), and the `v0.1.22` `cb55571` readiness probe (`VIRTAX_CHECK_2198=1` opt-in for `#2198` on `v0.1.22+`).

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

## Reproducing All 11 Live Proofs on Real Virtax `v0.1.21`

On any Ubuntu 24.04 / 26.04 host (`x86_64` or `arm64`) with `/dev/kvm`, kernel ≥ 6.17, passwordless `sudo`, Docker, and ≥ 86 GiB free disk:

```bash
bash scripts/bootstrap-virtax-one.sh   # installs Virtax v0.1.21 + vx + local crane OCI registry
KILN_WRITE_V2_SESSION=/tmp/kiln-v2-session.env bash scripts/live-prove.sh                    # Proofs 1-5
KILN_V2_SESSION=/tmp/kiln-v2-session.env KILN_KEEP_V2_SESSION=1 bash scripts/live-prove-v2.sh # Proofs 6-8
KILN_V2_SESSION=/tmp/kiln-v2-session.env KILN_KEEP_V2_SESSION=1 bash scripts/live-prove-v3.sh # Proofs 9-10
KILN_V2_SESSION=/tmp/kiln-v2-session.env bash scripts/live-prove-v4.sh                       # Proof 11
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
- `docs/` — `architecture.svg`, `scaling-curve.svg`, `fork-optimization.svg`, `vacuum-freeze-ab.svg`, `forensic-report-sample.html`, `forensic-pr-comment.md`, `supply-chain-attestation.json`, `attest-ed25519.pub`, `UPSTREAM_NOTES.md`
- `proto/` & `gen/` — pinned Virtax `v0.1.20`–`v0.1.21` + `kiln.guest.v1` protobuf definitions and generated Go stubs

## Known Limits & Design Trade-offs

- **Single-worker live proofs vs. multi-worker pin spread:** GitHub Actions `ubuntu-26.04` (`x86_64`) runs a single-node Virtax cluster (`ctl-0`, `worker-0`, `ingress-0`, 4 vCPUs, 15 GiB RAM). Point pinning and 16-VM CoW scaling are verified on `worker-0`; cross-worker pin fan-out requires a multi-worker bare-metal cluster.
- **4-vCPU contention on the 16-shard PG16+Valkey sweep:** At `N=16`, 16 live `2-vCPU` PG16+Valkey VMs compete on 4 physical cores, lifting wall-clock time from `1.47 s` (`N=1`) to `11.84 s` (`N=16`) — `3.76x` faster than single-pipeline sequential and `32.70x` faster than 16 cold matrix jobs (`33.42x` at `N=8`). On a 16–32-core CI runner, warm wall-clock stays near flat while CoW dedup keeps scaling.
- **Zero-BTF eBPF & live `AF_INET6` verification:** Because Virtax `v0.1.21` kernel `6.18.66` omits `CONFIG_DEBUG_INFO_BTF`, probes use `raw_tracepoint` + explicit `pt_regs` offsets (`amd64`/`arm64`) rather than CO-RE `fentry`/`task_struct` BTF reads. The `AF_INET6` (`::ffff:1.1.1.1:80`), `openat2`, and `sendto` probes pass unit tests, load cleanly on Linux `6.18.66`, and are verified live end-to-end in CI Proof 10 via the static `dial6` probe (`attack_caught_ipv6_connect: true`, `7` violations).
- **Worker-side `smaps_rollup` privilege boundary:** `kiln-host` runs unprivileged (`virtax-kiln-host`) by Virtax's design, so RSS/PSS CoW telemetry is collected host-side by `kiln` assuming a dedicated worker.
- **Static binaries:** `kiln`, `kiln-host`, `kiln-guest`, `inventorysvc`, and `ordersvc` are compiled with `CGO_ENABLED=0`.

## License

Apache-2.0 — see [`LICENSE`](LICENSE). What you build with `kiln` is yours.
