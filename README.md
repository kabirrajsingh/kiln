# kiln

[![Unit Tests & Cross-Build](https://github.com/kabirrajsingh/kiln/actions/workflows/unit.yml/badge.svg)](https://github.com/kabirrajsingh/kiln/actions/workflows/unit.yml)
[![Live E2E Proofs on Real Virtax v0.1.20 (x86_64 KVM)](https://github.com/kabirrajsingh/kiln/actions/workflows/live.yml/badge.svg)](https://github.com/kabirrajsingh/kiln/actions/workflows/live.yml)

**Build once. Fork the live compiled RAM and warm services across *N* isolated [Virtax](https://virtax.dev) microVMs. Run every test shard behind a zero-secret host-service egress proxy. Freeze any failing shard as a live debuggable Virtax Point.**

`kiln` is a fork-tree build and test engine built natively on **Virtax `v0.1.20`** with **zero patches to `boxd-sh/virtax`**. It uses all four Virtax primitives (`Machine`, `Disk`, `Network` with eBPF zero-egress rules, and `Point` + `Pin`), both native extension mechanisms (`[[cluster.host_services]]` and `[[cluster.guest_services]]` with all three lifecycle hooks), Virtax Secret Stores, and a direct Go gRPC Control API client.

Built for the **Virtax Holiday Hackathon** (December 21, 2026 – January 2, 2027). Everything in this repository was written during the hackathon.

---

## Live Results (Measured on Real Virtax `v0.1.20`)

Every figure below is generated strictly from raw machine JSON under [`results/`](results/) by [`scripts/generate-results-table.py`](scripts/generate-results-table.py) and verified in CI with `--check`. Measured on real `x86_64` KVM in [CI run `51772798033`](https://github.com/kabirrajsingh/kiln/actions/runs/51772798033).

> **Demo video (2m28s, 1080p H.264):** [`demo/kiln-demo.mp4`](demo/kiln-demo.mp4) — live Virtax `v0.1.20` output, real `kiln ui` console loaded from `kiln-live-prove.db`, and all 5 passing proofs.

<!-- KILN_RESULTS_START -->
**Environment:** Virtax `0.1.20` · `amd64` · kernel `7.0.0-1024-azure` · trials: `3`

| Proof | Metric | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| 1. Fork Speedup | Cold uncached run (4 parallel shards) | 10.17 s (6.85x slower than warm fork) | PASS |
| 1. Fork Speedup | Cold sequential baseline (synthesized from 1 run) | 13.04 s (8.79x slower than warm fork) | PASS |
| 1. Fork Speedup | Warm-deps build-only (1 run, shards skipped) | 2.65 s | PASS |
| 1. Fork Speedup | 4-shard parallel fork from Build Point (median / p95) | 1.48 s / 1.49 s | PASS |
| 1. Fork Latency | Per-shard fork-to-ready (median / p95) | 782 ms / 788 ms | PASS |
| 1. CoW Memory | Sum(RSS) vs Sum(PSS) across 4 live VMMs | 177.0 MiB RSS vs 56.4 MiB PSS (**3.14x** dedup, 120.5 MiB saved) | PASS |
| 2. Zero-Secret Security | Raw egress blocked / Secret scan leaks / Build proxy / Fork replay / Admin escalation / HMAC chain | 3/3 blocked · 0 leaks · build `200` (`MISS`) → `200` (`HIT`) · fork replay `403` · admin `403` · HMAC `True` (3 entries) | PASS |
| 3. Guest Hooks | `before-capture` / `after-start-from-point` / `after-wake` / unique nonces / SQLite integrity | `True` · `4/4` · `True` · `4/4` nonces · ephemeral scrubbed `True` · integrity `True` | PASS |
| 4. Failure Point Debug | Freeze + time-travel `kiln attach` #1 & immutability check #2 | attach #1 `365 ms` (poisoned=`True`) · attach #2 `362 ms` (immutable=`True`) | PASS |
| 5. DAG Cache & Safe GC | Code-only deps hit / Deps invalidation / Lineage-safe GC | deps hit=`True` · invalidation=`True` · removed `3` points · kept `2` keys (leaf + CoW ancestor) bootable=`True` | PASS |
<!-- KILN_RESULTS_END -->

---

## Why This Matters

Modern CI still rebuilds dependencies, re-seeds databases, and cold-boots containers separately for every test shard. Virtax already gives you copy-on-write memory (`virtax_host.ko`), copy-on-write block storage, eBPF per-network isolation, and sub-second Points — yet raw snapshots introduce three real CI hazards:

1. **Secret & capability bleed across forks:** If a build VM holds a registry token in RAM or environment, every forked test shard inherits it.
2. **Dirty state & duplicate entropy in cloned VMs:** Forked VMs share uncommitted SQLite WAL state and identical PRNG state unless a guest agent quiesces before capture and re-stirs after fork.
3. **Ephemeral failures:** When shard 2 flakes in CI, logs are rarely enough. You want to drop straight into the live failing VM — without letting debugging mutate the evidence.

`kiln` solves all three using Virtax's native architecture.

## Architecture

```mermaid
flowchart LR
  CLI["kiln CLI (Go Control API gRPC)"] -->|"1. DAG Merkle lookup"| DB["SQLite WAL DAG Store"]
  CLI -->|"2. Build / Seed once"| BVM["Builder microVM (zero-egress)"]
  BVM -->|"WhoIs(src_ip) + scoped lease"| HS["kiln-host (169.254.169.254)"]
  HS -->|"Secrets from Virtax Secret Store"| UP["Upstream Registry / API"]
  HS -->|"SHA-256 CAS + HMAC chain"| PROV["Signed Provenance Log"]
  BVM -->|"HOOK_BEFORE_CAPTURE (quiesce + scrub)"| PNT["Pinned Virtax Point (RAM + CoW Disk)"]
  PNT -->|"3. Parallel CoW fork (4x)"| S0["Shard 0 (test lease only)"]
  PNT --> S1["Shard 1 (test lease only)"]
  PNT --> S2["Shard 2 (test lease only)"]
  PNT --> S3["Shard 3 (test lease only)"]
  S2 -->|"On failure: freeze"| FPNT["Immutable Failure Point"]
  CLI -->|"kiln attach --shard 2"| DBG["Disposable Debug Clone"]
  FPNT -.-> DBG
```

### How Each Virtax Primitive Is Used

| Virtax Primitive / Extension | How `kiln` Uses It |
| :--- | :--- |
| **`Machine` (OCI KVM microVM)** | Isolated builder VM, parallel forked test shards, and disposable `kiln attach` debug clones. |
| **`Disk` (CoW block storage)** | Base OCI image cloned lazily per stage/shard; every forked shard gets an independent writable copy-on-write boot disk. |
| **`Network` + eBPF egress rules** | Fresh private network per stage and per shard; explicit `ACTION_ALLOW 169.254.169.254/32` then `ACTION_DENY 0.0.0.0/0` blocks all raw internet egress. |
| **`Point` + `Pin`** | Content-addressed Merkle prefix cache (`deps` → `build`) pinned on workers, plus immutable Failure Points frozen on shard exit ≠ 0. |
| **`[[cluster.host_services]]` (`kiln-host`)** | Listens on `169.254.169.254:80`, calls `virtax.cluster.Hosted/WhoIs` and `Call`, enforces per-`machine_id` phase leases (forked VMs lose parent leases immediately), serves a worker-local SHA-256 CAS cache, injects secrets from Virtax Secret Stores only on outbound requests, hard-blocks `/admin/v1/*` from all VMs, and maintains an HMAC-SHA256 chained provenance log. |
| **`[[cluster.guest_services]]` (`kiln-guest`)** | Implements `virtax.init.Guest` (`Configure` + all 3 hooks: `before-capture`, `after-start-from-point`, `after-wake`) with a strict 4 s internal budget (under `virtax-init`'s 5 s `HOOK_WAIT` cutoff in `guest/init/src/services.rs` of `boxd-sh/virtax` `v0.1.20`), plus unary `kiln.guest.v1.Runner` RPCs (`Status`, `ApplyDelta`, `RunStep`, `CollectArtifacts`, `Quiesce`). |
| **Virtax Secret Stores** | Holds `KILN_ADMIN_TOKEN`, `KILN_UPSTREAM_TOKEN`, and `KILN_SIGNING_KEY` solely for `kiln-host`; zero secret bytes ever enter any microVM. |

## Quickstart & Commands

```bash
# Build static zero-CGO binaries for linux/amd64 or linux/arm64
CGO_ENABLED=0 go build -o dist/kiln ./cmd/kiln
CGO_ENABLED=0 go build -o dist/kiln-host ./cmd/kiln-host
CGO_ENABLED=0 go build -o dist/kiln-guest ./cmd/kiln-guest

# Import an existing GitHub Actions workflow into kiln.toml
./dist/kiln import-gha examples/stateful-service-ci/.github/workflows/sample-ci.yml -o kiln.toml

# Run a pipeline (caches stages as Virtax Points, forks N shards in parallel)
./dist/kiln run -f examples/stateful-service-ci/kiln.toml --work-dir examples/stateful-service-ci

# Attach to a frozen failing shard (boots a fresh CoW clone; leaves Failure Point immutable)
./dist/kiln attach <run-id> --shard 2 --exec "wget -qO- http://127.0.0.1:8080/health"

# Inspect the Merkle Point DAG and run CoW-lineage-safe garbage collection
./dist/kiln dag
./dist/kiln gc --keep-recent 2 --keep-failures=true --keep-pinned=true          # dry run
./dist/kiln gc --keep-recent 2 --keep-failures=true --keep-pinned=true --apply  # delete unreachable

# Open the embedded dark engineering web inspector (SVG Point DAG, fork waterfall, CoW bars, provenance)
./dist/kiln ui --addr 127.0.0.1:8088 --results-dir results
```

## Reproducing All 5 Live Proofs on Real Virtax `v0.1.20`

On any Ubuntu 24.04 / 26.04 host (x86_64 or arm64) with `/dev/kvm`, kernel ≥ 6.17, passwordless `sudo`, and ≥ 86 GiB free disk:

```bash
bash scripts/bootstrap-virtax-one.sh   # installs Virtax v0.1.20 + vx + local crane OCI registry
bash scripts/live-prove.sh             # deploys kiln-host & kiln-guest, runs all 5 proofs -> results/
python3 scripts/generate-results-table.py --check
```

## Repository Layout

- `cmd/kiln/` — CLI (`run`, `attach`, `dag`, `gc`, `import-gha`, `ui`, `status`)
- `cmd/kiln-host/`, `internal/broker/` — native Virtax host service egress proxy, leases, CAS, HMAC provenance ledger
- `cmd/kiln-guest/`, `internal/guest/` — native Virtax guest service, lifecycle hooks, entropy re-stir, `Runner` RPCs
- `internal/virtaxclient/` — direct Go gRPC client for Virtax `v0.1.20` Control API
- `internal/dag/` — Merkle file/spec hashing, pure-Go SQLite WAL store, CoW-lineage-safe GC
- `internal/pipeline/` — `kiln.toml` parser, GitHub Actions importer, shard partitioner
- `internal/orchestrator/` — stage runner, parallel fork fan-out, Failure Point freezing, `attach`
- `internal/telemetry/` — `/proc/<vmm>/smaps_rollup` RSS/PSS CoW collector & JSON report writer
- `internal/ui/` — zero-npm embedded web console (`go:embed`, strict CSP, XSS-safe)
- `examples/stateful-service-ci/` — HTTP + SQLite WAL microservice (50,000 seeded rows, 4 destructive shards, deterministic bug injection)
- `examples/adversarial-security/` — secret scan, raw egress probe, and fork-replay/admin-escalation tests
- `proto/` & `gen/` — pinned Virtax `v0.1.20` + `kiln.guest.v1` protobuf definitions and generated Go stubs

## Known Limits & Design Trade-offs

- **Single-worker live proof vs. multi-worker pin spread:** Both local Apple M5 Lima (`arm64`) and GitHub Actions `ubuntu-26.04` (`x86_64`) run single-node Virtax clusters (`ctl-0`, `worker-0`, `ingress-0`). Point pinning works and is verified on `worker-0`, while cross-worker live migration/pin fan-out requires a multi-worker bare-metal cluster.
- **Worker-side `smaps_rollup` privilege boundary & dedicated-worker scoping:** `kiln-host` runs unprivileged (`virtax-kiln-host`) by Virtax's design, so it cannot read root-owned `/proc/<vmm>/smaps_rollup`. CoW RSS/PSS telemetry is collected on the host by the `kiln` CLI / proof harness during live parallel shard execution. Because `virtax-vmm` cmdlines in `v0.1.20` omit `mch_<id>`, the fallback collector attributes active VMMs mapping `/dev/virtax-memory` assuming a dedicated worker.
- **Guest PRNG re-stirring:** `HOOK_AFTER_START_FROM_POINT` always computes a fresh 256-bit per-shard nonce (`/run/kiln/shard_nonce`) and attempts a non-fatal write to `/dev/urandom`, avoiding any hard dependency on root-only `RNDADDENTROPY` ioctls inside unprivileged guest contexts.
- **Static binaries:** `kiln`, `kiln-host`, `kiln-guest`, and `inventorysvc` are built with `CGO_ENABLED=0` so they run unchanged on any glibc host and any minimal Alpine/BusyBox guest rootfs.

## License

Apache-2.0 — see [`LICENSE`](LICENSE). What you build with `kiln` is yours.
