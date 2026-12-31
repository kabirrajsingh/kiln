# Upstream Virtax Engineering Notes (`v0.1.20` → `v0.1.29`)

Concrete, reproducible observations encountered while building `kiln` natively on stock `boxd-sh/virtax` with zero patches.

## 1. Guest Kernel `6.18.66` Enables eBPF Ringbuf Without BTF
Virtax's guest kernel ships with `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT_DEFAULT_ON=y`, `CONFIG_TRACEPOINTS=y`, `CONFIG_BPF_EVENTS=y`, and `BPF_MAP_TYPE_RINGBUF`, but sets **`CONFIG_DEBUG_INFO_NONE=y`** (no `/sys/kernel/btf/vmlinux` and no `CONFIG_FTRACE_SYSCALLS`), visible in `guest/linux/configs/6.18.66/{x86-64,arm64}.{delta,config}` (e.g., `x86-64.delta:84-88`, `arm64.delta:90-94,206`).
- **Impact:** Standard libbpf CO-RE (`fentry`/`tp_btf`) binaries fail to load inside guest microVMs.
- **How `kiln-guest` handles it:** Pure-Go, zero-CGO `cilium/ebpf/asm` `raw_tracepoint` programs (`sys_enter`, `sys_exit`, `signal_generate`) using verified `pt_regs` ABI offsets for `amd64` and `arm64`, including `openat2`, `open`/`creat` (musl/BusyBox), `AF_INET`/`AF_INET6`, and `sendto`.
- **Upstream suggestion:** Optional minimal BTF (`CONFIG_DEBUG_INFO_BTF=y` with trimmed symbols) or documented guest ABI headers would unlock CO-RE tooling across guest services.

## 2. `5 s` Guest Lifecycle Hook Budget (`HOOK_WAIT`)
`virtax-init` enforces a strict 5-second timeout across `before-capture`, `after-start-from-point`, and `after-wake`.
- **Impact:** Heavy stateful workloads (e.g., PostgreSQL 16 `CHECKPOINT;` + Valkey `SAVE` + scrubbing + eBPF JSONL flush) must budget strictly under 5 s (`kiln-guest` enforces a 4 s internal context deadline).
- **Upstream suggestion:** Allowing per-service hook timeout hints in `[[cluster.guest_services]]` would simplify larger database quiescing without losing fail-closed bounds.

## 3. Re-Applying `SetEgress` on `FromPoint` Forks
Each forked shard attaches a fresh `Network` device and explicitly calls `Machine.Egress` (`ALLOW 169.254.169.254/32`, `DENY 0.0.0.0/0`) after reaching `PHASE_RUNNING`, failing closed if no net device is found.
- **Confirmed upstream (`boxd-sh/virtax#2174`):** Forks default to `out: everything` unless egress rules are explicitly re-applied, directly validating `kiln`'s fail-closed `SetEgress` re-binding on every shard.
- **Upstream suggestion:** Supporting default egress rules directly on `Network` creation (or `FromPoint` device specs) would eliminate the brief post-boot window before `SetEgress` completes and cut post-boot RPC overhead.

## 4. `Cluster.Events` Eliminates Polling Overshoot (`#2176` Safe)
In `kiln v0.3.0`, Proof 9 showed `92.8%` (`-155 ms` of `-167 ms`) of measured `WaitMachinePhase` speedup came strictly from tightening polling backoff (`50→500 ms` to `15→100 ms`). In `kiln v0.4.0`, `virtaxclient` switches to Virtax's native server-streaming `Cluster.Events` RPC (`Follow: true`, filtered by `Machine`), falling back transparently to fast polling on stream errors.
- **Shared-`at` safety (`boxd-sh/virtax#2176`):** Because multiple cluster events can share one `at` sequence position (e.g., `disk-created` and `point-captured`), resuming a stream with `after=<last_at>` can skip sibling events. `kiln` intentionally leaves `After` unset and falls back directly to `GetMachine` + fast-poll on EOF or stream error (pinned by `TestWaitMachinePhaseNeverUsesAfterCursor_Issue2176`).

## 5. Private Host-IP OCI Registries & `v0.1.21` Fixes
- Custom guest/service images hosted on a local `crane` registry at a private host IP require explicit registration via `vx registry-credential create`.
- `kiln v0.4.0` upgrades from `v0.1.20` to **`v0.1.21`** specifically to pick up:
  - `#1936`: skip freezing unchanged 64 MiB capture layers across chained DAG snapshots (`deps` → `build` → failure Points).
  - `#2008`: clear `wrong-phase` response during machine startup.
  - `#2024`: write ordering under tight storage pool pressure.
  - `#2057`: preserving flushed writes across storage server restarts.
  - `#2058`: strict device-list consistency on ready Points.
  - `#2059`: 1 MiB write chunking in client SDKs.

## 6. `virtax-init` Silently Ignores `HookAnswer.done == false` and `ConfigureAnswer.configured == false` (`boxd-sh/virtax#2198` — Fixed in `v0.1.22`, Verified Live on `v0.1.29`)
Verified against stock `boxd-sh/virtax` `v0.1.21` and `main` (`4631225`), filed upstream as [`boxd-sh/virtax#2198`](https://github.com/boxd-sh/virtax/issues/2198), **confirmed by `@laurci`** on `2026-12-26T01:07:31Z` ([comment `8080902727`](https://github.com/boxd-sh/virtax/issues/2198#issuecomment-8080902727)), and **fixed & closed in `v0.1.22`** on `2026-12-26T18:14:43Z` (zero patches to `boxd-sh/virtax`):
- `guest/init/proto/virtax/init/guest.proto:23-33` defines `ConfigureAnswer { bool configured = 1; }` and `HookAnswer { bool done = 1; }`.
- Prior to `v0.1.22`, `guest/init/src/services.rs:318-319` (`v0.1.21`) matched `Ok(Ok(_)) => Some(name)`, discarding `HookAnswer.done` and reporting failed hooks inside `ToldAnswer.answered`; `configure()` (`services.rs:538-542`) similarly discarded `ConfigureAnswer.configured`.
- **Verified live on stock Virtax `v0.1.29` (Proof 11e, CI `52931894298`):**
  - `#2198`: forcing `quiesce.sh` to `exit 1` and invoking `vx machine capture` returns `HookAnswer{done: false}`, and `virtax-worker` excludes `kiln-guest` from `ToldAnswer.answered` (`check_2198.passed=true`, `hook_returned_done_false=true`, `worker_excluded_failed_service=true`).
  - `cb55571`: forked microVMs are re-configured with their own machine ID (`guest_reported_machine_id_matches_fork=true`).
- **Confirmed `5 s`-in-`10 s` hook budget contract:** `HOOK_WAIT = 5 s` (`guest/init/src/services.rs`) stays intentionally inside the worker's `WAIT = 10 s` outer timeout (`worker/bin/src/services/hooks.rs:15`), which also covers reaching `virtax-init` and notifying every service. `kiln-guest` enforces a `4 s` internal deadline (`HookTimeout`) to stay strictly under `5 s`, paired with LSN/dirty-aware skip-if-clean PostgreSQL 16 + Valkey quiescing.

## 7. Non-Root Host Services (`virtax-<service>`) & `$VIRTAX_DATA` (`v0.1.28+` / `v0.1.29`)
Starting in `v0.1.28` (`v0.1.29` verified live), `virtax-worker` runs each `[[cluster.host_services]]` binary under an isolated per-service system user (`virtax-kiln-host`, `UID 999`) with `VIRTAX_DATA` pointing to the service-owned persistent directory (`/var/lib/virtax/services/host/kiln-host/data`) and root-only `0600` logs (`/var/lib/virtax/services/host/kiln-host/log`). `kiln-host` defaults `CASDir` to `$VIRTAX_DATA/cas` (falling back to `DefaultCASDir` on older Virtax) so zero hardcoded root-owned paths are required.
