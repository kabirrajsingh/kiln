# Upstream Virtax Engineering Notes (`v0.1.20` → `v0.1.21`)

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

## 6. `virtax-init` Silently Ignores `HookAnswer.done == false` and `ConfigureAnswer.configured == false` (`boxd-sh/virtax#2198` — Confirmed Upstream)
Verified against stock `boxd-sh/virtax` `v0.1.21` and `main` (`4631225`), filed upstream as [`boxd-sh/virtax#2198`](https://github.com/boxd-sh/virtax/issues/2198), and **confirmed by `@laurci`** on `2026-12-26T01:07:31Z` ([comment `8080902727`](https://github.com/boxd-sh/virtax/issues/2198#issuecomment-8080902727)) with a failing upstream test on `main` (zero patches to `boxd-sh/virtax`):
- `guest/init/proto/virtax/init/guest.proto:23-33` defines `ConfigureAnswer { bool configured = 1; }` and `HookAnswer { bool done = 1; }`.
- `guest/init/src/services.rs:318-319` (`v0.1.21`) / `347-348` (`main` `4631225`) matches `Ok(Ok(_)) => Some(name)`, discarding `HookAnswer.done` and reporting failed hooks inside `ToldAnswer.answered` with zero warning logged; `configure()` (`services.rs:538-542` on `v0.1.21`, `567-571` on `main` `4631225`) similarly matches `Ok(_)` and discards `ConfigureAnswer.configured`.
- **Upcoming fix (next Virtax release):** `done: false` will be logged by `virtax-init` and excluded from `ToldAnswer.answered`; `configured: false` will be logged and retried like a failed `Configure` call.
- **Confirmed `5 s`-in-`10 s` hook budget contract:** `HOOK_WAIT = 5 s` (`guest/init/src/services.rs:35` on `v0.1.21` / `36` on `main`) stays intentionally inside the worker's `WAIT = 10 s` outer timeout (`worker/bin/src/services/hooks.rs:15`), which also covers reaching `virtax-init` and notifying every service; the Virtax reference will document this contract explicitly. `kiln-guest` already enforces a `4 s` internal deadline (`HookTimeout`) to stay strictly under `5 s`, paired with LSN/dirty-aware skip-if-clean PostgreSQL 16 + Valkey quiescing.
