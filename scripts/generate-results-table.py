#!/usr/bin/env python3
"""Generates or verifies README benchmark tables strictly from results/*.json.

Usage:
  python3 scripts/generate-results-table.py           # prints generated markdown block
  python3 scripts/generate-results-table.py --write   # updates README.md between markers
  python3 scripts/generate-results-table.py --check   # exits non-zero if README differs
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
README = ROOT / "README.md"
START = "<!-- KILN_RESULTS_START -->"
END = "<!-- KILN_RESULTS_END -->"


def load_json(name: str) -> dict | None:
    p = RESULTS / name
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def fmt_ms(v: object) -> str:
    if v is None:
        return "pending"
    try:
        return f"{float(v):.0f} ms"
    except (TypeError, ValueError):
        return str(v)


def fmt_s(v: object) -> str:
    if v is None:
        return "pending"
    try:
        return f"{float(v) / 1000.0:.2f} s"
    except (TypeError, ValueError):
        return str(v)


def build_table() -> str:
    p1 = load_json("proof1_speedup_and_cow.json")
    p2 = load_json("proof2_zero_secret_security.json")
    p3 = load_json("proof3_guest_hooks.json")
    p4 = load_json("proof4_failure_point_debug.json")
    p5 = load_json("proof5_dag_cache_and_gc.json")
    p6 = load_json("proof6_ebpf_flight_recorder.json")
    p7 = load_json("proof7_pg_valkey_scaling.json")
    p8 = load_json("proof8_flake_and_bisect.json")
    p9 = load_json("proof9_gha_and_fork_opt.json")
    p10 = load_json("proof10_ebpf_policy_attestation.json")
    p11 = load_json("proof11_pg_vacuum_freeze_ab.json")
    p12 = load_json("proof12_post_fork_prng_isolation.json")

    if not any([p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12]):
        return "_Live benchmark results will be populated after running `scripts/live-prove.sh`._"

    lines: list[str] = []
    if p1:
        meta = p1.get("env", {})
        lines.append(
            f"**Environment:** Virtax `{meta.get('virtax_version', '0.1.20')}` · "
            f"`{meta.get('arch', 'unknown')}` · kernel `{meta.get('kernel', 'unknown')}` · "
            f"trials: `{p1.get('trials', 1)}`\n"
        )
        lines.append("| Proof | Metric | Measured Result | Status |")
        lines.append("| :--- | :--- | :--- | :--- |")
        lines.append(
            f"| 1. Fork Speedup | Cold uncached run (4 parallel shards) | {fmt_s(p1.get('cold_parallel_actual_ms'))} ({p1.get('speedup_vs_cold_parallel_x', 0):.2f}x slower than warm fork) | {'PASS' if p1.get('passed') else 'FAIL'} |"
        )
        lines.append(
            f"| 1. Fork Speedup | Cold sequential baseline (synthesized from 1 run) | {fmt_s(p1.get('cold_sequential_median_ms'))} ({p1.get('speedup_x', 0):.2f}x slower than warm fork) | {'PASS' if p1.get('passed') else 'FAIL'} |"
        )
        lines.append(
            f"| 1. Fork Speedup | Warm-deps build-only (1 run, shards skipped) | {fmt_s(p1.get('warm_deps_median_ms'))} | {'PASS' if p1.get('passed') else 'FAIL'} |"
        )
        lines.append(
            f"| 1. Fork Speedup | 4-shard parallel fork from Build Point (median / p95) | {fmt_s(p1.get('parallel_fork_total_median_ms'))} / {fmt_s(p1.get('parallel_fork_total_p95_ms'))} | {'PASS' if p1.get('passed') else 'FAIL'} |"
        )
        lines.append(
            f"| 1. Fork Latency | Per-shard fork-to-ready (median / p95) | {fmt_ms(p1.get('per_shard_fork_median_ms'))} / {fmt_ms(p1.get('per_shard_fork_p95_ms'))} | {'PASS' if p1.get('passed') else 'FAIL'} |"
        )
        cow = p1.get("cow_memory", {})
        lines.append(
            f"| 1. CoW Memory | Sum(RSS) vs Sum(PSS) across {cow.get('shard_count', 4)} live VMMs | "
            f"{cow.get('total_rss_mb', 0):.1f} MiB RSS vs {cow.get('total_pss_mb', 0):.1f} MiB PSS "
            f"(**{cow.get('dedup_ratio', 0):.2f}x** dedup, {cow.get('saved_mb', 0):.1f} MiB saved) | {'PASS' if p1.get('passed') else 'FAIL'} |"
        )
    if p2:
        if (p2.get("host_virtax_egress_drops_delta") or 0) > 0:
            bpf_drops_part = f" · `VIRTAX_DROPS[EGRESS]` `+{p2.get('host_virtax_egress_drops_delta')}`"
        elif (p2.get("host_virtax_drops_delta") or 0) > 0:
            bpf_drops_part = f" · `VIRTAX_DROPS` `+{p2.get('host_virtax_drops_delta')}`"
        else:
            bpf_drops_part = ""
        lines.append(
            f"| 2. Zero-Secret Security | Raw egress blocked / Secret scan leaks / Build proxy / Fork replay / Admin & Attest escalation / HMAC chain | "
            f"{p2.get('raw_egress_blocked', 0)}/{p2.get('raw_egress_attempted', 0)} blocked · "
            f"{p2.get('secret_scan_matches', -1)} leaks · "
            f"build `{p2.get('build_proxy_first_status')}` (`{p2.get('build_proxy_first_cache')}`) → `{p2.get('build_proxy_second_status')}` (`{p2.get('build_proxy_second_cache')}`) · "
            f"fork replay `{p2.get('fork_replay_status')}` · "
            f"admin `{p2.get('admin_from_vm_status')}` · "
            f"attest `{p2.get('attest_from_vm_status')}` · host pool `{p2.get('host_pool_checked')}`{bpf_drops_part} · "
            f"HMAC `{p2.get('provenance_hmac_valid')}` ({p2.get('provenance_count', 0)} entries) | {'PASS' if p2.get('passed') else 'FAIL'} |"
        )
    if p3:
        lines.append(
            f"| 3. Guest Hooks | `before-capture` / `after-start-from-point` / `after-wake` / unique nonces / SQLite integrity | "
            f"`{p3.get('before_capture_fired')}` · `{p3.get('after_start_fired_count')}/{p3.get('shard_count')}` · "
            f"`{p3.get('after_wake_fired')}` · `{p3.get('unique_nonces')}/{p3.get('shard_count')}` nonces · "
            f"ephemeral scrubbed `{p3.get('ephemeral_scrubbed')}` · integrity `{p3.get('sqlite_integrity_ok')}` | {'PASS' if p3.get('passed') else 'FAIL'} |"
        )
    if p4:
        lines.append(
            f"| 4. Failure Point Debug | Freeze + time-travel `kiln attach` #1 & immutability check #2 | "
            f"attach #1 `{fmt_ms(p4.get('attach1_ms'))}` (poisoned=`{p4.get('attach1_saw_corrupt_state')}`) · "
            f"attach #2 `{fmt_ms(p4.get('attach2_ms'))}` (immutable=`{p4.get('point_immutable')}`) | {'PASS' if p4.get('passed') else 'FAIL'} |"
        )
    if p5:
        lines.append(
            f"| 5. DAG Cache & Safe GC | Code-only deps hit / Deps invalidation / Lineage-safe GC | "
            f"deps hit=`{p5.get('run2_deps_cache_hit')}` · invalidation=`{p5.get('run3_deps_cache_miss')}` · "
            f"removed `{p5.get('gc_removed_points')}` points · kept `{p5.get('gc_kept_keys')}` keys (leaf + CoW ancestor) bootable=`{p5.get('gc_preserved_bootable')}` | {'PASS' if p5.get('passed') else 'FAIL'} |"
        )
    if p6:
        prog_ids = p6.get("bpf_prog_ids") or []
        lines.append(
            f"| 6. In-Guest eBPF Flight Recorder | Zero-BTF `raw_tracepoint` probes (`sys_enter`, `sys_exit`, `signal_generate`) + `kiln diff` | "
            f"active=`{p6.get('ebpf_active')}` · prog IDs `{prog_ids}` · "
            f"execve `{p6.get('execve_events', 0)}` · writes `{p6.get('file_write_events', 0)}` · "
            f"connect `{p6.get('connect_events', 0)}` (neg-errno `{p6.get('blocked_connect_errnos', 0)}`) · "
            f"signals `{p6.get('signal_events', 0)}` · corrupt file detected=`{p6.get('corrupt_file_detected')}` | {'PASS' if p6.get('passed') else 'FAIL'} |"
        )
    if p7:
        pts = p7.get("points") or []
        if pts:
            top = max(pts, key=lambda x: int(x.get("shards", 0)))
            sweep_str = ", ".join(f"{pt.get('shards')}→{float(pt.get('speedup_x', 0)):.1f}x" for pt in pts)
            lines.append(
                f"| 7. PG16 + Valkey Scaling | 1→{top.get('shards')}-shard CoW curve (`{p7.get('seed_rows', 0)}` rows, `{p7.get('warm_keys', 0)}` warm keys) | "
                f"speedup `{sweep_str}` · at N={top.get('shards')}: {fmt_s(top.get('wall_ms'))} wall, "
                f"{float(top.get('rss_mb', 0)):.1f} MiB RSS vs {float(top.get('pss_mb', 0)):.1f} MiB PSS "
                f"(**{float(top.get('dedup_ratio', 0)):.2f}x** dedup, {float(top.get('saved_mb', 0)):.1f} MiB saved) | {'PASS' if p7.get('passed') else 'FAIL'} |"
            )
    if p8:
        lines.append(
            f"| 8. Flake-Check & Bisect | `kiln flake-check --runs {p8.get('flake_total_runs', 8)}` + binary-search `kiln bisect` ({p8.get('bisect_total_candidates', 8)} commits) | "
            f"flake `{p8.get('flake_failed_runs', 0)}/{p8.get('flake_total_runs', 8)}` failed "
            f"(CI95 `[{float(p8.get('wilson_low_95', 0)):.2f}, {float(p8.get('wilson_high_95', 0)):.2f}]`, "
            f"{fmt_s(p8.get('flake_wall_ms'))}, dedup `{float(p8.get('flake_cow_dedup_ratio', 0)):.2f}x`) · "
            f"bisect `{p8.get('bisect_first_bad_commit')}` in `{p8.get('bisect_forks_executed')}` probes "
            f"(policy diff=`{p8.get('bisect_diff_policy_changed')}`) | {'PASS' if p8.get('passed') else 'FAIL'} |"
        )
    if p9:
        fp_part = f" → `{fmt_ms(p9.get('fastpoll_per_shard_median_ms'))}` (fast-poll)" if p9.get("fastpoll_per_shard_median_ms") else ""
        pw_part = f" · prewarm `{fmt_ms(p9.get('prewarm_per_shard_median_ms'))}`" if p9.get("prewarm_per_shard_median_ms") else ""
        attr_part = ""
        if p9.get("backoff_wait_saved_ms") is not None:
            b_d = -float(p9.get("backoff_wait_saved_ms", 0))
            p_d = -float(p9.get("pipeline_rpc_saved_ms", 0))
            e_d = -float(p9.get("events_vs_fastpoll_saved_ms", 0))
            attr_part = f" [backoff `{b_d:+.0f} ms`, pipe `{p_d:+.0f} ms`, events `{e_d:+.0f} ms`]"
        lines.append(
            f"| 9. GHA Import & Fork Opt | `kiln import-gha` live run + 3-way fork latency ({p9.get('trials', 3)} trials) | "
            f"`{fmt_ms(p9.get('legacy_per_shard_median_ms'))}`{fp_part} → `{fmt_ms(p9.get('opt_per_shard_median_ms'))}` "
            f"(`-{float(p9.get('ms_saved', 0)):.0f} ms` / `{float(p9.get('reduction_pct', 0)):.1f}%`{pw_part}){attr_part} · "
            f"imported `{p9.get('gha_stages', 0)}` stages / `{p9.get('gha_shards', 0)}` shards passed=`{p9.get('gha_run_passed')}` | {'PASS' if p9.get('passed') else 'FAIL'} |"
        )
    if p10:
        alg = p10.get("signing_alg", "hmac-sha256")
        extra = ""
        if p10.get("nondet_blocked") is not None:
            ipv6_part = f" · ipv6=`{p10.get('attack_caught_ipv6_connect')}`" if "attack_caught_ipv6_connect" in p10 else ""
            extra = (
                f" · long-path=`{p10.get('attack_caught_long_path')}`"
                f"{ipv6_part}"
                f" · attach-imm=`{p10.get('attack_point_immutable')}`"
                f" · nondet-blocked=`{p10.get('nondet_blocked')}`"
                f" · sig-caught=`{p10.get('signal_caught')}`"
            )
        lines.append(
            f"| 10. eBPF Policy & Attestation | Fail-closed `[policy]` + reproducible artifacts + `{alg}` attestation | "
            f"clean violations=`{p10.get('clean_violation_count', 0)}` · reproducible=`{p10.get('artifacts_reproducible')}` "
            f"(`{p10.get('reproducible_artifact_count', 0)}` files) · verify=`{p10.get('attestation_verified')}` · "
            f"tamper rejected=`{p10.get('tamper_rejected')}` · attack blocked=`{p10.get('attack_blocked')}` "
            f"(write=`{p10.get('attack_caught_write')}`, exec=`{p10.get('attack_caught_exec')}`, connect=`{p10.get('attack_caught_connect')}`, frozen=`{p10.get('attack_frozen')}`{extra}) | {'PASS' if p10.get('passed') else 'FAIL'} |"
        )
    if p11:
        ua = p11.get("unfrozen") or {}
        fb = p11.get("frozen") or {}
        cmp = p11.get("comparison") or {}
        qs = p11.get("quiesce_skip_clean") or {}
        hw = p11.get("hibernate_wake") or {}
        ws = p11.get("whois_spoof_check") or {}
        vr = p11.get("v0122_readiness") or {}
        s1_a = float(ua.get("scan1_ms") or 0.0)
        s1_b = float(fb.get("scan1_ms") or 0.0)
        s1_x = (s1_a / s1_b) if s1_b > 0 else 0.0
        s2_a = float(ua.get("scan2_ms") or 0.0)
        s2_b = float(fb.get("scan2_ms") or 0.0)
        q_dirty = float(qs.get("dirty_ms") or 0.0)
        q_clean = float(qs.get("clean_ms") or 0.0)
        q_x = (q_dirty / q_clean) if q_clean > 0 else 0.0
        lines.append(
            f"| 11. PG16 `VACUUM (FREEZE)` A/B | `{p11.get('seed_rows', 0)}` rows × `{p11.get('shard_count', 4)}` shards + skip-clean quiesce + hib/wake + `WhoIs` | "
            f"dirtied `{ua.get('shared_dirtied_pages', 0)}→{fb.get('shared_dirtied_pages', 0)}` (`-{float(cmp.get('shared_dirtied_reduction_pct', 0)):.1f}%`) · "
            f"ΔPrivate_Dirty `{float(ua.get('delta_private_dirty_mb', 0)):.2f}→{float(fb.get('delta_private_dirty_mb', 0)):.2f} MiB` (`-{float(cmp.get('private_dirty_reduction_pct', 0)):.2f}%`) · "
            f"ΔPSS `{float(ua.get('delta_pss_mb', 0)):.2f}→{float(fb.get('delta_pss_mb', 0)):.2f} MiB` (`-{float(cmp.get('pss_delta_reduction_pct', 0)):.2f}%`) · "
            f"Δminflt `{ua.get('delta_minflt', 0)}→{fb.get('delta_minflt', 0)}` (`-{float(cmp.get('minflt_reduction_pct', 0)):.2f}%`) · "
            f"post-scan dedup `{float(ua.get('dedup_ratio_post_scan', 0)):.2f}x→{float(fb.get('dedup_ratio_post_scan', 0)):.2f}x` · "
            f"scan1 `{s1_a:.2f}→{s1_b:.2f} ms` (`{s1_x:.2f}x`) & scan2 `{s2_a:.2f} vs {s2_b:.2f} ms` (`{s2_b - s2_a:+.2f} ms`) · "
            f"quiesce `{q_dirty:.1f}→{q_clean:.1f} ms` (`{q_x:.2f}x`) · "
            f"hib/wake `{float(hw.get('hibernate_ms', 0)):.1f}/{float(hw.get('wake_ms', 0)):.1f} ms` · "
            f"`WhoIs` `{ws.get('leased_status')}/{ws.get('spoofed_header_status')}` · "
            f"{'`cb55571` id-match=`' + str(vr.get('guest_reported_machine_id_matches_fork')) + '` · `#2198` fixed=`' + str((vr.get('check_2198') or {}).get('passed')) + '`' if (vr.get('check_2198') or {}).get('skipped') is False else '`v0.1.22` `cb55571` id-match=`' + str(vr.get('guest_reported_machine_id_matches_fork')) + '`'} | {'PASS' if p11.get('passed') else 'FAIL'} |"
        )
    if p12:
        ca = p12.get("control") or {}
        rb = p12.get("reseeded") or {}
        n_sh = int(p12.get("shard_count", 4))
        lines.append(
            f"| 12. Post-Fork PRNG Isolation | Userspace `HOOK_AFTER_START_FROM_POINT` (`0` custom PG C exts) × `{n_sh}` shards | "
            f"control reused `{ca.get('pre_fork_backend_reused', 0)}/{n_sh}` (`{ca.get('unique_pg_random_sequences', 0)}/{n_sh}` unique `random()`) → "
            f"reseeded reused `{rb.get('pre_fork_backend_reused', 0)}/{n_sh}` (`{rb.get('unique_pg_random_sequences', 0)}/{n_sh}` `random()`, "
            f"`{rb.get('unique_setseed_sequences', 0)}/{n_sh}` `setseed()`, `{rb.get('unique_pg_uuids', 0)}/{n_sh}` UUID, "
            f"`{rb.get('unique_urandom_hex', 0)}/{n_sh}` `/dev/urandom`, `{rb.get('unique_app_tokens', 0)}/{n_sh}` `crypto/rand`, "
            f"`{rb.get('unique_shard_nonces', 0)}/{n_sh}` nonces · terminated `{rb.get('pg_terminated_total', 0)}` · "
            f"CRNG reseeded `{rb.get('crng_reseeded_count', 0)}/{n_sh}` · custom PG exts `{rb.get('custom_pg_c_extensions', -1)}`) | "
            f"{'PASS' if p12.get('passed') else 'FAIL'} |"
        )
    return "\n".join(lines)


def main() -> int:
    block = build_table()
    if "--write" in sys.argv:
        text = README.read_text(encoding="utf-8")
        if START not in text or END not in text:
            print("ERROR: README markers missing", file=sys.stderr)
            return 1
        pre, rest = text.split(START, 1)
        _, post = rest.split(END, 1)
        README.write_text(f"{pre}{START}\n{block}\n{END}{post}", encoding="utf-8")
        print("Updated README.md results table.")
        return 0
    if "--check" in sys.argv:
        if not README.exists():
            print("README.md not found yet; skipping check.")
            return 0
        text = README.read_text(encoding="utf-8")
        if START not in text or END not in text:
            print("ERROR: README markers missing", file=sys.stderr)
            return 1
        current = text.split(START, 1)[1].split(END, 1)[0].strip()
        if current != block.strip():
            print("ERROR: README.md results block is out of date with results/*.json!", file=sys.stderr)
            print("Run: python3 scripts/generate-results-table.py --write", file=sys.stderr)
            return 1
        print("OK: README.md matches results/*.json")
        return 0
    print(block)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
