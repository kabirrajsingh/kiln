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

    if not any([p1, p2, p3, p4, p5]):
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
        lines.append(
            f"| 2. Zero-Secret Security | Raw egress blocked / Secret scan leaks / Build proxy / Fork replay / Admin escalation / HMAC chain | "
            f"{p2.get('raw_egress_blocked', 0)}/{p2.get('raw_egress_attempted', 0)} blocked · "
            f"{p2.get('secret_scan_matches', -1)} leaks · "
            f"build `{p2.get('build_proxy_first_status')}` (`{p2.get('build_proxy_first_cache')}`) → `{p2.get('build_proxy_second_status')}` (`{p2.get('build_proxy_second_cache')}`) · "
            f"fork replay `{p2.get('fork_replay_status')}` · "
            f"admin `{p2.get('admin_from_vm_status')}` · "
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
