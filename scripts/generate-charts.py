#!/usr/bin/env python3
"""Generates or verifies kiln architecture and scaling-curve SVGs strictly from results/*.json.

Usage:
  python3 scripts/generate-charts.py --write   # writes docs/architecture.svg and docs/scaling-curve.svg
  python3 scripts/generate-charts.py --check   # exits non-zero if committed SVGs differ
"""
from __future__ import annotations

import html
import json
import math
import pathlib
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
RESULTS = ROOT / "results"
ARCH_SVG = DOCS / "architecture.svg"
SCALING_SVG = DOCS / "scaling-curve.svg"
FORK_OPT_SVG = DOCS / "fork-optimization.svg"
VACUUM_AB_SVG = DOCS / "vacuum-freeze-ab.svg"
PROOF7_JSON = RESULTS / "proof7_pg_valkey_scaling.json"
PROOF9_JSON = RESULTS / "proof9_gha_and_fork_opt.json"
PROOF11_JSON = RESULTS / "proof11_pg_vacuum_freeze_ab.json"

SANS = 'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif'
MONO = 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace'


def esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def nice_ceil(value: float) -> float:
    """Rounds a positive float up to a clean chart axis ceiling."""
    if value <= 0 or not math.isfinite(value):
        return 1.0
    exp = math.floor(math.log10(value))
    frac = value / (10 ** exp)
    if frac <= 1.0:
        nice = 1.0
    elif frac <= 1.5:
        nice = 1.5
    elif frac <= 2.0:
        nice = 2.0
    elif frac <= 2.5:
        nice = 2.5
    elif frac <= 3.0:
        nice = 3.0
    elif frac <= 4.0:
        nice = 4.0
    elif frac <= 5.0:
        nice = 5.0
    elif frac <= 6.0:
        nice = 6.0
    elif frac <= 8.0:
        nice = 8.0
    else:
        nice = 10.0
    return nice * (10 ** exp)


def fmt_sec_tick(sec: float) -> str:
    if sec == 0:
        return "0s"
    if sec < 1.0:
        return f"{sec:.2f}s"
    if sec < 10.0 and abs(sec - round(sec)) > 0.05:
        return f"{sec:.1f}s"
    return f"{sec:.0f}s"


def fmt_mib_tick(mib: float) -> str:
    if mib == 0:
        return "0"
    if mib < 10.0 and abs(mib - round(mib)) > 0.05:
        return f"{mib:.1f}"
    return f"{mib:.0f}"


def fmt_speedup(x: float) -> str:
    return f"{x:.1f}x"


def build_architecture_svg() -> str:
    chips_broker = [
        ("WhoIs", 88),
        ("Leases", 92),
        ("CAS", 76),
        ("Secret Store", 118),
        ("HMAC Chain", 106),
    ]
    broker_chip_els = []
    cx = 342
    for label, w in chips_broker:
        broker_chip_els.append(
            f'<rect x="{cx}" y="286" width="{w}" height="24" rx="5" fill="#171e2c" stroke="#fbbf24" stroke-opacity="0.45" stroke-width="1"/>'
            f'<text x="{cx + w / 2:.1f}" y="302" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="600" fill="#fde68a">{esc(label)}</text>'
        )
        cx += w + 7

    outputs_row1 = [("PTY attach", 114), ("kiln diff", 102), ("flake-check", 126)]
    outputs_row2 = [("kiln bisect", 112), ("Ed25519 DSSE", 114), ("Offline HTML", 114)]
    output_els = []
    ox = 782
    for label, w in outputs_row1:
        output_els.append(
            f'<rect x="{ox}" y="408" width="{w}" height="25" rx="5" fill="#0d1724" stroke="#38bdf8" stroke-opacity="0.4" stroke-width="1"/>'
            f'<text x="{ox + w / 2:.1f}" y="424.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="600" fill="#bae6fd">{esc(label)}</text>'
        )
        ox += w + 9
    ox = 782
    for label, w in outputs_row2:
        output_els.append(
            f'<rect x="{ox}" y="440" width="{w}" height="25" rx="5" fill="#0d1724" stroke="#38bdf8" stroke-opacity="0.4" stroke-width="1"/>'
            f'<text x="{ox + w / 2:.1f}" y="456.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="600" fill="#bae6fd">{esc(label)}</text>'
        )
        ox += w + 10

    legend_items = [
        ("Control", "#38bdf8", 72),
        ("DAG/CAS", "#818cf8", 78),
        ("Broker", "#fbbf24", 68),
        ("CoW+eBPF", "#34d399", 84),
        ("Failure", "#f87171", 68),
    ]
    legend_els = []
    lx = 1160
    for label, color, w in reversed(legend_items):
        lx -= w
        legend_els.append(
            f'<rect x="{lx}" y="27" width="{w}" height="22" rx="11" fill="#111824" stroke="#1e2a3d" stroke-width="1"/>'
            f'<circle cx="{lx + 12}" cy="38" r="3.5" fill="{color}"/>'
            f'<text x="{lx + 21}" y="42" font-family="{esc(MONO)}" font-size="10.5" fill="#cbd5e1">{esc(label)}</text>'
        )
        lx -= 8

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 520" width="1200" height="520" role="img" aria-labelledby="arch-title arch-desc">
  <title id="arch-title">kiln v0.4.6 End-to-End Architecture</title>
  <desc id="arch-desc">Architecture flow from kiln CLI and SQLite WAL Merkle DAG through Builder VM and kiln-host broker to pinned Virtax point, CoW forked shards with eBPF ringbuf and fail-closed policy enforcement, immutable failure point, and forensic debug surfaces.</desc>
  <defs>
    <pattern id="dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="1.5" cy="1.5" r="0.9" fill="#1a2435"/>
    </pattern>
    <radialGradient id="top-glow" cx="50%" cy="0%" r="70%">
      <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.09"/>
      <stop offset="100%" stop-color="#0a0e14" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="card-grad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#141d2b"/>
      <stop offset="100%" stop-color="#0f151f"/>
    </linearGradient>
    <linearGradient id="broker-grad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#1b1815"/>
      <stop offset="100%" stop-color="#12141c"/>
    </linearGradient>
    <linearGradient id="fail-grad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#1e1419"/>
      <stop offset="100%" stop-color="#12141c"/>
    </linearGradient>
    <marker id="arrow-cyan" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#38bdf8"/>
    </marker>
    <marker id="arrow-emerald" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#34d399"/>
    </marker>
    <marker id="arrow-amber" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#fbbf24"/>
    </marker>
    <marker id="arrow-rose" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#f87171"/>
    </marker>
    <marker id="arrow-indigo" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#818cf8"/>
    </marker>
  </defs>

  <!-- Canvas -->
  <rect width="1200" height="520" fill="#0a0e14"/>
  <rect width="1200" height="520" fill="url(#dot-grid)" opacity="0.65"/>
  <rect width="1200" height="240" fill="url(#top-glow)"/>

  <!-- Header -->
  <rect x="40" y="25" width="102" height="22" rx="6" fill="#0d2233" stroke="#38bdf8" stroke-opacity="0.5" stroke-width="1"/>
  <circle cx="52" cy="36" r="3" fill="#38bdf8"/>
  <text x="61" y="40" font-family="{esc(MONO)}" font-size="11" font-weight="700" fill="#38bdf8">kiln v0.4.6</text>
  <text x="154" y="42" font-family="{esc(SANS)}" font-size="19" font-weight="700" letter-spacing="-0.3" fill="#f8fafc">End-to-End Architecture</text>
  <text x="40" y="64" font-family="{esc(MONO)}" font-size="11.5" fill="#94a3b8">Virtax v0.1.21 · Cluster.Events CoW Forks · Zero-Secret Ed25519 DSSE · eBPF Policy</text>
  {"".join(legend_els)}
  <line x1="40" y1="77" x2="1160" y2="77" stroke="#1e2a3d" stroke-width="1"/>

  <!-- Subtle row stage labels -->
  <text x="40" y="88" font-family="{esc(MONO)}" font-size="9.5" letter-spacing="1" fill="#64748b">BUILD &amp; QUIESCE PLANE</text>
  <text x="40" y="360" font-family="{esc(MONO)}" font-size="9.5" letter-spacing="1" fill="#64748b">PARALLEL FORK &amp; FORENSIC PLANE</text>

  <!-- Connectors: Row 1 -->
  <line x1="280" y1="152" x2="322" y2="152" stroke="#38bdf8" stroke-width="1.8" marker-end="url(#arrow-cyan)"/>
  <text x="301" y="143" text-anchor="middle" font-family="{esc(MONO)}" font-size="10" fill="#7dd3fc">gRPC</text>

  <line x1="572" y1="152" x2="614" y2="152" stroke="#818cf8" stroke-width="1.8" marker-end="url(#arrow-indigo)"/>
  <text x="593" y="143" text-anchor="middle" font-family="{esc(MONO)}" font-size="10" fill="#a5b4fc">build</text>

  <line x1="868" y1="152" x2="910" y2="152" stroke="#34d399" stroke-width="1.8" marker-end="url(#arrow-emerald)"/>
  <text x="889" y="143" text-anchor="middle" font-family="{esc(MONO)}" font-size="10" fill="#6ee7b7">snap</text>

  <!-- Connectors: Broker <-> DAG & Builder VM -->
  <line x1="448" y1="248" x2="448" y2="214" stroke="#818cf8" stroke-width="1.4" stroke-dasharray="4 3" marker-end="url(#arrow-indigo)"/>
  <text x="457" y="235" font-family="{esc(MONO)}" font-size="10" fill="#a5b4fc">HMAC audit log</text>

  <line x1="742" y1="215" x2="742" y2="247" stroke="#fbbf24" stroke-width="1.8" marker-start="url(#arrow-amber)" marker-end="url(#arrow-amber)"/>
  <text x="752" y="235" font-family="{esc(MONO)}" font-size="10" fill="#fcd34d">proxy / secrets</text>

  <!-- CoW Fork Bus: Pinned Virtax Point -> 1..16 CoW Forked Shards -->
  <path d="M 1036 212 L 1036 334 Q 1036 344 1026 344 L 320 344 Q 310 344 310 354 L 310 366"
        fill="none" stroke="#34d399" stroke-width="2" marker-end="url(#arrow-emerald)"/>
  <rect x="468" y="333" width="256" height="22" rx="11" fill="#0d1c17" stroke="#34d399" stroke-opacity="0.55" stroke-width="1"/>
  <text x="596" y="347.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" font-weight="600" fill="#6ee7b7">CoW memory fork · shared RO pages</text>
  <text x="1026" y="290" text-anchor="end" font-family="{esc(MONO)}" font-size="10" fill="#6ee7b7">read-only base</text>

  <!-- Connectors: Row 2 -->
  <line x1="404" y1="427" x2="448" y2="427" stroke="#f87171" stroke-width="1.8" marker-end="url(#arrow-rose)"/>
  <text x="426" y="418" text-anchor="middle" font-family="{esc(MONO)}" font-size="10" fill="#fca5a5">freeze</text>

  <line x1="718" y1="427" x2="762" y2="427" stroke="#38bdf8" stroke-width="1.8" marker-end="url(#arrow-cyan)"/>
  <text x="740" y="418" text-anchor="middle" font-family="{esc(MONO)}" font-size="10" fill="#7dd3fc">replay</text>

  <!-- Box 1: kiln CLI -->
  <rect x="40" y="92" width="240" height="120" rx="10" fill="url(#card-grad)" stroke="#38bdf8" stroke-opacity="0.65" stroke-width="1.4"/>
  <rect x="54" y="106" width="66" height="18" rx="4" fill="#0d2233"/>
  <text x="87" y="118.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#38bdf8">CONTROL</text>
  <text x="54" y="143" font-family="{esc(SANS)}" font-size="15.5" font-weight="700" fill="#f8fafc">kiln CLI</text>
  <text x="54" y="162" font-family="{esc(MONO)}" font-size="11" fill="#7dd3fc">Go Control API (gRPC)</text>
  <text x="54" y="180" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">run · attach · diff · bisect</text>
  <text x="54" y="196" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">flake-check · import-gha · ui</text>

  <!-- Box 2: SQLite WAL Merkle DAG -->
  <rect x="324" y="92" width="248" height="120" rx="10" fill="url(#card-grad)" stroke="#818cf8" stroke-opacity="0.65" stroke-width="1.4"/>
  <rect x="338" y="106" width="76" height="18" rx="4" fill="#181b30"/>
  <text x="376" y="118.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#a5b4fc">MERKLE DAG</text>
  <text x="338" y="143" font-family="{esc(SANS)}" font-size="15.5" font-weight="700" fill="#f8fafc">SQLite WAL Merkle DAG</text>
  <text x="338" y="162" font-family="{esc(MONO)}" font-size="11" fill="#a5b4fc">Content-addressed stage keys</text>
  <text x="338" y="180" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Parent-linked Point lineage</text>
  <text x="338" y="196" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Lineage-safe GC &amp; HMAC index</text>

  <!-- Box 3: Builder VM -->
  <rect x="616" y="92" width="252" height="120" rx="10" fill="url(#card-grad)" stroke="#38bdf8" stroke-opacity="0.65" stroke-width="1.4"/>
  <rect x="630" y="106" width="60" height="18" rx="4" fill="#0d2233"/>
  <text x="660" y="118.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#38bdf8">BUILDER</text>
  <text x="630" y="143" font-family="{esc(SANS)}" font-size="15.5" font-weight="700" fill="#f8fafc">Builder VM</text>
  <text x="630" y="162" font-family="{esc(MONO)}" font-size="11" fill="#7dd3fc">PG16 + Valkey + ordersvc</text>
  <text x="630" y="180" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Warms deps, schema &amp; seed data</text>
  <text x="630" y="196" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Runs before-capture hooks</text>

  <!-- Box 4: Pinned Virtax Point -->
  <rect x="912" y="92" width="248" height="120" rx="10" fill="url(#card-grad)" stroke="#34d399" stroke-opacity="0.7" stroke-width="1.4"/>
  <rect x="926" y="106" width="76" height="18" rx="4" fill="#0d241c"/>
  <text x="964" y="118.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#34d399">CHECKPOINT</text>
  <text x="926" y="143" font-family="{esc(SANS)}" font-size="15.5" font-weight="700" fill="#f8fafc">Pinned Virtax Point</text>
  <text x="926" y="162" font-family="{esc(MONO)}" font-size="11" fill="#6ee7b7">CHECKPOINT + SAVE + scrub</text>
  <text x="926" y="180" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Zero secrets persisted to disk</text>
  <text x="926" y="196" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Immutable golden RAM + disk</text>

  <!-- Center Box: kiln-host Broker -->
  <rect x="324" y="250" width="544" height="72" rx="10" fill="url(#broker-grad)" stroke="#fbbf24" stroke-opacity="0.75" stroke-width="1.4"/>
  <text x="342" y="274" font-family="{esc(SANS)}" font-size="14.5" font-weight="700" fill="#f8fafc">kiln-host</text>
  <text x="415" y="274" font-family="{esc(MONO)}" font-size="12" font-weight="600" fill="#fbbf24">169.254.169.254</text>
  <rect x="752" y="259" width="98" height="19" rx="4" fill="#261f12" stroke="#fbbf24" stroke-opacity="0.45" stroke-width="1"/>
  <text x="801" y="272" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#fbbf24">HOST BROKER</text>
  {"".join(broker_chip_els)}

  <!-- Box 5: 1..16 CoW Forked Shards (with subtle stacked cards visual) -->
  <rect x="52" y="362" width="358" height="112" rx="10" fill="#0d151d" stroke="#34d399" stroke-opacity="0.22" stroke-width="1"/>
  <rect x="46" y="365" width="361" height="115" rx="10" fill="#0f1722" stroke="#34d399" stroke-opacity="0.35" stroke-width="1"/>
  <rect x="40" y="368" width="364" height="118" rx="10" fill="url(#card-grad)" stroke="#34d399" stroke-opacity="0.75" stroke-width="1.4"/>
  <rect x="54" y="382" width="90" height="18" rx="4" fill="#0d241c"/>
  <text x="99" y="394.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#34d399">ZERO-EGRESS</text>
  <rect x="300" y="382" width="90" height="18" rx="4" fill="#1b1418" stroke="#f87171" stroke-opacity="0.35" stroke-width="1"/>
  <text x="345" y="394.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="9" font-weight="600" fill="#fca5a5">NO SECRETS</text>
  <text x="54" y="420" font-family="{esc(SANS)}" font-size="15.5" font-weight="700" fill="#f8fafc">1..16 CoW Forked Shards</text>
  <text x="54" y="439" font-family="{esc(MONO)}" font-size="11" fill="#6ee7b7">kiln-guest eBPF raw_tp ringbuf</text>
  <text x="54" y="457" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">execve · write · connect · policy</text>
  <text x="54" y="473" font-family="{esc(MONO)}" font-size="10" fill="#64748b">shard-0 … shard-15 · fresh nonce per wake</text>

  <!-- Box 6: Immutable Failure Point -->
  <rect x="450" y="368" width="268" height="118" rx="10" fill="url(#fail-grad)" stroke="#f87171" stroke-opacity="0.75" stroke-width="1.4"/>
  <rect x="464" y="382" width="64" height="18" rx="4" fill="#2c1419"/>
  <text x="496" y="394.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#f87171">FROZEN</text>
  <text x="464" y="420" font-family="{esc(SANS)}" font-size="15.5" font-weight="700" fill="#f8fafc">Immutable Failure Point</text>
  <text x="464" y="439" font-family="{esc(MONO)}" font-size="11" fill="#fca5a5">RAM + disk + eBPF trace</text>
  <text x="464" y="457" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Pinned against GC expiry</text>
  <text x="464" y="473" font-family="{esc(MONO)}" font-size="10" fill="#64748b">Non-mutating clone on attach</text>

  <!-- Box 7: Forensic & Debug Surfaces -->
  <rect x="764" y="368" width="396" height="118" rx="10" fill="url(#card-grad)" stroke="#38bdf8" stroke-opacity="0.65" stroke-width="1.4"/>
  <text x="782" y="396" font-family="{esc(SANS)}" font-size="15" font-weight="700" fill="#f8fafc">Forensic &amp; Debug Surfaces</text>
  <rect x="1076" y="381" width="66" height="18" rx="4" fill="#0d2233"/>
  <text x="1109" y="393.5" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#38bdf8">OUTPUTS</text>
  {"".join(output_els)}
  <text x="782" y="477" font-family="{esc(MONO)}" font-size="9.8" fill="#64748b">Interactive replay · PR Markdown · zero-CDN HTML</text>

  <!-- Footer -->
  <text x="40" y="505" font-family="{esc(MONO)}" font-size="10" fill="#475569">kiln v0.4.6 architecture · generated by scripts/generate-charts.py</text>
  <text x="1160" y="505" text-anchor="end" font-family="{esc(MONO)}" font-size="10" fill="#475569">Self-contained vector SVG · zero external dependencies</text>
</svg>
'''


def build_scaling_placeholder_svg() -> str:
    # Faint grid guides for both panels so placeholder matches final layout geometry.
    left_grid = "\n".join(
        f'<line x1="104" y1="{y}" x2="554" y2="{y}" stroke="#192334" stroke-width="1" stroke-dasharray="3 4"/>'
        for y in (152, 206, 260, 314, 368)
    )
    right_grid = "\n".join(
        f'<line x1="680" y1="{y}" x2="1126" y2="{y}" stroke="#192334" stroke-width="1" stroke-dasharray="3 4"/>'
        for y in (152, 206, 260, 314, 368)
    )
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 460" width="1200" height="460" role="img" aria-labelledby="scale-ph-title scale-ph-desc">
  <title id="scale-ph-title">PG16 + Valkey CoW Scaling Curve (Pending Live Run)</title>
  <desc id="scale-ph-desc">Placeholder SVG emitted until results/proof7_pg_valkey_scaling.json is generated by scripts/live-prove-v2.sh.</desc>
  <defs>
    <pattern id="dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="1.5" cy="1.5" r="0.9" fill="#1a2435"/>
    </pattern>
  </defs>
  <rect width="1200" height="460" fill="#0a0e14"/>
  <rect width="1200" height="460" fill="url(#dot-grid)" opacity="0.55"/>

  <!-- Header -->
  <rect x="44" y="24" width="84" height="22" rx="6" fill="#261f12" stroke="#fbbf24" stroke-opacity="0.5" stroke-width="1"/>
  <text x="86" y="39" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" font-weight="700" fill="#fbbf24">PROOF 7</text>
  <text x="140" y="41" font-family="{esc(SANS)}" font-size="19" font-weight="700" fill="#f8fafc">PG16 + Valkey CoW Scaling Curve</text>
  <text x="44" y="63" font-family="{esc(MONO)}" font-size="11" fill="#64748b">Dual-panel telemetry: Wall-Clock Speedup (left) &amp; CoW Memory Deduplication RSS vs PSS (right)</text>
  <line x1="44" y1="76" x2="1156" y2="76" stroke="#1e2a3d" stroke-width="1"/>

  <!-- Left Skeleton Panel -->
  <rect x="44" y="96" width="540" height="314" rx="10" fill="#111824" stroke="#1e2a3d" stroke-width="1"/>
  <text x="66" y="124" font-family="{esc(MONO)}" font-size="12" font-weight="700" fill="#94a3b8">WALL-CLOCK TIME (s) VS SHARD COUNT</text>
  {left_grid}
  <line x1="104" y1="152" x2="104" y2="368" stroke="#243247" stroke-width="1"/>
  <line x1="104" y1="368" x2="554" y2="368" stroke="#243247" stroke-width="1"/>
  <text x="329" y="394" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" fill="#475569">Warm CoW fork vs cold sequential baseline</text>

  <!-- Right Skeleton Panel -->
  <rect x="616" y="96" width="540" height="314" rx="10" fill="#111824" stroke="#1e2a3d" stroke-width="1"/>
  <text x="638" y="124" font-family="{esc(MONO)}" font-size="12" font-weight="700" fill="#94a3b8">SUM(RSS) VS SUM(PSS) IN MiB</text>
  {right_grid}
  <line x1="680" y1="152" x2="680" y2="368" stroke="#243247" stroke-width="1"/>
  <line x1="680" y1="368" x2="1126" y2="368" stroke="#243247" stroke-width="1"/>
  <text x="903" y="394" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" fill="#475569">Grouped RSS/PSS bars with dedup ratio</text>

  <!-- Center Overlay Card -->
  <rect x="330" y="202" width="540" height="106" rx="12" fill="#0d131d" stroke="#fbbf24" stroke-opacity="0.55" stroke-width="1.4"/>
  <circle cx="362" cy="240" r="6" fill="#fbbf24"/>
  <text x="380" y="245" font-family="{esc(SANS)}" font-size="16" font-weight="700" fill="#f8fafc">Pending live Proof 7 run (scripts/live-prove-v2.sh)</text>
  <text x="380" y="272" font-family="{esc(MONO)}" font-size="12" fill="#94a3b8">Waiting for results/proof7_pg_valkey_scaling.json</text>
  <text x="380" y="292" font-family="{esc(MONO)}" font-size="10.5" fill="#64748b">Re-run: python3 scripts/generate-charts.py --write</text>

  <!-- Footer -->
  <text x="44" y="438" font-family="{esc(MONO)}" font-size="10" fill="#475569">Strictly generated from results/proof7_pg_valkey_scaling.json · zero fabricated points</text>
  <text x="1156" y="438" text-anchor="end" font-family="{esc(MONO)}" font-size="10" fill="#475569">scripts/generate-charts.py</text>
</svg>
'''


def build_scaling_svg_from_data(data: dict[str, Any]) -> str:
    raw_points = data.get("points") or []
    points = sorted(raw_points, key=lambda p: float(p.get("shards", 0)))
    if not points:
        return build_scaling_placeholder_svg()

    env = data.get("env") or {}
    virtax_ver = env.get("virtax_version", "0.1.20")
    arch = env.get("arch", "unknown")
    kernel = env.get("kernel", "unknown")
    cold_seq_per_shard_ms = float(data.get("cold_seq_per_shard_ms") or 0.0)
    cold_single_ms = float(data.get("cold_single_ms") or 0.0)

    # Normalize metrics.
    shards = [int(p.get("shards", 0)) for p in points]
    warm_s = [float(p.get("wall_ms", 0.0)) / 1000.0 for p in points]
    cold_s = []
    speedups = []
    rss_mb = [float(p.get("rss_mb", 0.0)) for p in points]
    pss_mb = [float(p.get("pss_mb", 0.0)) for p in points]
    dedups = []
    for i, p in enumerate(points):
        cs_ms = p.get("cold_seq_est_ms")
        if cs_ms is None:
            cs_ms = cold_seq_per_shard_ms * shards[i]
        cs = float(cs_ms) / 1000.0
        cold_s.append(cs)
        sp = p.get("speedup_x")
        if sp is None:
            sp = (cs / warm_s[i]) if warm_s[i] > 0 else 0.0
        speedups.append(float(sp))
        dr = p.get("dedup_ratio")
        if dr is None:
            dr = (rss_mb[i] / pss_mb[i]) if pss_mb[i] > 0 else 0.0
        dedups.append(float(dr))

    max_speedup = max(speedups) if speedups else 0.0
    max_dedup = max(dedups) if dedups else 0.0
    n = len(points)

    # --- Left Panel: Wall-Clock Time vs Shard Count ---
    lx0, ly0, lw, lh = 108.0, 146.0, 446.0, 212.0
    max_time_s = nice_ceil(max(max(warm_s, default=1.0), max(cold_s, default=1.0), 0.1) * 1.12)

    def map_lx(idx: int) -> float:
        if n == 1:
            return lx0 + lw / 2.0
        return lx0 + 28.0 + (idx / (n - 1)) * (lw - 56.0)

    def map_ly(val: float) -> float:
        clamped = max(0.0, min(val, max_time_s))
        return ly0 + lh - (clamped / max_time_s) * lh

    left_grid_els = []
    for i in range(5):
        t = max_time_s * (i / 4.0)
        y = map_ly(t)
        stroke = "#2c3d57" if i == 0 else "#1a2435"
        dash = "" if i == 0 else ' stroke-dasharray="3 4"'
        left_grid_els.append(
            f'<line x1="{lx0:.1f}" y1="{y:.1f}" x2="{lx0 + lw:.1f}" y2="{y:.1f}" stroke="{stroke}" stroke-width="1"{dash}/>'
            f'<text x="{lx0 - 10:.1f}" y="{y + 3.5:.1f}" text-anchor="end" font-family="{esc(MONO)}" font-size="10.5" fill="#64748b">{esc(fmt_sec_tick(t))}</text>'
        )

    cold_pts = [(map_lx(i), map_ly(cold_s[i])) for i in range(n)]
    warm_pts = [(map_lx(i), map_ly(warm_s[i])) for i in range(n)]

    cold_line = " ".join(f"{x:.1f},{y:.1f}" for x, y in cold_pts)
    warm_line = " ".join(f"{x:.1f},{y:.1f}" for x, y in warm_pts)
    area_path = ""
    if n >= 2:
        area_coords = " ".join(f"L {x:.1f} {y:.1f}" for x, y in warm_pts)
        area_path = f'<path d="M {warm_pts[0][0]:.1f} {ly0 + lh:.1f} {area_coords} L {warm_pts[-1][0]:.1f} {ly0 + lh:.1f} Z" fill="url(#emerald-area)"/>'

    left_markers = []
    left_xlabels = []
    for i in range(n):
        cx, cy = cold_pts[i]
        wx, wy = warm_pts[i]
        left_xlabels.append(
            f'<text x="{wx:.1f}" y="{ly0 + lh + 20:.1f}" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="600" fill="#cbd5e1">N={shards[i]}</text>'
        )
        left_markers.append(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="4" fill="#0a0e14" stroke="#94a3b8" stroke-width="1.8"/>'
        )
        left_markers.append(
            f'<circle cx="{wx:.1f}" cy="{wy:.1f}" r="5.5" fill="#34d399" stroke="#0a0e14" stroke-width="2"/>'
        )
        # Speedup callout pill: place above dot unless too close to top or cold dot.
        badge_label = fmt_speedup(speedups[i])
        bw = max(36.0, len(badge_label) * 7.0 + 12.0)
        by = wy - 28.0
        if by < ly0 + 2 or (abs(wy - cy) < 34 and cy < wy):
            by = min(ly0 + lh - 22.0, wy + 12.0)
        left_markers.append(
            f'<rect x="{wx - bw / 2:.1f}" y="{by:.1f}" width="{bw:.1f}" height="18" rx="9" fill="#0d241c" stroke="#34d399" stroke-opacity="0.7" stroke-width="1"/>'
            f'<text x="{wx:.1f}" y="{by + 12.5:.1f}" text-anchor="middle" font-family="{esc(MONO)}" font-size="10" font-weight="700" fill="#6ee7b7">{esc(badge_label)}</text>'
        )

    # --- Right Panel: Grouped RSS vs PSS Bars ---
    rx0, ry0, rw, rh = 684.0, 146.0, 442.0, 212.0
    max_mem = nice_ceil(max(max(rss_mb, default=1.0), max(pss_mb, default=1.0), 1.0) * 1.18)

    def map_ry(val: float) -> float:
        clamped = max(0.0, min(val, max_mem))
        return ry0 + rh - (clamped / max_mem) * rh

    right_grid_els = []
    for i in range(5):
        m = max_mem * (i / 4.0)
        y = map_ry(m)
        stroke = "#2c3d57" if i == 0 else "#1a2435"
        dash = "" if i == 0 else ' stroke-dasharray="3 4"'
        right_grid_els.append(
            f'<line x1="{rx0:.1f}" y1="{y:.1f}" x2="{rx0 + rw:.1f}" y2="{y:.1f}" stroke="{stroke}" stroke-width="1"{dash}/>'
            f'<text x="{rx0 - 10:.1f}" y="{y + 3.5:.1f}" text-anchor="end" font-family="{esc(MONO)}" font-size="10.5" fill="#64748b">{esc(fmt_mib_tick(m))}</text>'
        )

    slot_w = rw / n
    bar_w = max(12.0, min(32.0, slot_w * 0.28))
    bar_gap = max(3.0, min(7.0, bar_w * 0.22))
    bar_els = []
    right_xlabels = []
    for i in range(n):
        center_x = rx0 + (i + 0.5) * slot_w
        rss_x = center_x - bar_gap / 2.0 - bar_w
        pss_x = center_x + bar_gap / 2.0
        rss_y = map_ry(rss_mb[i])
        pss_y = map_ry(pss_mb[i])
        rss_h = max(0.0, (ry0 + rh) - rss_y)
        pss_h = max(0.0, (ry0 + rh) - pss_y)
        bar_els.append(
            f'<rect x="{rss_x:.1f}" y="{rss_y:.1f}" width="{bar_w:.1f}" height="{rss_h:.1f}" rx="3" fill="url(#rss-grad)"/>'
            f'<rect x="{pss_x:.1f}" y="{pss_y:.1f}" width="{bar_w:.1f}" height="{pss_h:.1f}" rx="3" fill="url(#pss-grad)"/>'
        )
        dedup_lbl = f"{dedups[i]:.2f}x"
        dw = max(38.0, len(dedup_lbl) * 6.8 + 10.0)
        top_y = min(rss_y, pss_y)
        dy = max(ry0 + 2.0, top_y - 24.0)
        bar_els.append(
            f'<rect x="{center_x - dw / 2:.1f}" y="{dy:.1f}" width="{dw:.1f}" height="17" rx="8.5" fill="#0f1b2b" stroke="#38bdf8" stroke-opacity="0.55" stroke-width="1"/>'
            f'<text x="{center_x:.1f}" y="{dy + 12:.1f}" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#7dd3fc">{esc(dedup_lbl)}</text>'
        )
        right_xlabels.append(
            f'<text x="{center_x:.1f}" y="{ry0 + rh + 20:.1f}" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="600" fill="#cbd5e1">N={shards[i]}</text>'
        )

    baseline_notes = []
    if cold_single_ms > 0:
        baseline_notes.append(f"cold single {cold_single_ms / 1000.0:.2f}s")
    if cold_seq_per_shard_ms > 0:
        baseline_notes.append(f"cold seq/shard {cold_seq_per_shard_ms / 1000.0:.2f}s")
    baseline_str = " · ".join(baseline_notes) if baseline_notes else "measured live scaling points"

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 460" width="1200" height="460" role="img" aria-labelledby="scale-title scale-desc">
  <title id="scale-title">PG16 + Valkey CoW Scaling Curve</title>
  <desc id="scale-desc">Dual-panel scaling curve comparing warm CoW fork wall-clock time against cold sequential baseline and Sum(RSS) versus Sum(PSS) memory footprint across shard counts.</desc>
  <defs>
    <pattern id="dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="1.5" cy="1.5" r="0.9" fill="#1a2435"/>
    </pattern>
    <linearGradient id="emerald-area" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#34d399" stop-opacity="0.28"/>
      <stop offset="100%" stop-color="#34d399" stop-opacity="0.01"/>
    </linearGradient>
    <linearGradient id="rss-grad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#60a5fa"/>
      <stop offset="100%" stop-color="#3b5b8c"/>
    </linearGradient>
    <linearGradient id="pss-grad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#34d399"/>
      <stop offset="100%" stop-color="#059669"/>
    </linearGradient>
  </defs>

  <rect width="1200" height="460" fill="#0a0e14"/>
  <rect width="1200" height="460" fill="url(#dot-grid)" opacity="0.5"/>

  <!-- Header -->
  <rect x="44" y="24" width="84" height="22" rx="6" fill="#0d241c" stroke="#34d399" stroke-opacity="0.5" stroke-width="1"/>
  <text x="86" y="39" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" font-weight="700" fill="#34d399">PROOF 7</text>
  <text x="140" y="41" font-family="{esc(SANS)}" font-size="19" font-weight="700" fill="#f8fafc">PG16 + Valkey CoW Scaling Curve</text>
  <text x="44" y="63" font-family="{esc(MONO)}" font-size="11" fill="#94a3b8">Virtax {esc(virtax_ver)} · {esc(arch)} · kernel {esc(kernel)} · {esc(baseline_str)}</text>

  <!-- Header summary chips -->
  <rect x="898" y="24" width="122" height="26" rx="13" fill="#0d241c" stroke="#34d399" stroke-opacity="0.5" stroke-width="1"/>
  <text x="959" y="41" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="700" fill="#6ee7b7">Peak {esc(fmt_speedup(max_speedup))}</text>
  <rect x="1030" y="24" width="126" height="26" rx="13" fill="#0d2233" stroke="#38bdf8" stroke-opacity="0.5" stroke-width="1"/>
  <text x="1093" y="41" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="700" fill="#7dd3fc">Dedup {max_dedup:.2f}x</text>
  <line x1="44" y1="76" x2="1156" y2="76" stroke="#1e2a3d" stroke-width="1"/>

  <!-- Left Panel -->
  <rect x="44" y="96" width="540" height="314" rx="10" fill="#111824" stroke="#1e2a3d" stroke-width="1"/>
  <text x="64" y="122" font-family="{esc(MONO)}" font-size="11.5" font-weight="700" fill="#e2e8f0">WALL-CLOCK TIME (s) VS SHARDS</text>
  <line x1="354" y1="118" x2="376" y2="118" stroke="#34d399" stroke-width="2.6"/>
  <text x="382" y="122" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Warm CoW</text>
  <line x1="454" y1="118" x2="476" y2="118" stroke="#94a3b8" stroke-width="2" stroke-dasharray="5 4"/>
  <text x="482" y="122" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Cold Seq</text>
  {"".join(left_grid_els)}
  <line x1="{lx0:.1f}" y1="{ly0:.1f}" x2="{lx0:.1f}" y2="{ly0 + lh:.1f}" stroke="#2c3d57" stroke-width="1"/>
  {area_path}
  {f'<polyline points="{cold_line}" fill="none" stroke="#94a3b8" stroke-width="2" stroke-dasharray="7 5"/>' if n >= 2 else ''}
  {f'<polyline points="{warm_line}" fill="none" stroke="#34d399" stroke-width="2.8" stroke-linejoin="round" stroke-linecap="round"/>' if n >= 2 else ''}
  {"".join(left_markers)}
  {"".join(left_xlabels)}
  <text x="{lx0 + lw / 2:.1f}" y="397" text-anchor="middle" font-family="{esc(MONO)}" font-size="10" fill="#64748b">Parallel Shard Count (N)</text>

  <!-- Right Panel -->
  <rect x="616" y="96" width="540" height="314" rx="10" fill="#111824" stroke="#1e2a3d" stroke-width="1"/>
  <text x="636" y="122" font-family="{esc(MONO)}" font-size="11.5" font-weight="700" fill="#e2e8f0">COW MEMORY: RSS VS PSS (MiB)</text>
  <rect x="920" y="112" width="12" height="10" rx="2" fill="#60a5fa"/>
  <text x="937" y="121" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Sum(RSS)</text>
  <rect x="1008" y="112" width="12" height="10" rx="2" fill="#34d399"/>
  <text x="1025" y="121" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">Sum(PSS)</text>
  {"".join(right_grid_els)}
  <line x1="{rx0:.1f}" y1="{ry0:.1f}" x2="{rx0:.1f}" y2="{ry0 + rh:.1f}" stroke="#2c3d57" stroke-width="1"/>
  {"".join(bar_els)}
  {"".join(right_xlabels)}
  <text x="{rx0 + rw / 2:.1f}" y="397" text-anchor="middle" font-family="{esc(MONO)}" font-size="10" fill="#64748b">Parallel Shard Count (N) · badge = RSS / PSS dedup ratio</text>

  <!-- Footer -->
  <text x="44" y="438" font-family="{esc(MONO)}" font-size="10" fill="#475569">Strictly generated from results/proof7_pg_valkey_scaling.json · zero hand-edited values</text>
  <text x="1156" y="438" text-anchor="end" font-family="{esc(MONO)}" font-size="10" fill="#475569">scripts/generate-charts.py</text>
</svg>
'''


def build_scaling_svg() -> str:
    if not PROOF7_JSON.exists():
        return build_scaling_placeholder_svg()
    data = json.loads(PROOF7_JSON.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("points"):
        return build_scaling_placeholder_svg()
    return build_scaling_svg_from_data(data)


def build_fork_opt_placeholder_svg() -> str:
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 360" width="1200" height="360" role="img" aria-labelledby="fo-ph-title">
  <title id="fo-ph-title">Fork Fan-Out Latency Optimization (Pending Proof 9)</title>
  <rect width="1200" height="360" fill="#0a0e14"/>
  <rect x="44" y="24" width="84" height="22" rx="6" fill="#261f12" stroke="#fbbf24" stroke-opacity="0.5" stroke-width="1"/>
  <text x="86" y="39" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" font-weight="700" fill="#fbbf24">PROOF 9</text>
  <text x="140" y="41" font-family="{esc(SANS)}" font-size="19" font-weight="700" fill="#f8fafc">Fork Fan-Out Optimization: Legacy Serial vs Pipelined</text>
  <rect x="310" y="130" width="580" height="106" rx="12" fill="#0d131d" stroke="#fbbf24" stroke-opacity="0.55" stroke-width="1.4"/>
  <text x="600" y="176" text-anchor="middle" font-family="{esc(SANS)}" font-size="16" font-weight="700" fill="#f8fafc">Pending live Proof 9 run (scripts/live-prove-v3.sh)</text>
  <text x="600" y="204" text-anchor="middle" font-family="{esc(MONO)}" font-size="12" fill="#94a3b8">Waiting for results/proof9_gha_and_fork_opt.json</text>
</svg>
'''


def build_fork_opt_svg_from_data(data: dict[str, Any]) -> str:
    env = data.get("env") or {}
    leg_med = float(data.get("legacy_per_shard_median_ms") or 0.0)
    fp_med = float(data.get("fastpoll_per_shard_median_ms") or 0.0)
    opt_med = float(data.get("opt_per_shard_median_ms") or 0.0)
    pw_med = float(data.get("prewarm_per_shard_median_ms") or 0.0)
    ms_saved = float(data.get("ms_saved") or (leg_med - opt_med))
    pct_red = float(data.get("reduction_pct") or 0.0)
    trials = int(data.get("trials") or 3)
    backoff_saved = float(data.get("backoff_wait_saved_ms") or 0.0)
    pipe_saved = float(data.get("pipeline_rpc_saved_ms") or 0.0)
    ev_saved = float(data.get("events_vs_fastpoll_saved_ms") or 0.0)
    lp = data.get("legacy_phases_median") or {}
    op = data.get("opt_phases_median") or {}

    rows = [("Legacy serial + slow poll", leg_med, "url(#fo-leg)")]
    if fp_med > 0:
        rows.append(("Pipelined + fast poll", fp_med, "url(#fo-fp)"))
    rows.append(("Pipelined + Cluster.Events", opt_med, "url(#fo-opt)"))
    if pw_med > 0:
        rows.append(("Events + prewarmed DiskBank", pw_med, "url(#fo-tot)"))

    max_ms = nice_ceil(max([v for _, v, _ in rows] + [100.0]) * 1.15)
    bx0, bw = 278.0, 782.0

    def map_w(ms: float) -> float:
        return max(0.0, min(ms / max_ms, 1.0)) * bw

    row_els = []
    for i, (lbl, val, fill) in enumerate(rows):
        y = 112.0 + i * 44.0
        w = map_w(val)
        row_els.append(
            f'<text x="{bx0 - 16:.1f}" y="{y + 18:.1f}" text-anchor="end" font-family="{esc(MONO)}" font-size="11.2" font-weight="600" fill="#cbd5e1">{esc(lbl)}</text>'
            f'<rect x="{bx0:.1f}" y="{y:.1f}" width="{bw:.1f}" height="26" rx="5" fill="#111824" stroke="#1e2a3d" stroke-width="1"/>'
            f'<rect x="{bx0:.1f}" y="{y:.1f}" width="{w:.1f}" height="26" rx="5" fill="{fill}"/>'
            f'<text x="{bx0 + w + 10:.1f}" y="{y + 18:.1f}" font-family="{esc(MONO)}" font-size="11.5" font-weight="700" fill="#f8fafc">{val:.0f} ms</text>'
        )

    phase_chips = []
    chip_defs = []
    if fp_med > 0:
        chip_defs = [
            f"backoff: {-backoff_saved:+.0f} ms",
            f"pipeline: {-pipe_saved:+.0f} ms",
            f"events: {-ev_saved:+.0f} ms",
            f"wait: {float(lp.get('wait_running_ms') or 0):.0f}→{float(op.get('wait_running_ms') or 0):.0f} ms",
            f"post-boot: {float(lp.get('post_boot_ms') or 0):.0f}→{float(op.get('post_boot_ms') or 0):.0f} ms",
        ]
    else:
        for name, key in [("net", "net_ms"), ("disk", "disk_copy_ms"), ("create", "create_machine_ms"), ("wait", "wait_running_ms"), ("post-boot", "post_boot_ms")]:
            chip_defs.append(f"{name}: {float(lp.get(key) or 0):.0f}→{float(op.get(key) or 0):.0f} ms")
    px = 44.0
    for txt in chip_defs:
        cw = max(145.0, len(txt) * 7.2 + 24.0)
        phase_chips.append(
            f'<rect x="{px:.1f}" y="302" width="{cw:.1f}" height="26" rx="6" fill="#111824" stroke="#243349" stroke-width="1"/>'
            f'<text x="{px + cw / 2:.1f}" y="319" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" fill="#94a3b8">{esc(txt)}</text>'
        )
        px += cw + 12.0

    badge_txt = f"{ms_saved:+.0f} ms ({pct_red:+.1f}%)" if ms_saved < 0 else f"-{ms_saved:.0f} ms (-{pct_red:.1f}%)"
    subtitle = f"Virtax {env.get('virtax_version', '0.1.21')} · {env.get('arch', 'amd64')} · {trials} trials · Honest attribution: polling backoff vs RPC pipelining vs Cluster.Events"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 370" width="1200" height="370" role="img" aria-labelledby="fo-title">
  <title id="fo-title">Fork Fan-Out Latency Optimization</title>
  <defs>
    <linearGradient id="fo-leg" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#475569"/><stop offset="100%" stop-color="#64748b"/></linearGradient>
    <linearGradient id="fo-fp" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#d97706"/><stop offset="100%" stop-color="#fbbf24"/></linearGradient>
    <linearGradient id="fo-opt" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#059669"/><stop offset="100%" stop-color="#34d399"/></linearGradient>
    <linearGradient id="fo-tot" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#0284c7"/><stop offset="100%" stop-color="#38bdf8"/></linearGradient>
  </defs>
  <rect width="1200" height="370" fill="#0a0e14"/>
  <rect x="44" y="24" width="84" height="22" rx="6" fill="#0d241c" stroke="#34d399" stroke-opacity="0.5" stroke-width="1"/>
  <text x="86" y="39" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" font-weight="700" fill="#34d399">PROOF 9</text>
  <text x="140" y="41" font-family="{esc(SANS)}" font-size="19" font-weight="700" fill="#f8fafc">Fork Fan-Out Latency: Legacy vs Fast-Poll vs Cluster.Events</text>
  <text x="44" y="63" font-family="{esc(MONO)}" font-size="11" fill="#94a3b8">{esc(subtitle)}</text>
  <rect x="972" y="24" width="184" height="26" rx="13" fill="#0d241c" stroke="#34d399" stroke-opacity="0.55" stroke-width="1"/>
  <text x="1064" y="41" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="700" fill="#6ee7b7">{esc(badge_txt)}</text>
  <line x1="44" y1="78" x2="1156" y2="78" stroke="#1e2a3d" stroke-width="1"/>
  {"".join(row_els)}
  <text x="44" y="293" font-family="{esc(MONO)}" font-size="9.5" letter-spacing="1" fill="#64748b">HONEST PER-FACTOR ATTRIBUTION (MEDIAN PER SHARD)</text>
  {"".join(phase_chips)}
  <text x="44" y="352" font-family="{esc(MONO)}" font-size="10" fill="#475569">Strictly generated from results/proof9_gha_and_fork_opt.json · zero hand-edited values</text>
  <text x="1156" y="352" text-anchor="end" font-family="{esc(MONO)}" font-size="10" fill="#475569">scripts/generate-charts.py</text>
</svg>
'''


def build_fork_opt_svg() -> str:
    if not PROOF9_JSON.exists():
        return build_fork_opt_placeholder_svg()
    data = json.loads(PROOF9_JSON.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("legacy_per_shard_median_ms"):
        return build_fork_opt_placeholder_svg()
    return build_fork_opt_svg_from_data(data)


def build_vacuum_ab_placeholder_svg() -> str:
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 430" width="1200" height="430" role="img" aria-labelledby="vac-ph-title">
  <title id="vac-ph-title">PostgreSQL 16 VACUUM (FREEZE) CoW Hint-Bit A/B (Pending Proof 11)</title>
  <rect width="1200" height="430" fill="#0a0e14"/>
  <rect x="44" y="24" width="94" height="22" rx="6" fill="#261f12" stroke="#fbbf24" stroke-opacity="0.5" stroke-width="1"/>
  <text x="91" y="39" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" font-weight="700" fill="#fbbf24">PROOF 11</text>
  <text x="150" y="41" font-family="{esc(SANS)}" font-size="19" font-weight="700" fill="#f8fafc">PostgreSQL 16 VACUUM (FREEZE) CoW Hint-Bit A/B</text>
  <rect x="310" y="160" width="580" height="106" rx="12" fill="#0d131d" stroke="#fbbf24" stroke-opacity="0.55" stroke-width="1.4"/>
  <text x="600" y="206" text-anchor="middle" font-family="{esc(SANS)}" font-size="16" font-weight="700" fill="#f8fafc">Pending live Proof 11 run (scripts/live-prove-v4.sh)</text>
  <text x="600" y="234" text-anchor="middle" font-family="{esc(MONO)}" font-size="12" fill="#94a3b8">Waiting for results/proof11_pg_vacuum_freeze_ab.json</text>
</svg>
'''


def build_vacuum_ab_svg_from_data(data: dict[str, Any]) -> str:
    env = data.get("env") or {}
    ua = data.get("unfrozen") or {}
    fb = data.get("frozen") or {}
    cmp = data.get("comparison") or {}
    qs = data.get("quiesce_skip_clean") or {}
    hw = data.get("hibernate_wake") or {}
    ws = data.get("whois_spoof_check") or {}

    seed_rows = int(data.get("seed_rows") or 0)
    warm_keys = int(data.get("warm_keys") or 0)
    shards = int(data.get("shard_count") or 4)

    pd_a = float(ua.get("delta_private_dirty_mb") or 0.0)
    pd_b = float(fb.get("delta_private_dirty_mb") or 0.0)
    pss_a = float(ua.get("delta_pss_mb") or 0.0)
    pss_b = float(fb.get("delta_pss_mb") or 0.0)
    dirt_a = int(ua.get("shared_dirtied_pages") or 0)
    dirt_b = int(fb.get("shared_dirtied_pages") or 0)
    dedup_a = float(ua.get("dedup_ratio_post_scan") or 0.0)
    dedup_b = float(fb.get("dedup_ratio_post_scan") or 0.0)
    mf_a = int(ua.get("delta_minflt") or 0)
    mf_b = int(fb.get("delta_minflt") or 0)

    s1_a = float(ua.get("scan1_ms") or 0.0)
    s1_b = float(fb.get("scan1_ms") or 0.0)
    s2_a = float(ua.get("scan2_ms") or 0.0)
    s2_b = float(fb.get("scan2_ms") or 0.0)
    s1_x = (s1_a / s1_b) if s1_b > 0 else 0.0
    s2_diff = s2_b - s2_a

    q_dirty = float(qs.get("dirty_ms") or 0.0)
    q_clean = float(qs.get("clean_ms") or 0.0)
    q_x = (q_dirty / q_clean) if q_clean > 0 else 0.0

    # Left panel: horizontal paired comparison bars (normalized per row to its own max for visual clarity across MiB & pages)
    left_rows = [
        ("Δ Private_Dirty (MiB)", pd_a, pd_b, f"{pd_a:.2f} MiB", f"{pd_b:.2f} MiB", f"-{float(cmp.get('private_dirty_reduction_pct') or 0):.1f}%"),
        ("Δ PSS Footprint (MiB)", pss_a, pss_b, f"{pss_a:.2f} MiB", f"{pss_b:.2f} MiB", f"-{float(cmp.get('pss_delta_reduction_pct') or 0):.1f}%"),
        ("Shared Dirtied Blocks", float(dirt_a), float(dirt_b), f"{dirt_a:,} blk", f"{dirt_b:,} blk", f"-{float(cmp.get('shared_dirtied_reduction_pct') or 0):.0f}%"),
    ]
    bx0, bw = 64.0, 412.0
    left_els = []
    for i, (label, va, vb, lbl_a, lbl_b, badge) in enumerate(left_rows):
        gy = 148.0 + i * 58.0
        rmax = max(va, vb, 1.0)
        wa = (va / rmax) * bw
        wb = max(3.0 if vb == 0 else 0.0, (vb / rmax) * bw)
        left_els.append(
            f'<text x="{bx0:.1f}" y="{gy:.1f}" font-family="{esc(MONO)}" font-size="11" font-weight="600" fill="#cbd5e1">{esc(label)}</text>'
            f'<rect x="498" y="{gy - 12:.1f}" width="66" height="17" rx="8.5" fill="#0d241c" stroke="#34d399" stroke-opacity="0.6" stroke-width="1"/>'
            f'<text x="531" y="{gy:.1f}" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="#6ee7b7">{esc(badge)}</text>'
            f'<rect x="{bx0:.1f}" y="{gy + 7:.1f}" width="{bw:.1f}" height="12" rx="3" fill="#0a0e14" stroke="#1e2a3d" stroke-width="0.8"/>'
            f'<rect x="{bx0:.1f}" y="{gy + 7:.1f}" width="{wa:.1f}" height="12" rx="3" fill="url(#vac-unfrozen)"/>'
            f'<text x="{bx0 + bw + 8:.1f}" y="{gy + 17:.1f}" font-family="{esc(MONO)}" font-size="10" fill="#fca5a5">{esc(lbl_a)}</text>'
            f'<rect x="{bx0:.1f}" y="{gy + 23:.1f}" width="{bw:.1f}" height="12" rx="3" fill="#0a0e14" stroke="#1e2a3d" stroke-width="0.8"/>'
            f'<rect x="{bx0:.1f}" y="{gy + 23:.1f}" width="{wb:.1f}" height="12" rx="3" fill="url(#vac-frozen)"/>'
            f'<text x="{bx0 + bw + 8:.1f}" y="{gy + 33:.1f}" font-family="{esc(MONO)}" font-size="10" font-weight="700" fill="#6ee7b7">{esc(lbl_b)}</text>'
        )
    # Post-scan dedup callout pill inside left panel
    left_els.append(
        f'<rect x="64" y="317" width="500" height="24" rx="6" fill="#0f1b2b" stroke="#38bdf8" stroke-opacity="0.4" stroke-width="1"/>'
        f'<text x="314" y="333" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" fill="#bae6fd">Post-scan CoW dedup: {dedup_a:.2f}x → {dedup_b:.2f}x  (idle: {float(ua.get("dedup_ratio_idle") or 0):.2f}x vs {float(fb.get("dedup_ratio_idle") or 0):.2f}x)</text>'
    )

    # Right panel: honest Scan 1 & Scan 2 latency comparison (shared Y scale per pair or clean horizontal bars)
    s1_max = max(s1_a, s1_b, 1.0)
    s2_max = max(s2_a, s2_b, 1.0)
    rx0, rw = 636.0, 408.0
    right_pairs = [
        ("Scan 1 · First Parallel Full Scan", s1_a, s1_b, s1_max, f"{s1_a:.2f} ms", f"{s1_b:.2f} ms", f"{s1_x:.2f}x faster", "#0d241c", "#34d399", "#6ee7b7"),
        ("Scan 2 · Repeat Scan (Hints Already Set)", s2_a, s2_b, s2_max, f"{s2_a:.2f} ms", f"{s2_b:.2f} ms", f"{s2_diff:+.2f} ms", "#261f12", "#fbbf24", "#fde68a"),
    ]
    right_els = []
    for i, (title, va, vb, rmax, lbl_a, lbl_b, badge, bg, stroke, fg) in enumerate(right_pairs):
        gy = 152.0 + i * 86.0
        wa = (va / rmax) * rw
        wb = (vb / rmax) * rw
        right_els.append(
            f'<text x="{rx0:.1f}" y="{gy:.1f}" font-family="{esc(MONO)}" font-size="11" font-weight="600" fill="#cbd5e1">{esc(title)}</text>'
            f'<rect x="1048" y="{gy - 12:.1f}" width="88" height="18" rx="9" fill="{bg}" stroke="{stroke}" stroke-opacity="0.65" stroke-width="1"/>'
            f'<text x="1092" y="{gy + 0.5:.1f}" text-anchor="middle" font-family="{esc(MONO)}" font-size="9.5" font-weight="700" fill="{fg}">{esc(badge)}</text>'
            f'<rect x="{rx0:.1f}" y="{gy + 10:.1f}" width="{rw:.1f}" height="18" rx="4" fill="#0a0e14" stroke="#1e2a3d" stroke-width="0.8"/>'
            f'<rect x="{rx0:.1f}" y="{gy + 10:.1f}" width="{wa:.1f}" height="18" rx="4" fill="url(#vac-unfrozen)"/>'
            f'<text x="{rx0 + rw + 8:.1f}" y="{gy + 23:.1f}" font-family="{esc(MONO)}" font-size="10.5" fill="#fca5a5">{esc(lbl_a)}</text>'
            f'<rect x="{rx0:.1f}" y="{gy + 34:.1f}" width="{rw:.1f}" height="18" rx="4" fill="#0a0e14" stroke="#1e2a3d" stroke-width="0.8"/>'
            f'<rect x="{rx0:.1f}" y="{gy + 34:.1f}" width="{wb:.1f}" height="18" rx="4" fill="url(#vac-frozen)"/>'
            f'<text x="{rx0 + rw + 8:.1f}" y="{gy + 47:.1f}" font-family="{esc(MONO)}" font-size="10.5" font-weight="700" fill="#6ee7b7">{esc(lbl_b)}</text>'
        )
    right_els.append(
        f'<text x="636" y="324" font-family="{esc(MONO)}" font-size="9.8" fill="#94a3b8">Per-row horizontal scale · both scans reported honestly</text>'
        f'<text x="636" y="339" font-family="{esc(MONO)}" font-size="9.8" fill="#64748b">Scan 2 reflects warm-cache parity after Scan 1 sets hint bits</text>'
    )

    # Bottom telemetry strip
    chips = [
        f"Δminflt: {mf_a:,}→{mf_b:,} (-{float(cmp.get('minflt_reduction_pct') or 0):.1f}%)",
        f"quiesce.sh: {q_dirty:.1f}→{q_clean:.1f} ms ({q_x:.2f}x)",
        f"hib/wake: {float(hw.get('hibernate_ms') or 0):.1f} / {float(hw.get('wake_ms') or 0):.1f} ms",
        f"WhoIs spoof: {ws.get('leased_status')}/{ws.get('spoofed_header_status')}",
    ]
    chip_els = []
    cx = 44.0
    for txt in chips:
        cw = (1112.0 - 3 * 12.0) / 4.0
        chip_els.append(
            f'<rect x="{cx:.1f}" y="366" width="{cw:.1f}" height="28" rx="6" fill="#111824" stroke="#243349" stroke-width="1"/>'
            f'<text x="{cx + cw / 2:.1f}" y="384" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" font-weight="600" fill="#cbd5e1">{esc(txt)}</text>'
        )
        cx += cw + 12.0

    subtitle = f"Virtax {env.get('virtax_version', '0.1.21')} · {env.get('arch', 'amd64')} · kernel {env.get('kernel', 'unknown')} · {seed_rows:,} rows · {warm_keys:,} Valkey keys · {shards} live CoW shards"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 430" width="1200" height="430" role="img" aria-labelledby="vac-title vac-desc">
  <title id="vac-title">PostgreSQL 16 VACUUM (FREEZE) CoW Hint-Bit A/B</title>
  <desc id="vac-desc">Paired A/B comparison of unfrozen versus VACUUM (FREEZE, ANALYZE) PostgreSQL 16 snapshots across 4 live CoW shards showing memory deltas, dirtied blocks, and both Scan 1 and Scan 2 latencies.</desc>
  <defs>
    <pattern id="dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="1.5" cy="1.5" r="0.9" fill="#1a2435"/>
    </pattern>
    <linearGradient id="vac-unfrozen" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#dc2626"/><stop offset="100%" stop-color="#f87171"/></linearGradient>
    <linearGradient id="vac-frozen" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#059669"/><stop offset="100%" stop-color="#34d399"/></linearGradient>
  </defs>
  <rect width="1200" height="430" fill="#0a0e14"/>
  <rect width="1200" height="430" fill="url(#dot-grid)" opacity="0.5"/>
  <rect x="44" y="24" width="94" height="22" rx="6" fill="#0d241c" stroke="#34d399" stroke-opacity="0.5" stroke-width="1"/>
  <text x="91" y="39" text-anchor="middle" font-family="{esc(MONO)}" font-size="10.5" font-weight="700" fill="#34d399">PROOF 11</text>
  <text x="150" y="41" font-family="{esc(SANS)}" font-size="19" font-weight="700" fill="#f8fafc">PostgreSQL 16 VACUUM (FREEZE) CoW Hint-Bit A/B</text>
  <text x="44" y="63" font-family="{esc(MONO)}" font-size="11" fill="#94a3b8">{esc(subtitle)}</text>
  <rect x="888" y="24" width="136" height="26" rx="13" fill="#0d241c" stroke="#34d399" stroke-opacity="0.55" stroke-width="1"/>
  <text x="956" y="41" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="700" fill="#6ee7b7">Dirtied {dirt_a:,}→{dirt_b}</text>
  <rect x="1034" y="24" width="122" height="26" rx="13" fill="#0d2233" stroke="#38bdf8" stroke-opacity="0.55" stroke-width="1"/>
  <text x="1095" y="41" text-anchor="middle" font-family="{esc(MONO)}" font-size="11" font-weight="700" fill="#7dd3fc">Scan1 {s1_x:.2f}x</text>
  <line x1="44" y1="78" x2="1156" y2="78" stroke="#1e2a3d" stroke-width="1"/>

  <!-- Left Panel -->
  <rect x="44" y="96" width="540" height="256" rx="10" fill="#111824" stroke="#1e2a3d" stroke-width="1"/>
  <text x="64" y="121" font-family="{esc(MONO)}" font-size="11.5" font-weight="700" fill="#e2e8f0">COW WRITE AMPLIFICATION (4 SHARDS)</text>
  <rect x="394" y="111" width="11" height="10" rx="2" fill="#f87171"/>
  <text x="410" y="120" font-family="{esc(MONO)}" font-size="10" fill="#94a3b8">Unfrozen</text>
  <rect x="474" y="111" width="11" height="10" rx="2" fill="#34d399"/>
  <text x="490" y="120" font-family="{esc(MONO)}" font-size="10" fill="#94a3b8">FREEZE</text>
  {"".join(left_els)}

  <!-- Right Panel -->
  <rect x="616" y="96" width="540" height="256" rx="10" fill="#111824" stroke="#1e2a3d" stroke-width="1"/>
  <text x="636" y="121" font-family="{esc(MONO)}" font-size="11.5" font-weight="700" fill="#e2e8f0">PARALLEL SCAN LATENCY (MEDIAN ms)</text>
  <rect x="966" y="111" width="11" height="10" rx="2" fill="#f87171"/>
  <text x="982" y="120" font-family="{esc(MONO)}" font-size="10" fill="#94a3b8">Unfrozen</text>
  <rect x="1046" y="111" width="11" height="10" rx="2" fill="#34d399"/>
  <text x="1062" y="120" font-family="{esc(MONO)}" font-size="10" fill="#94a3b8">FREEZE</text>
  {"".join(right_els)}

  <!-- Bottom strip -->
  {"".join(chip_els)}
  <text x="44" y="414" font-family="{esc(MONO)}" font-size="10" fill="#475569">Strictly generated from results/proof11_pg_vacuum_freeze_ab.json · zero hand-edited values</text>
  <text x="1156" y="414" text-anchor="end" font-family="{esc(MONO)}" font-size="10" fill="#475569">scripts/generate-charts.py</text>
</svg>
'''


def build_vacuum_ab_svg() -> str:
    if not PROOF11_JSON.exists():
        return build_vacuum_ab_placeholder_svg()
    data = json.loads(PROOF11_JSON.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("unfrozen") or not data.get("frozen"):
        return build_vacuum_ab_placeholder_svg()
    return build_vacuum_ab_svg_from_data(data)


def main() -> int:
    write_mode = "--write" in sys.argv
    check_mode = "--check" in sys.argv
    if not write_mode and not check_mode:
        print("Usage: python3 scripts/generate-charts.py (--write | --check)", file=sys.stderr)
        return 2

    outputs = {
        ARCH_SVG: build_architecture_svg(),
        SCALING_SVG: build_scaling_svg(),
        FORK_OPT_SVG: build_fork_opt_svg(),
        VACUUM_AB_SVG: build_vacuum_ab_svg(),
    }

    if write_mode:
        DOCS.mkdir(parents=True, exist_ok=True)
        for path, content in outputs.items():
            path.write_text(content, encoding="utf-8")
            print(f"Wrote {path.relative_to(ROOT)} ({len(content.encode('utf-8'))} bytes)")

    if check_mode:
        stale = []
        for path, expected in outputs.items():
            if not path.exists():
                stale.append(f"{path.relative_to(ROOT)} (missing)")
                continue
            current = path.read_text(encoding="utf-8")
            if current != expected:
                stale.append(f"{path.relative_to(ROOT)} (differs)")
        if stale:
            print(f"ERROR: out-of-date SVG chart(s): {', '.join(stale)}", file=sys.stderr)
            print("Run: python3 scripts/generate-charts.py --write", file=sys.stderr)
            return 1
        print("OK: docs/architecture.svg, docs/scaling-curve.svg, docs/fork-optimization.svg, and docs/vacuum-freeze-ab.svg are up to date")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
