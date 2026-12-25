(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const AUTO_REFRESH_MS = 5000;

  const state = {
    overview: null,
    selectedRunId: "",
    provFilter: "ALL",
    autoRefresh: true,
    timerId: null,
    fetching: false,
  };

  const els = {};

  function byId(id) {
    return document.getElementById(id);
  }

  function clearEl(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) {
          node.setAttribute(k, String(v));
        }
      }
    }
    return node;
  }

  function safeNum(val, fallback) {
    const n = Number(val);
    return Number.isFinite(n) ? n : (fallback || 0);
  }

  function shortId(str, maxLen) {
    const s = String(str || "");
    if (!s) return "—";
    if (s.length <= maxLen) return s;
    return s.slice(0, maxLen) + "…";
  }

  function fmtDuration(ms) {
    const n = safeNum(ms, 0);
    if (n <= 0) return "0 ms";
    if (n < 1000) return n.toFixed(n < 10 ? 2 : 0) + " ms";
    return (n / 1000).toFixed(2) + " s";
  }

  function fmtBytes(bytes) {
    const b = safeNum(bytes, 0);
    if (b <= 0) return "—";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let idx = 0;
    let val = b;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return val.toFixed(idx === 0 ? 0 : 1) + " " + units[idx];
  }

  function fmtKBAsMiB(kb) {
    const v = safeNum(kb, 0);
    if (v <= 0) return "0.0 MiB";
    if (v < 1024) return v.toFixed(0) + " KiB";
    return (v / 1024).toFixed(1) + " MiB";
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toISOString().slice(11, 19) + "Z";
  }

  function setLiveStatus(kind, label) {
    els.liveDot.className = "status-dot" + (kind ? " " + kind : "");
    els.liveLabel.textContent = label;
  }

  function showError(msg) {
    if (!msg) {
      els.errorBanner.classList.add("hidden");
      els.errorBanner.textContent = "";
      return;
    }
    els.errorBanner.textContent = msg;
    els.errorBanner.classList.remove("hidden");
  }

  function findSelectedRun(overview) {
    const runs = Array.isArray(overview.runs) ? overview.runs : [];
    if (runs.length === 0) return null;
    if (state.selectedRunId) {
      const hit = runs.find((r) => r.run_id === state.selectedRunId);
      if (hit) return hit;
    }
    if (overview.selected_run_id) {
      const hit = runs.find((r) => r.run_id === overview.selected_run_id);
      if (hit) return hit;
    }
    return runs[0];
  }

  function extractCoWSummary(run, resultsMap) {
    if (run && run.cow && safeNum(run.cow.total_rss_kb) > 0) {
      return run.cow;
    }
    if (!resultsMap || typeof resultsMap !== "object") return null;
    for (const val of Object.values(resultsMap)) {
      if (val && typeof val === "object") {
        if (val.cow && safeNum(val.cow.total_rss_kb) > 0) {
          return val.cow;
        }
        if (safeNum(val.total_rss_kb) > 0 && safeNum(val.total_pss_kb) >= 0) {
          return val;
        }
      }
    }
    return null;
  }

  function computeWaterfallTiming(run) {
    const stages = Array.isArray(run.stages) ? run.stages : [];
    const shards = Array.isArray(run.shards) ? run.shards : [];

    let buildDur = safeNum(run.build_duration_ms, 0);
    if (buildDur <= 0 && stages.length > 0) {
      for (const st of stages) {
        const end = safeNum(st.offset_ms) + safeNum(st.duration_ms);
        if (end > buildDur) buildDur = end;
      }
    }

    let forkAt = buildDur;
    if (shards.length > 0) {
      let minShardOffset = Infinity;
      for (const sh of shards) {
        const off = safeNum(sh.offset_ms, -1);
        if (off >= 0 && off < minShardOffset) {
          minShardOffset = off;
        }
      }
      if (Number.isFinite(minShardOffset) && minShardOffset >= 0) {
        forkAt = minShardOffset;
      }
    }

    let kilnTotal = safeNum(run.duration_ms, 0);
    for (const sh of shards) {
      const end = safeNum(sh.offset_ms, forkAt) + safeNum(sh.duration_ms);
      if (end > kilnTotal) kilnTotal = end;
    }
    if (buildDur > kilnTotal) kilnTotal = buildDur;

    let coldBaseline = safeNum(run.baseline_cold_ms, 0);
    if (coldBaseline <= 0) {
      let sumShards = 0;
      for (const sh of shards) sumShards += safeNum(sh.duration_ms);
      coldBaseline = buildDur + sumShards;
    }
    if (coldBaseline <= 0) coldBaseline = kilnTotal;

    const speedup = kilnTotal > 0 && coldBaseline > 0 ? coldBaseline / kilnTotal : 0;
    return { stages, shards, buildDur, forkAt, kilnTotal, coldBaseline, speedup };
  }

  function renderRunSelector(overview, selectedRun) {
    const runs = Array.isArray(overview.runs) ? overview.runs : [];
    clearEl(els.runSelect);

    if (runs.length === 0) {
      const opt = el("option", "", "no runs");
      opt.value = "";
      els.runSelect.appendChild(opt);
      els.runSelect.disabled = true;
      return;
    }

    els.runSelect.disabled = false;
    for (const run of runs) {
      const opt = el(
        "option",
        "",
        run.run_id + " (" + (run.status || "UNKNOWN").toUpperCase() + ")"
      );
      opt.value = run.run_id;
      if (selectedRun && run.run_id === selectedRun.run_id) {
        opt.selected = true;
      }
      els.runSelect.appendChild(opt);
    }
  }

  function renderKPIs(overview, run, cow) {
    const nodes = Array.isArray(overview.dag_nodes) ? overview.dag_nodes : [];
    const pinnedCount = nodes.filter((n) => Boolean(n.pinned)).length;
    const hitSum = nodes.reduce((acc, n) => acc + Math.max(0, safeNum(n.hit_count)), 0);
    els.kpiDagCount.textContent = String(nodes.length);
    els.kpiDagMeta.textContent = pinnedCount + " pinned · " + hitSum + " cache hits";

    if (run) {
      const timing = computeWaterfallTiming(run);
      if (timing.speedup > 0) {
        els.kpiSpeedup.textContent = timing.speedup.toFixed(2) + "×";
        els.kpiSpeedupMeta.textContent =
          fmtDuration(timing.kilnTotal) + " vs " + fmtDuration(timing.coldBaseline) + " cold";
      } else {
        els.kpiSpeedup.textContent = fmtDuration(run.duration_ms);
        els.kpiSpeedupMeta.textContent = (run.status || "UNKNOWN").toUpperCase();
      }
    } else {
      els.kpiSpeedup.textContent = "—";
      els.kpiSpeedupMeta.textContent = "waiting for run";
    }

    if (cow && safeNum(cow.total_rss_kb) > 0) {
      const ratio = safeNum(cow.dedup_ratio, 0);
      els.kpiCowRatio.textContent = ratio > 0 ? ratio.toFixed(2) + "×" : "—";
      els.kpiCowMeta.textContent =
        fmtKBAsMiB(cow.saved_kb) + " saved across " + safeNum(cow.shard_count) + " shards";
    } else {
      els.kpiCowRatio.textContent = "—";
      els.kpiCowMeta.textContent = "no smaps sample";
    }

    const prov = Array.isArray(overview.provenance) ? overview.provenance : [];
    const allowed = prov.filter((p) => Boolean(p.allowed)).length;
    const denied = prov.length - allowed;
    els.kpiProvCount.textContent = String(prov.length);
    els.kpiProvCount.className =
      "kpi-value mono" + (denied > 0 ? " accent-rose" : prov.length > 0 ? " accent-emerald" : "");
    els.kpiProvMeta.textContent = allowed + " allowed · " + denied + " denied";
  }

  /* ---------- Interactive SVG Point Merkle DAG ---------- */
  function nodeStatusClass(node) {
    const st = String(node.status || "").toUpperCase();
    if (node.failed || st.includes("FAIL") || st.includes("ERR")) return "fail";
    if (node.pinned || st.includes("MISS")) return "pinned";
    if (st.includes("HIT") || st.includes("OK")) return "hit";
    return "ok";
  }

  function layoutDAG(nodes) {
    const byKey = new Map();
    const children = new Map();

    for (const n of nodes) {
      const key = String(n.cache_key || n.point_id || "");
      if (!key) continue;
      byKey.set(key, n);
      children.set(key, []);
    }

    const roots = [];
    for (const [key, n] of byKey.entries()) {
      const parent = String(n.parent_key || "");
      if (parent && byKey.has(parent) && parent !== key) {
        children.get(parent).push(key);
      } else {
        roots.push(key);
      }
    }

    // Deterministic ordering within each parent's children.
    roots.sort();
    for (const list of children.values()) {
      list.sort();
    }

    // BFS layer assignment with cycle guard.
    const depth = new Map();
    const queue = [];
    for (const r of roots) {
      depth.set(r, 0);
      queue.push(r);
    }

    let qi = 0;
    while (qi < queue.length) {
      const cur = queue[qi++];
      const d = depth.get(cur);
      for (const ch of children.get(cur) || []) {
        if (!depth.has(ch)) {
          depth.set(ch, d + 1);
          queue.push(ch);
        }
      }
    }

    // Assign any nodes involved in an isolated cycle to layer 0.
    for (const key of byKey.keys()) {
      if (!depth.has(key)) depth.set(key, 0);
    }

    const layers = [];
    for (const [key, d] of depth.entries()) {
      while (layers.length <= d) layers.push([]);
      layers[d].push(key);
    }

    // Sort nodes inside each layer by parent order then stage name.
    for (const layer of layers) {
      layer.sort((a, b) => {
        const na = byKey.get(a);
        const nb = byKey.get(b);
        return String(na.stage_name || a).localeCompare(String(nb.stage_name || b));
      });
    }

    return { byKey, children, layers };
  }

  function showDAGTooltip(node, anchorEl) {
    const tt = els.dagTooltip;
    clearEl(tt);
    tt.appendChild(el("div", "tt-title", node.stage_name || "stage"));

    const rows = [
      ["point_id", node.point_id || "—"],
      ["cache_key", node.cache_key || "—"],
      ["parent_key", node.parent_key || "(root)"],
      ["disk_id", node.disk_id || "—"],
      ["size", fmtBytes(node.size_bytes)],
      ["duration", node.duration_ms ? fmtDuration(node.duration_ms) : "—"],
      ["hits", String(Math.max(0, safeNum(node.hit_count)))],
      ["status", (node.failed ? "FAILED" : node.status || "OK") + (node.pinned ? " · PINNED" : "")],
    ];

    for (const [k, v] of rows) {
      const row = el("div", "tt-row");
      row.appendChild(el("span", "tt-key", k));
      row.appendChild(el("span", "tt-val", v));
      tt.appendChild(row);
    }

    tt.classList.remove("hidden");
    const stageRect = els.dagStage.getBoundingClientRect();
    const nodeRect = anchorEl.getBoundingClientRect();
    const ttRect = tt.getBoundingClientRect();

    let left = nodeRect.left - stageRect.left + els.dagStage.scrollLeft + nodeRect.width + 12;
    let top = nodeRect.top - stageRect.top;

    if (left + ttRect.width > els.dagStage.scrollLeft + stageRect.width - 12) {
      left = Math.max(12, nodeRect.left - stageRect.left + els.dagStage.scrollLeft - ttRect.width - 12);
    }
    if (top + ttRect.height > stageRect.height - 12) {
      top = Math.max(12, stageRect.height - ttRect.height - 12);
    }

    tt.style.left = left + "px";
    tt.style.top = top + "px";
  }

  function hideDAGTooltip() {
    els.dagTooltip.classList.add("hidden");
  }

  function renderDAG(nodes) {
    const svg = els.dagSvg;
    clearEl(svg);
    hideDAGTooltip();

    if (!Array.isArray(nodes) || nodes.length === 0) {
      svg.classList.add("hidden");
      els.dagEmpty.classList.remove("hidden");
      return;
    }

    svg.classList.remove("hidden");
    els.dagEmpty.classList.add("hidden");

    const { byKey, children, layers } = layoutDAG(nodes);
    const nodeW = 208;
    const nodeH = 74;
    const gapX = 76;
    const gapY = 26;
    const padX = 28;
    const padY = 24;

    const maxRows = Math.max(1, ...layers.map((l) => l.length));
    const width = Math.max(
      640,
      padX * 2 + layers.length * nodeW + Math.max(0, layers.length - 1) * gapX
    );
    const height = Math.max(
      170,
      padY * 2 + maxRows * nodeH + Math.max(0, maxRows - 1) * gapY
    );

    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.setAttribute("width", String(width));
    svg.setAttribute("height", String(height));

    const defs = svgEl("defs");
    const marker = svgEl("marker", {
      id: "dag-arrow",
      viewBox: "0 0 10 10",
      refX: 9,
      refY: 5,
      markerWidth: 6,
      markerHeight: 6,
      orient: "auto-start-reverse",
    });
    marker.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: "#4a5b7a" }));
    defs.appendChild(marker);
    svg.appendChild(defs);

    const pos = new Map();
    layers.forEach((layer, col) => {
      const colHeight = layer.length * nodeH + Math.max(0, layer.length - 1) * gapY;
      const startY = (height - colHeight) / 2;
      layer.forEach((key, row) => {
        pos.set(key, {
          x: padX + col * (nodeW + gapX),
          y: startY + row * (nodeH + gapY),
        });
      });
    });

    const edgeEls = [];
    const nodeGroups = new Map();

    // Draw edges first.
    const edgeLayer = svgEl("g");
    for (const [parentKey, chList] of children.entries()) {
      const pPos = pos.get(parentKey);
      if (!pPos) continue;
      for (const childKey of chList) {
        const cPos = pos.get(childKey);
        if (!cPos) continue;
        const x1 = pPos.x + nodeW;
        const y1 = pPos.y + nodeH / 2;
        const x2 = cPos.x;
        const y2 = cPos.y + nodeH / 2;
        const cx = (x1 + x2) / 2;
        const path = svgEl("path", {
          d: "M " + x1 + " " + y1 + " C " + cx + " " + y1 + ", " + cx + " " + y2 + ", " + x2 + " " + y2,
          class: "dag-edge",
          "marker-end": "url(#dag-arrow)",
          "data-from": parentKey,
          "data-to": childKey,
        });
        edgeLayer.appendChild(path);
        edgeEls.push(path);
      }
    }
    svg.appendChild(edgeLayer);

    function collectLineage(targetKey) {
      const set = new Set([targetKey]);
      // Walk ancestors.
      let cur = targetKey;
      const seenUp = new Set([cur]);
      while (true) {
        const n = byKey.get(cur);
        const parent = n ? String(n.parent_key || "") : "";
        if (!parent || !byKey.has(parent) || seenUp.has(parent)) break;
        seenUp.add(parent);
        set.add(parent);
        cur = parent;
      }
      // Walk descendants.
      const stack = [targetKey];
      while (stack.length > 0) {
        const k = stack.pop();
        for (const ch of children.get(k) || []) {
          if (!set.has(ch)) {
            set.add(ch);
            stack.push(ch);
          }
        }
      }
      return set;
    }

    function applyHighlight(activeKey) {
      if (!activeKey) {
        for (const g of nodeGroups.values()) g.classList.remove("dimmed", "selected");
        for (const e of edgeEls) e.classList.remove("dimmed", "active");
        return;
      }
      const lineage = collectLineage(activeKey);
      for (const [k, g] of nodeGroups.entries()) {
        g.classList.toggle("dimmed", !lineage.has(k));
        g.classList.toggle("selected", k === activeKey);
      }
      for (const e of edgeEls) {
        const from = e.getAttribute("data-from");
        const to = e.getAttribute("data-to");
        const inLineage = lineage.has(from) && lineage.has(to);
        e.classList.toggle("active", inLineage);
        e.classList.toggle("dimmed", !inLineage);
      }
    }

    // Draw nodes.
    const nodeLayer = svgEl("g");
    for (const [key, node] of byKey.entries()) {
      const p = pos.get(key);
      if (!p) continue;
      const cls = nodeStatusClass(node);

      const g = svgEl("g", {
        class: "dag-node status-" + cls,
        transform: "translate(" + p.x + "," + p.y + ")",
        tabindex: "0",
        role: "button",
        "aria-label": (node.stage_name || "stage") + " " + (node.point_id || ""),
      });

      g.appendChild(svgEl("rect", {
        x: 0,
        y: 0,
        width: nodeW,
        height: nodeH,
        rx: 8,
        ry: 8,
        class: "dag-node-rect",
      }));

      g.appendChild(svgEl("rect", {
        x: 0,
        y: 8,
        width: 3.5,
        height: nodeH - 16,
        rx: 2,
        class: "dag-accent-bar",
      }));

      const title = svgEl("text", { x: 14, y: 24, class: "dag-stage-name" });
      title.textContent = shortId(node.stage_name || "stage", 18);
      g.appendChild(title);

      const pidText = svgEl("text", { x: 14, y: 42, class: "dag-point-id" });
      pidText.textContent = shortId(node.point_id || key, 14);
      g.appendChild(pidText);

      // Hit count pill.
      const hitsLabel = "×" + Math.max(0, safeNum(node.hit_count));
      const pillW = Math.max(30, hitsLabel.length * 7 + 12);
      g.appendChild(svgEl("rect", {
        x: nodeW - pillW - 10,
        y: 12,
        width: pillW,
        height: 18,
        rx: 9,
        class: "dag-pill-bg",
      }));
      const pillTxt = svgEl("text", {
        x: nodeW - pillW / 2 - 10,
        y: 24,
        "text-anchor": "middle",
        class: "dag-pill-text",
      });
      pillTxt.textContent = hitsLabel;
      g.appendChild(pillTxt);

      // Status badges row (PINNED / FAIL / size).
      let bx = 14;
      if (node.pinned) {
        g.appendChild(svgEl("rect", {
          x: bx,
          y: 50,
          width: 46,
          height: 15,
          rx: 4,
          class: "dag-badge-pinned-bg",
        }));
        const bt = svgEl("text", {
          x: bx + 23,
          y: 60.5,
          "text-anchor": "middle",
          class: "dag-badge-pinned-text",
        });
        bt.textContent = "PINNED";
        g.appendChild(bt);
        bx += 52;
      }

      if (node.failed || cls === "fail") {
        g.appendChild(svgEl("rect", {
          x: bx,
          y: 50,
          width: 36,
          height: 15,
          rx: 4,
          class: "dag-badge-fail-bg",
        }));
        const ft = svgEl("text", {
          x: bx + 18,
          y: 60.5,
          "text-anchor": "middle",
          class: "dag-badge-fail-text",
        });
        ft.textContent = "FAIL";
        g.appendChild(ft);
        bx += 42;
      }

      if (safeNum(node.size_bytes) > 0 && bx < nodeW - 54) {
        const st = svgEl("text", {
          x: nodeW - 10,
          y: 61,
          "text-anchor": "end",
          class: "dag-point-id",
        });
        st.textContent = fmtBytes(node.size_bytes);
        g.appendChild(st);
      }

      g.addEventListener("mouseenter", () => {
        applyHighlight(key);
        showDAGTooltip(node, g);
      });
      g.addEventListener("mouseleave", () => {
        applyHighlight(null);
        hideDAGTooltip();
      });
      g.addEventListener("focus", () => {
        applyHighlight(key);
        showDAGTooltip(node, g);
      });
      g.addEventListener("blur", () => {
        applyHighlight(null);
        hideDAGTooltip();
      });

      nodeLayer.appendChild(g);
      nodeGroups.set(key, g);
    }

    svg.appendChild(nodeLayer);
  }

  /* ---------- Parallel Shard Fork Waterfall ---------- */
  function renderWaterfall(run) {
    const svg = els.waterfallSvg;
    clearEl(svg);

    if (!run) {
      svg.classList.add("hidden");
      els.waterfallEmpty.classList.remove("hidden");
      els.waterfallBadge.textContent = "—";
      els.waterfallBadge.className = "badge badge-neutral mono";
      return;
    }

    const timing = computeWaterfallTiming(run);
    const maxMS = Math.max(timing.coldBaseline, timing.kilnTotal, 1);

    if (timing.speedup > 1.01) {
      els.waterfallBadge.textContent = timing.speedup.toFixed(2) + "× FASTER";
      els.waterfallBadge.className = "badge badge-emerald mono";
    } else {
      els.waterfallBadge.textContent = fmtDuration(timing.kilnTotal);
      els.waterfallBadge.className = "badge badge-neutral mono";
    }

    const rows = [
      { kind: "cold", label: "cold baseline", start: 0, dur: timing.coldBaseline, meta: fmtDuration(timing.coldBaseline) },
    ];

    if (timing.buildDur > 0 || timing.stages.length === 0) {
      const hitAll = timing.stages.length > 0 && timing.stages.every((s) => Boolean(s.cache_hit));
      rows.push({
        kind: hitAll ? "build-hit" : "build",
        label: hitAll ? "kiln build (HIT)" : "kiln build",
        start: 0,
        dur: timing.buildDur,
        meta: fmtDuration(timing.buildDur),
      });
    } else {
      for (const st of timing.stages) {
        rows.push({
          kind: st.cache_hit ? "build-hit" : "build",
          label: (st.name || "stage") + (st.cache_hit ? " [HIT]" : ""),
          start: safeNum(st.offset_ms),
          dur: safeNum(st.duration_ms),
          meta: fmtDuration(st.duration_ms),
        });
      }
    }

    for (const sh of timing.shards) {
      const failed = Boolean(sh.frozen) || String(sh.status || "").toUpperCase().includes("FAIL") || safeNum(sh.exit_code) !== 0;
      const start = safeNum(sh.offset_ms, timing.forkAt);
      let meta = fmtDuration(sh.duration_ms);
      if (safeNum(sh.fork_latency_ms) > 0) {
        meta += " (fork " + fmtDuration(sh.fork_latency_ms) + ")";
      }
      rows.push({
        kind: failed ? "shard-fail" : "shard-ok",
        label: "shard-" + safeNum(sh.index) + (sh.frozen ? " [FROZEN]" : ""),
        start,
        dur: safeNum(sh.duration_ms),
        meta,
      });
    }

    svg.classList.remove("hidden");
    els.waterfallEmpty.classList.add("hidden");

    const labelW = 148;
    const rightPad = 112;
    const topPad = 24;
    const rowH = 28;
    const barH = 17;
    const width = 640;
    const plotW = width - labelW - rightPad;
    const height = topPad + rows.length * rowH + 28;

    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    const xOf = (ms) => labelW + (Math.max(0, Math.min(maxMS, ms)) / maxMS) * plotW;

    // Grid ticks.
    const tickCount = 4;
    for (let i = 0; i <= tickCount; i++) {
      const val = (maxMS * i) / tickCount;
      const x = xOf(val);
      svg.appendChild(svgEl("line", { x1: x, y1: topPad - 6, x2: x, y2: height - 24, class: "grid-line" }));
      const tl = svgEl("text", { x, y: height - 8, "text-anchor": "middle", class: "axis-label" });
      tl.textContent = fmtDuration(val);
      svg.appendChild(tl);
    }

    // Draw rows.
    rows.forEach((r, idx) => {
      const y = topPad + idx * rowH;
      const label = svgEl("text", {
        x: labelW - 10,
        y: y + barH - 4,
        "text-anchor": "end",
        class: r.kind === "cold" ? "row-label-muted" : "row-label",
      });
      label.textContent = shortId(r.label, 19);
      svg.appendChild(label);

      const x = xOf(r.start);
      const w = Math.max(4, xOf(r.start + r.dur) - x);
      const barClass =
        r.kind === "cold" ? "bar-cold" :
        r.kind === "build-hit" ? "bar-build-hit" :
        r.kind === "build" ? "bar-build" :
        r.kind === "shard-fail" ? "bar-shard-fail" : "bar-shard-ok";

      svg.appendChild(svgEl("rect", { x, y, width: w, height: barH, rx: 3, class: barClass }));

      const valText = svgEl("text", {
        x: Math.min(width - 4, x + w + 6),
        y: y + barH - 4,
        class: r.kind === "cold" ? "bar-value-muted" : "bar-value",
      });
      valText.textContent = r.meta;
      svg.appendChild(valText);
    });

    // Fork marker line.
    if (timing.shards.length > 0 && timing.forkAt >= 0) {
      const fx = xOf(timing.forkAt);
      svg.appendChild(svgEl("line", {
        x1: fx,
        y1: topPad - 6,
        x2: fx,
        y2: height - 24,
        class: "fork-line",
      }));
      const ft = svgEl("text", {
        x: fx + 4,
        y: topPad - 10,
        class: "fork-tag",
      });
      ft.textContent = "FORK ×" + timing.shards.length;
      svg.appendChild(ft);
    }

    svg.appendChild(svgEl("line", {
      x1: labelW,
      y1: height - 24,
      x2: width - rightPad,
      y2: height - 24,
      class: "axis-line",
    }));
  }

  /* ---------- CoW Memory Deduplication Bar Chart ---------- */
  function renderCoW(cow) {
    const svg = els.cowSvg;
    clearEl(svg);
    clearEl(els.cowStats);

    if (!cow || safeNum(cow.total_rss_kb) <= 0) {
      svg.classList.add("hidden");
      els.cowStats.classList.add("hidden");
      els.cowEmpty.classList.remove("hidden");
      els.cowBadge.textContent = "—";
      els.cowBadge.className = "badge badge-neutral mono";
      return;
    }

    svg.classList.remove("hidden");
    els.cowStats.classList.remove("hidden");
    els.cowEmpty.classList.add("hidden");

    const rss = safeNum(cow.total_rss_kb);
    const pss = safeNum(cow.total_pss_kb);
    const saved = Math.max(0, safeNum(cow.saved_kb, rss > pss ? rss - pss : 0));
    const ratio = safeNum(cow.dedup_ratio, pss > 0 ? rss / pss : 0);

    els.cowBadge.textContent = ratio > 0 ? ratio.toFixed(2) + "× DEDUP" : fmtKBAsMiB(saved) + " SAVED";
    els.cowBadge.className = "badge badge-sky mono";

    const maxKB = Math.max(rss, pss, 1);
    const width = 460;
    const labelW = 86;
    const rightPad = 94;
    const plotW = width - labelW - rightPad;

    const bars = [
      { label: "Sum(RSS)", val: rss, cls: "bar-rss", note: fmtKBAsMiB(rss) },
      { label: "Sum(PSS)", val: pss, cls: "bar-pss", note: fmtKBAsMiB(pss) },
      { label: "CoW Saved", val: saved, cls: "bar-saved", note: fmtKBAsMiB(saved) },
    ];

    const topPad = 14;
    const rowH = 38;
    const barH = 22;
    const height = topPad + bars.length * rowH + 10;

    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    bars.forEach((b, idx) => {
      const y = topPad + idx * rowH;
      const lbl = svgEl("text", { x: labelW - 10, y: y + barH - 6, "text-anchor": "end", class: "row-label" });
      lbl.textContent = b.label;
      svg.appendChild(lbl);

      // Track background.
      svg.appendChild(svgEl("rect", {
        x: labelW,
        y,
        width: plotW,
        height: barH,
        rx: 4,
        fill: "#0d121c",
        stroke: "#1d2638",
        "stroke-width": 1,
      }));

      const w = b.val > 0 ? Math.max(4, (b.val / maxKB) * plotW) : 0;
      if (w > 0) {
        svg.appendChild(svgEl("rect", { x: labelW, y, width: w, height: barH, rx: 4, class: b.cls }));
      }

      const txt = svgEl("text", { x: labelW + plotW + 10, y: y + barH - 6, class: "bar-value" });
      txt.textContent = b.note;
      svg.appendChild(txt);
    });

    const stats = [
      ["SHARED PAGES", fmtKBAsMiB(cow.total_shared_kb)],
      ["PRIVATE PAGES", fmtKBAsMiB(cow.total_private_kb)],
      ["VMM SHARDS", String(safeNum(cow.shard_count))],
    ];
    for (const [k, v] of stats) {
      const box = el("div", "cow-stat");
      box.appendChild(el("div", "cow-stat-label", k));
      box.appendChild(el("div", "cow-stat-val", v));
      els.cowStats.appendChild(box);
    }
  }

  /* ---------- Frozen Failure-Point Debugger ---------- */
  function copyText(text, btn) {
    const markCopied = () => {
      btn.textContent = "COPIED";
      btn.classList.add("copied");
      setTimeout(() => {
        btn.textContent = "COPY";
        btn.classList.remove("copied");
      }, 1600);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied).catch(() => fallbackCopy(text, markCopied));
      return;
    }
    fallbackCopy(text, markCopied);
  }

  function fallbackCopy(text, onDone) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "readonly");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      onDone();
    } finally {
      document.body.removeChild(ta);
    }
  }

  function renderDebugger(run) {
    clearEl(els.debuggerBody);

    const shards = run && Array.isArray(run.shards) ? run.shards : [];
    const failedShards = shards.filter(
      (s) => Boolean(s.frozen) || String(s.status || "").toUpperCase().includes("FAIL") || safeNum(s.exit_code) !== 0
    );

    if (failedShards.length === 0) {
      els.debuggerBadge.textContent = "ALL HEALTHY";
      els.debuggerBadge.className = "badge badge-emerald mono";
      const ok = el("div", "debug-healthy");
      ok.textContent = run
        ? "Run " + run.run_id + ": no frozen failure-point shards detected."
        : "Waiting for run telemetry.";
      els.debuggerBody.appendChild(ok);
      return;
    }

    els.debuggerBadge.textContent = failedShards.length + " FROZEN";
    els.debuggerBadge.className = "badge badge-rose mono";

    for (const sh of failedShards) {
      const card = el("div", "debug-card");
      const head = el("div", "debug-card-head");
      const title = el(
        "span",
        "badge badge-rose mono",
        "SHARD " + safeNum(sh.index) + (sh.frozen ? " · FROZEN SNAPSHOT" : " · FAILED")
      );
      head.appendChild(title);

      const meta = el("div", "debug-meta");
      meta.appendChild(el("span", "", "run: " + run.run_id));
      meta.appendChild(el("span", "", "exit: " + safeNum(sh.exit_code)));
      if (sh.machine_id) meta.appendChild(el("span", "", "machine: " + sh.machine_id));
      if (sh.point_id) meta.appendChild(el("span", "", "point: " + shortId(sh.point_id, 14)));
      head.appendChild(meta);
      card.appendChild(head);

      if (sh.error) {
        card.appendChild(el("div", "debug-error", sh.error));
      }

      const cmd = sh.attach_cmd || ("kiln attach " + run.run_id + " --shard " + safeNum(sh.index));
      const cmdRow = el("div", "cmd-row");
      cmdRow.appendChild(el("code", "cmd-text", cmd));

      const copyBtn = el("button", "copy-btn", "COPY");
      copyBtn.type = "button";
      copyBtn.addEventListener("click", () => copyText(cmd, copyBtn));
      cmdRow.appendChild(copyBtn);

      card.appendChild(cmdRow);
      els.debuggerBody.appendChild(card);
    }
  }

  /* ---------- Provenance Table ---------- */
  function formatVerdictText(entry) {
    const code = safeNum(entry.status_code, entry.allowed ? 200 : 403);
    const statusText =
      code === 200 ? "200 OK" :
      code === 403 ? "403 FORBIDDEN" :
      code === 429 ? "429 RATE LIMIT" :
      String(code);

    const cache = String(entry.cache_status || "").toUpperCase();
    if (entry.allowed) {
      if (cache === "HIT" || cache === "CAS_HIT" || cache === "CAS HIT") {
        return statusText + " [CAS HIT]";
      }
      if (cache === "MISS" || cache === "CAS_MISS" || cache === "CAS MISS") {
        return statusText + " [CAS MISS]";
      }
      return cache ? statusText + " [" + cache + "]" : statusText + " [ALLOWED]";
    }

    if (cache === "FORK_LEASE_DENIED" || cache === "FORK LEASE DENIED") {
      return statusText + " [FORK LEASE DENIED]";
    }
    return cache ? statusText + " [" + cache.replaceAll("_", " ") + "]" : statusText + " [FORK LEASE DENIED]";
  }

  function renderProvenance(overview) {
    const all = Array.isArray(overview.provenance) ? overview.provenance : [];
    const allowedCount = all.filter((e) => Boolean(e.allowed)).length;
    const deniedCount = all.length - allowedCount;

    els.filterAll.textContent = "ALL (" + all.length + ")";
    els.filterAllowed.textContent = "ALLOWED (" + allowedCount + ")";
    els.filterDenied.textContent = "DENIED (" + deniedCount + ")";

    els.filterAll.classList.toggle("active", state.provFilter === "ALL");
    els.filterAllowed.classList.toggle("active", state.provFilter === "ALLOWED");
    els.filterDenied.classList.toggle("active", state.provFilter === "DENIED");

    // HMAC chain badge.
    if (overview.hmac_chain_valid === true) {
      els.hmacBadge.textContent = "HMAC CHAIN VERIFIED";
      els.hmacBadge.className = "badge badge-emerald mono";
    } else if (overview.hmac_chain_valid === false) {
      els.hmacBadge.textContent = "HMAC CHAIN INVALID";
      els.hmacBadge.className = "badge badge-rose mono";
    } else {
      els.hmacBadge.textContent = "HMAC UNVERIFIED";
      els.hmacBadge.className = "badge badge-neutral mono";
    }

    const filtered = all.filter((e) => {
      if (state.provFilter === "ALLOWED") return Boolean(e.allowed);
      if (state.provFilter === "DENIED") return !e.allowed;
      return true;
    });

    clearEl(els.provTbody);
    if (filtered.length === 0) {
      els.provEmpty.classList.remove("hidden");
      return;
    }
    els.provEmpty.classList.add("hidden");

    for (const entry of filtered) {
      const tr = document.createElement("tr");
      if (!entry.allowed) tr.className = "row-denied";

      tr.appendChild(el("td", "mono", String(safeNum(entry.seq))));
      tr.appendChild(el("td", "mono", fmtTime(entry.timestamp)));

      const shardLabel =
        entry.shard_index !== undefined && entry.shard_index !== null
          ? "s" + safeNum(entry.shard_index)
          : "ctrl";
      tr.appendChild(el("td", "mono", shardLabel));
      tr.appendChild(el("td", "mono", (entry.method || "GET").toUpperCase()));
      tr.appendChild(el("td", "cell-target mono", entry.target || "—"));

      const verdictTd = document.createElement("td");
      verdictTd.appendChild(
        el(
          "span",
          "verdict-pill " + (entry.allowed ? "verdict-allow" : "verdict-deny"),
          formatVerdictText(entry)
        )
      );
      tr.appendChild(verdictTd);

      const detailParts = [];
      if (entry.reason) detailParts.push(entry.reason);
      if (entry.hmac) detailParts.push("hmac:" + shortId(entry.hmac, 12));
      tr.appendChild(el("td", "cell-detail mono", detailParts.join(" · ") || "—"));

      els.provTbody.appendChild(tr);
    }
  }

  /* ---------- Raw Results JSON Inspector ---------- */
  function renderResults(resultsMap) {
    clearEl(els.resultsContainer);
    const keys = resultsMap && typeof resultsMap === "object" ? Object.keys(resultsMap).sort() : [];
    els.resultsCount.textContent = keys.length + (keys.length === 1 ? " file" : " files");

    if (keys.length === 0) {
      els.resultsContainer.appendChild(el("div", "empty-state", "No results/*.json artifacts loaded."));
      return;
    }

    for (const key of keys) {
      const card = el("div", "result-card");
      card.appendChild(el("div", "result-card-title", key));
      const pre = el("pre", "result-pre");
      try {
        pre.textContent = JSON.stringify(resultsMap[key], null, 2);
      } catch (_err) {
        pre.textContent = String(resultsMap[key]);
      }
      card.appendChild(pre);
      els.resultsContainer.appendChild(card);
    }
  }

  function renderAll() {
    if (!state.overview) return;
    const run = findSelectedRun(state.overview);
    if (run && !state.selectedRunId) {
      state.selectedRunId = run.run_id;
    }
    const cow = extractCoWSummary(run, state.overview.results);

    renderRunSelector(state.overview, run);
    renderKPIs(state.overview, run, cow);
    renderDAG(state.overview.dag_nodes);
    renderWaterfall(run);
    renderCoW(cow);
    renderDebugger(run);
    renderProvenance(state.overview);
    renderResults(state.overview.results);

    els.lastUpdated.textContent = "last sync: " + fmtTime(state.overview.generated_at);
  }

  async function fetchOverview() {
    if (state.fetching) return;
    state.fetching = true;
    setLiveStatus("", "SYNCING");

    try {
      const url = state.selectedRunId
        ? "/api/overview?run_id=" + encodeURIComponent(state.selectedRunId)
        : "/api/overview";
      const resp = await fetch(url, { headers: { Accept: "application/json" } });
      if (!resp.ok) {
        throw new Error("HTTP " + resp.status + " loading /api/overview");
      }
      const data = await resp.json();
      state.overview = data;
      showError("");
      setLiveStatus("ok", "LIVE");
      renderAll();
    } catch (err) {
      setLiveStatus("err", "OFFLINE");
      showError("Telemetry fetch failed: " + (err && err.message ? err.message : String(err)));
    } finally {
      state.fetching = false;
    }
  }

  function syncAutoRefresh() {
    if (state.timerId !== null) {
      clearInterval(state.timerId);
      state.timerId = null;
    }
    els.autorefreshBtn.setAttribute("aria-pressed", state.autoRefresh ? "true" : "false");
    els.autorefreshBtn.textContent = state.autoRefresh ? "AUTO 5s" : "AUTO OFF";
    if (state.autoRefresh) {
      state.timerId = setInterval(fetchOverview, AUTO_REFRESH_MS);
    }
  }

  function init() {
    els.liveDot = byId("live-dot");
    els.liveLabel = byId("live-label");
    els.runSelect = byId("run-select");
    els.autorefreshBtn = byId("autorefresh-btn");
    els.refreshBtn = byId("refresh-btn");
    els.errorBanner = byId("error-banner");

    els.kpiDagCount = byId("kpi-dag-count");
    els.kpiDagMeta = byId("kpi-dag-meta");
    els.kpiSpeedup = byId("kpi-speedup");
    els.kpiSpeedupMeta = byId("kpi-speedup-meta");
    els.kpiCowRatio = byId("kpi-cow-ratio");
    els.kpiCowMeta = byId("kpi-cow-meta");
    els.kpiProvCount = byId("kpi-prov-count");
    els.kpiProvMeta = byId("kpi-prov-meta");

    els.dagStage = byId("dag-stage");
    els.dagSvg = byId("dag-svg");
    els.dagEmpty = byId("dag-empty");
    els.dagTooltip = byId("dag-tooltip");

    els.waterfallSvg = byId("waterfall-svg");
    els.waterfallEmpty = byId("waterfall-empty");
    els.waterfallBadge = byId("waterfall-badge");

    els.cowSvg = byId("cow-svg");
    els.cowStats = byId("cow-stats");
    els.cowEmpty = byId("cow-empty");
    els.cowBadge = byId("cow-badge");

    els.debuggerBadge = byId("debugger-badge");
    els.debuggerBody = byId("debugger-body");

    els.hmacBadge = byId("hmac-badge");
    els.filterAll = byId("filter-all");
    els.filterAllowed = byId("filter-allowed");
    els.filterDenied = byId("filter-denied");
    els.provTbody = byId("prov-tbody");
    els.provEmpty = byId("prov-empty");

    els.resultsCount = byId("results-count");
    els.resultsContainer = byId("results-container");
    els.lastUpdated = byId("last-updated");

    els.runSelect.addEventListener("change", () => {
      state.selectedRunId = els.runSelect.value;
      fetchOverview();
    });

    els.refreshBtn.addEventListener("click", fetchOverview);

    els.autorefreshBtn.addEventListener("click", () => {
      state.autoRefresh = !state.autoRefresh;
      syncAutoRefresh();
    });

    for (const btn of [els.filterAll, els.filterAllowed, els.filterDenied]) {
      btn.addEventListener("click", () => {
        state.provFilter = btn.getAttribute("data-filter") || "ALL";
        if (state.overview) renderProvenance(state.overview);
      });
    }

    syncAutoRefresh();
    fetchOverview();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
