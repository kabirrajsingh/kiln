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
    if (n < 1000) return n.toFixed(n < 10 ? 1 : 0) + " ms";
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

  function fmtMB(mb) {
    const v = safeNum(mb, 0);
    if (v <= 0) return "0.0 MiB";
    return v.toFixed(1) + " MiB";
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

  function runHasPolicyViolation(run) {
    const shards = run && Array.isArray(run.shards) ? run.shards : [];
    return shards.some(
      (s) =>
        s.policy_passed === false ||
        String(s.status || "").toLowerCase() === "policy_violation" ||
        (Array.isArray(s.policy_violations) && s.policy_violations.length > 0)
    );
  }

  function runPolicyStats(run) {
    const shards = run && Array.isArray(run.shards) ? run.shards : [];
    let enforced = 0;
    let passed = 0;
    let failed = 0;
    let violations = 0;
    for (const s of shards) {
      const vs = Array.isArray(s.policy_violations) ? s.policy_violations.length : 0;
      violations += vs;
      if (s.policy_passed === true) {
        enforced++;
        passed++;
      } else if (s.policy_passed === false || vs > 0 || String(s.status || "").toLowerCase() === "policy_violation") {
        enforced++;
        failed++;
      }
    }
    return { total: shards.length, enforced, passed, failed, violations };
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

  function resolveAttestation(run, resultsMap) {
    if (run && run.attestation && typeof run.attestation === "object") {
      return { data: run.attestation, source: "inline", label: "INLINE ATTESTATION" };
    }
    if (resultsMap && typeof resultsMap === "object") {
      const docAtt = resultsMap["supply-chain-attestation.json"];
      if (docAtt && typeof docAtt === "object") {
        return {
          data: docAtt,
          source: "docs/supply-chain-attestation.json",
          label: "FALLBACK · docs",
        };
      }
      const p10 = resultsMap["proof10_ebpf_policy_attestation.json"];
      if (p10 && typeof p10 === "object") {
        return {
          data: p10,
          source: "results/proof10_ebpf_policy_attestation.json",
          label: "FALLBACK · proof10",
        };
      }
    }
    return { data: null, source: "", label: "UNAVAILABLE" };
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

  function formatRunOptionLabel(run) {
    const tags = [];
    const status = (run.status || "UNKNOWN").toUpperCase();
    tags.push(status);
    if (runHasPolicyViolation(run)) {
      tags.push("POLICY");
    } else if (run.attestation) {
      tags.push("ATTESTED");
    }
    const shards = Array.isArray(run.shards) ? run.shards : [];
    if (shards.some((s) => Boolean(s.frozen))) {
      tags.push("FROZEN");
    }
    if (run.source) {
      tags.push(run.source);
    }
    const head = run.project
      ? run.project + " · " + (run.started_at ? fmtTime(run.started_at) : shortId(run.run_id, 14))
      : run.run_id;
    return head + " [" + tags.join(" · ") + "]";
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
      const opt = el("option", "", formatRunOptionLabel(run));
      opt.value = run.run_id;
      opt.title = run.run_id;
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
      const modeSuffix = run.fork_mode ? " · " + run.fork_mode : "";
      if (timing.speedup > 0) {
        els.kpiSpeedup.textContent = timing.speedup.toFixed(2) + "×";
        els.kpiSpeedupMeta.textContent =
          fmtDuration(timing.kilnTotal) + " vs " + fmtDuration(timing.coldBaseline) + modeSuffix;
      } else {
        els.kpiSpeedup.textContent = fmtDuration(run.duration_ms);
        els.kpiSpeedupMeta.textContent = (run.status || "UNKNOWN").toUpperCase() + modeSuffix;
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

    const pstats = runPolicyStats(run);
    if (pstats.enforced === 0) {
      els.kpiPolicyVal.textContent = "N/A";
      els.kpiPolicyVal.className = "kpi-value mono";
      els.kpiPolicyMeta.textContent = "no policy telemetry on run";
    } else if (pstats.failed > 0 || pstats.violations > 0) {
      els.kpiPolicyVal.textContent = pstats.violations > 0 ? pstats.violations + " VIOL" : "FAIL";
      els.kpiPolicyVal.className = "kpi-value mono accent-rose";
      els.kpiPolicyMeta.textContent = pstats.failed + "/" + pstats.enforced + " shard(s) blocked";
    } else {
      els.kpiPolicyVal.textContent = "PASS";
      els.kpiPolicyVal.className = "kpi-value mono accent-emerald";
      els.kpiPolicyMeta.textContent = pstats.passed + "/" + pstats.enforced + " shards clean";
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

    roots.sort();
    for (const list of children.values()) {
      list.sort();
    }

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

    for (const key of byKey.keys()) {
      if (!depth.has(key)) depth.set(key, 0);
    }

    const layers = [];
    for (const [key, d] of depth.entries()) {
      while (layers.length <= d) layers.push([]);
      layers[d].push(key);
    }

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
    const nodeH = 72;
    const gapX = 72;
    const gapY = 22;
    const padX = 24;
    const padY = 20;

    const maxRows = Math.max(1, ...layers.map((l) => l.length));
    const width = Math.max(
      640,
      padX * 2 + layers.length * nodeW + Math.max(0, layers.length - 1) * gapX
    );
    const height = Math.max(
      152,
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

      const pidText = svgEl("text", { x: 14, y: 41, class: "dag-point-id" });
      pidText.textContent = shortId(node.point_id || key, 14);
      g.appendChild(pidText);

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

      let bx = 14;
      if (node.pinned) {
        g.appendChild(svgEl("rect", {
          x: bx,
          y: 49,
          width: 46,
          height: 15,
          rx: 4,
          class: "dag-badge-pinned-bg",
        }));
        const bt = svgEl("text", {
          x: bx + 23,
          y: 59.5,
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
          y: 49,
          width: 36,
          height: 15,
          rx: 4,
          class: "dag-badge-fail-bg",
        }));
        const ft = svgEl("text", {
          x: bx + 18,
          y: 59.5,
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
          y: 60,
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
      const isPolicyFail =
        sh.policy_passed === false || String(sh.status || "").toLowerCase() === "policy_violation";
      const failed =
        Boolean(sh.frozen) ||
        isPolicyFail ||
        String(sh.status || "").toUpperCase().includes("FAIL") ||
        safeNum(sh.exit_code) !== 0;
      const start = safeNum(sh.offset_ms, timing.forkAt);
      let meta = fmtDuration(sh.duration_ms);
      if (safeNum(sh.fork_latency_ms) > 0) {
        meta += " (fork " + fmtDuration(sh.fork_latency_ms) + ")";
      }
      const tag = isPolicyFail ? " [POLICY]" : sh.frozen ? " [FROZEN]" : "";
      rows.push({
        kind: failed ? "shard-fail" : "shard-ok",
        label: "shard-" + safeNum(sh.index) + tag,
        start,
        dur: safeNum(sh.duration_ms),
        meta,
      });
    }

    svg.classList.remove("hidden");
    els.waterfallEmpty.classList.add("hidden");

    const labelW = 148;
    const rightPad = 126;
    const topPad = 24;
    const rowH = 26;
    const barH = 16;
    const width = 640;
    const plotW = width - labelW - rightPad;
    const height = topPad + rows.length * rowH + 26;

    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    const xOf = (ms) => labelW + (Math.max(0, Math.min(maxMS, ms)) / maxMS) * plotW;

    const tickCount = 4;
    for (let i = 0; i <= tickCount; i++) {
      const val = (maxMS * i) / tickCount;
      const x = xOf(val);
      svg.appendChild(svgEl("line", { x1: x, y1: topPad - 6, x2: x, y2: height - 22, class: "grid-line" }));
      const tl = svgEl("text", { x, y: height - 7, "text-anchor": "middle", class: "axis-label" });
      tl.textContent = fmtDuration(val);
      svg.appendChild(tl);
    }

    rows.forEach((r, idx) => {
      const y = topPad + idx * rowH;
      const label = svgEl("text", {
        x: labelW - 10,
        y: y + barH - 4,
        "text-anchor": "end",
        class: r.kind === "cold" ? "row-label-muted" : "row-label",
      });
      label.textContent = shortId(r.label, 20);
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

    if (timing.shards.length > 0 && timing.forkAt >= 0) {
      const fx = xOf(timing.forkAt);
      svg.appendChild(svgEl("line", {
        x1: fx,
        y1: topPad - 6,
        x2: fx,
        y2: height - 22,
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
      y1: height - 22,
      x2: width - rightPad,
      y2: height - 22,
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

    const topPad = 12;
    const rowH = 36;
    const barH = 21;
    const height = topPad + bars.length * rowH + 8;

    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    bars.forEach((b, idx) => {
      const y = topPad + idx * rowH;
      const lbl = svgEl("text", { x: labelW - 10, y: y + barH - 5, "text-anchor": "end", class: "row-label" });
      lbl.textContent = b.label;
      svg.appendChild(lbl);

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

      const txt = svgEl("text", { x: labelW + plotW + 10, y: y + barH - 5, class: "bar-value" });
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

  /* ---------- eBPF Runtime Policy & Violations Panel ---------- */
  function severityClass(sev) {
    const u = String(sev || "").toLowerCase();
    if (u === "critical") return "sev-critical";
    if (u === "high") return "sev-high";
    if (u === "medium" || u === "warn" || u === "warning") return "sev-medium";
    return "";
  }

  function renderPolicyPanel(run, attestationInfo) {
    clearEl(els.policyShardPills);
    clearEl(els.policyViolTbody);
    clearEl(els.policyArtTbody);

    const shards = run && Array.isArray(run.shards) ? run.shards : [];
    const pstats = runPolicyStats(run);

    if (pstats.enforced === 0) {
      els.policyBadge.textContent = "N/A";
      els.policyBadge.className = "badge badge-neutral mono";
    } else if (pstats.failed > 0 || pstats.violations > 0) {
      els.policyBadge.textContent = pstats.violations + " VIOLATION" + (pstats.violations === 1 ? "" : "S");
      els.policyBadge.className = "badge badge-rose mono";
    } else {
      els.policyBadge.textContent = "PASS · " + pstats.passed + "/" + pstats.enforced;
      els.policyBadge.className = "badge badge-emerald mono";
    }

    if (shards.length === 0) {
      els.policyShardPills.appendChild(el("span", "policy-shard-pill", "No shards reported"));
    } else {
      for (const sh of shards) {
        const vs = Array.isArray(sh.policy_violations) ? sh.policy_violations.length : 0;
        let cls = "policy-shard-pill";
        let stateLabel = "N/A";
        if (sh.policy_passed === false || vs > 0 || String(sh.status || "").toLowerCase() === "policy_violation") {
          cls += " fail";
          stateLabel = "POLICY_VIOLATION" + (vs > 0 ? " (" + vs + ")" : "");
        } else if (sh.policy_passed === true) {
          cls += " pass";
          stateLabel = "PASS";
        }
        const pill = el("span", cls, "s" + safeNum(sh.index) + " · " + stateLabel);
        const tips = [];
        if (sh.machine_id) tips.push("machine=" + sh.machine_id);
        if (Array.isArray(sh.bpf_prog_ids) && sh.bpf_prog_ids.length > 0) {
          tips.push("bpf_prog_ids=[" + sh.bpf_prog_ids.join(",") + "]");
        }
        if (tips.length > 0) pill.title = tips.join(" ");
        els.policyShardPills.appendChild(pill);
      }
    }

    // Flatten violations
    const rows = [];
    for (const sh of shards) {
      const viols = Array.isArray(sh.policy_violations) ? sh.policy_violations : [];
      for (const v of viols) {
        rows.push({ shardIndex: sh.index, v });
      }
    }
    els.policyViolCount.textContent = rows.length + (rows.length === 1 ? " violation" : " violations");

    if (rows.length === 0) {
      els.policyViolEmpty.classList.remove("hidden");
      els.policyViolEmpty.textContent =
        pstats.enforced > 0
          ? "All " + pstats.enforced + " shard(s) passed eBPF runtime policy enforcement."
          : "No policy enforcement data on this run.";
    } else {
      els.policyViolEmpty.classList.add("hidden");
      for (const item of rows) {
        const v = item.v || {};
        const tr = document.createElement("tr");
        tr.className = "row-denied";
        tr.appendChild(el("td", "mono", "s" + safeNum(item.shardIndex)));
        tr.appendChild(el("td", "mono", v.rule || "—"));

        const sevTd = document.createElement("td");
        sevTd.appendChild(
          el("span", "sev-pill " + severityClass(v.severity), String(v.severity || "unknown").toUpperCase())
        );
        tr.appendChild(sevTd);

        tr.appendChild(el("td", "mono", v.event_seq ? String(v.event_seq) : "—"));
        tr.appendChild(el("td", "mono accent-sky", v.comm || "—"));
        tr.appendChild(el("td", "cell-target mono", v.target || "—"));
        tr.appendChild(el("td", "cell-detail mono", v.detail || "—"));
        els.policyViolTbody.appendChild(tr);
      }
    }

    // Aggregate reproducible artifact SHA-256 hashes across shards
    const artMap = new Map();
    let shardsWithArtifacts = 0;
    for (const sh of shards) {
      if (!sh.artifact_hashes || typeof sh.artifact_hashes !== "object") continue;
      const entries = Object.entries(sh.artifact_hashes);
      if (entries.length === 0) continue;
      shardsWithArtifacts++;
      for (const [name, hash] of entries) {
        if (!artMap.has(name)) {
          artMap.set(name, { counts: new Map(), total: 0 });
        }
        const rec = artMap.get(name);
        const h = String(hash || "");
        rec.counts.set(h, (rec.counts.get(h) || 0) + 1);
        rec.total++;
      }
    }

    let artSourceFallback = false;
    if (artMap.size === 0 && attestationInfo && attestationInfo.data && attestationInfo.source === "inline") {
      const repArts = attestationInfo.data.reproducible_artifacts;
      if (repArts && typeof repArts === "object") {
        artSourceFallback = true;
        for (const [name, hash] of Object.entries(repArts)) {
          const rec = { counts: new Map([[String(hash || ""), 1]]), total: 1 };
          artMap.set(name, rec);
        }
      }
    }

    const artKeys = Array.from(artMap.keys()).sort();
    els.policyArtCount.textContent = artKeys.length + (artKeys.length === 1 ? " artifact" : " artifacts");

    if (artKeys.length === 0) {
      els.policyArtEmpty.classList.remove("hidden");
    } else {
      els.policyArtEmpty.classList.add("hidden");
      const denom = artSourceFallback ? 1 : Math.max(shardsWithArtifacts, 1);
      for (const name of artKeys) {
        const rec = artMap.get(name);
        let topHash = "";
        let topCount = 0;
        for (const [h, c] of rec.counts.entries()) {
          if (c > topCount) {
            topHash = h;
            topCount = c;
          }
        }
        const matched = rec.counts.size === 1 && topCount === denom;
        const tr = document.createElement("tr");
        tr.appendChild(el("td", "art-path mono", name));
        const hashTd = el("td", "art-hash mono", shortId(topHash, 16));
        hashTd.title = topHash;
        tr.appendChild(hashTd);

        const matchTd = document.createElement("td");
        const label = artSourceFallback
          ? "ATTESTED"
          : matched
            ? topCount + "/" + denom + " MATCH"
            : topCount + "/" + denom + " MISMATCH";
        matchTd.appendChild(
          el("span", "badge mono " + (matched ? "badge-emerald" : "badge-rose"), label)
        );
        tr.appendChild(matchTd);
        els.policyArtTbody.appendChild(tr);
      }
    }
  }

  /* ---------- Cryptographic Supply-Chain Attestation Card ---------- */
  function renderAttestation(attInfo) {
    clearEl(els.attestationGrid);
    clearEl(els.attestationMeta);

    const att = attInfo ? attInfo.data : null;
    if (!att) {
      els.attestationSource.textContent = "No inline or fallback attestation artifact found";
      els.attestationBadge.textContent = "UNAVAILABLE";
      els.attestationBadge.className = "badge badge-neutral mono";
      els.attestationGrid.appendChild(
        el("div", "empty-state empty-compact", "Run with policy attestation enabled to populate.")
      );
      return;
    }

    const isInline = attInfo.source === "inline";
    els.attestationSource.textContent = isInline
      ? "Inline attestation bound to selected run"
      : "Fallback attestation from " + attInfo.source;

    const polPass = att.policy_passed;
    const verified = att.attestation_verified;
    if (polPass === false) {
      els.attestationBadge.textContent = (isInline ? "INLINE" : "FALLBACK") + " · POLICY FAIL";
      els.attestationBadge.className = "badge badge-rose mono";
    } else if (polPass === true || verified === true) {
      els.attestationBadge.textContent = (isInline ? "INLINE" : "FALLBACK") + " · VERIFIED";
      els.attestationBadge.className = "badge badge-emerald mono";
    } else {
      els.attestationBadge.textContent = attInfo.label;
      els.attestationBadge.className = "badge badge-sky mono";
    }

    const signingAlg =
      att.signing_alg ||
      (att.dsse_envelope ? "ed25519-dsse" : att.hmac_sha256 ? "hmac-sha256" : "—");
    const keyID = att.key_id || (att.hmac_sha256 ? "hmac-local" : "—");
    const kernel = att.kernel_release || att.guest_kernel_release || "—";
    const bpfIDs = Array.isArray(att.bpf_prog_ids) ? att.bpf_prog_ids : [];
    const policySHA = att.policy_sha256 || "";
    const stmtSHA = att.statement_sha256 || "";
    const chainHead = att.provenance_chain_head || "";
    const repro = att.artifacts_reproducible;

    function addCell(label, value, opts) {
      const cell = el("div", "attest-cell");
      cell.appendChild(el("div", "attest-key", label));
      if (opts && opts.chips) {
        if (opts.chips.length === 0) {
          cell.appendChild(el("div", "attest-val", "—"));
        } else {
          const wrap = el("div", "attest-val-chips");
          for (const id of opts.chips) {
            wrap.appendChild(el("span", "bpf-chip", "#" + id));
          }
          cell.appendChild(wrap);
        }
      } else if (opts && opts.pillClass) {
        const wrap = el("div", "attest-val");
        wrap.appendChild(el("span", "badge mono " + opts.pillClass, value));
        cell.appendChild(wrap);
      } else {
        const valEl = el("div", "attest-val" + (opts && opts.accent ? " " + opts.accent : ""), value);
        if (opts && opts.title) valEl.title = opts.title;
        cell.appendChild(valEl);
      }
      els.attestationGrid.appendChild(cell);
    }

    addCell("signing_alg", String(signingAlg), { accent: signingAlg !== "—" ? "accent-sky" : "" });
    addCell("key_id", String(keyID));
    addCell("kernel_release", String(kernel));
    addCell("bpf_prog_ids", "", { chips: bpfIDs });
    addCell("policy_sha256", policySHA ? shortId(policySHA, 14) : "—", { title: policySHA });
    addCell("statement_sha256", stmtSHA ? shortId(stmtSHA, 14) : "—", { title: stmtSHA });
    addCell(
      "artifacts_reproducible",
      repro === true ? "TRUE" : repro === false ? "FALSE" : "—",
      {
        pillClass:
          repro === true ? "badge-emerald" : repro === false ? "badge-rose" : "badge-neutral",
      }
    );
    addCell(
      "policy_passed",
      polPass === true ? "PASS" : polPass === false ? "FAIL" : "—",
      {
        pillClass:
          polPass === true ? "badge-emerald" : polPass === false ? "badge-rose" : "badge-neutral",
      }
    );
    addCell("provenance_chain_head", chainHead ? shortId(chainHead, 14) : "—", { title: chainHead });

    const metaParts = [];
    if (att.version) metaParts.push("schema: " + att.version);
    if (att.run_id) metaParts.push("run: " + shortId(att.run_id, 26));
    if (att.base_point_id) metaParts.push("base_point: " + shortId(att.base_point_id, 18));
    if (att.hmac_sha256) metaParts.push("sig: " + shortId(att.hmac_sha256, 14));
    for (const part of metaParts) {
      els.attestationMeta.appendChild(el("span", "", part));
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
      (s) =>
        Boolean(s.frozen) ||
        s.policy_passed === false ||
        String(s.status || "").toUpperCase().includes("FAIL") ||
        String(s.status || "").toLowerCase() === "policy_violation" ||
        safeNum(s.exit_code) !== 0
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
      const label =
        sh.policy_passed === false || String(sh.status || "").toLowerCase() === "policy_violation"
          ? "SHARD " + safeNum(sh.index) + " · POLICY VIOLATION"
          : "SHARD " + safeNum(sh.index) + (sh.frozen ? " · FROZEN SNAPSHOT" : " · FAILED");
      head.appendChild(el("span", "badge badge-rose mono", label));

      const meta = el("div", "debug-meta");
      meta.appendChild(el("span", "", "exit: " + safeNum(sh.exit_code)));
      if (sh.machine_id) meta.appendChild(el("span", "", "machine: " + shortId(sh.machine_id, 14)));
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

  /* ---------- Fork Phase Breakdown & Proof 9 Comparison ---------- */
  const FORK_PHASES = [
    { key: "net_ms", label: "net", cls: "phase-net" },
    { key: "disk_copy_ms", label: "disk", cls: "phase-disk" },
    { key: "create_machine_ms", label: "create", cls: "phase-create" },
    { key: "wait_running_ms", label: "wait", cls: "phase-wait" },
    { key: "post_boot_ms", label: "post", cls: "phase-post" },
  ];

  function renderForkBreakdown(run, resultsMap) {
    const svg = els.forkSvg;
    clearEl(svg);
    els.forkProof9Note.textContent = "";

    const runRows = [];
    const shards = run && Array.isArray(run.shards) ? run.shards : [];
    for (const sh of shards) {
      if (!sh.fork_breakdown || typeof sh.fork_breakdown !== "object") continue;
      runRows.push({
        label: "shard-" + safeNum(sh.index),
        fb: sh.fork_breakdown,
      });
    }

    const p9 =
      resultsMap && typeof resultsMap === "object"
        ? resultsMap["proof9_gha_and_fork_opt.json"]
        : null;
    const p9Rows = [];
    if (p9 && typeof p9 === "object") {
      if (p9.legacy_phases_median && typeof p9.legacy_phases_median === "object") {
        p9Rows.push({ label: "legacy", fb: p9.legacy_phases_median });
      }
      if (p9.fast_poll_phases_median && typeof p9.fast_poll_phases_median === "object") {
        p9Rows.push({ label: "fast-poll", fb: p9.fast_poll_phases_median });
      } else if (p9.opt_phases_median && typeof p9.opt_phases_median === "object") {
        p9Rows.push({ label: "fast-poll / opt", fb: p9.opt_phases_median });
      }
      if (p9.events_phases_median && typeof p9.events_phases_median === "object") {
        p9Rows.push({ label: "events", fb: p9.events_phases_median });
      }
    }

    const allRows = runRows.concat(p9Rows);
    if (allRows.length === 0) {
      svg.classList.add("hidden");
      els.forkEmpty.classList.remove("hidden");
      els.forkBadge.textContent = "—";
      els.forkBadge.className = "badge badge-neutral mono";
      return;
    }

    svg.classList.remove("hidden");
    els.forkEmpty.classList.add("hidden");

    const modeBadge = run && run.fork_mode ? run.fork_mode.toUpperCase() : "PHASES";
    if (p9 && safeNum(p9.reduction_pct) > 0) {
      els.forkBadge.textContent =
        modeBadge + " · -" + safeNum(p9.reduction_pct).toFixed(1) + "% VS LEGACY";
      els.forkBadge.className = "badge badge-emerald mono";
    } else {
      els.forkBadge.textContent = modeBadge;
      els.forkBadge.className = "badge badge-sky mono";
    }

    let maxMS = 1;
    for (const r of allRows) {
      const sum = FORK_PHASES.reduce((acc, ph) => acc + Math.max(0, safeNum(r.fb[ph.key])), 0);
      const tot = Math.max(sum, safeNum(r.fb.total_fork_ms));
      if (tot > maxMS) maxMS = tot;
    }

    const width = 560;
    const labelW = 108;
    const rightPad = 76;
    const plotW = width - labelW - rightPad;
    const rowH = 24;
    const barH = 14;
    const sectionGap = runRows.length > 0 && p9Rows.length > 0 ? 28 : 0;
    const topPad = 20;
    const height =
      topPad +
      runRows.length * rowH +
      sectionGap +
      p9Rows.length * rowH +
      24;

    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    const xScale = (ms) => (Math.max(0, ms) / maxMS) * plotW;

    function drawPhaseBarRow(r, y) {
      const lbl = svgEl("text", {
        x: labelW - 8,
        y: y + barH - 3,
        "text-anchor": "end",
        class: "row-label",
      });
      lbl.textContent = r.label;
      svg.appendChild(lbl);

      svg.appendChild(svgEl("rect", {
        x: labelW,
        y,
        width: plotW,
        height: barH,
        rx: 3,
        class: "phase-track",
      }));

      let curX = labelW;
      const tipParts = [r.label + ":"];
      for (const ph of FORK_PHASES) {
        const val = Math.max(0, safeNum(r.fb[ph.key]));
        tipParts.push(ph.key + "=" + val.toFixed(val % 1 === 0 ? 0 : 1) + "ms");
        if (val <= 0) continue;
        const rawW = xScale(val);
        const w = Math.max(2, Math.min(rawW, labelW + plotW - curX));
        if (w <= 0) continue;
        const rect = svgEl("rect", {
          x: curX,
          y,
          width: w,
          height: barH,
          rx: 1.5,
          class: ph.cls,
        });
        const t = svgEl("title");
        t.textContent = ph.key + ": " + val + " ms";
        rect.appendChild(t);
        svg.appendChild(rect);
        curX += w;
      }

      const sum = FORK_PHASES.reduce((acc, ph) => acc + Math.max(0, safeNum(r.fb[ph.key])), 0);
      const dispTot = safeNum(r.fb.total_fork_ms) > 0 ? safeNum(r.fb.total_fork_ms) : sum;
      const valTxt = svgEl("text", {
        x: labelW + plotW + 8,
        y: y + barH - 3,
        class: "bar-value",
      });
      valTxt.textContent = fmtDuration(dispTot);
      const tt = svgEl("title");
      tt.textContent = tipParts.join(" ");
      valTxt.appendChild(tt);
      svg.appendChild(valTxt);
    }

    let y = topPad;
    if (runRows.length > 0) {
      const hdr = svgEl("text", { x: labelW, y: 12, class: "section-svg-label" });
      hdr.textContent = "SELECTED RUN SHARDS";
      svg.appendChild(hdr);
      for (const r of runRows) {
        drawPhaseBarRow(r, y);
        y += rowH;
      }
    }

    if (p9Rows.length > 0) {
      if (runRows.length > 0) {
        svg.appendChild(svgEl("line", {
          x1: 0,
          y1: y + 6,
          x2: width,
          y2: y + 6,
          class: "divider-line",
        }));
        y += 22;
      }
      const p9Hdr = svgEl("text", { x: labelW, y: y - 6, class: "section-svg-label" });
      p9Hdr.textContent = "PROOF 9 MEDIAN COMPARISON";
      svg.appendChild(p9Hdr);
      for (const r of p9Rows) {
        drawPhaseBarRow(r, y);
        y += rowH;
      }
    }

    // X-axis grid ticks
    const axisY = height - 20;
    for (let i = 0; i <= 4; i++) {
      const val = (maxMS * i) / 4;
      const x = labelW + xScale(val);
      const tl = svgEl("text", { x, y: axisY + 13, "text-anchor": "middle", class: "axis-label" });
      tl.textContent = fmtDuration(val);
      svg.appendChild(tl);
    }
    svg.appendChild(svgEl("line", {
      x1: labelW,
      y1: axisY,
      x2: labelW + plotW,
      y2: axisY,
      class: "axis-line",
    }));

    const noteParts = [];
    if (p9 && typeof p9 === "object") {
      if (safeNum(p9.ms_saved) > 0) {
        noteParts.push(
          "Proof 9 saved " + fmtDuration(p9.ms_saved) + "/shard (" + safeNum(p9.reduction_pct).toFixed(1) + "%)"
        );
      }
      if (p9.opt_phases_median) {
        const op = p9.opt_phases_median;
        noteParts.push(
          "opt median: net " + safeNum(op.net_ms) +
          " · disk " + safeNum(op.disk_copy_ms) +
          " · create " + safeNum(op.create_machine_ms) +
          " · wait " + safeNum(op.wait_running_ms) +
          " · post " + safeNum(op.post_boot_ms) + " ms"
        );
      }
      if (!p9.events_phases_median) {
        noteParts.push("events-mode benchmark pending");
      }
    } else if (runRows.length > 0) {
      const f0 = runRows[0].fb;
      noteParts.push(
        "s0 phases: net " + safeNum(f0.net_ms) +
        " · disk " + safeNum(f0.disk_copy_ms) +
        " · create " + safeNum(f0.create_machine_ms) +
        " · wait " + safeNum(f0.wait_running_ms) +
        " · post " + safeNum(f0.post_boot_ms) + " ms"
      );
    }
    els.forkProof9Note.textContent = noteParts.join(" · ");
  }

  /* ---------- Proof 7 PG16+Valkey Scaling Panel ---------- */
  function renderScalingPanel(resultsMap) {
    const svg = els.scalingSvg;
    clearEl(svg);
    clearEl(els.scalingTbody);
    els.scalingMeta.textContent = "";

    const p7 =
      resultsMap && typeof resultsMap === "object"
        ? resultsMap["proof7_pg_valkey_scaling.json"]
        : null;
    const points = p7 && Array.isArray(p7.points) ? p7.points : [];

    if (points.length === 0) {
      svg.classList.add("hidden");
      els.scalingEmpty.classList.remove("hidden");
      els.scalingBadge.textContent = "—";
      els.scalingBadge.className = "badge badge-neutral mono";
      return;
    }

    svg.classList.remove("hidden");
    els.scalingEmpty.classList.add("hidden");
    if (p7.workload) {
      els.scalingSubtitle.textContent = p7.workload;
    }

    let maxMatrix = 0;
    let maxDedup = 0;
    let maxRSS = 1;
    for (const pt of points) {
      if (safeNum(pt.speedup_vs_matrix_x) > maxMatrix) maxMatrix = safeNum(pt.speedup_vs_matrix_x);
      if (safeNum(pt.dedup_ratio) > maxDedup) maxDedup = safeNum(pt.dedup_ratio);
      if (safeNum(pt.rss_mb) > maxRSS) maxRSS = safeNum(pt.rss_mb);
    }
    els.scalingBadge.textContent =
      maxMatrix.toFixed(1) + "× MATRIX · " + maxDedup.toFixed(2) + "× DEDUP";
    els.scalingBadge.className = "badge badge-emerald mono";

    // Mini grouped RSS vs PSS SVG bar chart
    const width = 460;
    const height = 104;
    const padL = 36;
    const padR = 14;
    const padT = 16;
    const padB = 22;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    const groupW = plotW / points.length;
    const barW = Math.min(20, Math.max(10, groupW * 0.28));

    points.forEach((pt, idx) => {
      const cx = padL + idx * groupW + groupW / 2;
      const rssH = (safeNum(pt.rss_mb) / maxRSS) * plotH;
      const pssH = (safeNum(pt.pss_mb) / maxRSS) * plotH;

      svg.appendChild(svgEl("rect", {
        x: cx - barW - 2,
        y: padT + plotH - rssH,
        width: barW,
        height: Math.max(2, rssH),
        rx: 2,
        class: "bar-rss",
      }));
      svg.appendChild(svgEl("rect", {
        x: cx + 2,
        y: padT + plotH - pssH,
        width: barW,
        height: Math.max(2, pssH),
        rx: 2,
        class: "bar-pss",
      }));

      const ratioTxt = svgEl("text", {
        x: cx,
        y: Math.max(10, padT + plotH - Math.max(rssH, pssH) - 4),
        "text-anchor": "middle",
        class: "bar-value-sky",
      });
      ratioTxt.textContent = safeNum(pt.dedup_ratio).toFixed(2) + "×";
      svg.appendChild(ratioTxt);

      const xLbl = svgEl("text", {
        x: cx,
        y: height - 6,
        "text-anchor": "middle",
        class: "axis-label",
      });
      xLbl.textContent = "N=" + safeNum(pt.shards);
      svg.appendChild(xLbl);
    });

    const topTick = svgEl("text", { x: padL - 4, y: padT + 4, "text-anchor": "end", class: "axis-label" });
    topTick.textContent = Math.round(maxRSS) + "M";
    svg.appendChild(topTick);
    const botTick = svgEl("text", { x: padL - 4, y: padT + plotH + 2, "text-anchor": "end", class: "axis-label" });
    botTick.textContent = "0";
    svg.appendChild(botTick);

    svg.appendChild(svgEl("line", {
      x1: padL,
      y1: padT + plotH,
      x2: width - padR,
      y2: padT + plotH,
      class: "axis-line",
    }));

    for (const pt of points) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "mono", String(safeNum(pt.shards))));
      tr.appendChild(el("td", "mono cell-num", fmtDuration(pt.wall_ms)));
      tr.appendChild(el("td", "mono cell-num", safeNum(pt.speedup_x).toFixed(2) + "×"));
      tr.appendChild(
        el("td", "mono cell-num accent-emerald", safeNum(pt.speedup_vs_matrix_x).toFixed(2) + "×")
      );
      tr.appendChild(el("td", "mono cell-num", fmtMB(pt.rss_mb)));
      tr.appendChild(el("td", "mono cell-num", fmtMB(pt.pss_mb)));
      tr.appendChild(el("td", "mono cell-num accent-sky", safeNum(pt.dedup_ratio).toFixed(2) + "×"));
      els.scalingTbody.appendChild(tr);
    }

    els.scalingMeta.textContent =
      "cold baseline: stage " +
      fmtDuration(p7.cold_stage_ms) +
      " · shard " +
      fmtDuration(p7.cold_shard_ms) +
      " · single " +
      fmtDuration(p7.cold_single_ms) +
      " · bars: RSS (blue) vs PSS (green)";
  }

  /* ---------- Provenance Table ---------- */
  function formatVerdictText(entry) {
    const code = safeNum(entry.status_code, entry.allowed ? 200 : 403);
    const statusText =
      code === 200 ? "200 OK" :
      code === 201 ? "201 ALLOW" :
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

    if (overview.hmac_chain_valid === true) {
      els.hmacBadge.textContent = "HMAC CHAIN VERIFIED";
      els.hmacBadge.className = "badge badge-emerald mono";
    } else if (overview.hmac_chain_valid === false) {
      els.hmacBadge.textContent = "HMAC CHAIN INVALID";
      els.hmacBadge.className = "badge badge-rose mono";
    } else {
      els.hmacBadge.textContent = "NO KEY LOADED";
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
      const detailTd = el("td", "cell-detail mono", detailParts.join(" · ") || "—");
      if (entry.hmac) detailTd.title = entry.hmac;
      tr.appendChild(detailTd);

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
    const attInfo = resolveAttestation(run, state.overview.results);

    renderRunSelector(state.overview, run);
    renderKPIs(state.overview, run, cow);
    renderDAG(state.overview.dag_nodes);
    renderWaterfall(run);
    renderCoW(cow);
    renderPolicyPanel(run, attInfo);
    renderAttestation(attInfo);
    renderDebugger(run);
    renderForkBreakdown(run, state.overview.results);
    renderScalingPanel(state.overview.results);
    renderProvenance(state.overview);
    renderResults(state.overview.results);

    els.lastUpdated.textContent = "last sync: " + fmtTime(state.overview.generated_at);
  }

  function staticOverviewUrl() {
    return document.body && document.body.dataset ? document.body.dataset.staticOverview || "" : "";
  }

  async function fetchOverview() {
    if (state.fetching) return;
    state.fetching = true;
    setLiveStatus("", "SYNCING");

    try {
      const staticUrl = staticOverviewUrl();
      const url = staticUrl
        ? staticUrl
        : state.selectedRunId
          ? "/api/overview?run_id=" + encodeURIComponent(state.selectedRunId)
          : "/api/overview";
      const resp = await fetch(url, { headers: { Accept: "application/json" } });
      if (!resp.ok) {
        throw new Error("HTTP " + resp.status + " loading " + (staticUrl || "/api/overview"));
      }
      const data = await resp.json();
      state.overview = data;
      showError("");
      setLiveStatus("ok", staticUrl ? "SNAPSHOT · CI 51861693032" : "LIVE");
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
    els.kpiPolicyVal = byId("kpi-policy-val");
    els.kpiPolicyMeta = byId("kpi-policy-meta");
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

    els.policyBadge = byId("policy-badge");
    els.policyShardPills = byId("policy-shard-pills");
    els.policyViolCount = byId("policy-viol-count");
    els.policyViolTbody = byId("policy-viol-tbody");
    els.policyViolEmpty = byId("policy-viol-empty");
    els.policyArtCount = byId("policy-art-count");
    els.policyArtTbody = byId("policy-art-tbody");
    els.policyArtEmpty = byId("policy-art-empty");

    els.attestationBadge = byId("attestation-badge");
    els.attestationSource = byId("attestation-source");
    els.attestationGrid = byId("attestation-grid");
    els.attestationMeta = byId("attestation-meta");

    els.debuggerBadge = byId("debugger-badge");
    els.debuggerBody = byId("debugger-body");

    els.forkBadge = byId("fork-badge");
    els.forkSvg = byId("fork-svg");
    els.forkProof9Note = byId("fork-proof9-note");
    els.forkEmpty = byId("fork-empty");

    els.scalingSubtitle = byId("scaling-subtitle");
    els.scalingBadge = byId("scaling-badge");
    els.scalingSvg = byId("scaling-svg");
    els.scalingTbody = byId("scaling-tbody");
    els.scalingEmpty = byId("scaling-empty");
    els.scalingMeta = byId("scaling-meta");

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
      if (staticOverviewUrl() && state.overview) {
        renderAll();
      } else {
        fetchOverview();
      }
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

    if (staticOverviewUrl()) {
      state.autoRefresh = false;
      els.autorefreshBtn.classList.add("hidden");
    }
    syncAutoRefresh();
    fetchOverview();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
