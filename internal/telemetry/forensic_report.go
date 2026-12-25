package telemetry

import (
	"bytes"
	"fmt"
	"html/template"
	"sort"
	"strings"
)

// ForensicEvent represents a single kernel eBPF event captured for a forensic timeline.
type ForensicEvent struct {
	Seq         uint64 `json:"seq"`
	TimestampNS uint64 `json:"timestamp_ns"`
	PID         uint32 `json:"pid"`
	TGID        uint32 `json:"tgid"`
	Kind        string `json:"kind"`
	Comm        string `json:"comm"`
	Target      string `json:"target"`
	Port        uint32 `json:"port"`
	ReturnCode  int64  `json:"return_code"`
	Signal      int32  `json:"signal"`
}

// ForensicFileChange captures a single file difference between Point A and Point B.
type ForensicFileChange struct {
	Status string `json:"status"` // ADDED, REMOVED, MODIFIED
	Path   string `json:"path"`
	HashA  string `json:"hash_a"`
	HashB  string `json:"hash_b"`
}

// ForensicReportInput holds all data needed to render an offline forensic HTML report
// or GitHub-flavored Markdown PR comment.
type ForensicReportInput struct {
	Title          string               `json:"title"`
	RunID          string               `json:"run_id"`
	PointA         string               `json:"point_a"`
	PointB         string               `json:"point_b"`
	FailurePointID string               `json:"failure_point_id"`
	AttachCmd      string               `json:"attach_cmd"`
	KernelRelease  string               `json:"kernel_release"`
	GeneratedAt    string               `json:"generated_at"`
	EBPFActive     bool                 `json:"ebpf_active"`
	BPFProgIDs     []uint32             `json:"bpf_prog_ids"`
	EBPFError      string               `json:"ebpf_error"`
	TotalEvents    uint64               `json:"total_events"`
	DroppedEvents  uint64               `json:"dropped_events"`
	Events         []ForensicEvent      `json:"events"`
	FileChanges    []ForensicFileChange `json:"file_changes"`
	CoWSummary     *CoWSummary          `json:"cow_summary,omitempty"`
	HealthA        string               `json:"health_a"`
	HealthB        string               `json:"health_b"`
	Notes          []string             `json:"notes"`
}

type forensicReportView struct {
	Title           string
	RunID           string
	PointA          string
	PointB          string
	FailurePointID  string
	AttachCmd       string
	KernelRelease   string
	GeneratedAt     string
	Verdict         string
	VerdictClass    string
	EBPFActive      bool
	BPFProgIDs      []uint32
	EBPFError       string
	TotalEvents     uint64
	ShownEvents     int
	DroppedEvents   uint64
	BlockedConnects int
	FatalSignals    int
	ExecveCount     int
	FileWriteCount  int
	ConnectCount    int
	SignalCount     int
	AddedCount      int
	ModifiedCount   int
	RemovedCount    int
	FileChanges     []forensicFileView
	Events          []forensicEventView
	HasCoW          bool
	CoWShards       int
	CoWRSSMB        string
	CoWPSSMB        string
	CoWSavedMB      string
	CoWDedupRatio   string
	CoWPSSPct       string
	CoWSavedPct     string
	HealthA         string
	HealthAClass    string
	HealthB         string
	HealthBClass    string
	HasHealth       bool
	TopAnomalies    []forensicAnomalyView
	Notes           []string
}

type forensicAnomalyView struct {
	Badge      string
	BadgeClass string
	Seq        string
	Comm       string
	Summary    string
	Detail     string
}

type forensicFileView struct {
	Status      string
	StatusClass string
	Path        string
	HashA       string
	HashAShort  string
	HashB       string
	HashBShort  string
}

type forensicEventView struct {
	Seq         uint64
	DeltaTime   string
	PID         uint32
	TGID        uint32
	Kind        string
	Category    string
	KindClass   string
	RowClass    string
	Comm        string
	Target      string
	Port        string
	ReturnLabel string
	ReturnClass string
	SignalLabel string
	SignalClass string
	SearchText  string
}

var forensicHTMLTemplate = template.Must(template.New("forensic_report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">
<title>{{.Title}} · kiln forensic report</title>
<style>
  :root {
    --bg: #0a0e14;
    --bg-inset: #0d121b;
    --card: #111824;
    --card-hover: #151f2e;
    --border: #1e2a3d;
    --border-strong: #2c3d57;
    --text: #e2e8f0;
    --text-dim: #94a3b8;
    --text-muted: #64748b;
    --cyan: #38bdf8;
    --cyan-soft: rgba(56, 189, 248, 0.12);
    --emerald: #34d399;
    --emerald-soft: rgba(52, 211, 153, 0.12);
    --amber: #fbbf24;
    --amber-soft: rgba(251, 191, 36, 0.12);
    --rose: #f87171;
    --rose-soft: rgba(248, 113, 113, 0.12);
    --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
    --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .shell {
    max-width: 1400px;
    margin: 0 auto;
    padding: 14px 20px 28px;
  }
  .mono { font-family: var(--mono); }
  .header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }
  .brand-row {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 4px;
  }
  .brand-mark {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--cyan);
    background: var(--cyan-soft);
    border: 1px solid rgba(56, 189, 248, 0.35);
    padding: 2px 8px;
    border-radius: 6px;
  }
  .brand-dot {
    width: 6px;
    height: 6px;
    border-radius: 999px;
    background: var(--cyan);
  }
  h1 {
    margin: 0;
    font-size: 18px;
    font-weight: 650;
    letter-spacing: -0.02em;
    color: #f8fafc;
  }
  .meta-line {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 14px;
    margin-top: 4px;
    font-size: 11.5px;
    color: var(--text-dim);
    font-family: var(--mono);
  }
  .meta-key { color: var(--text-muted); }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 650;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    padding: 3px 9px;
    border-radius: 999px;
    border: 1px solid var(--border-strong);
    color: var(--text-dim);
    background: var(--bg-inset);
    white-space: nowrap;
  }
  .badge-emerald {
    color: var(--emerald);
    background: var(--emerald-soft);
    border-color: rgba(52, 211, 153, 0.38);
  }
  .badge-rose {
    color: var(--rose);
    background: var(--rose-soft);
    border-color: rgba(248, 113, 113, 0.4);
  }
  .badge-amber {
    color: var(--amber);
    background: var(--amber-soft);
    border-color: rgba(251, 191, 36, 0.4);
  }
  .badge-cyan {
    color: var(--cyan);
    background: var(--cyan-soft);
    border-color: rgba(56, 189, 248, 0.38);
  }
  .header-right {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 8px;
  }
  .point-pill {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--rose);
    background: var(--rose-soft);
    border: 1px solid rgba(248, 113, 113, 0.35);
    padding: 5px 11px;
    border-radius: 8px;
  }
  .attach-bar {
    margin-top: 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    background: var(--card);
    border: 1px solid rgba(56, 189, 248, 0.3);
    border-radius: 9px;
    padding: 8px 14px;
  }
  .attach-label {
    font-family: var(--mono);
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--cyan);
    margin-bottom: 1px;
  }
  .attach-cmd {
    font-family: var(--mono);
    font-size: 12.5px;
    color: #f8fafc;
    overflow-wrap: anywhere;
  }
  .copy-btn {
    appearance: none;
    background: var(--cyan-soft);
    color: var(--cyan);
    border: 1px solid rgba(56, 189, 248, 0.4);
    border-radius: 6px;
    padding: 5px 11px;
    font-family: var(--mono);
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    transition: background 120ms ease, border-color 120ms ease;
  }
  .copy-btn:hover { background: rgba(56, 189, 248, 0.22); }
  .copy-btn.copied {
    color: var(--emerald);
    background: var(--emerald-soft);
    border-color: rgba(52, 211, 153, 0.45);
  }
  .grid-2 {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    margin-top: 10px;
  }
  @media (max-width: 860px) {
    .grid-2 { grid-template-columns: 1fr; }
    .header-right { align-items: flex-start; }
  }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 12px 14px;
    margin-top: 10px;
  }
  .grid-2 .card { margin-top: 0; }
  .card-head {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    margin-bottom: 8px;
  }
  .card-title {
    margin: 0;
    font-size: 12px;
    font-weight: 650;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--text-dim);
    font-family: var(--mono);
  }
  .kpi-row {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(112px, 1fr));
    gap: 8px;
  }
  .kpi {
    background: var(--bg-inset);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 7px 10px;
  }
  .kpi-label {
    font-size: 10px;
    color: var(--text-muted);
    font-family: var(--mono);
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .kpi-val {
    margin-top: 2px;
    font-size: 17px;
    font-weight: 650;
    font-family: var(--mono);
    color: #f8fafc;
    line-height: 1.2;
  }
  .kpi-sub {
    margin-top: 2px;
    font-size: 10px;
    font-family: var(--mono);
    color: var(--text-muted);
    line-height: 1.2;
  }
  .kpi-note {
    margin-top: 6px;
    font-size: 10.5px;
    color: var(--text-muted);
    line-height: 1.35;
  }
  .val-emerald { color: var(--emerald); }
  .val-rose { color: var(--rose); }
  .val-amber { color: var(--amber); }
  .val-cyan { color: var(--cyan); }
  .val-muted { color: var(--text-muted); }
  .chip-list {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
    margin-top: 7px;
    align-items: center;
  }
  .chip-label {
    font-size: 10.5px;
  }
  .chip-label-gap {
    font-size: 10.5px;
    margin-left: 6px;
  }
  .chip-list-inline {
    margin-top: 0;
  }
  .chip {
    font-family: var(--mono);
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 5px;
    background: var(--bg-inset);
    border: 1px solid var(--border-strong);
    color: var(--cyan);
  }
  .err-box {
    margin-top: 12px;
    padding: 9px 12px;
    border-radius: 7px;
    background: var(--rose-soft);
    border: 1px solid rgba(248, 113, 113, 0.35);
    color: var(--rose);
    font-family: var(--mono);
    font-size: 12px;
    overflow-wrap: anywhere;
  }
  .cow-bar-wrap {
    margin-top: 14px;
  }
  .cow-bar {
    height: 14px;
    width: 100%;
    border-radius: 7px;
    background: var(--bg-inset);
    border: 1px solid var(--border);
    overflow: hidden;
    display: flex;
  }
  .cow-seg-pss {
    background: var(--emerald);
    height: 100%;
  }
  .cow-seg-saved {
    background: rgba(56, 189, 248, 0.35);
    height: 100%;
  }
  .cow-legend {
    display: flex;
    flex-wrap: wrap;
    gap: 16px;
    margin-top: 8px;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-dim);
  }
  .dot {
    display: inline-block;
    width: 8px;
    height: 8px;
    border-radius: 2px;
    margin-right: 6px;
    vertical-align: middle;
  }
  .health-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
  }
  @media (max-width: 720px) {
    .health-grid { grid-template-columns: 1fr; }
  }
  .health-box {
    background: var(--bg-inset);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .health-box.ok { border-color: rgba(52, 211, 153, 0.35); }
  .health-box.bad { border-color: rgba(248, 113, 113, 0.4); }
  .health-box.warn { border-color: rgba(251, 191, 36, 0.35); }
  .health-label {
    font-family: var(--mono);
    font-size: 11px;
    text-transform: uppercase;
    color: var(--text-muted);
    letter-spacing: 0.06em;
    margin-bottom: 4px;
  }
  .health-text {
    font-family: var(--mono);
    font-size: 12px;
    color: #f8fafc;
    overflow-wrap: anywhere;
    white-space: pre-wrap;
  }
  .anomaly-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .anomaly-item {
    display: flex;
    align-items: center;
    gap: 8px;
    background: var(--bg-inset);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 6px 9px;
    font-family: var(--mono);
    font-size: 11.5px;
    min-width: 0;
  }
  .anomaly-item.bad { border-color: rgba(248, 113, 113, 0.35); }
  .anomaly-item.warn { border-color: rgba(251, 191, 36, 0.32); }
  .anomaly-item.ok { border-color: rgba(52, 211, 153, 0.3); }
  .anomaly-copy {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 4px 8px;
    min-width: 0;
    flex: 1;
  }
  .anomaly-main {
    color: #f8fafc;
    overflow-wrap: anywhere;
  }
  .anomaly-meta {
    color: var(--text-muted);
    font-size: 10.5px;
    overflow-wrap: anywhere;
  }
  .anomaly-clean {
    padding: 10px 12px;
    border-radius: 7px;
    background: var(--emerald-soft);
    border: 1px solid rgba(52, 211, 153, 0.3);
    color: var(--emerald);
    font-family: var(--mono);
    font-size: 11.5px;
  }
  .notes-list {
    margin: 8px 0 0;
    padding-left: 18px;
    color: var(--text-dim);
    font-size: 12px;
  }
  .notes-list li { margin-bottom: 3px; }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 8px;
  }
  .pill-group {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .filter-pill {
    appearance: none;
    background: var(--bg-inset);
    border: 1px solid var(--border-strong);
    color: var(--text-dim);
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
    padding: 5px 10px;
    border-radius: 999px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: all 120ms ease;
  }
  .filter-pill:hover {
    color: var(--text);
    border-color: var(--cyan);
  }
  .filter-pill.active {
    color: var(--bg);
    background: var(--cyan);
    border-color: var(--cyan);
  }
  .pill-count {
    font-size: 10px;
    opacity: 0.85;
  }
  .search-wrap {
    display: flex;
    align-items: center;
    gap: 10px;
    flex: 1 1 240px;
    max-width: 380px;
  }
  .search-input {
    width: 100%;
    background: var(--bg-inset);
    border: 1px solid var(--border-strong);
    border-radius: 7px;
    padding: 6px 11px;
    color: #f8fafc;
    font-family: var(--mono);
    font-size: 12px;
    outline: none;
  }
  .search-input:focus {
    border-color: var(--cyan);
    box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.16);
  }
  .visible-count {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-muted);
    white-space: nowrap;
  }
  .table-wrap {
    width: 100%;
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 7px;
    background: var(--bg-inset);
  }
  .table-wrap-compact {
    max-height: 150px;
    overflow-y: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--mono);
    font-size: 11.5px;
  }
  thead th {
    text-align: left;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-muted);
    padding: 6px 10px;
    background: rgba(17, 24, 36, 0.94);
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  tbody td {
    padding: 4.5px 10px;
    border-bottom: 1px solid rgba(30, 42, 61, 0.65);
    vertical-align: top;
    color: var(--text);
    line-height: 1.35;
  }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: var(--card-hover); }
  tbody tr.row-danger { background: rgba(248, 113, 113, 0.07); }
  tbody tr.row-danger:hover { background: rgba(248, 113, 113, 0.12); }
  tbody tr.row-warn { background: rgba(251, 191, 36, 0.06); }
  tbody tr.row-warn:hover { background: rgba(251, 191, 36, 0.11); }
  .cell-target {
    max-width: 360px;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .empty-state {
    padding: 20px;
    text-align: center;
    color: var(--text-muted);
    font-family: var(--mono);
    font-size: 12px;
  }
  .footer {
    margin-top: 28px;
    padding-top: 14px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 8px;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-muted);
  }
</style>
</head>
<body>
<div class="shell">
  <header class="header">
    <div>
      <div class="brand-row">
        <span class="brand-mark"><span class="brand-dot"></span>kiln forensic report</span>
        <span class="badge {{.VerdictClass}}">{{.Verdict}}</span>
      </div>
      <h1>{{.Title}}</h1>
      <div class="meta-line">
        {{if .RunID}}<span><span class="meta-key">run:</span> {{.RunID}}</span>{{end}}
        {{if or .PointA .PointB}}<span><span class="meta-key">diff:</span> {{.PointA}} → {{.PointB}}</span>{{end}}
        {{if .KernelRelease}}<span><span class="meta-key">kernel:</span> {{.KernelRelease}}</span>{{end}}
        {{if .GeneratedAt}}<span><span class="meta-key">generated:</span> {{.GeneratedAt}}</span>{{end}}
      </div>
    </div>
    <div class="header-right">
      {{if .FailurePointID}}
      <div class="point-pill">Failure Point: {{.FailurePointID}}</div>
      {{end}}
    </div>
  </header>

  {{if .AttachCmd}}
  <section class="attach-bar" aria-label="Time-travel attach command">
    <div>
      <div class="attach-label">Interactive Time-Travel Attach (Non-Mutating Clone)</div>
      <div class="attach-cmd" id="attach-cmd-text">{{.AttachCmd}}</div>
    </div>
    <button type="button" class="copy-btn" id="copy-attach-btn" data-cmd="{{.AttachCmd}}">Copy command</button>
  </section>
  {{end}}

  <section class="grid-2">
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">eBPF Kernel Telemetry</h2>
        {{if .EBPFActive}}
        <span class="badge badge-emerald">ACTIVE</span>
        {{else}}
        <span class="badge badge-amber">INACTIVE</span>
        {{end}}
      </div>
      <div class="kpi-row">
        <div class="kpi">
          <div class="kpi-label">Total Events</div>
          <div class="kpi-val val-cyan">{{.TotalEvents}}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Dropped</div>
          <div class="kpi-val {{if gt .DroppedEvents 0}}val-amber{{else}}val-emerald{{end}}">{{.DroppedEvents}}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Blocked Connects</div>
          <div class="kpi-val {{if gt .BlockedConnects 0}}val-rose{{else}}val-muted{{end}}">{{.BlockedConnects}}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Fatal Signals</div>
          <div class="kpi-val {{if gt .FatalSignals 0}}val-rose{{else}}val-muted{{end}}">{{.FatalSignals}}</div>
          <div class="kpi-sub">of {{.SignalCount}} SIG/KILL</div>
        </div>
      </div>
      <div class="kpi-note">Fatal counts terminating signals (e.g. SIGABRT, SIGSEGV, SIGKILL, SIGINT); the SIGNAL pill below includes non-fatal SIGURG/SIGALRM events.</div>
      <div class="chip-list">
        <span class="meta-key mono chip-label">BPF Prog IDs:</span>
        {{if .BPFProgIDs}}
          {{range .BPFProgIDs}}<span class="chip">#{{.}}</span>{{end}}
        {{else}}
          <span class="meta-key mono chip-label">none</span>
        {{end}}
        {{if .KernelRelease}}
          <span class="meta-key mono chip-label-gap">Kernel:</span>
          <span class="chip">{{.KernelRelease}}</span>
        {{end}}
      </div>
      {{if .EBPFError}}
      <div class="err-box">{{.EBPFError}}</div>
      {{end}}
    </div>

    <div class="card">
      {{if .HasHealth}}
      <div class="card-head">
        <h2 class="card-title">Health Comparison · Point A vs Point B</h2>
        <span class="badge">{{.AddedCount}}+ / {{.ModifiedCount}}~ / {{.RemovedCount}}- files</span>
      </div>
      <div class="health-grid">
        <div class="health-box {{.HealthAClass}}">
          <div class="health-label">Point A{{if .PointA}} · {{.PointA}}{{end}}</div>
          <div class="health-text">{{if .HealthA}}{{.HealthA}}{{else}}—{{end}}</div>
        </div>
        <div class="health-box {{.HealthBClass}}">
          <div class="health-label">Point B{{if .PointB}} · {{.PointB}}{{end}}</div>
          <div class="health-text">{{if .HealthB}}{{.HealthB}}{{else}}—{{end}}</div>
        </div>
      </div>
      {{else}}
      <div class="card-head">
        <h2 class="card-title">Top Kernel Anomalies</h2>
        <span class="badge {{if or (gt .BlockedConnects 0) (gt .FatalSignals 0)}}badge-rose{{else if or (gt .AddedCount 0) (gt .ModifiedCount 0)}}badge-amber{{else}}badge-emerald{{end}}">{{.AddedCount}}+ / {{.ModifiedCount}}~ / {{.RemovedCount}}- files</span>
      </div>
      {{if .TopAnomalies}}
      <div class="anomaly-list">
        {{range .TopAnomalies}}
        <div class="anomaly-item {{.BadgeClass}}">
          <span class="badge {{if eq .BadgeClass "bad"}}badge-rose{{else if eq .BadgeClass "warn"}}badge-amber{{else}}badge-emerald{{end}}">{{.Badge}}</span>
          <div class="anomaly-copy">
            <span class="anomaly-main">{{.Summary}}</span>
            <span class="anomaly-meta">{{if .Seq}}{{.Seq}} · {{end}}{{if .Comm}}{{.Comm}} · {{end}}{{.Detail}}</span>
          </div>
        </div>
        {{end}}
      </div>
      {{else}}
      <div class="anomaly-clean">No blocked connects, fatal signals, or file diffs detected.</div>
      {{end}}
      {{end}}
      {{if .Notes}}
      <ul class="notes-list">
        {{range .Notes}}<li>{{.}}</li>{{end}}
      </ul>
      {{end}}
    </div>
  </section>

  {{if .HasCoW}}
  <section class="card">
    <div class="card-head">
      <h2 class="card-title">Copy-on-Write Memory Summary ({{.CoWShards}} shards)</h2>
      <span class="badge badge-emerald">{{.CoWDedupRatio}} dedup</span>
    </div>
    <div class="kpi-row">
      <div class="kpi">
        <div class="kpi-label">Sum(RSS)</div>
        <div class="kpi-val val-cyan">{{.CoWRSSMB}} MiB</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Sum(PSS)</div>
        <div class="kpi-val val-emerald">{{.CoWPSSMB}} MiB</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">CoW Saved</div>
        <div class="kpi-val val-amber">{{.CoWSavedMB}} MiB</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Dedup Ratio</div>
        <div class="kpi-val val-emerald">{{.CoWDedupRatio}}</div>
      </div>
    </div>
    <div class="cow-bar-wrap">
      <div class="cow-bar" role="img" aria-label="PSS proportional memory share versus CoW shared savings">
        <div class="cow-seg-pss" style="width: {{.CoWPSSPct}}%;"></div>
        <div class="cow-seg-saved" style="width: {{.CoWSavedPct}}%;"></div>
      </div>
      <div class="cow-legend">
        <span><span class="dot" style="background: var(--emerald);"></span>Actual physical footprint (PSS {{.CoWPSSPct}}%)</span>
        <span><span class="dot" style="background: rgba(56, 189, 248, 0.55);"></span>Shared CoW pages avoided ({{.CoWSavedPct}}%)</span>
      </div>
    </div>
  </section>
  {{end}}

  <section class="card">
    <div class="card-head">
      <h2 class="card-title">Point-to-Point File Diff</h2>
      <div class="chip-list chip-list-inline">
        <span class="badge badge-emerald">ADDED {{.AddedCount}}</span>
        <span class="badge badge-amber">MODIFIED {{.ModifiedCount}}</span>
        <span class="badge badge-rose">REMOVED {{.RemovedCount}}</span>
      </div>
    </div>
    {{if .FileChanges}}
    <div class="table-wrap table-wrap-compact">
      <table>
        <thead>
          <tr>
            <th>Status</th>
            <th>Path</th>
            <th>Hash A</th>
            <th>Hash B</th>
          </tr>
        </thead>
        <tbody>
          {{range .FileChanges}}
          <tr>
            <td><span class="badge {{.StatusClass}}">{{.Status}}</span></td>
            <td class="cell-target">{{.Path}}</td>
            <td class="val-muted" title="{{.HashA}}">{{.HashAShort}}</td>
            <td title="{{.HashB}}">{{.HashBShort}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <div class="empty-state">No file differences recorded between Point A and Point B.</div>
    {{end}}
  </section>

  <section class="card">
    <div class="card-head">
      <h2 class="card-title">Kernel eBPF Causal Event Timeline</h2>
      <span class="visible-count" id="event-visible-count">Showing {{.ShownEvents}} of {{.ShownEvents}} events</span>
    </div>
    <div class="toolbar">
      <div class="pill-group" role="tablist" aria-label="Filter events by category">
        <button type="button" class="filter-pill active" data-filter="ALL" aria-pressed="true">ALL <span class="pill-count">{{.ShownEvents}}</span></button>
        <button type="button" class="filter-pill" data-filter="EXECVE" aria-pressed="false">EXECVE <span class="pill-count">{{.ExecveCount}}</span></button>
        <button type="button" class="filter-pill" data-filter="FILE_WRITE" aria-pressed="false">FILE_WRITE <span class="pill-count">{{.FileWriteCount}}</span></button>
        <button type="button" class="filter-pill" data-filter="CONNECT" aria-pressed="false">CONNECT <span class="pill-count">{{.ConnectCount}}</span></button>
        <button type="button" class="filter-pill" data-filter="SIGNAL" aria-pressed="false">SIGNAL <span class="pill-count">{{.SignalCount}}</span></button>
      </div>
      <div class="search-wrap">
        <input type="search" id="event-search" class="search-input" placeholder="Filter comm, target, PID, errno, signal..." aria-label="Search eBPF events">
      </div>
    </div>
    {{if .Events}}
    <div class="table-wrap">
      <table id="events-table">
        <thead>
          <tr>
            <th>Seq</th>
            <th>Δ Time</th>
            <th>PID/TGID</th>
            <th>Kind</th>
            <th>Comm</th>
            <th>Target</th>
            <th>Port</th>
            <th>Return</th>
            <th>Signal</th>
          </tr>
        </thead>
        <tbody id="events-tbody">
          {{range .Events}}
          <tr class="{{.RowClass}}" data-category="{{.Category}}" data-search="{{.SearchText}}">
            <td class="val-muted">{{.Seq}}</td>
            <td class="val-muted">{{.DeltaTime}}</td>
            <td>{{.PID}}/{{.TGID}}</td>
            <td><span class="badge {{.KindClass}}">{{.Kind}}</span></td>
            <td class="val-cyan">{{.Comm}}</td>
            <td class="cell-target">{{.Target}}</td>
            <td>{{.Port}}</td>
            <td class="{{.ReturnClass}}">{{.ReturnLabel}}</td>
            <td class="{{.SignalClass}}">{{.SignalLabel}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
      <div class="empty-state" id="events-no-match" hidden>No events match the current filter.</div>
    </div>
    {{else}}
    <div class="empty-state">No eBPF events captured in this run.</div>
    {{end}}
  </section>

  <footer class="footer">
    <span>kiln forensic console · self-contained offline HTML artifact (zero external CDN/fonts/assets)</span>
    <span>{{if .TotalEvents}}{{.TotalEvents}} kernel events recorded{{else}}0 kernel events recorded{{end}}{{if gt .DroppedEvents 0}} · {{.DroppedEvents}} dropped{{end}}</span>
  </footer>
</div>
<script>
(function() {
  "use strict";

  var copyBtn = document.getElementById("copy-attach-btn");
  if (copyBtn) {
    copyBtn.addEventListener("click", function() {
      var cmd = copyBtn.getAttribute("data-cmd") || "";
      if (!cmd) return;
      var markCopied = function() {
        copyBtn.classList.add("copied");
        copyBtn.textContent = "Copied!";
        window.setTimeout(function() {
          copyBtn.classList.remove("copied");
          copyBtn.textContent = "Copy command";
        }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(cmd).then(markCopied, function() {
          fallbackCopy(cmd, markCopied);
        });
      } else {
        fallbackCopy(cmd, markCopied);
      }
    });
  }

  function fallbackCopy(text, done) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
    done();
  }

  var pills = Array.prototype.slice.call(document.querySelectorAll(".filter-pill"));
  var search = document.getElementById("event-search");
  var tbody = document.getElementById("events-tbody");
  var rows = tbody ? Array.prototype.slice.call(tbody.querySelectorAll("tr")) : [];
  var countEl = document.getElementById("event-visible-count");
  var noMatchEl = document.getElementById("events-no-match");
  var activeFilter = "ALL";

  function applyFilters() {
    var query = search ? search.value.trim().toLowerCase() : "";
    var visible = 0;
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      var cat = row.dataset.category || "";
      var hay = row.dataset.search || "";
      var catOk = activeFilter === "ALL" || cat === activeFilter;
      var queryOk = !query || hay.indexOf(query) !== -1;
      var show = catOk && queryOk;
      row.hidden = !show;
      if (show) visible++;
    }
    if (countEl) {
      countEl.textContent = "Showing " + visible + " of " + rows.length + " events";
    }
    if (noMatchEl) {
      noMatchEl.hidden = rows.length === 0 || visible > 0;
    }
  }

  for (var i = 0; i < pills.length; i++) {
    (function(pill) {
      pill.addEventListener("click", function() {
        activeFilter = pill.dataset.filter || "ALL";
        for (var j = 0; j < pills.length; j++) {
          var isSel = pills[j] === pill;
          pills[j].classList.toggle("active", isSel);
          pills[j].setAttribute("aria-pressed", isSel ? "true" : "false");
        }
        applyFilters();
      });
    })(pills[i]);
  }

  if (search) {
    search.addEventListener("input", applyFilters);
  }
})();
</script>
</body>
</html>
`))

// RenderForensicHTML renders a self-contained dark-mode forensic HTML report using
// html/template with zero external assets, CDN links, or innerHTML sinks.
func RenderForensicHTML(in ForensicReportInput) (string, error) {
	view := buildForensicView(in)
	var buf bytes.Buffer
	if err := forensicHTMLTemplate.Execute(&buf, view); err != nil {
		return "", fmt.Errorf("render forensic html: %w", err)
	}
	return buf.String(), nil
}

// RenderForensicPRComment renders a compact GitHub-flavored Markdown summary suitable
// for pull request comments, with table pipes and backticks safely escaped.
func RenderForensicPRComment(in ForensicReportInput) string {
	view := buildForensicView(in)
	var b strings.Builder

	fmt.Fprintf(&b, "### kiln Forensic Report — %s\n\n", view.Verdict)
	if view.Title != "" {
		fmt.Fprintf(&b, "**%s**\n\n", escapeMDInline(view.Title))
	}

	var meta []string
	if view.RunID != "" {
		meta = append(meta, fmt.Sprintf("Run: `%s`", sanitizeCodeSpan(view.RunID)))
	}
	if view.PointA != "" || view.PointB != "" {
		meta = append(meta, fmt.Sprintf("Diff: `%s` → `%s`", sanitizeCodeSpan(view.PointA), sanitizeCodeSpan(view.PointB)))
	}
	if view.FailurePointID != "" {
		meta = append(meta, fmt.Sprintf("Failure Point: `%s`", sanitizeCodeSpan(view.FailurePointID)))
	}
	if view.KernelRelease != "" {
		meta = append(meta, fmt.Sprintf("Kernel: `%s`", sanitizeCodeSpan(view.KernelRelease)))
	}
	if len(meta) > 0 {
		b.WriteString(strings.Join(meta, " · "))
		b.WriteString("\n\n")
	}

	if view.AttachCmd != "" {
		cmd := strings.ReplaceAll(strings.ReplaceAll(view.AttachCmd, "\r", " "), "\n", " ")
		fence := backtickFence(cmd, 3)
		fmt.Fprintf(&b, "Attach to the immutable failure point:\n\n%sbash\n%s\n%s\n\n", fence, cmd, fence)
	}

	progDesc := "none"
	if len(view.BPFProgIDs) > 0 {
		parts := make([]string, len(view.BPFProgIDs))
		for i, id := range view.BPFProgIDs {
			parts[i] = fmt.Sprintf("%d", id)
		}
		progDesc = strings.Join(parts, ", ")
	}
	ebpfState := "inactive"
	if view.EBPFActive {
		ebpfState = "active"
	}

	b.WriteString("| Metric | Value |\n")
	b.WriteString("| :--- | :--- |\n")
	fmt.Fprintf(&b, "| File changes | %d total (%d added, %d modified, %d removed) |\n",
		len(view.FileChanges), view.AddedCount, view.ModifiedCount, view.RemovedCount)
	fmt.Fprintf(&b, "| eBPF status | %s (progs: %s · %d events · %d dropped) |\n",
		ebpfState, escapeMDTableCell(progDesc), view.TotalEvents, view.DroppedEvents)
	fmt.Fprintf(&b, "| Blocked connects | %d |\n", view.BlockedConnects)
	fmt.Fprintf(&b, "| Fatal signals | %d |\n", view.FatalSignals)
	if view.HasCoW {
		fmt.Fprintf(&b, "| CoW memory (%d shards) | %s MiB RSS vs %s MiB PSS (%s dedup) |\n",
			view.CoWShards, view.CoWRSSMB, view.CoWPSSMB, view.CoWDedupRatio)
	}
	if view.HealthA != "" || view.HealthB != "" {
		fmt.Fprintf(&b, "| Health (A → B) | %s → %s |\n",
			escapeMDTableCell(defaultDash(view.HealthA)), escapeMDTableCell(defaultDash(view.HealthB)))
	}
	b.WriteString("\n")

	anomalies := collectTopAnomalies(in, 10)
	if len(anomalies) > 0 {
		b.WriteString("**Top anomalies:**\n\n")
		for _, line := range anomalies {
			fmt.Fprintf(&b, "- %s\n", line)
		}
		b.WriteString("\n")
	}

	b.WriteString("> Interactive zero-CDN timeline and file diff attached as `kiln-forensic-report.html`.\n")
	return b.String()
}

func buildForensicView(in ForensicReportInput) forensicReportView {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "Forensic Diff & Kernel Timeline"
	}
	attachCmd := strings.TrimSpace(in.AttachCmd)
	if attachCmd == "" && strings.TrimSpace(in.FailurePointID) != "" {
		attachCmd = "kiln attach " + strings.TrimSpace(in.FailurePointID)
	}

	view := forensicReportView{
		Title:          title,
		RunID:          strings.TrimSpace(in.RunID),
		PointA:         strings.TrimSpace(in.PointA),
		PointB:         strings.TrimSpace(in.PointB),
		FailurePointID: strings.TrimSpace(in.FailurePointID),
		AttachCmd:      attachCmd,
		KernelRelease:  strings.TrimSpace(in.KernelRelease),
		GeneratedAt:    strings.TrimSpace(in.GeneratedAt),
		EBPFActive:     in.EBPFActive,
		BPFProgIDs:     append([]uint32(nil), in.BPFProgIDs...),
		EBPFError:      strings.TrimSpace(in.EBPFError),
		TotalEvents:    in.TotalEvents,
		DroppedEvents:  in.DroppedEvents,
		HealthA:        strings.TrimSpace(in.HealthA),
		HealthB:        strings.TrimSpace(in.HealthB),
		HealthAClass:   classifyHealth(in.HealthA),
		HealthBClass:   classifyHealth(in.HealthB),
		HasHealth:      strings.TrimSpace(in.HealthA) != "" || strings.TrimSpace(in.HealthB) != "",
		Notes:          append([]string(nil), in.Notes...),
	}
	if !view.HasHealth {
		view.TopAnomalies = collectForensicAnomalyViews(in, 3)
	}
	if view.TotalEvents == 0 && len(in.Events) > 0 {
		view.TotalEvents = uint64(len(in.Events))
	}

	// File changes
	view.FileChanges = make([]forensicFileView, 0, len(in.FileChanges))
	for _, fc := range in.FileChanges {
		status := strings.ToUpper(strings.TrimSpace(fc.Status))
		if status == "" {
			status = "MODIFIED"
		}
		statusClass := "badge-amber"
		switch status {
		case "ADDED":
			view.AddedCount++
			statusClass = "badge-emerald"
		case "REMOVED":
			view.RemovedCount++
			statusClass = "badge-rose"
		case "MODIFIED":
			view.ModifiedCount++
			statusClass = "badge-amber"
		}
		view.FileChanges = append(view.FileChanges, forensicFileView{
			Status:      status,
			StatusClass: statusClass,
			Path:        fc.Path,
			HashA:       fc.HashA,
			HashAShort:  shortHash(fc.HashA),
			HashB:       fc.HashB,
			HashBShort:  shortHash(fc.HashB),
		})
	}

	// Compute baseline timestamp for relative deltas.
	var baseTS uint64
	for _, ev := range in.Events {
		if ev.TimestampNS > 0 && (baseTS == 0 || ev.TimestampNS < baseTS) {
			baseTS = ev.TimestampNS
		}
	}

	// Events
	view.Events = make([]forensicEventView, 0, len(in.Events))
	for _, ev := range in.Events {
		cat := eventCategory(ev.Kind)
		switch cat {
		case "EXECVE":
			view.ExecveCount++
		case "FILE_WRITE":
			view.FileWriteCount++
		case "CONNECT":
			view.ConnectCount++
		case "SIGNAL":
			view.SignalCount++
		}

		isBlockedConnect := cat == "CONNECT" && ev.ReturnCode < 0
		if isBlockedConnect {
			view.BlockedConnects++
		}
		isFatalSig := cat == "SIGNAL" && isFatalSignal(ev.Signal)
		if isFatalSig {
			view.FatalSignals++
		}

		kindClass := categoryBadgeClass(cat)
		rowClass := ""
		if isFatalSig || isBlockedConnect {
			rowClass = "row-danger"
		} else if ev.ReturnCode < 0 {
			rowClass = "row-warn"
		}

		portStr := "—"
		if ev.Port > 0 {
			portStr = fmt.Sprintf("%d", ev.Port)
		}

		retLabel := "—"
		retClass := "val-muted"
		if ev.ReturnCode != 0 || cat == "CONNECT" || cat == "FILE_WRITE" || cat == "EXECVE" {
			retLabel = formatReturnCode(ev.ReturnCode)
			if ev.ReturnCode < 0 {
				retClass = "val-rose"
				if !isBlockedConnect {
					retClass = "val-amber"
				}
			} else if ev.ReturnCode == 0 {
				retClass = "val-emerald"
			} else {
				retClass = ""
			}
		}

		sigLabel := "—"
		sigClass := "val-muted"
		if ev.Signal > 0 {
			sigLabel = signalName(ev.Signal)
			if isFatalSignal(ev.Signal) {
				sigClass = "val-rose"
			} else {
				sigClass = "val-amber"
			}
		}

		searchParts := []string{
			fmt.Sprintf("%d", ev.Seq),
			fmt.Sprintf("%d", ev.PID),
			fmt.Sprintf("%d", ev.TGID),
			ev.Kind,
			cat,
			ev.Comm,
			ev.Target,
			portStr,
			retLabel,
			sigLabel,
		}

		view.Events = append(view.Events, forensicEventView{
			Seq:         ev.Seq,
			DeltaTime:   formatDeltaNS(ev.TimestampNS, baseTS),
			PID:         ev.PID,
			TGID:        ev.TGID,
			Kind:        ev.Kind,
			Category:    cat,
			KindClass:   kindClass,
			RowClass:    rowClass,
			Comm:        ev.Comm,
			Target:      ev.Target,
			Port:        portStr,
			ReturnLabel: retLabel,
			ReturnClass: retClass,
			SignalLabel: sigLabel,
			SignalClass: sigClass,
			SearchText:  strings.ToLower(strings.Join(searchParts, " ")),
		})
	}
	view.ShownEvents = len(view.Events)

	// CoW memory summary
	if in.CoWSummary != nil {
		rssMB := float64(in.CoWSummary.TotalRSSKB) / 1024.0
		pssMB := float64(in.CoWSummary.TotalPSSKB) / 1024.0
		savedMB := float64(in.CoWSummary.SavedKB) / 1024.0
		ratio := in.CoWSummary.DedupRatio
		if ratio == 0 && in.CoWSummary.TotalPSSKB > 0 {
			ratio = float64(in.CoWSummary.TotalRSSKB) / float64(in.CoWSummary.TotalPSSKB)
		}
		if savedMB == 0 && rssMB > pssMB {
			savedMB = rssMB - pssMB
		}

		pssPct := 0.0
		savedPct := 0.0
		if rssMB > 0 {
			pssPct = (pssMB / rssMB) * 100.0
			if pssPct > 100 {
				pssPct = 100
			}
			savedPct = 100.0 - pssPct
			if savedPct < 0 {
				savedPct = 0
			}
		}

		view.HasCoW = true
		view.CoWShards = in.CoWSummary.ShardCount
		view.CoWRSSMB = fmt.Sprintf("%.1f", rssMB)
		view.CoWPSSMB = fmt.Sprintf("%.1f", pssMB)
		view.CoWSavedMB = fmt.Sprintf("%.1f", savedMB)
		view.CoWDedupRatio = fmt.Sprintf("%.2fx", ratio)
		view.CoWPSSPct = fmt.Sprintf("%.1f", pssPct)
		view.CoWSavedPct = fmt.Sprintf("%.1f", savedPct)
	}

	// Verdict
	switch {
	case view.FailurePointID != "":
		view.Verdict = "FROZEN · FAILURE POINT"
		view.VerdictClass = "badge-rose"
	case view.FatalSignals > 0 || view.BlockedConnects > 0 || view.HealthBClass == "bad":
		view.Verdict = "ANOMALIES DETECTED"
		view.VerdictClass = "badge-amber"
	default:
		view.Verdict = "CLEAN"
		view.VerdictClass = "badge-emerald"
	}

	return view
}

type rankedAnomaly struct {
	priority int
	seq      uint64
	text     string
}

func collectForensicAnomalyViews(in ForensicReportInput, limit int) []forensicAnomalyView {
	if limit <= 0 {
		return nil
	}
	var blocked []forensicAnomalyView
	var fatals []forensicAnomalyView
	var negOther []forensicAnomalyView
	var files []forensicAnomalyView

	for _, ev := range in.Events {
		cat := eventCategory(ev.Kind)
		switch {
		case cat == "CONNECT" && ev.ReturnCode < 0:
			target := defaultDash(ev.Target)
			if ev.Port > 0 {
				target = fmt.Sprintf("%s:%d", target, ev.Port)
			}
			blocked = append(blocked, forensicAnomalyView{
				Badge:      "BLOCKED",
				BadgeClass: "bad",
				Seq:        fmt.Sprintf("seq %d", ev.Seq),
				Comm:       defaultDash(ev.Comm),
				Summary:    fmt.Sprintf("%s -> %s", ev.Kind, target),
				Detail:     formatReturnCode(ev.ReturnCode),
			})
		case cat == "SIGNAL" && isFatalSignal(ev.Signal):
			target := strings.TrimSpace(ev.Target)
			if target == "" {
				target = fmt.Sprintf("pid %d", ev.PID)
			}
			fatals = append(fatals, forensicAnomalyView{
				Badge:      signalName(ev.Signal),
				BadgeClass: "bad",
				Seq:        fmt.Sprintf("seq %d", ev.Seq),
				Comm:       defaultDash(ev.Comm),
				Summary:    fmt.Sprintf("%s fatal signal (%s)", ev.Kind, target),
				Detail:     fmt.Sprintf("pid %d/%d", ev.PID, ev.TGID),
			})
		case ev.ReturnCode < 0:
			negOther = append(negOther, forensicAnomalyView{
				Badge:      "ERROR",
				BadgeClass: "warn",
				Seq:        fmt.Sprintf("seq %d", ev.Seq),
				Comm:       defaultDash(ev.Comm),
				Summary:    fmt.Sprintf("%s %s", ev.Kind, defaultDash(ev.Target)),
				Detail:     formatReturnCode(ev.ReturnCode),
			})
		}
	}

	for _, fc := range in.FileChanges {
		status := strings.ToUpper(strings.TrimSpace(fc.Status))
		if status == "" {
			status = "MODIFIED"
		}
		if status != "ADDED" && status != "MODIFIED" && status != "REMOVED" {
			continue
		}
		cls := "warn"
		if status == "ADDED" {
			cls = "ok"
		} else if status == "REMOVED" {
			cls = "bad"
		}
		hash := shortHash(fc.HashB)
		if status == "REMOVED" {
			hash = shortHash(fc.HashA)
		}
		files = append(files, forensicAnomalyView{
			Badge:      status,
			BadgeClass: cls,
			Summary:    defaultDash(fc.Path),
			Detail:     "sha256 " + hash,
		})
	}

	// Pick one representative from each primary anomaly class first so the
	// compact card surfaces root-cause diversity (connect + signal + file diff),
	// then backfill remaining slots up to limit.
	var out []forensicAnomalyView
	pick := func(src *[]forensicAnomalyView) {
		if len(out) >= limit || len(*src) == 0 {
			return
		}
		out = append(out, (*src)[0])
		*src = (*src)[1:]
	}
	pick(&blocked)
	pick(&fatals)
	pick(&files)
	pick(&negOther)

	for _, bucket := range []*[]forensicAnomalyView{&blocked, &fatals, &files, &negOther} {
		for len(out) < limit && len(*bucket) > 0 {
			pick(bucket)
		}
	}
	return out
}

func collectTopAnomalies(in ForensicReportInput, limit int) []string {
	if limit <= 0 {
		return nil
	}
	ranked := make([]rankedAnomaly, 0)

	for _, ev := range in.Events {
		cat := eventCategory(ev.Kind)
		switch {
		case cat == "SIGNAL" && isFatalSignal(ev.Signal):
			ranked = append(ranked, rankedAnomaly{
				priority: 1,
				seq:      ev.Seq,
				text: fmt.Sprintf("seq %d · %s · %s (pid %d) received %s targeting %s",
					ev.Seq, escapeMDInline(ev.Kind), escapeMDInline(ev.Comm), ev.PID,
					signalName(ev.Signal), escapeMDInline(defaultDash(ev.Target))),
			})
		case cat == "CONNECT" && ev.ReturnCode < 0:
			target := defaultDash(ev.Target)
			if ev.Port > 0 {
				target = fmt.Sprintf("%s:%d", target, ev.Port)
			}
			ranked = append(ranked, rankedAnomaly{
				priority: 2,
				seq:      ev.Seq,
				text: fmt.Sprintf("seq %d · %s · %s (pid %d) → %s returned %s",
					ev.Seq, escapeMDInline(ev.Kind), escapeMDInline(ev.Comm), ev.PID,
					escapeMDInline(target), formatReturnCode(ev.ReturnCode)),
			})
		case ev.ReturnCode < 0:
			ranked = append(ranked, rankedAnomaly{
				priority: 3,
				seq:      ev.Seq,
				text: fmt.Sprintf("seq %d · %s · %s (pid %d) %s returned %s",
					ev.Seq, escapeMDInline(ev.Kind), escapeMDInline(ev.Comm), ev.PID,
					escapeMDInline(defaultDash(ev.Target)), formatReturnCode(ev.ReturnCode)),
			})
		}
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].priority != ranked[j].priority {
			return ranked[i].priority < ranked[j].priority
		}
		return ranked[i].seq < ranked[j].seq
	})

	out := make([]string, 0, min(limit, len(ranked)+2))
	for _, item := range ranked {
		if len(out) >= limit {
			break
		}
		out = append(out, item.text)
	}

	if len(out) < limit && strings.TrimSpace(in.EBPFError) != "" {
		out = append(out, "eBPF error: "+escapeMDInline(in.EBPFError))
	}
	if len(out) < limit && strings.TrimSpace(in.HealthB) != "" && classifyHealth(in.HealthB) == "bad" {
		out = append(out, "Health B degraded: "+escapeMDInline(in.HealthB))
	}
	return out
}

func eventCategory(kind string) string {
	u := strings.ToUpper(strings.TrimSpace(kind))
	switch {
	case strings.Contains(u, "EXEC"):
		return "EXECVE"
	case strings.Contains(u, "FILE") || strings.Contains(u, "WRITE") || strings.Contains(u, "OPEN"):
		return "FILE_WRITE"
	case strings.Contains(u, "CONNECT"):
		return "CONNECT"
	case strings.Contains(u, "SIGNAL") || strings.Contains(u, "KILL") || strings.HasPrefix(u, "SIG"):
		return "SIGNAL"
	default:
		return "OTHER"
	}
}

func categoryBadgeClass(cat string) string {
	switch cat {
	case "EXECVE":
		return "badge-cyan"
	case "FILE_WRITE":
		return "badge-amber"
	case "CONNECT":
		return "badge-emerald"
	case "SIGNAL":
		return "badge-rose"
	default:
		return ""
	}
}

func hasWord(s, tok string) bool {
	i := 0
	for {
		idx := strings.Index(s[i:], tok)
		if idx < 0 {
			return false
		}
		start := i + idx
		end := start + len(tok)
		leftOK := start == 0 || !isWordChar(s[start-1])
		rightOK := end == len(s) || !isWordChar(s[end])
		if leftOK && rightOK {
			return true
		}
		i = start + 1
	}
}

func isWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func classifyHealth(s string) string {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return ""
	}
	badTokens := []string{"fail", "failed", "error", "unhealthy", "down", "crash", "abort", "500", "502", "503", "refused", "timeout"}
	for _, tok := range badTokens {
		if hasWord(l, tok) {
			return "bad"
		}
	}
	warnTokens := []string{"degraded", "warn", "slow", "partial"}
	for _, tok := range warnTokens {
		if hasWord(l, tok) {
			return "warn"
		}
	}
	okTokens := []string{"ok", "healthy", "pass", "passed", "ready", "200", "up"}
	for _, tok := range okTokens {
		if hasWord(l, tok) {
			return "ok"
		}
	}
	return ""
}

func isFatalSignal(sig int32) bool {
	switch sig {
	case 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 13, 15, 24, 25, 31:
		return true
	default:
		return false
	}
}

func signalName(sig int32) string {
	switch sig {
	case 1:
		return "SIGHUP"
	case 2:
		return "SIGINT"
	case 3:
		return "SIGQUIT"
	case 4:
		return "SIGILL"
	case 5:
		return "SIGTRAP"
	case 6:
		return "SIGABRT"
	case 7:
		return "SIGBUS"
	case 8:
		return "SIGFPE"
	case 9:
		return "SIGKILL"
	case 10:
		return "SIGUSR1"
	case 11:
		return "SIGSEGV"
	case 12:
		return "SIGUSR2"
	case 13:
		return "SIGPIPE"
	case 14:
		return "SIGALRM"
	case 15:
		return "SIGTERM"
	case 17:
		return "SIGCHLD"
	case 18:
		return "SIGCONT"
	case 19:
		return "SIGSTOP"
	case 23:
		return "SIGURG"
	case 24:
		return "SIGXCPU"
	case 25:
		return "SIGXFSZ"
	case 31:
		return "SIGSYS"
	default:
		return fmt.Sprintf("SIG%d", sig)
	}
}

func formatReturnCode(rc int64) string {
	switch rc {
	case -1:
		return "-1 (EPERM)"
	case -2:
		return "-2 (ENOENT)"
	case -4:
		return "-4 (EINTR)"
	case -11:
		return "-11 (EAGAIN)"
	case -13:
		return "-13 (EACCES)"
	case -22:
		return "-22 (EINVAL)"
	case -32:
		return "-32 (EPIPE)"
	case -98:
		return "-98 (EADDRINUSE)"
	case -101:
		return "-101 (ENETUNREACH)"
	case -104:
		return "-104 (ECONNRESET)"
	case -110:
		return "-110 (ETIMEDOUT)"
	case -111:
		return "-111 (ECONNREFUSED)"
	case -113:
		return "-113 (EHOSTUNREACH)"
	case -512:
		return "-512 (ERESTARTSYS)"
	default:
		return fmt.Sprintf("%d", rc)
	}
}

func formatDeltaNS(ts, base uint64) string {
	if ts == 0 || base == 0 || ts < base {
		return "—"
	}
	diffNS := ts - base
	switch {
	case diffNS == 0:
		return "+0.000ms"
	case diffNS < 1_000_000:
		return fmt.Sprintf("+%.1fµs", float64(diffNS)/1_000.0)
	case diffNS < 1_000_000_000:
		return fmt.Sprintf("+%.3fms", float64(diffNS)/1_000_000.0)
	default:
		return fmt.Sprintf("+%.3fs", float64(diffNS)/1_000_000_000.0)
	}
}

func shortHash(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return "—"
	}
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func defaultDash(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "—"
	}
	return s
}

func escapeMDInline(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "\\`")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "[", "\\[")
	s = strings.ReplaceAll(s, "]", "\\]")
	return s
}

func escapeMDTableCell(s string) string {
	return escapeMDInline(s)
}

func sanitizeCodeSpan(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}

func backtickFence(content string, minLen int) string {
	maxRun := 0
	run := 0
	for i := 0; i < len(content); i++ {
		if content[i] == '`' {
			run++
			if run > maxRun {
				maxRun = run
			}
		} else {
			run = 0
		}
	}
	n := minLen
	if maxRun >= n {
		n = maxRun + 1
	}
	return strings.Repeat("`", n)
}
