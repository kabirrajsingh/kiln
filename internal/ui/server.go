package ui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/kabirrajsingh/kiln/internal/telemetry"
)

//go:embed static/*
var staticFS embed.FS

// DataSource decouples the web dashboard from internal storage/DAG implementations.
type DataSource interface {
	DAGNodes(ctx context.Context) ([]DAGNodeView, error)
	Runs(ctx context.Context) ([]RunView, error)
	Provenance(ctx context.Context, runID string) ([]ProvenanceView, error)
	ResultsJSON(ctx context.Context) (map[string]json.RawMessage, error)
}

// DAGNodeView describes a single Point Merkle DAG node rendered by the console.
type DAGNodeView struct {
	CacheKey   string    `json:"cache_key"`
	ParentKey  string    `json:"parent_key,omitempty"`
	StageName  string    `json:"stage_name"`
	PointID    string    `json:"point_id"`
	DiskID     string    `json:"disk_id,omitempty"`
	SizeBytes  int64     `json:"size_bytes,omitempty"`
	HitCount   int       `json:"hit_count"`
	Pinned     bool      `json:"pinned"`
	Status     string    `json:"status"`
	Failed     bool      `json:"failed,omitempty"`
	DurationMS float64   `json:"duration_ms,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

// RunStageView describes one stage timeline bar inside a run waterfall.
type RunStageView struct {
	Name       string  `json:"name"`
	PointID    string  `json:"point_id,omitempty"`
	CacheHit   bool    `json:"cache_hit"`
	OffsetMS   float64 `json:"offset_ms"`
	DurationMS float64 `json:"duration_ms"`
	Status     string  `json:"status"`
}

// ShardView describes one forked parallel shard inside a run waterfall.
type ShardView struct {
	Index            int                                `json:"index"`
	MachineID        string                             `json:"machine_id,omitempty"`
	PointID          string                             `json:"point_id,omitempty"`
	Status           string                             `json:"status"`
	ExitCode         int                                `json:"exit_code"`
	OffsetMS         float64                            `json:"offset_ms"`
	DurationMS       float64                            `json:"duration_ms"`
	ForkLatencyMS    float64                            `json:"fork_latency_ms,omitempty"`
	ForkBreakdown    *telemetry.ForkBreakdown           `json:"fork_breakdown,omitempty"`
	Frozen           bool                               `json:"frozen,omitempty"`
	AttachCmd        string                             `json:"attach_cmd,omitempty"`
	Error            string                             `json:"error,omitempty"`
	RSSKB            uint64                             `json:"rss_kb,omitempty"`
	PSSKB            uint64                             `json:"pss_kb,omitempty"`
	PolicyPassed     *bool                              `json:"policy_passed,omitempty"`
	PolicyViolations []telemetry.PolicyViolationSummary `json:"policy_violations,omitempty"`
	ArtifactHashes   map[string]string                  `json:"artifact_hashes,omitempty"`
	BPFProgIDs       []uint32                           `json:"bpf_prog_ids,omitempty"`
}

// RunView describes a kiln execution with optional waterfall and CoW telemetry.
type RunView struct {
	RunID           string                `json:"run_id"`
	Project         string                `json:"project,omitempty"`
	Status          string                `json:"status"`
	StartedAt       time.Time             `json:"started_at,omitempty"`
	CompletedAt     time.Time             `json:"completed_at,omitempty"`
	DurationMS      float64               `json:"duration_ms"`
	BaselineColdMS  float64               `json:"baseline_cold_ms,omitempty"`
	BuildDurationMS float64               `json:"build_duration_ms,omitempty"`
	CacheHits       int                   `json:"cache_hits,omitempty"`
	CacheMisses     int                   `json:"cache_misses,omitempty"`
	Stages          []RunStageView        `json:"stages,omitempty"`
	Shards          []ShardView           `json:"shards,omitempty"`
	CoW             *telemetry.CoWSummary `json:"cow,omitempty"`
	HMACValid       *bool                 `json:"hmac_valid,omitempty"`
	Attestation     json.RawMessage       `json:"attestation,omitempty"`
	ForkMode        string                `json:"fork_mode,omitempty"`
	Source          string                `json:"source,omitempty"`
}

// ProvenanceView describes a single egress/proxy audit record for a run.
type ProvenanceView struct {
	Seq         int64     `json:"seq"`
	RunID       string    `json:"run_id"`
	ShardIndex  *int      `json:"shard_index,omitempty"`
	Timestamp   time.Time `json:"timestamp,omitempty"`
	Method      string    `json:"method"`
	Target      string    `json:"target"`
	StatusCode  int       `json:"status_code"`
	Allowed     bool      `json:"allowed"`
	CacheStatus string    `json:"cache_status,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	PrevHMAC    string    `json:"prev_hmac,omitempty"`
	HMAC        string    `json:"hmac,omitempty"`
	ChainValid  *bool     `json:"chain_valid,omitempty"`
}

// OverviewResponse is the combined JSON payload returned by GET /api/overview.
type OverviewResponse struct {
	GeneratedAt    time.Time                  `json:"generated_at"`
	SelectedRunID  string                     `json:"selected_run_id,omitempty"`
	DAGNodes       []DAGNodeView              `json:"dag_nodes"`
	Runs           []RunView                  `json:"runs"`
	Provenance     []ProvenanceView           `json:"provenance"`
	Results        map[string]json.RawMessage `json:"results"`
	HMACChainValid *bool                      `json:"hmac_chain_valid,omitempty"`
}

type emptyDataSource struct{}

func (emptyDataSource) DAGNodes(context.Context) ([]DAGNodeView, error) {
	return []DAGNodeView{}, nil
}
func (emptyDataSource) Runs(context.Context) ([]RunView, error) {
	return []RunView{}, nil
}
func (emptyDataSource) Provenance(context.Context, string) ([]ProvenanceView, error) {
	return []ProvenanceView{}, nil
}
func (emptyDataSource) ResultsJSON(context.Context) (map[string]json.RawMessage, error) {
	return map[string]json.RawMessage{}, nil
}

type server struct {
	src DataSource
}

// NewHandler constructs an http.Handler serving the embedded dark systems console
// and its JSON API endpoints.
func NewHandler(src DataSource) http.Handler {
	if src == nil {
		src = emptyDataSource{}
	}
	s := &server{src: src}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /static/{file...}", s.handleStatic)
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("GET /api/dag", s.handleDAG)
	mux.HandleFunc("GET /api/runs", s.handleRuns)
	mux.HandleFunc("GET /api/provenance", s.handleProvenance)
	mux.HandleFunc("GET /api/results", s.handleResults)
	return mux
}

// ListenAndServe binds addr and serves the dashboard until ctx is canceled.
func ListenAndServe(ctx context.Context, addr string, src DataSource) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %q: %w", addr, err)
	}

	httpSrv := &http.Server{
		Handler:           NewHandler(src),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	err = httpSrv.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve ui: %w", err)
	}
	<-shutdownDone
	return nil
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	data, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "dashboard asset unavailable", http.StatusInternalServerError)
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *server) handleStatic(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(path.Clean("/"+r.PathValue("file")), "/")
	if rel == "" || strings.Contains(rel, "..") {
		http.NotFound(w, r)
		return
	}
	fullPath := "static/" + rel
	info, err := fs.Stat(staticFS, fullPath)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	data, err := staticFS.ReadFile(fullPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	contentType := mime.TypeByExtension(path.Ext(rel))
	if contentType == "" {
		switch path.Ext(rel) {
		case ".js":
			contentType = "application/javascript; charset=utf-8"
		case ".css":
			contentType = "text/css; charset=utf-8"
		case ".svg":
			contentType = "image/svg+xml"
		default:
			contentType = "application/octet-stream"
		}
	}
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	nodes, err := s.src.DAGNodes(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load DAG nodes")
		return
	}
	if nodes == nil {
		nodes = []DAGNodeView{}
	}

	runs, err := s.src.Runs(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load runs")
		return
	}
	if runs == nil {
		runs = []RunView{}
	}

	selectedRunID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if selectedRunID == "" && len(runs) > 0 {
		selectedRunID = runs[0].RunID
	}

	prov, err := s.src.Provenance(ctx, selectedRunID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load provenance")
		return
	}
	if prov == nil {
		prov = []ProvenanceView{}
	}

	results, err := s.src.ResultsJSON(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load results")
		return
	}
	if results == nil {
		results = map[string]json.RawMessage{}
	}

	resp := OverviewResponse{
		GeneratedAt:    time.Now().UTC(),
		SelectedRunID:  selectedRunID,
		DAGNodes:       nodes,
		Runs:           runs,
		Provenance:     prov,
		Results:        results,
		HMACChainValid: deriveHMACChainStatus(runs, selectedRunID, prov),
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleDAG(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.src.DAGNodes(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load DAG nodes")
		return
	}
	if nodes == nil {
		nodes = []DAGNodeView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"dag_nodes": nodes})
}

func (s *server) handleRuns(w http.ResponseWriter, r *http.Request) {
	runs, err := s.src.Runs(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load runs")
		return
	}
	if runs == nil {
		runs = []RunView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *server) handleProvenance(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	prov, err := s.src.Provenance(r.Context(), runID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load provenance")
		return
	}
	if prov == nil {
		prov = []ProvenanceView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":     runID,
		"provenance": prov,
	})
}

func (s *server) handleResults(w http.ResponseWriter, r *http.Request) {
	results, err := s.src.ResultsJSON(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load results")
		return
	}
	if results == nil {
		results = map[string]json.RawMessage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func deriveHMACChainStatus(runs []RunView, selectedRunID string, prov []ProvenanceView) *bool {
	for _, run := range runs {
		if run.RunID == selectedRunID && run.HMACValid != nil {
			v := *run.HMACValid
			return &v
		}
	}
	if len(prov) == 0 {
		return nil
	}
	allSet := true
	allValid := true
	for _, entry := range prov {
		if entry.ChainValid == nil {
			allSet = false
			continue
		}
		if !*entry.ChainValid {
			f := false
			return &f
		}
	}
	if !allSet {
		return nil
	}
	return &allValid
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
