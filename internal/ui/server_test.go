package ui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kabirrajsingh/kiln/internal/telemetry"
)

type fakeDataSource struct {
	nodes    []DAGNodeView
	runs     []RunView
	prov     map[string][]ProvenanceView
	results  map[string]json.RawMessage
	nodesErr error
	runsErr  error
	provErr  error
	resErr   error
}

func (f *fakeDataSource) DAGNodes(context.Context) ([]DAGNodeView, error) {
	if f.nodesErr != nil {
		return nil, f.nodesErr
	}
	return f.nodes, nil
}

func (f *fakeDataSource) Runs(context.Context) ([]RunView, error) {
	if f.runsErr != nil {
		return nil, f.runsErr
	}
	return f.runs, nil
}

func (f *fakeDataSource) Provenance(_ context.Context, runID string) ([]ProvenanceView, error) {
	if f.provErr != nil {
		return nil, f.provErr
	}
	if f.prov == nil {
		return nil, nil
	}
	return f.prov[runID], nil
}

func (f *fakeDataSource) ResultsJSON(context.Context) (map[string]json.RawMessage, error) {
	if f.resErr != nil {
		return nil, f.resErr
	}
	return f.results, nil
}

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func sampleFakeSource() *fakeDataSource {
	now := time.Date(2026, 12, 25, 9, 50, 0, 0, time.UTC)
	return &fakeDataSource{
		nodes: []DAGNodeView{
			{
				CacheKey:   "sha256:root-deps",
				StageName:  "deps",
				PointID:    "pt_deps001",
				DiskID:     "dsk_001",
				SizeBytes:  128 * 1024 * 1024,
				HitCount:   5,
				Pinned:     true,
				Status:     "HIT",
				DurationMS: 420,
				CreatedAt:  now,
			},
			{
				CacheKey:   "sha256:build-01",
				ParentKey:  "sha256:root-deps",
				StageName:  `build<script>alert("x")</script>`,
				PointID:    "pt_build01",
				DiskID:     "dsk_002",
				SizeBytes:  256 * 1024 * 1024,
				HitCount:   3,
				Pinned:     true,
				Status:     "HIT",
				DurationMS: 950,
				CreatedAt:  now,
			},
			{
				CacheKey:   "sha256:shard-2-fail",
				ParentKey:  "sha256:build-01",
				StageName:  "shard-2",
				PointID:    "pt_sh2fail",
				HitCount:   0,
				Status:     "FAILED",
				Failed:     true,
				DurationMS: 610,
				CreatedAt:  now,
			},
		},
		runs: []RunView{
			{
				RunID:           "run_20261225_01",
				Project:         "stateful-service-ci",
				Status:          "FAILED",
				StartedAt:       now,
				DurationMS:      1850,
				BaselineColdMS:  7600,
				BuildDurationMS: 400,
				HMACValid:       boolPtr(true),
				ForkMode:        "pipelined",
				Source:          "results",
				Attestation:     json.RawMessage(`{"version":"kiln.attestation/v1","signing_alg":"ed25519-dsse","key_id":"k1","policy_passed":false,"artifacts_reproducible":true,"kernel_release":"6.18.66","bpf_prog_ids":[2,3,4],"statement_sha256":"abc123","policy_sha256":"def456","provenance_chain_head":"deadbeef"}`),
				Shards: []ShardView{
					{
						Index:          0,
						MachineID:      "mch_aa01",
						Status:         "PASS",
						ExitCode:       0,
						OffsetMS:       400,
						DurationMS:     1200,
						ForkLatencyMS:  38,
						PolicyPassed:   boolPtr(true),
						BPFProgIDs:     []uint32{2, 3, 4},
						ArtifactHashes: map[string]string{"dist/release.bin": "af3f3cbf"},
						ForkBreakdown: &telemetry.ForkBreakdown{
							Mode:            "pipelined",
							NetMS:           2,
							DiskCopyMS:      3,
							CreateMachineMS: 4,
							WaitRunningMS:   20,
							PostBootMS:      9,
							TotalForkMS:     38,
						},
					},
					{
						Index:         2,
						MachineID:     "mch_cc03",
						PointID:       "pt_sh2fail",
						Status:        "POLICY_VIOLATION",
						ExitCode:      1,
						OffsetMS:      400,
						DurationMS:    1450,
						ForkLatencyMS: 41,
						Frozen:        true,
						Error:         "<img src=x onerror=alert(1)>",
						PolicyPassed:  boolPtr(false),
						BPFProgIDs:    []uint32{2, 3, 4},
						PolicyViolations: []telemetry.PolicyViolationSummary{
							{
								Rule:     "unauthorized_connect",
								Severity: "critical",
								EventSeq: 57,
								Comm:     "wget<script>alert(9)</script>",
								Target:   "1.1.1.1",
								Detail:   `blocked <img src=x onerror=alert(2)>`,
							},
						},
						ArtifactHashes: map[string]string{"dist/release.bin": "af3f3cbf"},
					},
				},
				CoW: &telemetry.CoWSummary{
					ShardCount:     4,
					TotalRSSKB:     1048576,
					TotalPSSKB:     393216,
					TotalSharedKB:  786432,
					TotalPrivateKB: 262144,
					DedupRatio:     float64(1048576) / float64(393216),
					SavedKB:        1048576 - 393216,
				},
			},
		},
		prov: map[string][]ProvenanceView{
			"run_20261225_01": {
				{
					Seq:         1,
					RunID:       "run_20261225_01",
					ShardIndex:  intPtr(0),
					Timestamp:   now,
					Method:      "GET",
					Target:      "http://upstream/v1/proxy/upstream/pkg.tar.gz",
					StatusCode:  200,
					Allowed:     true,
					CacheStatus: "HIT",
					HMAC:        "abcdef1234567890",
					ChainValid:  boolPtr(true),
				},
				{
					Seq:         2,
					RunID:       "run_20261225_01",
					ShardIndex:  intPtr(2),
					Timestamp:   now,
					Method:      "POST",
					Target:      "https://evil.example/<script>alert(1)</script>",
					StatusCode:  403,
					Allowed:     false,
					CacheStatus: "FORK_LEASE_DENIED",
					Reason:      "fork lease forbids mutating egress",
					HMAC:        "1234567890abcdef",
					ChainValid:  boolPtr(true),
				},
			},
		},
		results: map[string]json.RawMessage{
			"bench.json": json.RawMessage(`{"name":"stateful-service-ci","speedup":4.1}`),
		},
	}
}

func TestIndexAndStaticEmbeddingAndSecurity(t *testing.T) {
	h := NewHandler(sampleFakeSource())

	// GET /
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET / Content-Type = %q, want text/html", ct)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing X-Content-Type-Options: nosniff")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("missing X-Frame-Options: DENY")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("unexpected CSP header: %q", csp)
	}

	html := rec.Body.String()
	for _, want := range []string{
		"dag-svg",
		"waterfall-svg",
		"cow-svg",
		"policy-shard-pills",
		"policy-viol-tbody",
		"policy-art-tbody",
		"attestation-grid",
		"fork-svg",
		"scaling-svg",
		"scaling-tbody",
		"debugger-body",
		"prov-tbody",
		"/static/app.js",
		"/static/style.css",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing expected marker %q", want)
		}
	}
	for _, forbidden := range []string{"onclick=", "onerror=", "onload=", "style="} {
		if strings.Contains(strings.ToLower(html), forbidden) {
			t.Errorf("index.html contains forbidden inline attribute %q", forbidden)
		}
	}

	// GET /static/app.js
	jsReq := httptest.NewRequest(http.MethodGet, "/static/app.js", nil)
	jsRec := httptest.NewRecorder()
	h.ServeHTTP(jsRec, jsReq)
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET /static/app.js status = %d, want 200", jsRec.Code)
	}
	if ct := jsRec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("app.js Content-Type = %q, want javascript", ct)
	}
	js := jsRec.Body.String()
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
		if strings.Contains(js, sink) {
			t.Errorf("app.js contains unsafe DOM sink %q", sink)
		}
	}

	// GET /static/style.css
	cssReq := httptest.NewRequest(http.MethodGet, "/static/style.css", nil)
	cssRec := httptest.NewRecorder()
	h.ServeHTTP(cssRec, cssReq)
	if cssRec.Code != http.StatusOK {
		t.Fatalf("GET /static/style.css status = %d, want 200", cssRec.Code)
	}
	if ct := cssRec.Header().Get("Content-Type"); !strings.Contains(ct, "text/css") {
		t.Errorf("style.css Content-Type = %q, want text/css", ct)
	}

	// Missing asset / directory traversal should never expose files.
	for _, p := range []string{"/static/", "/static/nonexistent.js", "/static/%2e%2e/server.go"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, p, nil))
		if r.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", p, r.Code)
		}
	}
	// Go's ServeMux canonicalizes raw dot-dot segments via 307 redirect to /server.go, which 404s.
	trav := httptest.NewRecorder()
	h.ServeHTTP(trav, httptest.NewRequest(http.MethodGet, "/static/../server.go", nil))
	if trav.Code == http.StatusTemporaryRedirect || trav.Code == http.StatusMovedPermanently {
		loc := trav.Header().Get("Location")
		follow := httptest.NewRecorder()
		h.ServeHTTP(follow, httptest.NewRequest(http.MethodGet, loc, nil))
		if follow.Code != http.StatusNotFound {
			t.Errorf("followed traversal redirect %s -> %d, want 404", loc, follow.Code)
		}
	} else if trav.Code != http.StatusNotFound {
		t.Errorf("GET /static/../server.go status = %d, want 404 or redirect to 404", trav.Code)
	}
}

func TestAPIEndpointsAndXSSEscaping(t *testing.T) {
	h := NewHandler(sampleFakeSource())

	// /healthz
	hz := httptest.NewRecorder()
	h.ServeHTTP(hz, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hz.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", hz.Code)
	}
	if !strings.HasPrefix(hz.Header().Get("Content-Type"), "application/json") {
		t.Errorf("/healthz Content-Type = %q", hz.Header().Get("Content-Type"))
	}

	// /api/overview
	ovRec := httptest.NewRecorder()
	h.ServeHTTP(ovRec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if ovRec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status = %d, want 200", ovRec.Code)
	}
	if !strings.HasPrefix(ovRec.Header().Get("Content-Type"), "application/json") {
		t.Errorf("/api/overview Content-Type = %q", ovRec.Header().Get("Content-Type"))
	}
	if ovRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("/api/overview missing nosniff header")
	}

	raw := ovRec.Body.String()
	// Go's JSON encoder must escape raw HTML tags to prevent JSON-sniffing XSS.
	if strings.Contains(raw, "<script>") || strings.Contains(raw, "<img ") {
		t.Fatalf("API JSON response leaked unescaped HTML tags: %s", raw)
	}
	if !strings.Contains(raw, `\u003cscript\u003e`) {
		t.Errorf("expected HTML-escaped script tag in JSON output")
	}

	var ov OverviewResponse
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if len(ov.DAGNodes) != 3 {
		t.Errorf("DAGNodes len = %d, want 3", len(ov.DAGNodes))
	}
	if len(ov.Runs) != 1 || ov.SelectedRunID != "run_20261225_01" {
		t.Errorf("unexpected runs/selected_run_id: %+v / %q", ov.Runs, ov.SelectedRunID)
	}
	if len(ov.Provenance) != 2 {
		t.Errorf("Provenance len = %d, want 2", len(ov.Provenance))
	}
	if ov.HMACChainValid == nil || !*ov.HMACChainValid {
		t.Errorf("HMACChainValid = %v, want true", ov.HMACChainValid)
	}
	if _, ok := ov.Results["bench.json"]; !ok {
		t.Errorf("missing bench.json in overview results")
	}
	if len(ov.Runs) == 1 {
		r := ov.Runs[0]
		if r.ForkMode != "pipelined" || r.Source != "results" {
			t.Errorf("unexpected run v4 fields: fork_mode=%q source=%q", r.ForkMode, r.Source)
		}
		if len(r.Attestation) == 0 || !strings.Contains(string(r.Attestation), "ed25519-dsse") {
			t.Errorf("expected attestation JSON on run, got %s", string(r.Attestation))
		}
		if len(r.Shards) != 2 || r.Shards[0].ForkBreakdown == nil || r.Shards[0].ForkBreakdown.WaitRunningMS != 20 {
			t.Errorf("expected fork_breakdown on shard 0, got %+v", r.Shards)
		}
		if r.Shards[1].PolicyPassed == nil || *r.Shards[1].PolicyPassed {
			t.Errorf("expected policy_passed=false on shard 1")
		}
		if len(r.Shards[1].PolicyViolations) != 1 || r.Shards[1].PolicyViolations[0].Rule != "unauthorized_connect" {
			t.Errorf("unexpected policy_violations: %+v", r.Shards[1].PolicyViolations)
		}
		if len(r.Shards[1].BPFProgIDs) != 3 || r.Shards[1].ArtifactHashes["dist/release.bin"] != "af3f3cbf" {
			t.Errorf("unexpected bpf_prog_ids/artifact_hashes on shard 1: %+v", r.Shards[1])
		}
	}

	// /api/dag
	dagRec := httptest.NewRecorder()
	h.ServeHTTP(dagRec, httptest.NewRequest(http.MethodGet, "/api/dag", nil))
	if dagRec.Code != http.StatusOK || !strings.Contains(dagRec.Body.String(), "pt_deps001") {
		t.Errorf("GET /api/dag failed: code=%d body=%s", dagRec.Code, dagRec.Body.String())
	}

	// /api/runs
	runsRec := httptest.NewRecorder()
	h.ServeHTTP(runsRec, httptest.NewRequest(http.MethodGet, "/api/runs", nil))
	if runsRec.Code != http.StatusOK || !strings.Contains(runsRec.Body.String(), "run_20261225_01") {
		t.Errorf("GET /api/runs failed: code=%d body=%s", runsRec.Code, runsRec.Body.String())
	}

	// /api/provenance?run_id=...
	provRec := httptest.NewRecorder()
	h.ServeHTTP(provRec, httptest.NewRequest(http.MethodGet, "/api/provenance?run_id=run_20261225_01", nil))
	if provRec.Code != http.StatusOK || !strings.Contains(provRec.Body.String(), "FORK_LEASE_DENIED") {
		t.Errorf("GET /api/provenance failed: code=%d body=%s", provRec.Code, provRec.Body.String())
	}

	// /api/results
	resRec := httptest.NewRecorder()
	h.ServeHTTP(resRec, httptest.NewRequest(http.MethodGet, "/api/results", nil))
	if resRec.Code != http.StatusOK || !strings.Contains(resRec.Body.String(), "bench.json") {
		t.Errorf("GET /api/results failed: code=%d body=%s", resRec.Code, resRec.Body.String())
	}
}

func TestNilSourceAndErrors(t *testing.T) {
	// nil DataSource returns empty arrays/objects cleanly.
	h := NewHandler(nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview with nil source = %d, want 200", rec.Code)
	}
	var ov OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if ov.DAGNodes == nil || ov.Runs == nil || ov.Provenance == nil || ov.Results == nil {
		t.Errorf("expected non-nil empty collections, got %+v", ov)
	}

	// DataSource errors return 500 JSON errors.
	cases := []struct {
		name string
		path string
		src  *fakeDataSource
	}{
		{"dag error", "/api/dag", &fakeDataSource{nodesErr: errors.New("boom")}},
		{"runs error", "/api/runs", &fakeDataSource{runsErr: errors.New("boom")}},
		{"prov error", "/api/provenance?run_id=r1", &fakeDataSource{provErr: errors.New("boom")}},
		{"results error", "/api/results", &fakeDataSource{resErr: errors.New("boom")}},
		{"overview dag error", "/api/overview", &fakeDataSource{nodesErr: errors.New("boom")}},
		{"overview runs error", "/api/overview", &fakeDataSource{runsErr: errors.New("boom")}},
		{"overview prov error", "/api/overview", &fakeDataSource{runs: []RunView{{RunID: "r1"}}, provErr: errors.New("boom")}},
		{"overview results error", "/api/overview", &fakeDataSource{resErr: errors.New("boom")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRecorder()
			NewHandler(tc.src).ServeHTTP(r, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if r.Code != http.StatusInternalServerError {
				t.Errorf("code = %d, want 500", r.Code)
			}
			if !strings.HasPrefix(r.Header().Get("Content-Type"), "application/json") {
				t.Errorf("error Content-Type = %q, want application/json", r.Header().Get("Content-Type"))
			}
		})
	}
}

func TestListenAndServeGracefulShutdown(t *testing.T) {
	// Reserve an ephemeral port and release it so ListenAndServe can bind it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ListenAndServe(ctx, addr, sampleFakeSource())
	}()

	var resp *http.Response
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		resp, err = http.Get("http://" + addr + "/healthz")
		if err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("server did not start on %s: %v", addr, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "ok") {
		cancel()
		t.Fatalf("unexpected /healthz response: %d %s", resp.StatusCode, string(body))
	}

	cancel()
	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			t.Fatalf("ListenAndServe returned unexpected error on shutdown: %v", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ListenAndServe did not shut down after context cancellation")
	}
}
