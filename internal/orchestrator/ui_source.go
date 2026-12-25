package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kabirrajsingh/kiln/internal/dag"
	"github.com/kabirrajsingh/kiln/internal/telemetry"
	"github.com/kabirrajsingh/kiln/internal/ui"
)

// resultRunFiles lists known run report JSON artifacts in ResultsDir that should
// be surfaced in `kiln ui` when their run_id is not already stored in SQLite.
var resultRunFiles = []string{
	"kiln-p10-attack.json",
	"kiln-p10-clean.json",
	"kiln-p9-gha-run.json",
	"kiln-fork-1.json",
	"kiln-p4-run.json",
}

// UIDataSource bridges dag.Store + results/ JSON files into ui.DataSource.
type UIDataSource struct {
	Store      *dag.Store
	ResultsDir string
}

func (u *UIDataSource) DAGNodes(ctx context.Context) ([]ui.DAGNodeView, error) {
	if u.Store == nil {
		return []ui.DAGNodeView{}, nil
	}
	nodes, err := u.Store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ui.DAGNodeView, 0, len(nodes))
	for _, n := range nodes {
		status := "ready"
		if n.IsFailure {
			status = "failed"
		}
		out = append(out, ui.DAGNodeView{
			CacheKey:  n.CacheKey,
			ParentKey: n.ParentKey,
			StageName: n.StageName,
			PointID:   n.PointID,
			DiskID:    n.BootDiskID,
			SizeBytes: n.SizeBytes,
			HitCount:  n.HitCount,
			Pinned:    n.Pinned,
			Status:    status,
			Failed:    n.IsFailure,
			CreatedAt: time.UnixMilli(n.CreatedAt),
		})
	}
	return out, nil
}

func (u *UIDataSource) Runs(ctx context.Context) ([]ui.RunView, error) {
	out := make([]ui.RunView, 0)
	seen := make(map[string]bool)

	if u.Store != nil {
		runs, err := u.Store.ListRuns(ctx)
		if err != nil {
			return nil, err
		}
		if len(runs) > 50 {
			runs = runs[:50]
		}
		for _, r := range runs {
			rv := ui.RunView{
				RunID:      r.RunID,
				Project:    r.PipelineName,
				Status:     r.Status,
				StartedAt:  time.UnixMilli(r.StartedAt),
				DurationMS: float64(r.FinishedAt - r.StartedAt),
				Source:     "db",
			}
			if r.FinishedAt > 0 {
				rv.CompletedAt = time.UnixMilli(r.FinishedAt)
			}
			if r.SummaryJSON != "" {
				raw := []byte(r.SummaryJSON)
				var rep telemetry.RunReport
				if err := json.Unmarshal(raw, &rep); err == nil {
					rv = runViewFromReport(rep, raw, "db", rv)
				}
			}
			out = append(out, rv)
			if rv.RunID != "" {
				seen[rv.RunID] = true
			}
		}
	}

	if u.ResultsDir != "" {
		for _, name := range resultRunFiles {
			raw, err := os.ReadFile(filepath.Join(u.ResultsDir, name))
			if err != nil {
				continue
			}
			var rep telemetry.RunReport
			if err := json.Unmarshal(raw, &rep); err != nil || strings.TrimSpace(rep.RunID) == "" {
				continue
			}
			if seen[rep.RunID] {
				continue
			}
			rv := runViewFromReport(rep, raw, "results", ui.RunView{
				RunID:   rep.RunID,
				Project: rep.Project,
				Status:  rep.Status,
				Source:  "results",
			})
			out = append(out, rv)
			seen[rep.RunID] = true
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		pi := runSortPriority(out[i])
		pj := runSortPriority(out[j])
		if pi != pj {
			return pi > pj
		}
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.After(out[j].StartedAt)
		}
		return out[i].RunID < out[j].RunID
	})

	return out, nil
}

func runSortPriority(rv ui.RunView) int {
	hasViolation := false
	hasPolicy := false
	hasFrozen := false
	for _, sh := range rv.Shards {
		if len(sh.PolicyViolations) > 0 || (sh.PolicyPassed != nil && !*sh.PolicyPassed) {
			hasViolation = true
		}
		if sh.PolicyPassed != nil {
			hasPolicy = true
		}
		if sh.Frozen {
			hasFrozen = true
		}
	}
	switch {
	case hasViolation:
		return 3
	case len(rv.Attestation) > 0 || hasPolicy:
		return 2
	case hasFrozen:
		return 1
	default:
		return 0
	}
}

type rawRunExtras struct {
	Attestation json.RawMessage `json:"attestation"`
	Shards      []struct {
		Index      int      `json:"index"`
		BPFProgIDs []uint32 `json:"bpf_prog_ids"`
	} `json:"shards"`
}

type rawAttestationShards struct {
	Shards []struct {
		Index      int      `json:"index"`
		BPFProgIDs []uint32 `json:"bpf_prog_ids"`
	} `json:"shards"`
}

func runViewFromReport(rep telemetry.RunReport, raw []byte, source string, base ui.RunView) ui.RunView {
	rv := base
	if rep.RunID != "" {
		rv.RunID = rep.RunID
	}
	if rep.Project != "" {
		rv.Project = rep.Project
	}
	if rep.Status != "" {
		rv.Status = rep.Status
	}
	if !rep.StartedAt.IsZero() {
		rv.StartedAt = rep.StartedAt
	}
	if !rep.CompletedAt.IsZero() {
		rv.CompletedAt = rep.CompletedAt
	}
	rv.DurationMS = rep.TotalDurationMS
	rv.CoW = rep.CoW
	rv.Source = source
	if rep.Metadata != nil {
		rv.ForkMode = strings.TrimSpace(rep.Metadata["fork_mode"])
	}

	var extras rawRunExtras
	_ = json.Unmarshal(raw, &extras)
	if trimmed := bytes.TrimSpace(extras.Attestation); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		rv.Attestation = append(json.RawMessage(nil), trimmed...)
	} else if rep.Attestation != nil {
		if attBytes, err := json.Marshal(rep.Attestation); err == nil {
			if trimmed := bytes.TrimSpace(attBytes); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
				rv.Attestation = json.RawMessage(trimmed)
			}
		}
	}

	shardBPF := make(map[int][]uint32, len(extras.Shards))
	for _, sh := range extras.Shards {
		if len(sh.BPFProgIDs) > 0 {
			shardBPF[sh.Index] = append([]uint32(nil), sh.BPFProgIDs...)
		}
	}
	if len(rv.Attestation) > 0 {
		var attShards rawAttestationShards
		if err := json.Unmarshal(rv.Attestation, &attShards); err == nil {
			for _, sh := range attShards.Shards {
				if _, exists := shardBPF[sh.Index]; !exists && len(sh.BPFProgIDs) > 0 {
					shardBPF[sh.Index] = append([]uint32(nil), sh.BPFProgIDs...)
				}
			}
		}
	}

	var offset float64
	rv.Stages = nil
	rv.CacheHits = 0
	rv.CacheMisses = 0
	for _, st := range rep.Stages {
		if st.CacheHit {
			rv.CacheHits++
		} else {
			rv.CacheMisses++
		}
		rv.Stages = append(rv.Stages, ui.RunStageView{
			Name:       st.Name,
			PointID:    st.PointID,
			CacheHit:   st.CacheHit,
			OffsetMS:   offset,
			DurationMS: st.DurationMS,
			Status:     st.Status,
		})
		offset += st.DurationMS
	}
	rv.BuildDurationMS = offset

	rv.Shards = nil
	for _, sh := range rep.Shards {
		if rv.ForkMode == "" && sh.ForkBreakdown != nil && strings.TrimSpace(sh.ForkBreakdown.Mode) != "" {
			rv.ForkMode = strings.TrimSpace(sh.ForkBreakdown.Mode)
		}
		var pp *bool
		if sh.PolicyPassed != nil {
			v := *sh.PolicyPassed
			pp = &v
		}
		var viols []telemetry.PolicyViolationSummary
		if len(sh.PolicyViolations) > 0 {
			viols = append([]telemetry.PolicyViolationSummary(nil), sh.PolicyViolations...)
		}
		var hashes map[string]string
		if len(sh.ArtifactHashes) > 0 {
			hashes = make(map[string]string, len(sh.ArtifactHashes))
			for k, v := range sh.ArtifactHashes {
				hashes[k] = v
			}
		}
		var fb *telemetry.ForkBreakdown
		if sh.ForkBreakdown != nil {
			cp := *sh.ForkBreakdown
			fb = &cp
		}
		rv.Shards = append(rv.Shards, ui.ShardView{
			Index:            sh.Index,
			MachineID:        sh.MachineID,
			PointID:          sh.PointID,
			Status:           sh.Status,
			ExitCode:         sh.ExitCode,
			OffsetMS:         offset + sh.OffsetMS,
			DurationMS:       sh.DurationMS,
			ForkLatencyMS:    sh.ForkLatencyMS,
			ForkBreakdown:    fb,
			Frozen:           sh.Frozen,
			AttachCmd:        sh.AttachCmd,
			Error:            sh.Error,
			RSSKB:            sh.RSSKB,
			PSSKB:            sh.PSSKB,
			PolicyPassed:     pp,
			PolicyViolations: viols,
			ArtifactHashes:   hashes,
			BPFProgIDs:       shardBPF[sh.Index],
		})
	}

	return rv
}

func (u *UIDataSource) Provenance(ctx context.Context, runID string) ([]ui.ProvenanceView, error) {
	if u.Store != nil {
		refs, err := u.Store.ListProvenance(ctx, runID)
		if err != nil {
			return nil, err
		}
		if len(refs) > 0 {
			out := make([]ui.ProvenanceView, 0, len(refs))
			for _, ref := range refs {
				var pe ProvenanceRecord
				if err := json.Unmarshal([]byte(ref.EntryJSON), &pe); err != nil {
					continue
				}
				ts, _ := time.Parse(time.RFC3339Nano, pe.Timestamp)
				out = append(out, ui.ProvenanceView{
					Seq:         pe.Seq,
					RunID:       pe.RunID,
					Timestamp:   ts,
					Method:      pe.Method,
					Target:      pe.Path,
					StatusCode:  pe.Status,
					Allowed:     pe.Status < 400,
					CacheStatus: pe.CacheStatus,
					Reason:      pe.Reason,
					PrevHMAC:    pe.PrevHash,
					HMAC:        pe.EntryHash,
				})
			}
			return out, nil
		}
	}

	if u.ResultsDir != "" && strings.TrimSpace(runID) != "" {
		for _, name := range resultRunFiles {
			raw, err := os.ReadFile(filepath.Join(u.ResultsDir, name))
			if err != nil {
				continue
			}
			var rep telemetry.RunReport
			if err := json.Unmarshal(raw, &rep); err != nil || rep.RunID != runID {
				continue
			}
			out := make([]ui.ProvenanceView, 0, len(rep.Provenance))
			for _, pe := range rep.Provenance {
				allowed := pe.StatusCode < 400 && !strings.EqualFold(pe.Decision, "DENY")
				out = append(out, ui.ProvenanceView{
					Seq:         pe.Seq,
					RunID:       pe.RunID,
					ShardIndex:  pe.ShardIndex,
					Timestamp:   pe.Timestamp,
					Method:      pe.Method,
					Target:      pe.Target,
					StatusCode:  pe.StatusCode,
					Allowed:     allowed,
					CacheStatus: pe.CacheStatus,
					Reason:      pe.Reason,
					PrevHMAC:    pe.PrevHMAC,
					HMAC:        pe.HMAC,
				})
			}
			return out, nil
		}
	}

	return []ui.ProvenanceView{}, nil
}

func (u *UIDataSource) ResultsJSON(_ context.Context) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage)
	if u.ResultsDir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(u.ResultsDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(u.ResultsDir, e.Name()))
			if err != nil {
				continue
			}
			if json.Valid(raw) {
				out[e.Name()] = json.RawMessage(raw)
			}
		}
	}
	if _, exists := out["supply-chain-attestation.json"]; !exists {
		fallbackPath := filepath.Join(filepath.Dir(u.ResultsDir), "docs", "supply-chain-attestation.json")
		if raw, err := os.ReadFile(fallbackPath); err == nil && json.Valid(raw) {
			out["supply-chain-attestation.json"] = json.RawMessage(raw)
		}
	}
	return out, nil
}
