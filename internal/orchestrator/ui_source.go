package orchestrator

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kabirrajsingh/kiln/internal/dag"
	"github.com/kabirrajsingh/kiln/internal/telemetry"
	"github.com/kabirrajsingh/kiln/internal/ui"
)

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
	if u.Store == nil {
		return []ui.RunView{}, nil
	}
	runs, err := u.Store.ListRuns(ctx)
	if err != nil {
		return nil, err
	}
	if len(runs) > 50 {
		runs = runs[:50]
	}
	out := make([]ui.RunView, 0, len(runs))
	for _, r := range runs {
		rv := ui.RunView{
			RunID:      r.RunID,
			Project:    r.PipelineName,
			Status:     r.Status,
			StartedAt:  time.UnixMilli(r.StartedAt),
			DurationMS: float64(r.FinishedAt - r.StartedAt),
		}
		if r.FinishedAt > 0 {
			rv.CompletedAt = time.UnixMilli(r.FinishedAt)
		}
		if r.SummaryJSON != "" {
			var rep telemetry.RunReport
			if err := json.Unmarshal([]byte(r.SummaryJSON), &rep); err == nil {
				rv.DurationMS = rep.TotalDurationMS
				rv.CoW = rep.CoW
				var offset float64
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
				for _, sh := range rep.Shards {
					rv.Shards = append(rv.Shards, ui.ShardView{
						Index:         sh.Index,
						MachineID:     sh.MachineID,
						PointID:       sh.PointID,
						Status:        sh.Status,
						ExitCode:      sh.ExitCode,
						OffsetMS:      offset + sh.OffsetMS,
						DurationMS:    sh.DurationMS,
						ForkLatencyMS: sh.ForkLatencyMS,
						Frozen:        sh.Frozen,
						AttachCmd:     sh.AttachCmd,
						Error:         sh.Error,
						RSSKB:         sh.RSSKB,
						PSSKB:         sh.PSSKB,
					})
				}
			}
		}
		out = append(out, rv)
	}
	return out, nil
}

func (u *UIDataSource) Provenance(ctx context.Context, runID string) ([]ui.ProvenanceView, error) {
	if u.Store == nil {
		return []ui.ProvenanceView{}, nil
	}
	refs, err := u.Store.ListProvenance(ctx, runID)
	if err != nil {
		return nil, err
	}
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

func (u *UIDataSource) ResultsJSON(_ context.Context) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage)
	if u.ResultsDir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(u.ResultsDir)
	if err != nil {
		return out, nil
	}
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
	return out, nil
}
