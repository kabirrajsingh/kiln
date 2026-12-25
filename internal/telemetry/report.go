package telemetry

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// RunReport captures the full telemetry output for a single kiln run.
type RunReport struct {
	RunID           string            `json:"run_id"`
	Project         string            `json:"project"`
	Command         string            `json:"command,omitempty"`
	Status          string            `json:"status"`
	StartedAt       time.Time         `json:"started_at"`
	CompletedAt     time.Time         `json:"completed_at"`
	TotalDurationMS float64           `json:"total_duration_ms"`
	ParentRunID     string            `json:"parent_run_id,omitempty"`
	Stages          []StageResult     `json:"stages,omitempty"`
	Shards          []ShardResult     `json:"shards,omitempty"`
	CoW             *CoWSummary       `json:"cow,omitempty"`
	HookAudit       []HookAudit       `json:"hook_audit,omitempty"`
	Provenance      []ProvenanceEntry `json:"provenance,omitempty"`
	Attestation     any               `json:"attestation,omitempty"`
	Metadata        map[string]string `json:"metadata,omitempty"`
}

// StageResult records execution and caching metadata for one DAG stage.
type StageResult struct {
	Name        string    `json:"name"`
	CacheKey    string    `json:"cache_key"`
	ParentKey   string    `json:"parent_key,omitempty"`
	PointID     string    `json:"point_id,omitempty"`
	DiskID      string    `json:"disk_id,omitempty"`
	CacheHit    bool      `json:"cache_hit"`
	Pinned      bool      `json:"pinned"`
	DurationMS  float64   `json:"duration_ms"`
	StartedAt   time.Time `json:"started_at,omitempty"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
	ExitCode    int       `json:"exit_code"`
	Status      string    `json:"status"`
	SizeBytes   int64     `json:"size_bytes,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// ForkBreakdown records per-phase latency measurements for spawning a shard microVM.
type ForkBreakdown struct {
	Mode            string  `json:"mode"`
	NetMS           float64 `json:"net_ms"`
	DiskCopyMS      float64 `json:"disk_copy_ms"`
	CreateMachineMS float64 `json:"create_machine_ms"`
	WaitRunningMS   float64 `json:"wait_running_ms"`
	EgressMS        float64 `json:"egress_ms"`
	GuestReadyMS    float64 `json:"guest_ready_ms"`
	LeaseMS         float64 `json:"lease_ms"`
	PostBootMS      float64 `json:"post_boot_ms"`
	TotalForkMS     float64 `json:"total_fork_ms"`
}

// PolicyViolationSummary records a serializable summary of a runtime policy violation.
type PolicyViolationSummary struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	EventSeq uint64 `json:"event_seq"`
	Comm     string `json:"comm,omitempty"`
	Target   string `json:"target,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// ShardResult records execution, timing, and optional freeze metadata for one shard.
type ShardResult struct {
	Index            int                      `json:"index"`
	MachineID        string                   `json:"machine_id,omitempty"`
	PointID          string                   `json:"point_id,omitempty"`
	ParentKey        string                   `json:"parent_key,omitempty"`
	Status           string                   `json:"status"`
	ExitCode         int                      `json:"exit_code"`
	OffsetMS         float64                  `json:"offset_ms"`
	DurationMS       float64                  `json:"duration_ms"`
	ForkLatencyMS    float64                  `json:"fork_latency_ms,omitempty"`
	ForkBreakdown    *ForkBreakdown           `json:"fork_breakdown,omitempty"`
	Frozen           bool                     `json:"frozen,omitempty"`
	AttachCmd        string                   `json:"attach_cmd,omitempty"`
	Error            string                   `json:"error,omitempty"`
	RSSKB            uint64                   `json:"rss_kb,omitempty"`
	PSSKB            uint64                   `json:"pss_kb,omitempty"`
	HookMoments      []string                 `json:"hook_moments,omitempty"`
	PolicyPassed     *bool                    `json:"policy_passed,omitempty"`
	PolicyViolations []PolicyViolationSummary `json:"policy_violations,omitempty"`
	ArtifactHashes   map[string]string        `json:"artifact_hashes,omitempty"`
	BPFProgIDs       []uint32                 `json:"bpf_prog_ids,omitempty"`
}

// ProvenanceEntry records an egress/proxy audit event chained with HMAC digests.
type ProvenanceEntry struct {
	Seq              int64     `json:"seq"`
	RunID            string    `json:"run_id"`
	ShardIndex       *int      `json:"shard_index,omitempty"`
	Timestamp        time.Time `json:"timestamp"`
	Method           string    `json:"method"`
	Target           string    `json:"target"`
	StatusCode       int       `json:"status_code"`
	Decision         string    `json:"decision"`
	CacheStatus      string    `json:"cache_status,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	BytesTransferred int64     `json:"bytes_transferred,omitempty"`
	PrevHMAC         string    `json:"prev_hmac,omitempty"`
	HMAC             string    `json:"hmac,omitempty"`
}

// HookAudit records the result of a quiesce, scrub, or policy verification hook.
type HookAudit struct {
	Hook       string    `json:"hook"`
	Stage      string    `json:"stage,omitempty"`
	MachineID  string    `json:"machine_id,omitempty"`
	Action     string    `json:"action"`
	Passed     bool      `json:"passed"`
	DurationMS float64   `json:"duration_ms"`
	Detail     string    `json:"detail,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

// BenchmarkSummary aggregates cold vs. warm CI timing and CoW memory results.
type BenchmarkSummary struct {
	Name        string            `json:"name"`
	GeneratedAt time.Time         `json:"generated_at"`
	Iterations  int               `json:"iterations"`
	ColdTotalMS float64           `json:"cold_total_ms"`
	WarmTotalMS float64           `json:"warm_total_ms"`
	Speedup     float64           `json:"speedup"`
	ForkP50MS   float64           `json:"fork_p50_ms,omitempty"`
	ForkP95MS   float64           `json:"fork_p95_ms,omitempty"`
	ForkP99MS   float64           `json:"fork_p99_ms,omitempty"`
	SamplesMS   []float64         `json:"samples_ms,omitempty"`
	CoW         *CoWSummary       `json:"cow,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// WriteJSONAtomic marshals v as indented JSON and writes it atomically to path
// using a temp file in the destination directory followed by fsync and rename.
func WriteJSONAtomic(path string, v any) error {
	if path == "" {
		return fmt.Errorf("empty output path")
	}

	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory %q: %w", dir, err)
	}

	tmpFile, err := os.CreateTemp(dir, ".kiln-json-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp file %q: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp file %q: %w", tmpPath, err)
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %q to %q: %w", tmpPath, path, err)
	}

	cleanup = false
	return nil
}

// Median returns the 50th percentile of vals without mutating the input slice.
// It returns 0 for an empty slice.
func Median(vals []float64) float64 {
	return Percentile(vals, 50)
}

// Percentile returns the p-th percentile (0..100) of vals using linear
// interpolation without mutating the input slice. It returns 0 for an empty slice.
func Percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)

	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	if len(sorted) == 1 {
		return sorted[0]
	}

	rank := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	weight := rank - float64(lo)
	return sorted[lo] + weight*(sorted[hi]-sorted[lo])
}
