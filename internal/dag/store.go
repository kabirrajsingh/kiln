package dag

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a requested DAG node or run does not exist.
var ErrNotFound = errors.New("dag: not found")

// DAGNode represents a single cached or frozen stage/shard Point in the Merkle DAG.
type DAGNode struct {
	CacheKey   string
	StageName  string
	ParentKey  string
	PointID    string
	BootDiskID string
	Pinned     bool
	IsFailure  bool
	RunID      string
	ShardIdx   int
	HitCount   int
	SizeBytes  int64
	CreatedAt  int64
	LastUsedAt int64
}

// RunRecord represents a persisted kiln pipeline run.
type RunRecord struct {
	RunID        string
	PipelineName string
	GitSHA       string
	Status       string
	StartedAt    int64
	FinishedAt   int64
	SummaryJSON  string
}

// ShardRecord represents the persisted outcome of a single forked test shard.
type ShardRecord struct {
	ID                int64
	RunID             string
	ShardIdx          int
	MachineID         string
	Status            string
	ExitCode          int
	ForkMS            int64
	ExecMS            int64
	FailurePointID    string
	FailureBootDiskID string
	ShardNonce        string
	StdoutTail        string
}

// ProvenanceRef represents a single sequenced provenance audit record for a run.
type ProvenanceRef struct {
	RunID     string
	Seq       int64
	EntryJSON string
}

// Store is a pure-Go SQLite WAL persistence layer for DAG nodes, runs, shards,
// and provenance entries.
type Store struct {
	db *sql.DB
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS dag_nodes (
	cache_key    TEXT PRIMARY KEY,
	stage_name   TEXT NOT NULL,
	parent_key   TEXT NOT NULL DEFAULT '',
	point_id     TEXT NOT NULL DEFAULT '',
	boot_disk_id TEXT NOT NULL DEFAULT '',
	pinned       INTEGER NOT NULL DEFAULT 0,
	is_failure   INTEGER NOT NULL DEFAULT 0,
	run_id       TEXT NOT NULL DEFAULT '',
	shard_idx    INTEGER NOT NULL DEFAULT -1,
	hit_count    INTEGER NOT NULL DEFAULT 0,
	size_bytes   INTEGER NOT NULL DEFAULT 0,
	created_at   INTEGER NOT NULL,
	last_used_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dag_nodes_parent_key ON dag_nodes(parent_key);
CREATE INDEX IF NOT EXISTS idx_dag_nodes_last_used  ON dag_nodes(last_used_at DESC);

CREATE TABLE IF NOT EXISTS runs (
	run_id        TEXT PRIMARY KEY,
	pipeline_name TEXT NOT NULL,
	git_sha       TEXT NOT NULL DEFAULT '',
	status        TEXT NOT NULL,
	started_at    INTEGER NOT NULL,
	finished_at   INTEGER NOT NULL DEFAULT 0,
	summary_json  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS shards (
	id                   INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id               TEXT NOT NULL,
	shard_idx            INTEGER NOT NULL,
	machine_id           TEXT NOT NULL DEFAULT '',
	status               TEXT NOT NULL,
	exit_code            INTEGER NOT NULL DEFAULT 0,
	fork_ms              INTEGER NOT NULL DEFAULT 0,
	exec_ms              INTEGER NOT NULL DEFAULT 0,
	failure_point_id     TEXT NOT NULL DEFAULT '',
	failure_boot_disk_id TEXT NOT NULL DEFAULT '',
	shard_nonce          TEXT NOT NULL DEFAULT '',
	stdout_tail          TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_shards_run_id ON shards(run_id, shard_idx);

CREATE TABLE IF NOT EXISTS provenance_refs (
	run_id     TEXT NOT NULL,
	seq        INTEGER NOT NULL,
	entry_json TEXT NOT NULL,
	PRIMARY KEY (run_id, seq)
);
`

// Open opens (or creates) a pure-Go SQLite database in WAL mode and ensures
// the kiln DAG schema exists.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("open dag store: dbPath must not be empty")
	}

	isMemory := dbPath == ":memory:" || strings.Contains(dbPath, "mode=memory")
	if !isMemory && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("open dag store: create dir %q: %w", dir, err)
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open dag store %q: %w", dbPath, err)
	}

	// Single connection serializes in-process writes cleanly (avoiding
	// SQLITE_BUSY under goroutine contention) and preserves :memory: state.
	// WAL + busy_timeout provide concurrency safety across separate processes.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA foreign_keys = ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("open dag store: exec %q: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open dag store: init schema: %w", err)
	}

	return &Store{db: db}, nil
}

// Close closes the underlying SQLite database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close dag store: %w", err)
	}
	return nil
}

// UpsertNode inserts or updates a DAG node keyed by CacheKey.
func (s *Store) UpsertNode(ctx context.Context, node *DAGNode) error {
	if node == nil {
		return fmt.Errorf("upsert node: node must not be nil")
	}
	if node.CacheKey == "" {
		return fmt.Errorf("upsert node: cache_key must not be empty")
	}

	now := time.Now().UnixMilli()
	createdAt := node.CreatedAt
	if createdAt == 0 {
		createdAt = now
	}
	lastUsedAt := node.LastUsedAt
	if lastUsedAt == 0 {
		lastUsedAt = createdAt
	}

	const q = `
INSERT INTO dag_nodes (
	cache_key, stage_name, parent_key, point_id, boot_disk_id,
	pinned, is_failure, run_id, shard_idx, hit_count, size_bytes,
	created_at, last_used_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cache_key) DO UPDATE SET
	stage_name   = excluded.stage_name,
	parent_key   = excluded.parent_key,
	point_id     = excluded.point_id,
	boot_disk_id = excluded.boot_disk_id,
	pinned       = excluded.pinned,
	is_failure   = excluded.is_failure,
	run_id       = excluded.run_id,
	shard_idx    = excluded.shard_idx,
	hit_count    = excluded.hit_count,
	size_bytes   = excluded.size_bytes,
	last_used_at = excluded.last_used_at
`
	_, err := s.db.ExecContext(ctx, q,
		node.CacheKey,
		node.StageName,
		node.ParentKey,
		node.PointID,
		node.BootDiskID,
		boolToInt(node.Pinned),
		boolToInt(node.IsFailure),
		node.RunID,
		node.ShardIdx,
		node.HitCount,
		node.SizeBytes,
		createdAt,
		lastUsedAt,
	)
	if err != nil {
		return fmt.Errorf("upsert node %q: %w", node.CacheKey, err)
	}
	return nil
}

// GetNode retrieves a single DAG node by its cache key.
func (s *Store) GetNode(ctx context.Context, cacheKey string) (*DAGNode, error) {
	const q = `
SELECT cache_key, stage_name, parent_key, point_id, boot_disk_id,
       pinned, is_failure, run_id, shard_idx, hit_count, size_bytes,
       created_at, last_used_at
FROM dag_nodes
WHERE cache_key = ?
`
	row := s.db.QueryRowContext(ctx, q, cacheKey)
	n, err := scanNode(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("get node %q: %w", cacheKey, ErrNotFound)
		}
		return nil, fmt.Errorf("get node %q: %w", cacheKey, err)
	}
	return n, nil
}

// RecordHit increments hit_count and updates last_used_at for the given cache key.
func (s *Store) RecordHit(ctx context.Context, cacheKey string) error {
	now := time.Now().UnixMilli()
	res, err := s.db.ExecContext(ctx,
		`UPDATE dag_nodes SET hit_count = hit_count + 1, last_used_at = ? WHERE cache_key = ?`,
		now, cacheKey,
	)
	if err != nil {
		return fmt.Errorf("record hit %q: %w", cacheKey, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("record hit %q rows affected: %w", cacheKey, err)
	}
	if affected == 0 {
		return fmt.Errorf("record hit %q: %w", cacheKey, ErrNotFound)
	}
	return nil
}

// ListNodes returns all DAG nodes ordered deterministically by last_used_at DESC, cache_key ASC.
func (s *Store) ListNodes(ctx context.Context) ([]*DAGNode, error) {
	const q = `
SELECT cache_key, stage_name, parent_key, point_id, boot_disk_id,
       pinned, is_failure, run_id, shard_idx, hit_count, size_bytes,
       created_at, last_used_at
FROM dag_nodes
ORDER BY last_used_at DESC, cache_key ASC
`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	defer rows.Close()

	var nodes []*DAGNode
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, fmt.Errorf("list nodes scan: %w", err)
		}
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list nodes rows: %w", err)
	}
	return nodes, nil
}

// DeleteNode deletes the DAG node with the given cache key. Deleting a missing
// key is a no-op and returns nil.
func (s *Store) DeleteNode(ctx context.Context, cacheKey string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM dag_nodes WHERE cache_key = ?`, cacheKey); err != nil {
		return fmt.Errorf("delete node %q: %w", cacheKey, err)
	}
	return nil
}

// ResolvePrefix walks ordered stage cache keys from root (e.g. deps -> build)
// and returns the count of consecutive valid cache hits and the deepest valid
// DAG node whose point_id is non-empty, not a failure snapshot, and confirmed
// alive by existsFn (when non-nil). It stops at the first miss so invalidating
// an earlier stage automatically invalidates all downstream stages.
func (s *Store) ResolvePrefix(ctx context.Context, keys []string, existsFn func(pointID string) bool) (hitCount int, deepest *DAGNode, err error) {
	for _, key := range keys {
		if key == "" {
			break
		}
		node, getErr := s.GetNode(ctx, key)
		if getErr != nil {
			if errors.Is(getErr, ErrNotFound) {
				break
			}
			return 0, nil, fmt.Errorf("resolve prefix at %q: %w", key, getErr)
		}
		if node.IsFailure || node.PointID == "" {
			break
		}
		if existsFn != nil && !existsFn(node.PointID) {
			break
		}
		hitCount++
		deepest = node
	}
	return hitCount, deepest, nil
}

// SaveRun inserts or replaces a run record.
func (s *Store) SaveRun(ctx context.Context, run *RunRecord) error {
	if run == nil {
		return fmt.Errorf("save run: run must not be nil")
	}
	if run.RunID == "" {
		return fmt.Errorf("save run: run_id must not be empty")
	}
	startedAt := run.StartedAt
	if startedAt == 0 {
		startedAt = time.Now().UnixMilli()
	}

	const q = `
INSERT INTO runs (run_id, pipeline_name, git_sha, status, started_at, finished_at, summary_json)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(run_id) DO UPDATE SET
	pipeline_name = excluded.pipeline_name,
	git_sha       = excluded.git_sha,
	status        = excluded.status,
	started_at    = excluded.started_at,
	finished_at   = excluded.finished_at,
	summary_json  = excluded.summary_json
`
	_, err := s.db.ExecContext(ctx, q,
		run.RunID,
		run.PipelineName,
		run.GitSHA,
		run.Status,
		startedAt,
		run.FinishedAt,
		run.SummaryJSON,
	)
	if err != nil {
		return fmt.Errorf("save run %q: %w", run.RunID, err)
	}
	return nil
}

// UpdateRun updates an existing run record and returns ErrNotFound if absent.
func (s *Store) UpdateRun(ctx context.Context, run *RunRecord) error {
	if run == nil {
		return fmt.Errorf("update run: run must not be nil")
	}
	if run.RunID == "" {
		return fmt.Errorf("update run: run_id must not be empty")
	}
	const q = `
UPDATE runs
SET pipeline_name = ?, git_sha = ?, status = ?, finished_at = ?, summary_json = ?
WHERE run_id = ?
`
	res, err := s.db.ExecContext(ctx, q,
		run.PipelineName,
		run.GitSHA,
		run.Status,
		run.FinishedAt,
		run.SummaryJSON,
		run.RunID,
	)
	if err != nil {
		return fmt.Errorf("update run %q: %w", run.RunID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update run %q rows affected: %w", run.RunID, err)
	}
	if affected == 0 {
		return fmt.Errorf("update run %q: %w", run.RunID, ErrNotFound)
	}
	return nil
}

// GetRun retrieves a single run record by run_id.
func (s *Store) GetRun(ctx context.Context, runID string) (*RunRecord, error) {
	const q = `
SELECT run_id, pipeline_name, git_sha, status, started_at, finished_at, summary_json
FROM runs
WHERE run_id = ?
`
	var r RunRecord
	err := s.db.QueryRowContext(ctx, q, runID).Scan(
		&r.RunID, &r.PipelineName, &r.GitSHA, &r.Status,
		&r.StartedAt, &r.FinishedAt, &r.SummaryJSON,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("get run %q: %w", runID, ErrNotFound)
		}
		return nil, fmt.Errorf("get run %q: %w", runID, err)
	}
	return &r, nil
}

// ListRuns returns all runs ordered by started_at DESC, run_id ASC.
func (s *Store) ListRuns(ctx context.Context) ([]*RunRecord, error) {
	const q = `
SELECT run_id, pipeline_name, git_sha, status, started_at, finished_at, summary_json
FROM runs
ORDER BY started_at DESC, run_id ASC
`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list runs: %w", err)
	}
	defer rows.Close()

	var runs []*RunRecord
	for rows.Next() {
		var r RunRecord
		if err := rows.Scan(
			&r.RunID, &r.PipelineName, &r.GitSHA, &r.Status,
			&r.StartedAt, &r.FinishedAt, &r.SummaryJSON,
		); err != nil {
			return nil, fmt.Errorf("list runs scan: %w", err)
		}
		runs = append(runs, &r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list runs rows: %w", err)
	}
	return runs, nil
}

// SaveShard inserts a shard execution record and populates shard.ID.
func (s *Store) SaveShard(ctx context.Context, shard *ShardRecord) error {
	if shard == nil {
		return fmt.Errorf("save shard: shard must not be nil")
	}
	if shard.RunID == "" {
		return fmt.Errorf("save shard: run_id must not be empty")
	}
	const q = `
INSERT INTO shards (
	run_id, shard_idx, machine_id, status, exit_code,
	fork_ms, exec_ms, failure_point_id, failure_boot_disk_id,
	shard_nonce, stdout_tail
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	res, err := s.db.ExecContext(ctx, q,
		shard.RunID,
		shard.ShardIdx,
		shard.MachineID,
		shard.Status,
		shard.ExitCode,
		shard.ForkMS,
		shard.ExecMS,
		shard.FailurePointID,
		shard.FailureBootDiskID,
		shard.ShardNonce,
		shard.StdoutTail,
	)
	if err != nil {
		return fmt.Errorf("save shard run=%q idx=%d: %w", shard.RunID, shard.ShardIdx, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("save shard last insert id: %w", err)
	}
	shard.ID = id
	return nil
}

// ListShards returns all shard records for runID ordered by shard_idx ASC, id ASC.
func (s *Store) ListShards(ctx context.Context, runID string) ([]*ShardRecord, error) {
	const q = `
SELECT id, run_id, shard_idx, machine_id, status, exit_code,
       fork_ms, exec_ms, failure_point_id, failure_boot_disk_id,
       shard_nonce, stdout_tail
FROM shards
WHERE run_id = ?
ORDER BY shard_idx ASC, id ASC
`
	rows, err := s.db.QueryContext(ctx, q, runID)
	if err != nil {
		return nil, fmt.Errorf("list shards %q: %w", runID, err)
	}
	defer rows.Close()

	var shards []*ShardRecord
	for rows.Next() {
		var sh ShardRecord
		if err := rows.Scan(
			&sh.ID, &sh.RunID, &sh.ShardIdx, &sh.MachineID, &sh.Status,
			&sh.ExitCode, &sh.ForkMS, &sh.ExecMS, &sh.FailurePointID,
			&sh.FailureBootDiskID, &sh.ShardNonce, &sh.StdoutTail,
		); err != nil {
			return nil, fmt.Errorf("list shards %q scan: %w", runID, err)
		}
		shards = append(shards, &sh)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list shards %q rows: %w", runID, err)
	}
	return shards, nil
}

// SaveProvenance inserts or replaces a provenance reference entry keyed by (run_id, seq).
func (s *Store) SaveProvenance(ctx context.Context, ref *ProvenanceRef) error {
	if ref == nil {
		return fmt.Errorf("save provenance: ref must not be nil")
	}
	if ref.RunID == "" {
		return fmt.Errorf("save provenance: run_id must not be empty")
	}
	const q = `
INSERT INTO provenance_refs (run_id, seq, entry_json)
VALUES (?, ?, ?)
ON CONFLICT(run_id, seq) DO UPDATE SET
	entry_json = excluded.entry_json
`
	if _, err := s.db.ExecContext(ctx, q, ref.RunID, ref.Seq, ref.EntryJSON); err != nil {
		return fmt.Errorf("save provenance run=%q seq=%d: %w", ref.RunID, ref.Seq, err)
	}
	return nil
}

// ListProvenance returns all provenance entries for runID ordered by seq ASC.
func (s *Store) ListProvenance(ctx context.Context, runID string) ([]*ProvenanceRef, error) {
	const q = `
SELECT run_id, seq, entry_json
FROM provenance_refs
WHERE run_id = ?
ORDER BY seq ASC
`
	rows, err := s.db.QueryContext(ctx, q, runID)
	if err != nil {
		return nil, fmt.Errorf("list provenance %q: %w", runID, err)
	}
	defer rows.Close()

	var refs []*ProvenanceRef
	for rows.Next() {
		var r ProvenanceRef
		if err := rows.Scan(&r.RunID, &r.Seq, &r.EntryJSON); err != nil {
			return nil, fmt.Errorf("list provenance %q scan: %w", runID, err)
		}
		refs = append(refs, &r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list provenance %q rows: %w", runID, err)
	}
	return refs, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanNode(row rowScanner) (*DAGNode, error) {
	var (
		n         DAGNode
		pinned    int
		isFailure int
	)
	if err := row.Scan(
		&n.CacheKey,
		&n.StageName,
		&n.ParentKey,
		&n.PointID,
		&n.BootDiskID,
		&pinned,
		&isFailure,
		&n.RunID,
		&n.ShardIdx,
		&n.HitCount,
		&n.SizeBytes,
		&n.CreatedAt,
		&n.LastUsedAt,
	); err != nil {
		return nil, err
	}
	n.Pinned = pinned != 0
	n.IsFailure = isFailure != 0
	return &n, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
