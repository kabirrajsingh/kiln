package dag

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, root, rel, content string, mode os.FileMode) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatalf("chmod %s: %v", full, err)
	}
	return full
}

func TestComputeMerkleKeyDeterminismAndSensitivity(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "app/go.mod", "module example.com/app\n", 0o644)
	writeTestFile(t, dir, "app/main.go", "package main\n", 0o644)
	writeTestFile(t, dir, "app/internal/svc/handler.go", "package svc\n", 0o644)
	writeTestFile(t, dir, "scripts/deps.sh", "#!/bin/sh\necho deps\n", 0o755)
	// Ignored directories must never affect the hash.
	writeTestFile(t, dir, ".git/HEAD", "ref: refs/heads/main\n", 0o644)
	writeTestFile(t, dir, ".kiln/cache.db", "secret-state-1", 0o644)
	writeTestFile(t, dir, ".virtax-state/lease.json", "lease-1", 0o644)
	writeTestFile(t, dir, "app/.git/config", "ignored-nested", 0o644)

	spec := StageHashSpec{
		ParentKey:       "parent-000",
		BaseImage:       "docker.io/library/alpine:3.21",
		StageName:       "build",
		Command:         "sh /workspace/scripts/build.sh",
		EnvKeys:         []string{"Z_VAR", "A_VAR", "Z_VAR"},
		CPUs:            2,
		Memory:          "1GiB",
		GuestConfigHash: "guest-abc",
	}

	globs := []string{"app/**", "scripts/*.sh", "app/**/*.go"}
	k1, err := ComputeMerkleKey(dir, globs, spec)
	if err != nil {
		t.Fatalf("ComputeMerkleKey k1: %v", err)
	}
	if len(k1) != 64 {
		t.Fatalf("expected 64-char hex key, got len=%d (%q)", len(k1), k1)
	}

	// Repeated call with identical inputs is identical.
	k2, err := ComputeMerkleKey(dir, globs, spec)
	if err != nil {
		t.Fatalf("ComputeMerkleKey k2: %v", err)
	}
	if k1 != k2 {
		t.Fatalf("non-deterministic merkle key: %s != %s", k1, k2)
	}

	// EnvKeys order & deduplication must not change key or mutate caller slice.
	specReordered := spec
	specReordered.EnvKeys = []string{"A_VAR", "Z_VAR"}
	origEnv := []string{"Z_VAR", "A_VAR", "Z_VAR"}
	if !reflect.DeepEqual(spec.EnvKeys, origEnv) {
		t.Fatalf("ComputeMerkleKey mutated caller EnvKeys: %v", spec.EnvKeys)
	}
	kEnv, err := ComputeMerkleKey(dir, globs, specReordered)
	if err != nil {
		t.Fatalf("ComputeMerkleKey kEnv: %v", err)
	}
	if kEnv != k1 {
		t.Fatalf("expected EnvKeys order/dedup invariance: %s != %s", kEnv, k1)
	}

	// Modifying files in .git/, .kiln/, .virtax-state/ must NOT alter the key.
	writeTestFile(t, dir, ".git/HEAD", "ref: refs/heads/other\n", 0o644)
	writeTestFile(t, dir, ".kiln/cache.db", "secret-state-2", 0o644)
	writeTestFile(t, dir, ".virtax-state/lease.json", "lease-2", 0o644)
	writeTestFile(t, dir, "app/.git/config", "changed-nested", 0o644)
	kIgnored, err := ComputeMerkleKey(dir, []string{"**"}, spec)
	if err != nil {
		t.Fatalf("ComputeMerkleKey kIgnored: %v", err)
	}
	writeTestFile(t, dir, ".git/newfile", "more-ignored", 0o644)
	kIgnored2, err := ComputeMerkleKey(dir, []string{"**"}, spec)
	if err != nil {
		t.Fatalf("ComputeMerkleKey kIgnored2: %v", err)
	}
	if kIgnored != kIgnored2 {
		t.Fatalf("ignored dirs affected hash: %s != %s", kIgnored, kIgnored2)
	}

	// Content change in matched nested file MUST alter the key.
	writeTestFile(t, dir, "app/internal/svc/handler.go", "package svc // changed\n", 0o644)
	kChanged, err := ComputeMerkleKey(dir, globs, spec)
	if err != nil {
		t.Fatalf("ComputeMerkleKey kChanged: %v", err)
	}
	if kChanged == k1 {
		t.Fatalf("expected content change to alter merkle key")
	}

	// Mode bit change MUST alter the key.
	if err := os.Chmod(filepath.Join(dir, "scripts/deps.sh"), 0o644); err != nil {
		t.Fatalf("chmod deps.sh: %v", err)
	}
	kMode, err := ComputeMerkleKey(dir, globs, spec)
	if err != nil {
		t.Fatalf("ComputeMerkleKey kMode: %v", err)
	}
	if kMode == kChanged {
		t.Fatalf("expected mode bit change to alter merkle key")
	}

	// Spec field changes MUST alter the key.
	specParent := spec
	specParent.ParentKey = "parent-999"
	kParent, err := ComputeMerkleKey(dir, globs, specParent)
	if err != nil {
		t.Fatalf("ComputeMerkleKey kParent: %v", err)
	}
	if kParent == kMode {
		t.Fatalf("expected ParentKey change to alter merkle key")
	}

	specMem := spec
	specMem.Memory = "2GiB"
	kMem, err := ComputeMerkleKey(dir, globs, specMem)
	if err != nil {
		t.Fatalf("ComputeMerkleKey kMem: %v", err)
	}
	if kMem == kMode {
		t.Fatalf("expected Memory change to alter merkle key")
	}
}

func TestComputeMerkleKeySymlinksAndRecursiveGlobs(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "root.go", "package root\n", 0o644)
	writeTestFile(t, dir, "a/b/c.go", "package c\n", 0o644)

	linkPath := filepath.Join(dir, "app", "latest")
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink("target-v1", linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	spec := StageHashSpec{StageName: "deps"}
	k1, err := ComputeMerkleKey(dir, []string{"**/*.go", "app/latest"}, spec)
	if err != nil {
		t.Fatalf("ComputeMerkleKey symlink v1: %v", err)
	}

	// Repointing dangling symlink must change key without failing.
	if err := os.Remove(linkPath); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	if err := os.Symlink("target-v2", linkPath); err != nil {
		t.Fatalf("symlink v2: %v", err)
	}
	k2, err := ComputeMerkleKey(dir, []string{"**/*.go", "app/latest"}, spec)
	if err != nil {
		t.Fatalf("ComputeMerkleKey symlink v2: %v", err)
	}
	if k1 == k2 {
		t.Fatalf("expected symlink target change to alter merkle key")
	}

	// Invalid glob pattern returns an error.
	if _, err := ComputeMerkleKey(dir, []string{"app/[unclosed"}, spec); err == nil {
		t.Fatalf("expected error for invalid glob pattern")
	}
}

func TestStoreCRUDAndPrefixResolution(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "kiln.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()

	// Missing lookups return ErrNotFound.
	if _, err := st.GetNode(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := st.GetRun(ctx, "missing-run"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Insert deps -> build DAG nodes.
	deps := &DAGNode{
		CacheKey:   "deps-key-1",
		StageName:  "deps",
		PointID:    "pt-deps-1",
		BootDiskID: "disk-deps-1",
		Pinned:     true,
		RunID:      "run-1",
		ShardIdx:   -1,
		SizeBytes:  1024,
		CreatedAt:  100,
		LastUsedAt: 100,
	}
	build := &DAGNode{
		CacheKey:   "build-key-1",
		StageName:  "build",
		ParentKey:  "deps-key-1",
		PointID:    "pt-build-1",
		BootDiskID: "disk-build-1",
		Pinned:     true,
		RunID:      "run-1",
		ShardIdx:   -1,
		SizeBytes:  2048,
		CreatedAt:  200,
		LastUsedAt: 200,
	}
	if err := st.UpsertNode(ctx, deps); err != nil {
		t.Fatalf("UpsertNode deps: %v", err)
	}
	if err := st.UpsertNode(ctx, build); err != nil {
		t.Fatalf("UpsertNode build: %v", err)
	}
	if err := st.RecordHit(ctx, "deps-key-1"); err != nil {
		t.Fatalf("RecordHit: %v", err)
	}

	gotDeps, err := st.GetNode(ctx, "deps-key-1")
	if err != nil {
		t.Fatalf("GetNode deps: %v", err)
	}
	if gotDeps.HitCount != 1 {
		t.Fatalf("expected hit_count=1, got %d", gotDeps.HitCount)
	}
	if !gotDeps.Pinned {
		t.Fatalf("expected pinned=true")
	}

	// Full prefix hit.
	allAlive := func(string) bool { return true }
	hits, deepest, err := st.ResolvePrefix(ctx, []string{"deps-key-1", "build-key-1"}, allAlive)
	if err != nil {
		t.Fatalf("ResolvePrefix full: %v", err)
	}
	if hits != 2 || deepest == nil || deepest.CacheKey != "build-key-1" {
		t.Fatalf("unexpected full prefix result: hits=%d deepest=%+v", hits, deepest)
	}

	// Code-only change: deps hits, build misses.
	hits, deepest, err = st.ResolvePrefix(ctx, []string{"deps-key-1", "build-key-2"}, allAlive)
	if err != nil {
		t.Fatalf("ResolvePrefix code change: %v", err)
	}
	if hits != 1 || deepest == nil || deepest.CacheKey != "deps-key-1" {
		t.Fatalf("expected deps hit only, got hits=%d deepest=%+v", hits, deepest)
	}

	// Deps miss invalidates build even though build-key-1 is present in SQLite.
	hits, deepest, err = st.ResolvePrefix(ctx, []string{"deps-key-NEW", "build-key-1"}, allAlive)
	if err != nil {
		t.Fatalf("ResolvePrefix deps miss: %v", err)
	}
	if hits != 0 || deepest != nil {
		t.Fatalf("expected deps miss to invalidate build, got hits=%d deepest=%+v", hits, deepest)
	}

	// Remote Point missing fallback: build Point deleted remotely -> falls back to deps.
	missingBuildPoint := func(pointID string) bool { return pointID == "pt-deps-1" }
	hits, deepest, err = st.ResolvePrefix(ctx, []string{"deps-key-1", "build-key-1"}, missingBuildPoint)
	if err != nil {
		t.Fatalf("ResolvePrefix missing remote build: %v", err)
	}
	if hits != 1 || deepest == nil || deepest.PointID != "pt-deps-1" {
		t.Fatalf("expected fallback to deps point, got hits=%d deepest=%+v", hits, deepest)
	}

	// Remote deps Point missing -> 0 hits.
	noneAlive := func(string) bool { return false }
	hits, deepest, err = st.ResolvePrefix(ctx, []string{"deps-key-1", "build-key-1"}, noneAlive)
	if err != nil {
		t.Fatalf("ResolvePrefix none alive: %v", err)
	}
	if hits != 0 || deepest != nil {
		t.Fatalf("expected 0 hits when remote points gone, got hits=%d deepest=%+v", hits, deepest)
	}

	// Runs, shards, provenance CRUD.
	run := &RunRecord{
		RunID:        "run-1",
		PipelineName: "stateful-service-ci",
		GitSHA:       "deadbeef",
		Status:       "running",
		StartedAt:    1000,
	}
	if err := st.SaveRun(ctx, run); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}
	run.Status = "passed"
	run.FinishedAt = 2500
	run.SummaryJSON = `{"ok":true}`
	if err := st.UpdateRun(ctx, run); err != nil {
		t.Fatalf("UpdateRun: %v", err)
	}
	gotRun, err := st.GetRun(ctx, "run-1")
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if gotRun.Status != "passed" || gotRun.FinishedAt != 2500 {
		t.Fatalf("unexpected run: %+v", gotRun)
	}
	runs, err := st.ListRuns(ctx)
	if err != nil || len(runs) != 1 {
		t.Fatalf("ListRuns: len=%d err=%v", len(runs), err)
	}

	sh := &ShardRecord{
		RunID:      "run-1",
		ShardIdx:   2,
		MachineID:  "vm-2",
		Status:     "failed",
		ExitCode:   1,
		ForkMS:     42,
		ExecMS:     310,
		ShardNonce: "nonce-2",
		StdoutTail: "FAIL TestFoo",
	}
	if err := st.SaveShard(ctx, sh); err != nil {
		t.Fatalf("SaveShard: %v", err)
	}
	if sh.ID == 0 {
		t.Fatalf("expected SaveShard to populate ID")
	}
	shards, err := st.ListShards(ctx, "run-1")
	if err != nil || len(shards) != 1 || shards[0].ShardIdx != 2 {
		t.Fatalf("ListShards: %+v err=%v", shards, err)
	}

	if err := st.SaveProvenance(ctx, &ProvenanceRef{RunID: "run-1", Seq: 1, EntryJSON: `{"a":1}`}); err != nil {
		t.Fatalf("SaveProvenance 1: %v", err)
	}
	if err := st.SaveProvenance(ctx, &ProvenanceRef{RunID: "run-1", Seq: 0, EntryJSON: `{"a":0}`}); err != nil {
		t.Fatalf("SaveProvenance 0: %v", err)
	}
	refs, err := st.ListProvenance(ctx, "run-1")
	if err != nil || len(refs) != 2 || refs[0].Seq != 0 || refs[1].Seq != 1 {
		t.Fatalf("ListProvenance ordering failed: %+v err=%v", refs, err)
	}

	if err := st.DeleteNode(ctx, "build-key-1"); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	if _, err := st.GetNode(ctx, "build-key-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected deleted node to return ErrNotFound, got %v", err)
	}
}

func TestStoreConcurrentWALWrites(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "concurrent.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	const workers = 16
	const perWorker = 25

	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				key := fmt.Sprintf("node-%02d-%02d", w, i)
				if err := st.UpsertNode(ctx, &DAGNode{
					CacheKey:   key,
					StageName:  "build",
					PointID:    "pt-" + key,
					BootDiskID: "disk-" + key,
					RunID:      fmt.Sprintf("run-%02d", w),
					ShardIdx:   i,
				}); err != nil {
					errCh <- err
					return
				}
				if err := st.RecordHit(ctx, key); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent write failed: %v", err)
	}

	nodes, err := st.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(nodes) != workers*perWorker {
		t.Fatalf("expected %d nodes, got %d", workers*perWorker, len(nodes))
	}
}

func TestPlanGCCoWLineageSafetyAndOrder(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "gc.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Lineage tree:
	//   A (deps, old, unpinned) -> B (build, old, unpinned) -> C (pinned leaf!)
	//                                                        -> F (failure snapshot!)
	//   D (recent deps, unpinned) -> E (most recent build, unpinned)
	//   X (dead deps, old) -> Y (dead build, old) -> Z (dead leaf, old)
	nodes := []*DAGNode{
		{CacheKey: "A", StageName: "deps", PointID: "pt-A", BootDiskID: "d-A", LastUsedAt: 10},
		{CacheKey: "B", StageName: "build", ParentKey: "A", PointID: "pt-B", BootDiskID: "d-B", LastUsedAt: 20},
		{CacheKey: "C", StageName: "pin-leaf", ParentKey: "B", PointID: "pt-C", BootDiskID: "d-C", Pinned: true, LastUsedAt: 30},
		{CacheKey: "F", StageName: "fail-snap", ParentKey: "B", PointID: "pt-F", BootDiskID: "d-F", IsFailure: true, LastUsedAt: 999},
		{CacheKey: "D", StageName: "deps", PointID: "pt-D", BootDiskID: "d-D", LastUsedAt: 50},
		{CacheKey: "E", StageName: "build", ParentKey: "D", PointID: "pt-E", BootDiskID: "d-E", LastUsedAt: 500},
		{CacheKey: "X", StageName: "deps", PointID: "pt-X", BootDiskID: "d-X", LastUsedAt: 1},
		{CacheKey: "Y", StageName: "build", ParentKey: "X", PointID: "pt-Y", BootDiskID: "d-Y", LastUsedAt: 2},
		{CacheKey: "Z", StageName: "leaf", ParentKey: "Y", PointID: "pt-Z", BootDiskID: "d-Z", LastUsedAt: 3},
	}
	for _, n := range nodes {
		if err := st.UpsertNode(ctx, n); err != nil {
			t.Fatalf("UpsertNode %s: %v", n.CacheKey, err)
		}
	}

	plan, err := st.PlanGC(ctx, GCOptions{
		KeepRecent:   1, // E only (F is failure so doesn't consume KeepRecent slot)
		KeepFailures: true,
		KeepPinned:   true,
	})
	if err != nil {
		t.Fatalf("PlanGC: %v", err)
	}

	// Kept must include pinned C + ancestors (B, A), failure F + ancestors (B, A),
	// and recent E + ancestor (D).
	wantKeep := []string{"A", "B", "C", "D", "E", "F"}
	sort.Strings(plan.KeepKeys)
	if !reflect.DeepEqual(plan.KeepKeys, wantKeep) {
		t.Fatalf("KeepKeys = %v, want %v", plan.KeepKeys, wantKeep)
	}

	// Removed must be in strict child-before-parent order: Z -> Y -> X.
	wantRemoveKeys := []string{"Z", "Y", "X"}
	wantRemovePoints := []string{"pt-Z", "pt-Y", "pt-X"}
	wantRemoveDisks := []string{"d-Z", "d-Y", "d-X"}
	if !reflect.DeepEqual(plan.RemoveKeys, wantRemoveKeys) {
		t.Fatalf("RemoveKeys = %v, want %v", plan.RemoveKeys, wantRemoveKeys)
	}
	if !reflect.DeepEqual(plan.RemovePoints, wantRemovePoints) {
		t.Fatalf("RemovePoints = %v, want %v", plan.RemovePoints, wantRemovePoints)
	}
	if !reflect.DeepEqual(plan.RemoveDisks, wantRemoveDisks) {
		t.Fatalf("RemoveDisks = %v, want %v", plan.RemoveDisks, wantRemoveDisks)
	}

	// Negative KeepRecent returns an error.
	if _, err := st.PlanGC(ctx, GCOptions{KeepRecent: -1}); err == nil {
		t.Fatalf("expected error for negative KeepRecent")
	}
}

func TestPlanGCSharedPointProtectionAndCycleSafety(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Unreachable node shares PointID/BootDiskID with a pinned node.
	if err := st.UpsertNode(ctx, &DAGNode{
		CacheKey: "live", StageName: "build", PointID: "shared-pt", BootDiskID: "shared-disk", Pinned: true,
	}); err != nil {
		t.Fatalf("UpsertNode live: %v", err)
	}
	if err := st.UpsertNode(ctx, &DAGNode{
		CacheKey: "stale", StageName: "build", PointID: "shared-pt", BootDiskID: "shared-disk",
	}); err != nil {
		t.Fatalf("UpsertNode stale: %v", err)
	}

	// Malformed cycle must terminate without hanging or panicking.
	if err := st.UpsertNode(ctx, &DAGNode{
		CacheKey: "cyc-1", StageName: "s", ParentKey: "cyc-2", PointID: "pt-c1", BootDiskID: "d-c1",
	}); err != nil {
		t.Fatalf("UpsertNode cyc-1: %v", err)
	}
	if err := st.UpsertNode(ctx, &DAGNode{
		CacheKey: "cyc-2", StageName: "s", ParentKey: "cyc-1", PointID: "pt-c2", BootDiskID: "d-c2",
	}); err != nil {
		t.Fatalf("UpsertNode cyc-2: %v", err)
	}

	plan, err := st.PlanGC(ctx, GCOptions{KeepPinned: true})
	if err != nil {
		t.Fatalf("PlanGC: %v", err)
	}
	for _, pt := range plan.RemovePoints {
		if pt == "shared-pt" {
			t.Fatalf("shared-pt protected by pinned node must not be removed")
		}
	}
	for _, d := range plan.RemoveDisks {
		if d == "shared-disk" {
			t.Fatalf("shared-disk protected by pinned node must not be removed")
		}
	}
	if len(plan.RemoveKeys) != 3 {
		t.Fatalf("expected 3 removable keys (stale, cyc-1, cyc-2), got %v", plan.RemoveKeys)
	}
}

func TestRecordHitAndGCKeepNewestLeafWithAncestor(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "gc-ts.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	now := time.Now().UnixMilli()
	for _, n := range []*DAGNode{
		{CacheKey: "deps-1", StageName: "deps", PointID: "p-d1", BootDiskID: "d-d1", CreatedAt: now, LastUsedAt: now},
		{CacheKey: "build-1", StageName: "build", ParentKey: "deps-1", PointID: "p-b1", BootDiskID: "d-b1", CreatedAt: now, LastUsedAt: now},
	} {
		if err := st.UpsertNode(ctx, n); err != nil {
			t.Fatalf("UpsertNode %s: %v", n.CacheKey, err)
		}
	}
	time.Sleep(5 * time.Millisecond)
	if err := st.RecordHit(ctx, "deps-1"); err != nil {
		t.Fatalf("RecordHit deps-1: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	later := time.Now().UnixMilli()
	for _, n := range []*DAGNode{
		{CacheKey: "deps-3", StageName: "deps", PointID: "p-d3", BootDiskID: "d-d3", CreatedAt: later, LastUsedAt: later},
		{CacheKey: "build-3", StageName: "build", ParentKey: "deps-3", PointID: "p-b3", BootDiskID: "d-b3", CreatedAt: later, LastUsedAt: later},
	} {
		if err := st.UpsertNode(ctx, n); err != nil {
			t.Fatalf("UpsertNode %s: %v", n.CacheKey, err)
		}
	}

	plan, err := st.PlanGC(ctx, GCOptions{KeepRecent: 1, KeepFailures: true, KeepPinned: false})
	if err != nil {
		t.Fatalf("PlanGC: %v", err)
	}
	if len(plan.KeepKeys) != 2 {
		t.Fatalf("expected 2 kept keys (build-3 + CoW ancestor deps-3), got %v (remove=%v)", plan.KeepKeys, plan.RemoveKeys)
	}
	kept := map[string]bool{}
	for _, k := range plan.KeepKeys {
		kept[k] = true
	}
	if !kept["build-3"] || !kept["deps-3"] {
		t.Fatalf("expected build-3 and deps-3 kept, got %v", plan.KeepKeys)
	}
}
