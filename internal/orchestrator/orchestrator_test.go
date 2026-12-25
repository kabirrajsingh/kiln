package orchestrator

import (
	"context"
	"testing"

	"github.com/kabirrajsingh/kiln/internal/dag"
	"github.com/kabirrajsingh/kiln/internal/ui"
)

func TestBuildDeltaArchiveAndUIDataSource(t *testing.T) {
	dir := t.TempDir()
	arch, sha, err := BuildDeltaArchive(dir, map[string][]byte{
		"bin/tool":      []byte("binary-content"),
		"scripts/hi.sh": []byte("#!/bin/sh\necho hi\n"),
	})
	if err != nil {
		t.Fatalf("BuildDeltaArchive: %v", err)
	}
	if len(arch) == 0 || len(sha) != 64 {
		t.Fatalf("unexpected archive len=%d sha=%q", len(arch), sha)
	}

	dbPath := t.TempDir() + "/kiln.db"
	store, err := dag.Open(dbPath)
	if err != nil {
		t.Fatalf("dag.Open: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := store.UpsertNode(ctx, &dag.DAGNode{
		CacheKey:   "key-deps",
		StageName:  "deps",
		PointID:    "pnt_deps",
		BootDiskID: "dsk_deps",
		Pinned:     true,
		HitCount:   3,
		CreatedAt:  1000,
		LastUsedAt: 2000,
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}
	if err := store.SaveRun(ctx, &dag.RunRecord{
		RunID:        "run-test-1",
		PipelineName: "demo",
		Status:       "passed",
		StartedAt:    1000,
		FinishedAt:   2500,
		SummaryJSON:  `{"run_id":"run-test-1","project":"demo","status":"passed","total_duration_ms":1500}`,
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}

	src := &UIDataSource{Store: store, ResultsDir: dir}
	nodes, err := src.DAGNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].PointID != "pnt_deps" {
		t.Fatalf("DAGNodes mismatch: %+v err=%v", nodes, err)
	}
	runs, err := src.Runs(ctx)
	if err != nil || len(runs) != 1 || runs[0].RunID != "run-test-1" {
		t.Fatalf("Runs mismatch: %+v err=%v", runs, err)
	}
	// Ensure UIDataSource satisfies ui.DataSource
	var _ ui.DataSource = src
}

func TestFormatVirtaxVersion(t *testing.T) {
	cases := []struct {
		name      string
		build     string
		rules     uint32
		envSemver string
		want      string
	}{
		{name: "hash plus env semver", build: "8c7846ee18fee6db", rules: 9, envSemver: "v0.1.21", want: "v0.1.21 (8c7846ee18fee6db)"},
		{name: "build already has semver", build: "v0.1.21-fake", rules: 9, envSemver: "v0.1.21", want: "v0.1.21-fake"},
		{name: "hash without env", build: "8c7846ee18fee6db", rules: 9, envSemver: "", want: "8c7846ee18fee6db"},
		{name: "empty build uses rules with env", build: "", rules: 9, envSemver: "v0.1.21", want: "v0.1.21 (rules-9)"},
		{name: "empty build without env uses rules", build: "", rules: 9, envSemver: "", want: "rules-9"},
		{name: "empty build and zero rules uses env", build: "", rules: 0, envSemver: "v0.1.21", want: "v0.1.21"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatVirtaxVersion(tc.build, tc.rules, tc.envSemver); got != tc.want {
				t.Fatalf("formatVirtaxVersion(%q, %d, %q) = %q, want %q", tc.build, tc.rules, tc.envSemver, got, tc.want)
			}
		})
	}
}
