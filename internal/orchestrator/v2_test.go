package orchestrator

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"testing"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
)

func TestWilsonInterval95(t *testing.T) {
	tests := []struct {
		name      string
		successes int
		total     int
		wantLow   float64
		wantHigh  float64
		tol       float64
	}{
		{name: "zero_total", successes: 0, total: 0, wantLow: 0, wantHigh: 0, tol: 1e-9},
		{name: "0_of_8", successes: 0, total: 8, wantLow: 0.0, wantHigh: 0.324416, tol: 1e-4},
		{name: "3_of_8", successes: 3, total: 8, wantLow: 0.136841, wantHigh: 0.694270, tol: 1e-4},
		{name: "8_of_8", successes: 8, total: 8, wantLow: 0.675584, wantHigh: 1.0, tol: 1e-4},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			low, high := WilsonInterval95(tc.successes, tc.total)
			if low < 0 || high > 1 || low > high {
				t.Fatalf("interval out of bounds: [%f, %f]", low, high)
			}
			if math.Abs(low-tc.wantLow) > tc.tol || math.Abs(high-tc.wantHigh) > tc.tol {
				t.Fatalf("WilsonInterval95(%d, %d) = [%f, %f], want [%f, %f]",
					tc.successes, tc.total, low, high, tc.wantLow, tc.wantHigh)
			}
		})
	}
}

func makeCandidates(n int) []BisectCandidate {
	out := make([]BisectCandidate, n)
	for i := 0; i < n; i++ {
		out[i] = BisectCandidate{
			CommitID:    fmt.Sprintf("c%d", i),
			Description: fmt.Sprintf("commit %d", i),
		}
	}
	return out
}

func TestBinarySearchBisect(t *testing.T) {
	t.Run("isolates_c5_of_8_within_4_probes", func(t *testing.T) {
		cands := makeCandidates(8)
		rep, err := BinarySearchBisect(context.Background(), cands, func(_ context.Context, idx int, c BisectCandidate) (bool, BisectStep, error) {
			passed := idx < 5
			return passed, BisectStep{
				PointID: fmt.Sprintf("pnt_%s", c.CommitID),
			}, nil
		})
		if err != nil {
			t.Fatalf("BinarySearchBisect: %v", err)
		}
		if rep.FirstBadIndex != 5 || rep.FirstBadCommit != "c5" || rep.FirstBadPointID != "pnt_c5" {
			t.Fatalf("unexpected first bad: %+v", rep)
		}
		if rep.LastGoodCommit != "c4" || rep.LastGoodPointID != "pnt_c4" {
			t.Fatalf("unexpected last good: %+v", rep)
		}
		if rep.ForksExecuted > 4 || len(rep.Steps) != rep.ForksExecuted {
			t.Fatalf("expected <= 4 probes, got %d (steps=%d)", rep.ForksExecuted, len(rep.Steps))
		}
	})

	t.Run("all_pass", func(t *testing.T) {
		cands := makeCandidates(8)
		rep, err := BinarySearchBisect(context.Background(), cands, func(_ context.Context, idx int, c BisectCandidate) (bool, BisectStep, error) {
			return true, BisectStep{PointID: fmt.Sprintf("pnt_%s", c.CommitID)}, nil
		})
		if err != nil {
			t.Fatalf("BinarySearchBisect: %v", err)
		}
		if rep.FirstBadIndex != -1 || rep.FirstBadCommit != "" {
			t.Fatalf("expected no bad commit, got %+v", rep)
		}
		if rep.LastGoodCommit != "c7" || rep.LastGoodPointID != "pnt_c7" {
			t.Fatalf("expected last good c7, got %+v", rep)
		}
	})

	t.Run("index_0_fails", func(t *testing.T) {
		cands := makeCandidates(8)
		rep, err := BinarySearchBisect(context.Background(), cands, func(_ context.Context, idx int, c BisectCandidate) (bool, BisectStep, error) {
			return false, BisectStep{PointID: fmt.Sprintf("pnt_%s", c.CommitID)}, nil
		})
		if err != nil {
			t.Fatalf("BinarySearchBisect: %v", err)
		}
		if rep.FirstBadIndex != 0 || rep.FirstBadCommit != "c0" || rep.FirstBadPointID != "pnt_c0" {
			t.Fatalf("expected first bad c0, got %+v", rep)
		}
		if rep.LastGoodCommit != "" {
			t.Fatalf("expected empty last good, got %+v", rep)
		}
	})

	t.Run("empty_candidates_error", func(t *testing.T) {
		if _, err := BinarySearchBisect(context.Background(), nil, func(_ context.Context, _ int, _ BisectCandidate) (bool, BisectStep, error) {
			return true, BisectStep{}, nil
		}); err == nil {
			t.Fatal("expected error for empty candidates")
		}
	})
}

func TestComputePointDiff(t *testing.T) {
	filesA := map[string]string{
		"/workspace/keep.go":    "1111",
		"/workspace/mod.go":     "aaaa",
		"/workspace/removed.go": "2222",
	}
	filesB := map[string]string{
		"/workspace/keep.go":  "1111",
		"/workspace/mod.go":   "bbbb",
		"/workspace/added.go": "3333",
		"/workspace/a_new.go": "4444",
	}
	logA := &guestv1.GetFlightLogReply{
		Events: []*guestv1.FlightEvent{
			{Seq: 1, TsNs: 100, Kind: "EXECVE", PathOrAddr: "/usr/bin/go"},
			{Seq: 2, TsNs: 110, Kind: "FILE_WRITE", PathOrAddr: "/workspace/keep.go"},
			{Seq: 3, TsNs: 120, Kind: "SIGNAL", PathOrAddr: "worker", Signal: 15},
		},
	}
	logB := &guestv1.GetFlightLogReply{
		Events: []*guestv1.FlightEvent{
			{Seq: 1, TsNs: 100, Kind: "EXECVE", PathOrAddr: "/usr/bin/go"},
			{Seq: 2, TsNs: 105, Kind: "EXECVE", PathOrAddr: "/usr/bin/go"},
			{Seq: 3, TsNs: 115, Kind: "EXECVE", PathOrAddr: "/usr/bin/curl"},
			{Seq: 4, TsNs: 120, Kind: "FILE_WRITE", PathOrAddr: "/workspace/keep.go"},
			{Seq: 5, TsNs: 125, Kind: "FILE_WRITE", PathOrAddr: "/workspace/crash.dump"},
			{Seq: 6, TsNs: 130, Kind: "CONNECT_RESULT", PathOrAddr: "93.184.216.34", Port: 443, Ret: 0},
			{Seq: 7, TsNs: 135, Kind: "CONNECT_RESULT", PathOrAddr: "1.1.1.1", Port: 443, Ret: -111},
			{Seq: 8, TsNs: 140, Kind: "SIGNAL", PathOrAddr: "worker", Signal: 15},
			{Seq: 9, TsNs: 145, Kind: "KILL", PathOrAddr: "inventorysvc", Signal: 9},
		},
	}

	added, removed, modified, causal := ComputePointDiff(filesA, filesB, logA, logB)

	wantAdded := []FileChange{
		{Path: "/workspace/a_new.go", HashB: "4444"},
		{Path: "/workspace/added.go", HashB: "3333"},
	}
	wantRemoved := []FileChange{
		{Path: "/workspace/removed.go", HashA: "2222"},
	}
	wantModified := []FileChange{
		{Path: "/workspace/mod.go", HashA: "aaaa", HashB: "bbbb"},
	}

	if !reflect.DeepEqual(added, wantAdded) {
		t.Fatalf("added = %+v, want %+v", added, wantAdded)
	}
	if !reflect.DeepEqual(removed, wantRemoved) {
		t.Fatalf("removed = %+v, want %+v", removed, wantRemoved)
	}
	if !reflect.DeepEqual(modified, wantModified) {
		t.Fatalf("modified = %+v, want %+v", modified, wantModified)
	}

	if len(causal.AddedExecs) != 2 ||
		causal.AddedExecs[0].GetPathOrAddr() != "/usr/bin/go" ||
		causal.AddedExecs[1].GetPathOrAddr() != "/usr/bin/curl" {
		t.Fatalf("unexpected AddedExecs: %+v", causal.AddedExecs)
	}
	if len(causal.AddedFileWrites) != 1 || causal.AddedFileWrites[0].GetPathOrAddr() != "/workspace/crash.dump" {
		t.Fatalf("unexpected AddedFileWrites: %+v", causal.AddedFileWrites)
	}
	if len(causal.BlockedConnects) != 1 || causal.BlockedConnects[0].GetPathOrAddr() != "1.1.1.1" || causal.BlockedConnects[0].GetRet() != -111 {
		t.Fatalf("unexpected BlockedConnects: %+v", causal.BlockedConnects)
	}
	if len(causal.Signals) != 1 || causal.Signals[0].GetKind() != "KILL" || causal.Signals[0].GetSignal() != 9 {
		t.Fatalf("unexpected Signals: %+v", causal.Signals)
	}
}

func TestParseManifest(t *testing.T) {
	h1 := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	h2 := "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	raw := "\n" +
		h1 + "  /workspace/empty.txt\n" +
		h1 + "  -\n" +
		h2 + " */workspace/dir/my binary.bin\r\n" +
		"not-a-valid-line\n" +
		"deadbeef  /workspace/short-hash.txt\n"

	got := ParseManifest(raw)
	want := map[string]string{
		"/workspace/empty.txt":         h1,
		"/workspace/dir/my binary.bin": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseManifest = %+v, want %+v", got, want)
	}
}
