package telemetry

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseSmapsRollup(t *testing.T) {
	raw := `55f8a2b00000-7fffa1234000 ---p 00000000 00:00 0 [rollup]
Rss:              524288 kB
Pss:              131072 kB
Pss_Dirty:         65536 kB
Pss_Anon:          98304 kB
Shared_Clean:     393216 kB
Shared_Dirty:      32768 kb
Private_Clean:     65536 kB
Private_Dirty:     32768 kB
Referenced:       500000 kB
Swap:               4096 kB
SwapPss:            1024 kB
`
	sample, err := ParseSmapsRollup(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseSmapsRollup returned unexpected error: %v", err)
	}
	if sample.RSSKB != 524288 {
		t.Errorf("RSSKB = %d, want 524288", sample.RSSKB)
	}
	if sample.PSSKB != 131072 {
		t.Errorf("PSSKB = %d, want 131072", sample.PSSKB)
	}
	if sample.SharedCleanKB != 393216 {
		t.Errorf("SharedCleanKB = %d, want 393216", sample.SharedCleanKB)
	}
	if sample.SharedDirtyKB != 32768 {
		t.Errorf("SharedDirtyKB = %d, want 32768", sample.SharedDirtyKB)
	}
	if sample.PrivateCleanKB != 65536 {
		t.Errorf("PrivateCleanKB = %d, want 65536", sample.PrivateCleanKB)
	}
	if sample.PrivateDirtyKB != 32768 {
		t.Errorf("PrivateDirtyKB = %d, want 32768", sample.PrivateDirtyKB)
	}
	if sample.SwapKB != 4096 {
		t.Errorf("SwapKB = %d, want 4096", sample.SwapKB)
	}
	if sample.Timestamp.IsZero() {
		t.Error("expected non-zero Timestamp")
	}
}

func TestParseSmapsRollupErrors(t *testing.T) {
	if _, err := ParseSmapsRollup(nil); err == nil {
		t.Error("expected error for nil reader")
	}
	if _, err := ParseSmapsRollup(strings.NewReader("")); err == nil {
		t.Error("expected error for empty input")
	}
	if _, err := ParseSmapsRollup(strings.NewReader("55f8-7fff ---p 0 0:0 0 [rollup]\nReferenced: 100 kB\n")); err == nil {
		t.Error("expected error when no recognized fields exist")
	}
	if _, err := ParseSmapsRollup(strings.NewReader("Rss: notanumber kB\n")); err == nil {
		t.Error("expected error for invalid integer")
	}
	if _, err := ParseSmapsRollup(strings.NewReader("Pss: 128 MB\n")); err == nil {
		t.Error("expected error for unexpected unit")
	}
}

func writeFakeProc(t *testing.T, procRoot, pid, cmdline, smaps string, writeSmaps bool) {
	t.Helper()
	dir := filepath.Join(procRoot, pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0o644); err != nil {
		t.Fatalf("write cmdline %s: %v", pid, err)
	}
	if writeSmaps {
		if err := os.WriteFile(filepath.Join(dir, "smaps_rollup"), []byte(smaps), 0o644); err != nil {
			t.Fatalf("write smaps_rollup %s: %v", pid, err)
		}
	}
}

func TestCollectVirtaxVMMsAndDedupMath(t *testing.T) {
	procRoot := t.TempDir()

	// Non-numeric /proc entries should be ignored.
	if err := os.MkdirAll(filepath.Join(procRoot, "self"), 0o755); err != nil {
		t.Fatal(err)
	}

	smaps1 := "55f8-7fff ---p 0 0:0 0 [rollup]\nRss: 262144 kB\nPss: 81920 kB\nShared_Clean: 204800 kB\nShared_Dirty: 16384 kB\nPrivate_Clean: 24576 kB\nPrivate_Dirty: 16384 kB\nSwap: 0 kB\n"
	smaps2 := "55f8-7fff ---p 0 0:0 0 [rollup]\nRss: 262144 kB\nPss: 81920 kB\nShared_Clean: 204800 kB\nShared_Dirty: 16384 kB\nPrivate_Clean: 24576 kB\nPrivate_Dirty: 16384 kB\nSwap: 0 kB\n"
	smaps3 := "55f8-7fff ---p 0 0:0 0 [rollup]\nRss: 262144 kB\nPss: 98304 kB\nShared_Clean: 196608 kB\nShared_Dirty: 8192 kB\nPrivate_Clean: 32768 kB\nPrivate_Dirty: 24576 kB\nSwap: 512 kB\n"

	// Valid virtax-vmm shards.
	writeFakeProc(t, procRoot, "101", "/usr/local/bin/virtax-vmm\x00--id\x00mch_0001abcd\x00", smaps1, true)
	writeFakeProc(t, procRoot, "202", "virtax-vmm-linux\x00--socket=/run/virtax/mch_0002beef.sock\x00", smaps2, true)
	writeFakeProc(t, procRoot, "303", "/usr/bin/env\x00virtax-vmm\x00--machine=mch_0003cafe\x00", smaps3, true)

	// Disappearing VMM (cmdline exists, smaps_rollup already gone -> ENOENT).
	writeFakeProc(t, procRoot, "404", "/usr/local/bin/virtax-vmm\x00--id\x00mch_0004dead\x00", "", false)

	// Non-VMM process mentioning machine ID and virtax-vmm in an argument.
	writeFakeProc(t, procRoot, "505", "/bin/grep\x00virtax-vmm\x00mch_0005aaaa\x00", smaps1, true)

	// VMM with unrelated machine ID.
	writeFakeProc(t, procRoot, "606", "/usr/local/bin/virtax-vmm\x00--id\x00mch_9999ffff\x00", smaps1, true)

	// Test explicit machine IDs (including one vanished PID).
	summary, err := CollectVirtaxVMMs(procRoot, []string{"mch_0001abcd", "mch_0002beef", "mch_0003cafe", "mch_0004dead"})
	if err != nil {
		t.Fatalf("CollectVirtaxVMMs returned error: %v", err)
	}
	if summary.ShardCount != 3 {
		t.Fatalf("ShardCount = %d, want 3", summary.ShardCount)
	}

	wantRSS := uint64(262144 * 3)
	wantPSS := uint64(81920 + 81920 + 98304)
	wantShared := uint64((204800+16384)*2 + (196608 + 8192))
	wantPrivate := uint64((24576+16384)*2 + (32768 + 24576))
	wantSaved := wantRSS - wantPSS
	wantRatio := float64(wantRSS) / float64(wantPSS)

	if summary.TotalRSSKB != wantRSS {
		t.Errorf("TotalRSSKB = %d, want %d", summary.TotalRSSKB, wantRSS)
	}
	if summary.TotalPSSKB != wantPSS {
		t.Errorf("TotalPSSKB = %d, want %d", summary.TotalPSSKB, wantPSS)
	}
	if summary.TotalSharedKB != wantShared {
		t.Errorf("TotalSharedKB = %d, want %d", summary.TotalSharedKB, wantShared)
	}
	if summary.TotalPrivateKB != wantPrivate {
		t.Errorf("TotalPrivateKB = %d, want %d", summary.TotalPrivateKB, wantPrivate)
	}
	if summary.SavedKB != wantSaved {
		t.Errorf("SavedKB = %d, want %d", summary.SavedKB, wantSaved)
	}
	if math.Abs(summary.DedupRatio-wantRatio) > 1e-9 {
		t.Errorf("DedupRatio = %.9f, want %.9f", summary.DedupRatio, wantRatio)
	}
	if summary.Samples[0].PID != 101 || summary.Samples[1].PID != 202 || summary.Samples[2].PID != 303 {
		t.Errorf("unexpected sample ordering: %+v", summary.Samples)
	}

	// Test auto-discovery (empty machineIDs) picks up all 4 readable VMMs and ignores grep.
	allSummary, err := CollectVirtaxVMMs(procRoot, nil)
	if err != nil {
		t.Fatalf("CollectVirtaxVMMs(nil) returned error: %v", err)
	}
	if allSummary.ShardCount != 4 {
		t.Fatalf("auto-discovery ShardCount = %d, want 4", allSummary.ShardCount)
	}
}

func TestCollectVirtaxVMMsZeroMatchesAndPermissions(t *testing.T) {
	procRoot := t.TempDir()

	// Empty machineIDs with no VMMs returns empty summary without error.
	empty, err := CollectVirtaxVMMs(procRoot, nil)
	if err != nil {
		t.Fatalf("expected nil error for empty machineIDs on empty procRoot, got %v", err)
	}
	if empty.ShardCount != 0 {
		t.Fatalf("ShardCount = %d, want 0", empty.ShardCount)
	}

	// Explicit IDs with zero matching VMMs returns error.
	if _, err := CollectVirtaxVMMs(procRoot, []string{"mch_deadbeef"}); err == nil {
		t.Fatal("expected error when explicit machineIDs match zero VMMs")
	}

	// Explicit ID matching only a vanished VMM returns error.
	writeFakeProc(t, procRoot, "707", "/usr/local/bin/virtax-vmm\x00--id\x00mch_vanished\x00", "", false)
	if _, err := CollectVirtaxVMMs(procRoot, []string{"mch_vanished"}); err == nil {
		t.Fatal("expected error when only matching VMM vanished")
	}

	// Permission error on smaps_rollup when running as non-root.
	if os.Geteuid() != 0 {
		smaps := "Rss: 100 kB\nPss: 50 kB\n"
		writeFakeProc(t, procRoot, "808", "/usr/local/bin/virtax-vmm\x00--id\x00mch_secret\x00", smaps, true)
		smapsPath := filepath.Join(procRoot, "808", "smaps_rollup")
		if err := os.Chmod(smapsPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(smapsPath, 0o644) })

		_, err := CollectVirtaxVMMs(procRoot, []string{"mch_secret"})
		if err == nil {
			t.Fatal("expected error when smaps_rollup is unreadable")
		}
		if !strings.Contains(err.Error(), "permission") {
			t.Errorf("expected informative permission error, got: %v", err)
		}
	}
}

func TestCollectVirtaxVMMsSavedFloorAtZero(t *testing.T) {
	procRoot := t.TempDir()
	// Synthetic edge case where PSS > RSS.
	writeFakeProc(t, procRoot, "11", "virtax-vmm\x00mch_11aa\x00", "Rss: 100 kB\nPss: 150 kB\n", true)

	summary, err := CollectVirtaxVMMs(procRoot, []string{"mch_11aa"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if summary.SavedKB != 0 {
		t.Errorf("SavedKB = %d, want 0 when RSS < PSS", summary.SavedKB)
	}
}

func TestWriteJSONAtomic(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "nested", "results", "summary.json")

	input := BenchmarkSummary{
		Name:        "stateful-service-ci",
		Iterations:  5,
		ColdTotalMS: 12400.5,
		WarmTotalMS: 3100.2,
		Speedup:     4.0,
		ForkP50MS:   42.5,
		ForkP95MS:   68.2,
	}

	if err := WriteJSONAtomic(outPath, input); err != nil {
		t.Fatalf("WriteJSONAtomic failed: %v", err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var got BenchmarkSummary
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}
	if !reflect.DeepEqual(got, input) {
		t.Errorf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, input)
	}

	// Overwrite cleanly and verify no temp files remain.
	input.Iterations = 10
	if err := WriteJSONAtomic(outPath, input); err != nil {
		t.Fatalf("WriteJSONAtomic overwrite failed: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(outPath))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "summary.json" {
		t.Errorf("unexpected leftover files in output dir: %v", entries)
	}
}

func TestMedianAndPercentile(t *testing.T) {
	if got := Median(nil); got != 0 {
		t.Errorf("Median(nil) = %v, want 0", got)
	}
	if got := Percentile([]float64{}, 95); got != 0 {
		t.Errorf("Percentile([], 95) = %v, want 0", got)
	}
	if got := Percentile([]float64{42}, 99); got != 42 {
		t.Errorf("Percentile([42], 99) = %v, want 42", got)
	}

	vals := []float64{50, 10, 40, 20, 30}
	orig := append([]float64(nil), vals...)

	if got := Median(vals); math.Abs(got-30) > 1e-9 {
		t.Errorf("Median = %v, want 30", got)
	}
	if got := Percentile(vals, 0); got != 10 {
		t.Errorf("P0 = %v, want 10", got)
	}
	if got := Percentile(vals, 100); got != 50 {
		t.Errorf("P100 = %v, want 50", got)
	}
	if got := Percentile(vals, 95); math.Abs(got-48) > 1e-9 {
		t.Errorf("P95 = %v, want 48", got)
	}
	if !reflect.DeepEqual(vals, orig) {
		t.Errorf("Percentile mutated input slice: got %v, want %v", vals, orig)
	}

	even := []float64{40, 10, 30, 20}
	if got := Median(even); math.Abs(got-25) > 1e-9 {
		t.Errorf("Median(even) = %v, want 25", got)
	}
	if got := Percentile(even, -5); got != 10 {
		t.Errorf("P-5 = %v, want 10 (clamped)", got)
	}
	if got := Percentile(even, 150); got != 40 {
		t.Errorf("P150 = %v, want 40 (clamped)", got)
	}
}
