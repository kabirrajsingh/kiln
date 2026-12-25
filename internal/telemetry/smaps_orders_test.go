package telemetry

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestCollectVirtaxVMMsActiveOrdersFallbackFiltersSpares(t *testing.T) {
	procRoot := t.TempDir()

	smapsActive := "55f8-7fff ---p 0 0:0 0 [rollup]\nRss: 262144 kB\nPss: 65536 kB\nShared_Clean: 196608 kB\nShared_Dirty: 0 kB\nPrivate_Clean: 0 kB\nPrivate_Dirty: 65536 kB\nSwap: 0 kB\n"
	smapsSpare := "55f8-7fff ---p 0 0:0 0 [rollup]\nRss: 18132 kB\nPss: 14089 kB\nShared_Clean: 5080 kB\nShared_Dirty: 0 kB\nPrivate_Clean: 0 kB\nPrivate_Dirty: 13052 kB\nSwap: 0 kB\n"

	activeMaps := "b68c03780000-b68c038d3000 r--p 00000000 fd:01 8027 /usr/local/bin/virtax-vmm\nef2983400000-ef29a3400000 rw-s 00000000 00:07 742 /dev/virtax-memory\n"
	spareMaps := "c9d80ab20000-c9d80ac73000 r--p 00000000 fd:01 8027 /usr/local/bin/virtax-vmm\n"

	// Two active VMMs matching real Virtax v0.1.20 cmdlines (no mch_ ID in cmdline).
	writeFakeProc(t, procRoot, "13250", "/usr/local/bin/virtax-vmm\x00--orders\x00/run/virtax/vmm/vmm.18f476d27c5507bc.sock\x00--storage\x00/run/virtax/storage/blocks.sock\x00", smapsActive, true)
	if err := os.WriteFile(filepath.Join(procRoot, "13250", "maps"), []byte(activeMaps), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFakeProc(t, procRoot, "16499", "/usr/local/bin/virtax-vmm\x00--orders\x00/run/virtax/vmm/vmm.18f4770baaa76241.sock\x00--storage\x00/run/virtax/storage/blocks.sock\x00", smapsActive, true)
	if err := os.WriteFile(filepath.Join(procRoot, "16499", "maps"), []byte(activeMaps), 0o644); err != nil {
		t.Fatal(err)
	}
	// One idle spare VMM (no /dev/virtax-memory mapped) must be excluded.
	writeFakeProc(t, procRoot, "16485", "/usr/local/bin/virtax-vmm\x00--orders\x00/run/virtax/vmm/vmm.18f4770b9c539d98.sock\x00--storage\x00/run/virtax/storage/blocks.sock\x00", smapsSpare, true)
	if err := os.WriteFile(filepath.Join(procRoot, "16485", "maps"), []byte(spareMaps), 0o644); err != nil {
		t.Fatal(err)
	}

	// Matching requested count maps deterministically onto machine IDs.
	sum, err := CollectVirtaxVMMs(procRoot, []string{"mch_aaaa1111", "mch_bbbb2222"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.ShardCount != 2 {
		t.Fatalf("ShardCount = %d, want 2 (spare must be filtered)", sum.ShardCount)
	}
	if sum.Samples[0].MachineID != "mch_aaaa1111" || sum.Samples[1].MachineID != "mch_bbbb2222" {
		t.Fatalf("unexpected mapped IDs: %+v", sum.Samples)
	}
	if math.Abs(sum.DedupRatio-4.0) > 1e-6 {
		t.Fatalf("DedupRatio = %.4f, want 4.0", sum.DedupRatio)
	}

	// Auto-discovery with nil machineIDs extracts vmm.<hex> IDs.
	sumAuto, err := CollectVirtaxVMMs(procRoot, nil)
	if err != nil {
		t.Fatalf("unexpected auto error: %v", err)
	}
	if sumAuto.ShardCount != 2 || sumAuto.Samples[0].MachineID != "vmm.18f476d27c5507bc" {
		t.Fatalf("unexpected auto summary: %+v", sumAuto)
	}
}
