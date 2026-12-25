package telemetry

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const defaultProcRoot = "/proc"

var (
	machineIDPattern = regexp.MustCompile(`mch_[0-9a-f]+`)
	vmmSockPattern   = regexp.MustCompile(`vmm\.([0-9a-f]+)\.sock`)
)

// MemorySample captures a point-in-time memory snapshot for a single process
// parsed from Linux /proc/<pid>/smaps_rollup.
type MemorySample struct {
	MachineID      string    `json:"machine_id"`
	PID            int       `json:"pid"`
	RSSKB          uint64    `json:"rss_kb"`
	PSSKB          uint64    `json:"pss_kb"`
	SharedCleanKB  uint64    `json:"shared_clean_kb"`
	SharedDirtyKB  uint64    `json:"shared_dirty_kb"`
	PrivateCleanKB uint64    `json:"private_clean_kb"`
	PrivateDirtyKB uint64    `json:"private_dirty_kb"`
	SwapKB         uint64    `json:"swap_kb"`
	Timestamp      time.Time `json:"timestamp"`
}

// CoWSummary aggregates Copy-on-Write memory metrics across a set of VMM processes.
type CoWSummary struct {
	ShardCount     int            `json:"shard_count"`
	TotalRSSKB     uint64         `json:"total_rss_kb"`
	TotalPSSKB     uint64         `json:"total_pss_kb"`
	TotalSharedKB  uint64         `json:"total_shared_kb"`
	TotalPrivateKB uint64         `json:"total_private_kb"`
	DedupRatio     float64        `json:"dedup_ratio"`
	SavedKB        uint64         `json:"saved_kb"`
	Samples        []MemorySample `json:"samples"`
}

// ParseSmapsRollup parses Linux /proc/<pid>/smaps_rollup output into a MemorySample.
func ParseSmapsRollup(r io.Reader) (MemorySample, error) {
	if r == nil {
		return MemorySample{}, errors.New("nil smaps_rollup reader")
	}

	var sample MemorySample
	var matched int
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			// Skip the VMA range header line (e.g. "55f8-... [rollup]").
			continue
		}

		key := line[:colonIdx]
		valStr := strings.TrimSpace(line[colonIdx+1:])

		var target *uint64
		switch key {
		case "Rss":
			target = &sample.RSSKB
		case "Pss":
			target = &sample.PSSKB
		case "Shared_Clean":
			target = &sample.SharedCleanKB
		case "Shared_Dirty":
			target = &sample.SharedDirtyKB
		case "Private_Clean":
			target = &sample.PrivateCleanKB
		case "Private_Dirty":
			target = &sample.PrivateDirtyKB
		case "Swap":
			target = &sample.SwapKB
		default:
			continue
		}

		kb, err := parseKBField(valStr)
		if err != nil {
			return MemorySample{}, fmt.Errorf("parse %s field %q: %w", key, valStr, err)
		}
		*target = kb
		matched++
	}
	if err := scanner.Err(); err != nil {
		return MemorySample{}, fmt.Errorf("scan smaps_rollup: %w", err)
	}
	if matched == 0 {
		return MemorySample{}, errors.New("no recognized smaps_rollup memory fields found")
	}

	sample.Timestamp = time.Now().UTC()
	return sample, nil
}

func parseKBField(raw string) (uint64, error) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return 0, errors.New("empty value")
	}
	val, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid integer: %w", err)
	}
	if len(fields) >= 2 && !strings.EqualFold(fields[1], "kB") {
		return 0, fmt.Errorf("unexpected unit %q (expected kB)", fields[1])
	}
	return val, nil
}

// CollectVirtaxVMMs scans <procRoot>/<pid>/cmdline for virtax-vmm processes matching
// any ID in machineIDs (or all virtax-vmm processes matching mch_[0-9a-f]+ when
// machineIDs is empty), reads their smaps_rollup, and computes CoWSummary.
func CollectVirtaxVMMs(procRoot string, machineIDs []string) (CoWSummary, error) {
	if procRoot == "" {
		procRoot = defaultProcRoot
	}

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return CoWSummary{}, fmt.Errorf("read proc root %q: %w", procRoot, err)
	}

	requested := make([]string, 0, len(machineIDs))
	for _, id := range machineIDs {
		id = strings.TrimSpace(id)
		if id != "" {
			requested = append(requested, id)
		}
	}

	var pids []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)

	summary := CoWSummary{
		Samples: make([]MemorySample, 0),
	}

	var (
		matchedCount int
		permErrs     int
		notExistErrs int
		firstPermErr error
		lastReadErr  error
		activeFallback []MemorySample
	)

	for _, pid := range pids {
		pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
		cmdlineBytes, err := os.ReadFile(filepath.Join(pidDir, "cmdline"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if errors.Is(err, os.ErrPermission) {
				permErrs++
				if firstPermErr == nil {
					firstPermErr = err
				}
				continue
			}
			continue
		}

		args := splitCmdline(cmdlineBytes)
		if !isVirtaxVMM(args) {
			continue
		}

		// Filter out idle pre-warmed spare virtax-vmm processes when maps is readable:
		// real active Virtax v0.1.20 VMMs always map /dev/virtax-memory.
		mapsBytes, mapsErr := os.ReadFile(filepath.Join(pidDir, "maps"))
		if mapsErr == nil && !bytes.Contains(mapsBytes, []byte("/dev/virtax-memory")) {
			continue
		}

		machineID, ok := matchMachineID(args, requested)
		isFallback := false
		if !ok {
			// Real Virtax v0.1.20 virtax-vmm cmdlines use --orders .../vmm.<hex>.sock without mch_<id>.
			// When maps confirms /dev/virtax-memory is mapped, record as an active VMM fallback.
			if mapsErr == nil && bytes.Contains(mapsBytes, []byte("/dev/virtax-memory")) {
				machineID = extractVMMOrderID(args, pid)
				isFallback = true
			} else {
				continue
			}
		}
		if !isFallback {
			matchedCount++
		}

		smapsFile, err := os.Open(filepath.Join(pidDir, "smaps_rollup"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				notExistErrs++
				continue
			}
			if errors.Is(err, os.ErrPermission) {
				permErrs++
				if firstPermErr == nil {
					firstPermErr = err
				}
				continue
			}
			lastReadErr = err
			continue
		}

		sample, parseErr := ParseSmapsRollup(smapsFile)
		_ = smapsFile.Close()
		if parseErr != nil {
			if errors.Is(parseErr, os.ErrNotExist) {
				notExistErrs++
				continue
			}
			if errors.Is(parseErr, os.ErrPermission) {
				permErrs++
				if firstPermErr == nil {
					firstPermErr = parseErr
				}
				continue
			}
			lastReadErr = fmt.Errorf("pid %d: %w", pid, parseErr)
			continue
		}

		sample.PID = pid
		sample.MachineID = machineID
		if isFallback {
			activeFallback = append(activeFallback, sample)
			continue
		}
		summary.Samples = append(summary.Samples, sample)
		summary.TotalRSSKB += sample.RSSKB
		summary.TotalPSSKB += sample.PSSKB
		summary.TotalSharedKB += sample.SharedCleanKB + sample.SharedDirtyKB
		summary.TotalPrivateKB += sample.PrivateCleanKB + sample.PrivateDirtyKB
	}

	// If no cmdline matched mch_<id>, use active /dev/virtax-memory VMMs (real Virtax v0.1.20 layout).
	if len(summary.Samples) == 0 && len(activeFallback) > 0 {
		for i, sample := range activeFallback {
			if len(requested) > 0 && len(activeFallback) == len(requested) {
				sample.MachineID = requested[i]
			}
			summary.Samples = append(summary.Samples, sample)
			summary.TotalRSSKB += sample.RSSKB
			summary.TotalPSSKB += sample.PSSKB
			summary.TotalSharedKB += sample.SharedCleanKB + sample.SharedDirtyKB
			summary.TotalPrivateKB += sample.PrivateCleanKB + sample.PrivateDirtyKB
		}
	}

	summary.ShardCount = len(summary.Samples)
	if summary.TotalPSSKB > 0 {
		summary.DedupRatio = float64(summary.TotalRSSKB) / float64(summary.TotalPSSKB)
	}
	if summary.TotalRSSKB > summary.TotalPSSKB {
		summary.SavedKB = summary.TotalRSSKB - summary.TotalPSSKB
	}

	if summary.ShardCount == 0 && len(requested) > 0 {
		if firstPermErr != nil {
			return summary, fmt.Errorf("no readable virtax-vmm smaps_rollup found for machine IDs %v (matched=%d, vanished=%d, permission_errors=%d): %w",
				requested, matchedCount, notExistErrs, permErrs, firstPermErr)
		}
		if lastReadErr != nil {
			return summary, fmt.Errorf("no readable virtax-vmm smaps_rollup found for machine IDs %v (matched=%d, vanished=%d): %w",
				requested, matchedCount, notExistErrs, lastReadErr)
		}
		return summary, fmt.Errorf("no matching virtax-vmm processes found for machine IDs %v (matched=%d, vanished=%d)",
			requested, matchedCount, notExistErrs)
	}

	return summary, nil
}

func splitCmdline(raw []byte) []string {
	trimmed := bytes.TrimRight(raw, "\x00")
	if len(trimmed) == 0 {
		return nil
	}
	parts := bytes.Split(trimmed, []byte{0})
	args := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		args = append(args, string(p))
	}
	return args
}

func isVirtaxVMM(args []string) bool {
	if len(args) == 0 {
		return false
	}
	base0 := path.Base(args[0])
	if base0 == "virtax-vmm" || strings.HasPrefix(base0, "virtax-vmm-") {
		return true
	}
	// Handle wrapper invocations such as "/usr/bin/env virtax-vmm ...".
	if base0 == "env" && len(args) > 1 {
		base1 := path.Base(args[1])
		if base1 == "virtax-vmm" || strings.HasPrefix(base1, "virtax-vmm-") {
			return true
		}
	}
	return false
}

func matchMachineID(args []string, requested []string) (string, bool) {
	if len(requested) > 0 {
		for _, id := range requested {
			for _, arg := range args {
				if strings.Contains(arg, id) {
					return id, true
				}
			}
		}
		return "", false
	}

	for _, arg := range args {
		if m := machineIDPattern.FindString(arg); m != "" {
			return m, true
		}
	}
	return "", false
}

func extractVMMOrderID(args []string, pid int) string {
	for _, arg := range args {
		if m := vmmSockPattern.FindStringSubmatch(arg); len(m) == 2 {
			return "vmm." + m[1]
		}
	}
	return fmt.Sprintf("vmm.pid.%d", pid)
}
