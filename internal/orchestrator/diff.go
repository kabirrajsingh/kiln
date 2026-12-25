package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"github.com/kabirrajsingh/kiln/internal/virtaxclient"
)

const defaultDiffMaxFlightEvents = uint32(2048)

// DiffOpts configures side-by-side comparison of two immutable Virtax Points.
type DiffOpts struct {
	PointA          string
	PointB          string
	WorkspaceDir    string
	HealthURL       string
	MaxFlightEvents uint32
	Logf            func(string, ...any)
}

// FileChange captures a single file added, removed, or modified between PointA and PointB.
type FileChange struct {
	Path  string `json:"path"`
	HashA string `json:"hash_a,omitempty"`
	HashB string `json:"hash_b,omitempty"`
}

// EBPFCausalDiff isolates net-new kernel flight-log events observed in PointB relative to PointA.
type EBPFCausalDiff struct {
	AddedExecs      []*guestv1.FlightEvent `json:"added_execs,omitempty"`
	AddedFileWrites []*guestv1.FlightEvent `json:"added_file_writes,omitempty"`
	BlockedConnects []*guestv1.FlightEvent `json:"blocked_connects,omitempty"`
	Signals         []*guestv1.FlightEvent `json:"signals,omitempty"`
}

// PointDiffReport holds the filesystem manifest diff, health checks, and eBPF causal diff
// between disposable zero-egress clones of two Points.
type PointDiffReport struct {
	PointA        string                     `json:"point_a"`
	PointB        string                     `json:"point_b"`
	MachineA      string                     `json:"machine_a"`
	MachineB      string                     `json:"machine_b"`
	ForkAMS       float64                    `json:"fork_a_ms"`
	ForkBMS       float64                    `json:"fork_b_ms"`
	HealthA       string                     `json:"health_a,omitempty"`
	HealthB       string                     `json:"health_b,omitempty"`
	FilesAdded    []FileChange               `json:"files_added,omitempty"`
	FilesRemoved  []FileChange               `json:"files_removed,omitempty"`
	FilesModified []FileChange               `json:"files_modified,omitempty"`
	EBPFA         *guestv1.GetFlightLogReply `json:"ebpf_a,omitempty"`
	EBPFB         *guestv1.GetFlightLogReply `json:"ebpf_b,omitempty"`
	CausalDiff    EBPFCausalDiff             `json:"causal_diff"`
	GeneratedAt   time.Time                  `json:"generated_at"`
}

// ParseManifest parses `sha256sum` output lines ("<hex>  <path>" or "<hex> *<path>")
// into a map from path to lowercase hex digest.
func ParseManifest(output string) map[string]string {
	out := make(map[string]string)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t")
		if sep <= 0 {
			continue
		}
		hash := strings.ToLower(strings.TrimSpace(line[:sep]))
		rest := line[sep:]
		rest = strings.TrimLeft(rest, " \t")
		if strings.HasPrefix(rest, "*") {
			rest = rest[1:]
		}
		path := strings.TrimRight(rest, "\r")
		if hash == "" || path == "" || path == "-" {
			continue
		}
		if len(hash) != 64 || !isHexString(hash) {
			continue
		}
		out[path] = hash
	}
	return out
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return false
		}
	}
	return true
}

func sortFlightEvents(evs []*guestv1.FlightEvent) {
	sort.Slice(evs, func(i, j int) bool {
		a, b := evs[i], evs[j]
		if a.GetTsNs() != b.GetTsNs() {
			return a.GetTsNs() < b.GetTsNs()
		}
		if a.GetSeq() != b.GetSeq() {
			return a.GetSeq() < b.GetSeq()
		}
		if a.GetKind() != b.GetKind() {
			return a.GetKind() < b.GetKind()
		}
		if a.GetPathOrAddr() != b.GetPathOrAddr() {
			return a.GetPathOrAddr() < b.GetPathOrAddr()
		}
		if a.GetPort() != b.GetPort() {
			return a.GetPort() < b.GetPort()
		}
		if a.GetSignal() != b.GetSignal() {
			return a.GetSignal() < b.GetSignal()
		}
		if a.GetRet() != b.GetRet() {
			return a.GetRet() < b.GetRet()
		}
		return a.GetComm() < b.GetComm()
	})
}

// ComputePointDiff deterministically compares two file hash manifests and two eBPF flight logs.
// Added, removed, and modified slices are sorted by Path.
// CausalDiff selects:
//   - AddedExecs: net-new EXECVE events in logB relative to logA by (kind, path_or_addr) multiset.
//   - AddedFileWrites: net-new FILE_WRITE events in logB relative to logA by (kind, path_or_addr) multiset.
//   - BlockedConnects: all CONNECT_RESULT events in logB with Ret < 0.
//   - Signals: net-new SIGNAL / KILL events in logB relative to logA by (kind, path_or_addr, signal) multiset.
func ComputePointDiff(
	filesA, filesB map[string]string,
	logA, logB *guestv1.GetFlightLogReply,
) (added, removed, modified []FileChange, causal EBPFCausalDiff) {
	pathSet := make(map[string]struct{}, len(filesA)+len(filesB))
	for p := range filesA {
		pathSet[p] = struct{}{}
	}
	for p := range filesB {
		pathSet[p] = struct{}{}
	}
	paths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, p := range paths {
		ha, okA := filesA[p]
		hb, okB := filesB[p]
		switch {
		case !okA && okB:
			added = append(added, FileChange{Path: p, HashB: hb})
		case okA && !okB:
			removed = append(removed, FileChange{Path: p, HashA: ha})
		case okA && okB && ha != hb:
			modified = append(modified, FileChange{Path: p, HashA: ha, HashB: hb})
		}
	}

	type kpKey struct {
		kind string
		path string
	}
	type sigKey struct {
		kind   string
		path   string
		signal int32
	}

	execCountsA := make(map[kpKey]int)
	writeCountsA := make(map[kpKey]int)
	sigCountsA := make(map[sigKey]int)
	for _, ev := range logA.GetEvents() {
		kind := strings.ToUpper(ev.GetKind())
		switch kind {
		case "EXECVE":
			execCountsA[kpKey{kind: kind, path: ev.GetPathOrAddr()}]++
		case "FILE_WRITE":
			writeCountsA[kpKey{kind: kind, path: ev.GetPathOrAddr()}]++
		case "SIGNAL", "KILL":
			sigCountsA[sigKey{kind: kind, path: ev.GetPathOrAddr(), signal: ev.GetSignal()}]++
		}
	}

	eventsB := make([]*guestv1.FlightEvent, len(logB.GetEvents()))
	copy(eventsB, logB.GetEvents())
	sortFlightEvents(eventsB)

	for _, ev := range eventsB {
		kind := strings.ToUpper(ev.GetKind())
		switch kind {
		case "EXECVE":
			k := kpKey{kind: kind, path: ev.GetPathOrAddr()}
			if execCountsA[k] > 0 {
				execCountsA[k]--
			} else {
				causal.AddedExecs = append(causal.AddedExecs, ev)
			}
		case "FILE_WRITE":
			k := kpKey{kind: kind, path: ev.GetPathOrAddr()}
			if writeCountsA[k] > 0 {
				writeCountsA[k]--
			} else {
				causal.AddedFileWrites = append(causal.AddedFileWrites, ev)
			}
		case "CONNECT_RESULT":
			if ev.GetRet() < 0 {
				causal.BlockedConnects = append(causal.BlockedConnects, ev)
			}
		case "SIGNAL", "KILL":
			k := sigKey{kind: kind, path: ev.GetPathOrAddr(), signal: ev.GetSignal()}
			if sigCountsA[k] > 0 {
				sigCountsA[k]--
			} else {
				causal.Signals = append(causal.Signals, ev)
			}
		}
	}

	sortFlightEvents(causal.AddedExecs)
	sortFlightEvents(causal.AddedFileWrites)
	sortFlightEvents(causal.BlockedConnects)
	sortFlightEvents(causal.Signals)
	return added, removed, modified, causal
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type pointInspectResult struct {
	machineID string
	forkMS    float64
	health    string
	files     map[string]string
	flightLog *guestv1.GetFlightLogReply
}

func (o *Orchestrator) inspectPointForDiff(
	ctx context.Context,
	runID, label, pointID, bootDiskID, workspace, healthURL string,
	maxEvents uint32,
	logf func(string, ...any),
) (*pointInspectResult, error) {
	t0 := time.Now()
	labels := map[string]string{
		"kiln.run":  runID,
		"kiln.diff": label,
	}
	net, err := o.Virtax.CreateNetwork(ctx, fmt.Sprintf("kiln-%s-%s", runID, label), labels)
	if err != nil {
		return nil, fmt.Errorf("create network for %s (%s): %w", label, pointID, err)
	}
	copied, err := o.Virtax.CopyDisk(ctx, bootDiskID, fmt.Sprintf("kiln-%s-%s-boot", runID, label), labels)
	if err != nil {
		o.cleanupMachine(ctx, "", "", net.GetId())
		return nil, fmt.Errorf("copy boot disk for %s (%s): %w", label, pointID, err)
	}
	if _, err := o.Virtax.WaitDiskReady(ctx, copied.GetId(), defaultReadyTimeout); err != nil {
		o.cleanupMachine(ctx, "", copied.GetId(), net.GetId())
		return nil, fmt.Errorf("wait boot disk for %s (%s): %w", label, pointID, err)
	}
	m, err := o.Virtax.CreateMachine(ctx, virtaxclient.CreateMachineOpts{
		FromPoint:  pointID,
		BootDiskID: copied.GetId(),
		Devices:    []*machinepb.Device{buildDevice(net.GetId(), "none", "")},
		Name:       fmt.Sprintf("kiln-%s-%s", runID, label),
		Labels:     labels,
	})
	if err != nil {
		o.cleanupMachine(ctx, "", copied.GetId(), net.GetId())
		return nil, fmt.Errorf("fork machine for %s (%s): %w", label, pointID, err)
	}
	defer o.cleanupMachine(ctx, m.GetId(), copied.GetId(), net.GetId())

	if _, err := o.Virtax.WaitMachinePhase(ctx, m.GetId(), machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout); err != nil {
		return nil, fmt.Errorf("wait machine running for %s (%s): %w", label, pointID, err)
	}
	// Fail closed if zero-egress enforcement fails or no net device is present.
	enforced := 0
	for _, dev := range m.GetShape().GetDevices() {
		if nd := dev.GetNet(); nd != nil {
			if _, err := o.Virtax.SetEgress(ctx, m.GetId(), nd.GetName(), buildEgressSpec("none", "")); err != nil {
				return nil, fmt.Errorf("enforce zero-egress on diff clone %s (%s): %w", m.GetId(), pointID, err)
			}
			enforced++
		}
	}
	if enforced == 0 {
		return nil, fmt.Errorf("diff clone %s (%s): no network device found to enforce zero-egress", m.GetId(), pointID)
	}
	forkMS := float64(time.Since(t0).Milliseconds())

	res := &pointInspectResult{
		machineID: m.GetId(),
		forkMS:    forkMS,
		files:     make(map[string]string),
	}

	if _, err := o.waitGuestReady(ctx, m.GetId(), defaultGuestService, 30*time.Second); err != nil {
		logf("[kiln] note: kiln-guest unavailable on diff clone %s (%s): %v", label, pointID, err)
		res.flightLog = &guestv1.GetFlightLogReply{EbpfError: err.Error()}
	} else {
		var fl guestv1.GetFlightLogReply
		if err := o.Virtax.CallGuestService(ctx, m.GetId(), defaultGuestService, "/kiln.guest.v1.Runner/GetFlightLog", &guestv1.GetFlightLogRequest{
			MaxEvents:        maxEvents,
			IncludePersisted: true,
		}, &fl); err != nil {
			logf("[kiln] note: GetFlightLog failed on diff clone %s (%s): %v", label, pointID, err)
			res.flightLog = &guestv1.GetFlightLogReply{EbpfError: err.Error()}
		} else {
			res.flightLog = &fl
		}
	}

	manifestCmd := fmt.Sprintf("find %s -maxdepth 4 -type f 2>/dev/null | sort | head -n 500 | while IFS= read -r f; do [ -n \"$f\" ] && sha256sum \"$f\" 2>/dev/null; done || true", shellQuote(workspace))
	execRes, err := o.Virtax.Exec(ctx, m.GetId(), virtaxclient.ExecOpts{
		Command:    []string{"/bin/sh", "-c", manifestCmd},
		TimeoutSec: 60,
	})
	if err != nil {
		return nil, fmt.Errorf("manifest exec on diff clone %s (%s): %w", m.GetId(), pointID, err)
	}
	res.files = ParseManifest(string(execRes.Stdout))

	if strings.TrimSpace(healthURL) != "" {
		healthCmd := fmt.Sprintf("wget -qO- -T 5 %s", shellQuote(healthURL))
		hres, err := o.Virtax.Exec(ctx, m.GetId(), virtaxclient.ExecOpts{
			Command:    []string{"/bin/sh", "-c", healthCmd},
			TimeoutSec: 15,
		})
		if err != nil {
			res.health = fmt.Sprintf("error: %v", err)
		} else if hres.ExitCode == 0 {
			body := strings.TrimSpace(string(hres.Stdout))
			if body == "" {
				body = "ok"
			}
			res.health = body
		} else {
			res.health = fmt.Sprintf("error(exit=%d): %s", hres.ExitCode, tailString(append(hres.Stdout, hres.Stderr...), 256))
		}
	}

	return res, nil
}

// DiffPoints fetches PointA and PointB, boots disposable zero-egress clones in parallel,
// collects eBPF flight logs, workspace SHA-256 manifests, and optional wget health checks,
// tears down both clones, and returns the deterministic diff report.
func (o *Orchestrator) DiffPoints(ctx context.Context, opts DiffOpts) (*PointDiffReport, error) {
	if opts.PointA == "" || opts.PointB == "" {
		return nil, errors.New("diff requires both PointA and PointB")
	}
	workspace := opts.WorkspaceDir
	if workspace == "" {
		workspace = defaultWorkspace
	}
	maxEvents := opts.MaxFlightEvents
	if maxEvents == 0 {
		maxEvents = defaultDiffMaxFlightEvents
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	ptA, err := o.Virtax.GetPoint(ctx, opts.PointA)
	if err != nil {
		return nil, fmt.Errorf("get point A %s: %w", opts.PointA, err)
	}
	diskA := pointBootDiskID(ptA)
	if diskA == "" {
		return nil, fmt.Errorf("point A %s has no boot disk", opts.PointA)
	}

	ptB, err := o.Virtax.GetPoint(ctx, opts.PointB)
	if err != nil {
		return nil, fmt.Errorf("get point B %s: %w", opts.PointB, err)
	}
	diskB := pointBootDiskID(ptB)
	if diskB == "" {
		return nil, fmt.Errorf("point B %s has no boot disk", opts.PointB)
	}

	runID := newRunID()
	var (
		resA, resB *pointInspectResult
		errA, errB error
		wg         sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		resA, errA = o.inspectPointForDiff(ctx, runID, "a", opts.PointA, diskA, workspace, opts.HealthURL, maxEvents, logf)
	}()
	go func() {
		defer wg.Done()
		resB, errB = o.inspectPointForDiff(ctx, runID, "b", opts.PointB, diskB, workspace, opts.HealthURL, maxEvents, logf)
	}()
	wg.Wait()

	if errA != nil {
		return nil, errA
	}
	if errB != nil {
		return nil, errB
	}

	added, removed, modified, causal := ComputePointDiff(resA.files, resB.files, resA.flightLog, resB.flightLog)
	return &PointDiffReport{
		PointA:        opts.PointA,
		PointB:        opts.PointB,
		MachineA:      resA.machineID,
		MachineB:      resB.machineID,
		ForkAMS:       resA.forkMS,
		ForkBMS:       resB.forkMS,
		HealthA:       resA.health,
		HealthB:       resB.health,
		FilesAdded:    added,
		FilesRemoved:  removed,
		FilesModified: modified,
		EBPFA:         resA.flightLog,
		EBPFB:         resB.flightLog,
		CausalDiff:    causal,
		GeneratedAt:   time.Now().UTC(),
	}, nil
}
