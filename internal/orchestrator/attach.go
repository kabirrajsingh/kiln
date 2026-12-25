package orchestrator

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"github.com/kabirrajsingh/kiln/internal/virtaxclient"
	"golang.org/x/term"
)

// AttachResult holds the outcome of booting a disposable clone of a frozen Failure Point.
type AttachResult struct {
	PointID    string `json:"point_id"`
	MachineID  string `json:"machine_id"`
	ForkMS     int64  `json:"fork_ms"`
	ExitCode   int32  `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	CleanedUp  bool   `json:"cleaned_up"`
}

// Attach forks a brand-new disposable microVM from the immutable Failure Point saved for
// (runID, shardIdx), executes execCmd inside it (or inspects live state), and cleans up
// the disposable clone while leaving the Failure Point untouched.
func (o *Orchestrator) Attach(ctx context.Context, runID string, shardIdx int, execCmd string) (*AttachResult, error) {
	if o.Store == nil {
		return nil, fmt.Errorf("attach requires a DAG store")
	}
	shards, err := o.Store.ListShards(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("list shards for %s: %w", runID, err)
	}
	var pointID, bootDiskID string
	for _, s := range shards {
		if s.ShardIdx == shardIdx {
			pointID = s.FailurePointID
			bootDiskID = s.FailureBootDiskID
			break
		}
	}
	if pointID == "" {
		return nil, fmt.Errorf("no frozen failure point found for run %s shard %d", runID, shardIdx)
	}
	if bootDiskID == "" {
		pt, err := o.Virtax.GetPoint(ctx, pointID)
		if err != nil {
			return nil, fmt.Errorf("get failure point %s: %w", pointID, err)
		}
		for _, pd := range pt.GetDisks() {
			if pd.GetName() == "boot" || bootDiskID == "" {
				bootDiskID = pd.GetDisk()
			}
		}
	}
	if bootDiskID == "" {
		return nil, fmt.Errorf("failure point %s has no boot disk", pointID)
	}

	t0 := time.Now()
	net, err := o.Virtax.CreateNetwork(ctx, fmt.Sprintf("kiln-attach-%s-s%d", runID, shardIdx), map[string]string{
		"kiln.attach": runID,
	})
	if err != nil {
		return nil, fmt.Errorf("create attach network: %w", err)
	}
	copied, err := o.Virtax.CopyDisk(ctx, bootDiskID, fmt.Sprintf("kiln-attach-%s-s%d-boot", runID, shardIdx), map[string]string{
		"kiln.attach": runID,
	})
	if err != nil {
		o.cleanupMachine(ctx, "", "", net.GetId())
		return nil, fmt.Errorf("copy failure boot disk: %w", err)
	}
	if _, err := o.Virtax.WaitDiskReady(ctx, copied.GetId(), defaultReadyTimeout); err != nil {
		o.cleanupMachine(ctx, "", copied.GetId(), net.GetId())
		return nil, fmt.Errorf("wait attach boot disk: %w", err)
	}
	m, err := o.Virtax.CreateMachine(ctx, virtaxclient.CreateMachineOpts{
		FromPoint:  pointID,
		BootDiskID: copied.GetId(),
		Devices:    []*machinepb.Device{buildDevice(net.GetId(), "none", "")},
		Name:       fmt.Sprintf("kiln-attach-%s-s%d", runID, shardIdx),
		Labels:     map[string]string{"kiln.attach": runID},
	})
	if err != nil {
		o.cleanupMachine(ctx, "", copied.GetId(), net.GetId())
		return nil, fmt.Errorf("fork attach machine from %s: %w", pointID, err)
	}
	defer o.cleanupMachine(ctx, m.GetId(), copied.GetId(), net.GetId())

	if _, err := o.Virtax.WaitMachinePhase(ctx, m.GetId(), machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout); err != nil {
		return nil, fmt.Errorf("wait attach machine running: %w", err)
	}
	// Ensure zero-egress on debug clone too (fail closed on error or missing net device).
	enforced := 0
	for _, dev := range m.GetShape().GetDevices() {
		if nd := dev.GetNet(); nd != nil {
			if _, err := o.Virtax.SetEgress(ctx, m.GetId(), nd.GetName(), buildEgressSpec("none", "")); err != nil {
				return nil, fmt.Errorf("enforce zero-egress on attach clone %s: %w", m.GetId(), err)
			}
			enforced++
		}
	}
	if enforced == 0 {
		return nil, fmt.Errorf("attach clone %s: no network device found to enforce zero-egress", m.GetId())
	}
	forkMS := time.Since(t0).Milliseconds()

	if execCmd == "" {
		execCmd = "hostname; cat /run/kiln/shard_nonce 2>/dev/null || true; ps aux 2>/dev/null || ps"
	}
	res, err := o.Virtax.Exec(ctx, m.GetId(), virtaxclient.ExecOpts{
		Command:    []string{"/bin/sh", "-c", execCmd},
		TimeoutSec: 60,
	})
	if err != nil {
		return nil, fmt.Errorf("exec inside attach clone %s: %w", m.GetId(), err)
	}
	return &AttachResult{
		PointID:   pointID,
		MachineID: m.GetId(),
		ForkMS:    forkMS,
		ExitCode:  res.ExitCode,
		Stdout:    string(res.Stdout),
		Stderr:    string(res.Stderr),
		CleanedUp: true,
	}, nil
}

// AttachInteractive boots a disposable zero-egress clone from the frozen Failure Point
// saved for (runID, shardIdx) and attaches a live streaming interactive PTY shell.
func (o *Orchestrator) AttachInteractive(ctx context.Context, runID string, shardIdx int, shellCmd string, stdin io.Reader, stdout, stderr io.Writer) (*AttachResult, error) {
	if o.Store == nil {
		return nil, fmt.Errorf("attach requires a DAG store")
	}
	shards, err := o.Store.ListShards(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("list shards for %s: %w", runID, err)
	}
	var pointID, bootDiskID string
	for _, s := range shards {
		if s.ShardIdx == shardIdx {
			pointID = s.FailurePointID
			bootDiskID = s.FailureBootDiskID
			break
		}
	}
	if pointID == "" {
		return nil, fmt.Errorf("no frozen failure point found for run %s shard %d", runID, shardIdx)
	}
	if bootDiskID == "" {
		pt, err := o.Virtax.GetPoint(ctx, pointID)
		if err != nil {
			return nil, fmt.Errorf("get failure point %s: %w", pointID, err)
		}
		for _, pd := range pt.GetDisks() {
			if pd.GetName() == "boot" || bootDiskID == "" {
				bootDiskID = pd.GetDisk()
			}
		}
	}
	if bootDiskID == "" {
		return nil, fmt.Errorf("failure point %s has no boot disk", pointID)
	}

	t0 := time.Now()
	net, err := o.Virtax.CreateNetwork(ctx, fmt.Sprintf("kiln-pty-%s-s%d", runID, shardIdx), map[string]string{
		"kiln.attach": runID,
	})
	if err != nil {
		return nil, fmt.Errorf("create attach network: %w", err)
	}
	copied, err := o.Virtax.CopyDisk(ctx, bootDiskID, fmt.Sprintf("kiln-pty-%s-s%d-boot", runID, shardIdx), map[string]string{
		"kiln.attach": runID,
	})
	if err != nil {
		o.cleanupMachine(ctx, "", "", net.GetId())
		return nil, fmt.Errorf("copy failure boot disk: %w", err)
	}
	if _, err := o.Virtax.WaitDiskReady(ctx, copied.GetId(), defaultReadyTimeout); err != nil {
		o.cleanupMachine(ctx, "", copied.GetId(), net.GetId())
		return nil, fmt.Errorf("wait attach boot disk: %w", err)
	}
	m, err := o.Virtax.CreateMachine(ctx, virtaxclient.CreateMachineOpts{
		FromPoint:  pointID,
		BootDiskID: copied.GetId(),
		Devices:    []*machinepb.Device{buildDevice(net.GetId(), "none", "")},
		Name:       fmt.Sprintf("kiln-pty-%s-s%d", runID, shardIdx),
		Labels:     map[string]string{"kiln.attach": runID},
	})
	if err != nil {
		o.cleanupMachine(ctx, "", copied.GetId(), net.GetId())
		return nil, fmt.Errorf("fork attach machine from %s: %w", pointID, err)
	}
	defer o.cleanupMachine(ctx, m.GetId(), copied.GetId(), net.GetId())

	if _, err := o.Virtax.WaitMachinePhase(ctx, m.GetId(), machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout); err != nil {
		return nil, fmt.Errorf("wait attach machine running: %w", err)
	}
	enforced := 0
	for _, dev := range m.GetShape().GetDevices() {
		if nd := dev.GetNet(); nd != nil {
			if _, err := o.Virtax.SetEgress(ctx, m.GetId(), nd.GetName(), buildEgressSpec("none", "")); err != nil {
				return nil, fmt.Errorf("enforce zero-egress on attach clone %s: %w", m.GetId(), err)
			}
			enforced++
		}
	}
	if enforced == 0 {
		return nil, fmt.Errorf("attach clone %s: no network device found to enforce zero-egress", m.GetId())
	}
	forkMS := time.Since(t0).Milliseconds()

	var cols, rows uint32 = 80, 24
	var restoreOnce sync.Once
	restoreTerm := func() {}
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if w, h, err := term.GetSize(int(f.Fd())); err == nil && w > 0 && h > 0 {
			cols, rows = uint32(w), uint32(h)
		}
		if oldState, err := term.MakeRaw(int(f.Fd())); err == nil {
			fd := int(f.Fd())
			restoreTerm = func() {
				restoreOnce.Do(func() { _ = term.Restore(fd, oldState) })
			}
			defer restoreTerm()
		}
	}

	resizeCh := make(chan virtaxclient.ResizeEvent, 8)
	winchCh := make(chan os.Signal, 4)
	signal.Notify(winchCh, syscall.SIGWINCH)
	defer signal.Stop(winchCh)
	doneResize := make(chan struct{})
	defer close(doneResize)
	go func() {
		for {
			select {
			case <-doneResize:
				return
			case <-ctx.Done():
				return
			case <-winchCh:
				if f, ok := stdin.(*os.File); ok {
					if w, h, err := term.GetSize(int(f.Fd())); err == nil && w > 0 && h > 0 {
						select {
						case resizeCh <- virtaxclient.ResizeEvent{Columns: uint32(w), Rows: uint32(h)}:
						default:
						}
					}
				}
			}
		}
	}()

	cmd := []string{"/bin/sh"}
	if shellCmd != "" {
		cmd = []string{"/bin/sh", "-c", shellCmd}
	}
	fmt.Fprintf(stderr, "[kiln] attached interactive PTY to %s (point %s, fork %d ms, zero-egress)\r\n", m.GetId(), pointID, forkMS)
	res, err := o.Virtax.ExecInteractive(ctx, m.GetId(), virtaxclient.InteractiveExecOpts{
		Command:  cmd,
		Columns:  cols,
		Rows:     rows,
		Stdin:    stdin,
		Stdout:   stdout,
		Stderr:   stderr,
		ResizeCh: resizeCh,
	})
	restoreTerm()
	if err != nil {
		return nil, fmt.Errorf("interactive PTY on %s: %w", m.GetId(), err)
	}
	return &AttachResult{
		PointID:   pointID,
		MachineID: m.GetId(),
		ForkMS:    forkMS,
		ExitCode:  res.ExitCode,
		CleanedUp: true,
	}, nil
}
