package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"github.com/kabirrajsingh/kiln/internal/virtaxclient"
)

// BisectCandidate represents a single commit overlay tested during binary-search bisect.
type BisectCandidate struct {
	CommitID     string            `json:"commit_id"`
	Description  string            `json:"description,omitempty"`
	OverlayFiles map[string][]byte `json:"-"`
}

// BisectStep records the outcome of one probe invocation during Bisect.
type BisectStep struct {
	Step       int     `json:"step"`
	Index      int     `json:"index"`
	CommitID   string  `json:"commit_id"`
	MachineID  string  `json:"machine_id,omitempty"`
	PointID    string  `json:"point_id,omitempty"`
	Status     string  `json:"status"`
	ExitCode   int     `json:"exit_code"`
	ForkMS     float64 `json:"fork_ms"`
	ExecMS     float64 `json:"exec_ms"`
	OutputTail string  `json:"output_tail,omitempty"`
}

// BisectReport summarizes a binary-search bisect over candidate overlays.
type BisectReport struct {
	BasePointID     string       `json:"base_point_id"`
	Command         string       `json:"command"`
	TotalCandidates int          `json:"total_candidates"`
	ForksExecuted   int          `json:"forks_executed"`
	FirstBadIndex   int          `json:"first_bad_index"`
	FirstBadCommit  string       `json:"first_bad_commit,omitempty"`
	LastGoodCommit  string       `json:"last_good_commit,omitempty"`
	FirstBadPointID string       `json:"first_bad_point_id,omitempty"`
	LastGoodPointID string       `json:"last_good_point_id,omitempty"`
	TotalWallMS     float64      `json:"total_wall_ms"`
	Steps           []BisectStep `json:"steps"`
	StartedAt       time.Time    `json:"started_at"`
	CompletedAt     time.Time    `json:"completed_at"`
}

// BisectOpts configures Orchestrator.Bisect.
type BisectOpts struct {
	BasePointID    string
	BaseBootDiskID string
	WorkspaceDir   string
	GuestService   string
	HostAddr       string
	NetworkPolicy  string
	Command        string
	Candidates     []BisectCandidate
	Env            map[string]string
	Logf           func(string, ...any)
}

// BinarySearchBisect performs monotonic lower-bound binary search across candidates
// ordered good..good, bad..bad. It isolates index 0 when candidates[0] fails, returns
// FirstBadIndex == -1 when every probed candidate passes through the tail, and otherwise
// converges in O(ceil(log2(N))) probes.
func BinarySearchBisect(
	ctx context.Context,
	candidates []BisectCandidate,
	probe func(ctx context.Context, idx int, c BisectCandidate) (passed bool, step BisectStep, err error),
) (*BisectReport, error) {
	if len(candidates) == 0 {
		return nil, errors.New("bisect requires at least one candidate")
	}
	if probe == nil {
		return nil, errors.New("bisect requires a non-nil probe function")
	}

	startedAt := time.Now()
	report := &BisectReport{
		TotalCandidates: len(candidates),
		FirstBadIndex:   -1,
		StartedAt:       startedAt,
	}

	lo, hi := 0, len(candidates)
	lastGoodIdx := -1
	firstBadIdx := -1

	for lo < hi {
		if err := ctx.Err(); err != nil {
			report.CompletedAt = time.Now()
			report.TotalWallMS = float64(time.Since(startedAt).Milliseconds())
			return report, err
		}

		mid := lo + (hi-lo)/2
		c := candidates[mid]
		stepNum := len(report.Steps) + 1
		passed, step, err := probe(ctx, mid, c)
		step.Step = stepNum
		step.Index = mid
		if step.CommitID == "" {
			step.CommitID = c.CommitID
		}
		if step.Status == "" {
			if err != nil {
				step.Status = "error"
			} else if passed {
				step.Status = "passed"
			} else {
				step.Status = "failed"
			}
		}
		report.Steps = append(report.Steps, step)
		report.ForksExecuted = len(report.Steps)

		if err != nil {
			report.CompletedAt = time.Now()
			report.TotalWallMS = float64(time.Since(startedAt).Milliseconds())
			return report, fmt.Errorf("bisect probe %d (%s): %w", mid, c.CommitID, err)
		}

		if passed {
			if mid > lastGoodIdx {
				lastGoodIdx = mid
				report.LastGoodCommit = c.CommitID
				report.LastGoodPointID = step.PointID
			}
			lo = mid + 1
		} else {
			if firstBadIdx == -1 || mid < firstBadIdx {
				firstBadIdx = mid
				report.FirstBadCommit = c.CommitID
				report.FirstBadPointID = step.PointID
			}
			hi = mid
		}
	}

	report.FirstBadIndex = firstBadIdx
	report.CompletedAt = time.Now()
	report.TotalWallMS = float64(time.Since(startedAt).Milliseconds())
	return report, nil
}

// Bisect binary-searches opts.Candidates by forking an isolated CoW VM per probe from
// opts.BasePointID/BaseBootDiskID, applying each candidate's OverlayFiles via PushDelta
// (resetDir=false), running opts.Command via Runner/RunStep, and retaining captured Points
// only for the final last-known-good probe and first-known-bad probe.
func (o *Orchestrator) Bisect(ctx context.Context, opts BisectOpts) (*BisectReport, error) {
	if opts.BasePointID == "" {
		return nil, errors.New("bisect requires BasePointID")
	}
	if strings.TrimSpace(opts.Command) == "" {
		return nil, errors.New("bisect requires a non-empty Command")
	}
	if len(opts.Candidates) == 0 {
		return nil, errors.New("bisect requires at least one candidate")
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	bootDiskID := opts.BaseBootDiskID
	if bootDiskID == "" {
		pt, err := o.Virtax.GetPoint(ctx, opts.BasePointID)
		if err != nil {
			return nil, fmt.Errorf("get bisect base point %s: %w", opts.BasePointID, err)
		}
		bootDiskID = pointBootDiskID(pt)
	}
	if bootDiskID == "" {
		return nil, fmt.Errorf("bisect base point %s has no boot disk", opts.BasePointID)
	}

	workspace := opts.WorkspaceDir
	if workspace == "" {
		workspace = defaultWorkspace
	}
	guestSvc := opts.GuestService
	if guestSvc == "" {
		guestSvc = defaultGuestService
	}
	hostAddr := opts.HostAddr
	if hostAddr == "" {
		hostAddr = defaultHostServiceAddr
	}
	netPolicy := opts.NetworkPolicy
	if netPolicy == "" {
		netPolicy = "none"
	}

	runID := newRunID()
	bestGoodIdx := -1
	bestGoodPointID := ""
	bestBadIdx := -1
	bestBadPointID := ""

	removePointBestEffort := func(pointID string) {
		if pointID == "" {
			return
		}
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = o.Virtax.RemovePoint(rctx, pointID)
	}

	report, err := BinarySearchBisect(ctx, opts.Candidates, func(pctx context.Context, idx int, c BisectCandidate) (bool, BisectStep, error) {
		step := BisectStep{
			Index:    idx,
			CommitID: c.CommitID,
		}
		t0 := time.Now()
		labels := map[string]string{
			"kiln.run":    runID,
			"kiln.bisect": "true",
			"kiln.index":  strconv.Itoa(idx),
		}
		net, err := o.Virtax.CreateNetwork(pctx, fmt.Sprintf("kiln-%s-b%d", runID, idx), labels)
		if err != nil {
			return false, step, fmt.Errorf("create network: %w", err)
		}
		copied, err := o.Virtax.CopyDisk(pctx, bootDiskID, fmt.Sprintf("kiln-%s-b%d-boot", runID, idx), labels)
		if err != nil {
			o.cleanupMachine(pctx, "", "", net.GetId())
			return false, step, fmt.Errorf("copy boot disk: %w", err)
		}
		if _, err := o.Virtax.WaitDiskReady(pctx, copied.GetId(), defaultReadyTimeout); err != nil {
			o.cleanupMachine(pctx, "", copied.GetId(), net.GetId())
			return false, step, fmt.Errorf("wait boot disk: %w", err)
		}
		m, err := o.Virtax.CreateMachine(pctx, virtaxclient.CreateMachineOpts{
			FromPoint:  opts.BasePointID,
			BootDiskID: copied.GetId(),
			Devices:    []*machinepb.Device{buildDevice(net.GetId(), netPolicy, hostAddr)},
			Name:       fmt.Sprintf("kiln-%s-b%d", runID, idx),
			Labels:     labels,
		})
		if err != nil {
			o.cleanupMachine(pctx, "", copied.GetId(), net.GetId())
			return false, step, fmt.Errorf("fork machine: %w", err)
		}
		step.MachineID = m.GetId()
		defer o.cleanupMachine(pctx, m.GetId(), copied.GetId(), net.GetId())

		if _, err := o.Virtax.WaitMachinePhase(pctx, m.GetId(), machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout); err != nil {
			return false, step, fmt.Errorf("wait machine running: %w", err)
		}
		// Enforce egress policy on every probe VM (fail closed on error or missing net device).
		enforced := 0
		for _, dev := range m.GetShape().GetDevices() {
			if nd := dev.GetNet(); nd != nil {
				if _, err := o.Virtax.SetEgress(pctx, m.GetId(), nd.GetName(), buildEgressSpec(netPolicy, hostAddr)); err != nil {
					return false, step, fmt.Errorf("enforce egress: %w", err)
				}
				enforced++
			}
		}
		if enforced == 0 && netPolicy != "allow-all" {
			return false, step, fmt.Errorf("no network device found to enforce egress policy %q", netPolicy)
		}
		if _, err := o.waitGuestReady(pctx, m.GetId(), guestSvc, 45*time.Second); err != nil {
			return false, step, err
		}
		step.ForkMS = float64(time.Since(t0).Milliseconds())

		if len(c.OverlayFiles) > 0 {
			archive, shaHex, err := BuildDeltaArchive("", c.OverlayFiles)
			if err != nil {
				return false, step, fmt.Errorf("build overlay delta: %w", err)
			}
			if _, err := PushDelta(pctx, o.Virtax, m.GetId(), guestSvc, fmt.Sprintf("%s-b%d", runID, idx), workspace, false, archive, shaHex); err != nil {
				return false, step, fmt.Errorf("push overlay delta: %w", err)
			}
		}

		env := make(map[string]string, len(opts.Env)+2)
		env["KILN_RUN_ID"] = runID
		env["KILN_BISECT_COMMIT"] = c.CommitID
		for k, v := range opts.Env {
			env[k] = v
		}

		execStart := time.Now()
		var stepResp guestv1.RunStepReply
		if err := o.Virtax.CallGuestService(pctx, m.GetId(), guestSvc, "/kiln.guest.v1.Runner/RunStep", &guestv1.RunStepRequest{
			StepId:     fmt.Sprintf("bisect-%d", idx),
			Shell:      opts.Command,
			Cwd:        workspace,
			Env:        env,
			TimeoutSec: defaultExecTimeoutSec,
		}, &stepResp); err != nil {
			step.ExecMS = float64(time.Since(execStart).Milliseconds())
			return false, step, fmt.Errorf("RunStep: %w", err)
		}
		step.ExecMS = float64(time.Since(execStart).Milliseconds())
		step.ExitCode = int(stepResp.GetExitCode())
		step.OutputTail = tailString(append(stepResp.GetStdout(), stepResp.GetStderr()...), 1024)
		passed := stepResp.GetExitCode() == 0
		if passed {
			step.Status = "passed"
		} else {
			step.Status = "failed"
		}

		// Retain Points only for the latest known-good and earliest known-bad probes.
		keepAsGood := passed && idx > bestGoodIdx
		keepAsBad := !passed && (bestBadIdx == -1 || idx < bestBadIdx)
		if keepAsGood || keepAsBad {
			kind := "good"
			if keepAsBad {
				kind = "bad"
			}
			ptCtx, ptCancel := context.WithTimeout(context.WithoutCancel(pctx), failureFreezeLimit)
			pt, ptErr := o.Virtax.CaptureMachine(ptCtx, m.GetId(), fmt.Sprintf("kiln-bisect-%s-%s-%d", runID, kind, idx), map[string]string{
				"kiln.run":    runID,
				"kiln.bisect": kind,
				"kiln.commit": c.CommitID,
			}, []string{"kiln-bisect-" + kind})
			if ptErr == nil {
				rawPtID := pt.GetId()
				pt, ptErr = o.Virtax.WaitPointReady(ptCtx, rawPtID, defaultReadyTimeout)
				if ptErr != nil {
					_ = o.Virtax.RemovePoint(ptCtx, rawPtID)
				}
			}
			ptCancel()
			if ptErr != nil {
				logf("[kiln] warn: capture bisect %s point for %s failed: %v", kind, c.CommitID, ptErr)
			} else {
				step.PointID = pt.GetId()
				if keepAsGood {
					prev := bestGoodPointID
					bestGoodIdx = idx
					bestGoodPointID = pt.GetId()
					removePointBestEffort(prev)
				} else {
					prev := bestBadPointID
					bestBadIdx = idx
					bestBadPointID = pt.GetId()
					removePointBestEffort(prev)
				}
			}
		}

		logf("[kiln] bisect probe idx=%d commit=%s status=%s fork=%.0fms exec=%.0fms point=%s",
			idx, c.CommitID, step.Status, step.ForkMS, step.ExecMS, step.PointID)
		return passed, step, nil
	})
	if report != nil {
		report.BasePointID = opts.BasePointID
		report.Command = opts.Command
	}
	return report, err
}
