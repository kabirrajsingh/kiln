package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"github.com/kabirrajsingh/kiln/internal/dag"
	"github.com/kabirrajsingh/kiln/internal/pipeline"
	"github.com/kabirrajsingh/kiln/internal/telemetry"
	"github.com/kabirrajsingh/kiln/internal/virtaxclient"
)

const (
	wilsonZ95          = 1.959964
	failureFreezeLimit = 60 * time.Second
)

// FlakeCheckOpts configures concurrent repeated execution of a command against
// isolated CoW microVM forks spawned from a single immutable Point.
type FlakeCheckOpts struct {
	ConfigPath     string
	WorkDir        string
	Command        string
	ProcRoot       string
	Runs           int
	InjectEnv      map[string]string
	ExtraFiles     map[string][]byte
	KeepVMs        bool
	BasePointID    string
	BaseBootDiskID string
	Logf           func(string, ...any)
}

// FlakeTrial captures the outcome and telemetry of one concurrent flake trial.
type FlakeTrial struct {
	Index            int     `json:"index"`
	MachineID        string  `json:"machine_id"`
	Status           string  `json:"status"`
	ShardNonce       string  `json:"shard_nonce,omitempty"`
	PointID          string  `json:"point_id,omitempty"`
	Error            string  `json:"error,omitempty"`
	ExitCode         int     `json:"exit_code"`
	ForkMS           float64 `json:"fork_ms"`
	ExecMS           float64 `json:"exec_ms"`
	EBPFActive       bool    `json:"ebpf_active"`
	FlightEventCount uint64  `json:"flight_event_count"`
}

// FlakeReport summarizes flake check results, Wilson 95% bounds, CoW memory, and
// the first frozen failing trial Point (if any).
type FlakeReport struct {
	RunID          string                `json:"run_id"`
	BasePointID    string                `json:"base_point_id"`
	TotalRuns      int                   `json:"total_runs"`
	PassedRuns     int                   `json:"passed_runs"`
	FailedRuns     int                   `json:"failed_runs"`
	ErrorRuns      int                   `json:"error_runs,omitempty"`
	FlakeRate      float64               `json:"flake_rate"`
	WilsonLow95    float64               `json:"wilson_low_95"`
	WilsonHigh95   float64               `json:"wilson_high_95"`
	TotalWallMS    float64               `json:"total_wall_ms"`
	MedianForkMS   float64               `json:"median_fork_ms"`
	FailurePointID string                `json:"failure_point_id,omitempty"`
	CoW            *telemetry.CoWSummary `json:"cow,omitempty"`
	Trials         []FlakeTrial          `json:"trials"`
	StartedAt      time.Time             `json:"started_at"`
	CompletedAt    time.Time             `json:"completed_at"`
}

// WilsonInterval95 returns the exact 95% Wilson score confidence interval (z = 1.959964)
// clamped to [0, 1] for successes out of total trials.
func WilsonInterval95(successes, total int) (low, high float64) {
	if total <= 0 {
		return 0, 0
	}
	if successes < 0 {
		successes = 0
	}
	if successes > total {
		successes = total
	}
	n := float64(total)
	p := float64(successes) / n
	z2 := wilsonZ95 * wilsonZ95
	denom := 1.0 + z2/n
	center := (p + z2/(2.0*n)) / denom
	half := (wilsonZ95 * math.Sqrt((p*(1.0-p)+z2/(4.0*n))/n)) / denom
	low = math.Max(0, math.Min(1, center-half))
	high = math.Max(0, math.Min(1, center+half))
	return low, high
}

func pointBootDiskID(pt *machinepb.Point) string {
	var diskID string
	for _, pd := range pt.GetDisks() {
		if pd.GetName() == "boot" {
			return pd.GetDisk()
		}
		if diskID == "" {
			diskID = pd.GetDisk()
		}
	}
	return diskID
}

func medianFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2.0
}

func (o *Orchestrator) resolveBasePoint(ctx context.Context, pointID, bootDiskID string) (string, string, string, error) {
	if pointID != "" {
		if bootDiskID == "" {
			pt, err := o.Virtax.GetPoint(ctx, pointID)
			if err != nil {
				return "", "", "", fmt.Errorf("get base point %s: %w", pointID, err)
			}
			bootDiskID = pointBootDiskID(pt)
		}
		if bootDiskID == "" {
			return "", "", "", fmt.Errorf("base point %s has no boot disk", pointID)
		}
		return pointID, bootDiskID, "", nil
	}

	if o.Store == nil {
		return "", "", "", errors.New("flake check requires BasePointID/BaseBootDiskID or a DAG store with a pinned build point")
	}
	nodes, err := o.Store.ListNodes(ctx)
	if err != nil {
		return "", "", "", fmt.Errorf("list DAG nodes: %w", err)
	}

	var chosen *dag.DAGNode
	for _, pass := range []bool{true, false} {
		for _, n := range nodes {
			if n.IsFailure || !n.Pinned || n.PointID == "" {
				continue
			}
			if pass && n.StageName != "build" {
				continue
			}
			if o.pointAlive(ctx, n.PointID) {
				chosen = n
				break
			}
		}
		if chosen != nil {
			break
		}
	}
	if chosen == nil {
		return "", "", "", errors.New("no alive pinned build point found in DAG store")
	}

	bd := chosen.BootDiskID
	if bd == "" {
		pt, err := o.Virtax.GetPoint(ctx, chosen.PointID)
		if err != nil {
			return "", "", "", fmt.Errorf("get pinned point %s: %w", chosen.PointID, err)
		}
		bd = pointBootDiskID(pt)
	}
	if bd == "" {
		return "", "", "", fmt.Errorf("pinned point %s has no boot disk", chosen.PointID)
	}
	return chosen.PointID, bd, chosen.CacheKey, nil
}

// FlakeCheck forks opts.Runs isolated microVMs simultaneously from a single Point,
// runs opts.Command concurrently on all trials via Runner/RunStep, measures CoW memory
// across active virtax-vmm processes, freezes the first failing trial into an immutable
// Failure Point (using context.WithoutCancel so cancellation cannot abort the capture),
// and cleans up all disposable VMs, disks, and networks on return.
func (o *Orchestrator) FlakeCheck(ctx context.Context, opts FlakeCheckOpts) (*FlakeReport, error) {
	if opts.Runs <= 0 {
		return nil, fmt.Errorf("flake check requires Runs > 0 (got %d)", opts.Runs)
	}
	if strings.TrimSpace(opts.Command) == "" {
		return nil, errors.New("flake check requires a non-empty Command")
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	procRoot := opts.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}

	var (
		pipelineName = "flake-check"
		guestSvc     = defaultGuestService
		hostAddr     = defaultHostServiceAddr
		workspace    = defaultWorkspace
		netPolicy    = "none"
	)
	if opts.ConfigPath != "" {
		cfg, err := pipeline.Load(opts.ConfigPath)
		if err != nil {
			return nil, err
		}
		if cfg.Project.Name != "" {
			pipelineName = cfg.Project.Name
		}
		guestSvc = guestServiceName(cfg)
		hostAddr = hostServiceAddr(cfg)
		if cfg.Cluster.Workspace != "" {
			workspace = cfg.Cluster.Workspace
		}
		if cfg.Shards.NetworkPolicy != "" {
			netPolicy = cfg.Shards.NetworkPolicy
		}
	}

	basePointID, baseBootDiskID, parentKey, err := o.resolveBasePoint(ctx, opts.BasePointID, opts.BaseBootDiskID)
	if err != nil {
		return nil, err
	}

	var extraDelta []byte
	var extraSHA string
	if len(opts.ExtraFiles) > 0 {
		extraDelta, extraSHA, err = BuildDeltaArchive("", opts.ExtraFiles)
		if err != nil {
			return nil, fmt.Errorf("build flake extra-files delta: %w", err)
		}
	}

	runID := newRunID()
	startedAt := time.Now()
	report := &FlakeReport{
		RunID:       runID,
		BasePointID: basePointID,
		TotalRuns:   opts.Runs,
		Trials:      make([]FlakeTrial, opts.Runs),
		StartedAt:   startedAt,
	}
	for i := range report.Trials {
		report.Trials[i].Index = i
	}

	if o.Store != nil {
		_ = o.Store.SaveRun(ctx, &dag.RunRecord{
			RunID:        runID,
			PipelineName: pipelineName,
			Status:       "running",
			StartedAt:    startedAt.UnixMilli(),
		})
	}

	logf("[kiln] flake check %s: forking %d isolated trials from point %s", runID, opts.Runs, basePointID)

	active := make([]ActiveShard, opts.Runs)
	bootErrs := make([]error, opts.Runs)
	var bootWG sync.WaitGroup

	for idx := 0; idx < opts.Runs; idx++ {
		bootWG.Add(1)
		go func(idx int) {
			defer bootWG.Done()
			t0 := time.Now()
			labels := map[string]string{
				"kiln.run":   runID,
				"kiln.flake": "true",
				"kiln.shard": strconv.Itoa(idx),
			}
			net, err := o.Virtax.CreateNetwork(ctx, fmt.Sprintf("kiln-%s-f%d", runID, idx), labels)
			if err != nil {
				bootErrs[idx] = fmt.Errorf("trial %d network: %w", idx, err)
				return
			}
			copied, err := o.Virtax.CopyDisk(ctx, baseBootDiskID, fmt.Sprintf("kiln-%s-f%d-boot", runID, idx), labels)
			if err != nil {
				o.cleanupMachine(ctx, "", "", net.GetId())
				bootErrs[idx] = fmt.Errorf("trial %d copy disk: %w", idx, err)
				return
			}
			if _, err := o.Virtax.WaitDiskReady(ctx, copied.GetId(), defaultReadyTimeout); err != nil {
				o.cleanupMachine(ctx, "", copied.GetId(), net.GetId())
				bootErrs[idx] = fmt.Errorf("trial %d wait disk: %w", idx, err)
				return
			}
			m, err := o.Virtax.CreateMachine(ctx, virtaxclient.CreateMachineOpts{
				FromPoint:  basePointID,
				BootDiskID: copied.GetId(),
				Devices:    []*machinepb.Device{buildDevice(net.GetId(), netPolicy, hostAddr)},
				Name:       fmt.Sprintf("kiln-%s-f%d", runID, idx),
				Labels:     labels,
			})
			if err != nil {
				o.cleanupMachine(ctx, "", copied.GetId(), net.GetId())
				bootErrs[idx] = fmt.Errorf("trial %d fork machine: %w", idx, err)
				return
			}
			// Record immediately so deferred cleanup tears down even if subsequent checks fail.
			active[idx] = ActiveShard{
				Index:      idx,
				MachineID:  m.GetId(),
				NetworkID:  net.GetId(),
				BootDiskID: copied.GetId(),
			}
			if _, err := o.Virtax.WaitMachinePhase(ctx, m.GetId(), machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout); err != nil {
				bootErrs[idx] = fmt.Errorf("trial %d wait running: %w", idx, err)
				return
			}
			// Re-enforce egress policy on every forked trial (fail closed on error or missing net device).
			enforced := 0
			for _, dev := range m.GetShape().GetDevices() {
				if nd := dev.GetNet(); nd != nil {
					if _, err := o.Virtax.SetEgress(ctx, m.GetId(), nd.GetName(), buildEgressSpec(netPolicy, hostAddr)); err != nil {
						bootErrs[idx] = fmt.Errorf("trial %d enforce egress: %w", idx, err)
						return
					}
					enforced++
				}
			}
			if enforced == 0 && netPolicy != "allow-all" {
				bootErrs[idx] = fmt.Errorf("trial %d: no network device found to enforce egress policy %q", idx, netPolicy)
				return
			}
			st, err := o.waitGuestReady(ctx, m.GetId(), guestSvc, 45*time.Second)
			if err != nil {
				bootErrs[idx] = fmt.Errorf("trial %d guest ready: %w", idx, err)
				return
			}
			if len(extraDelta) > 0 {
				if _, err := PushDelta(ctx, o.Virtax, m.GetId(), guestSvc, fmt.Sprintf("%s-f%d", runID, idx), workspace, false, extraDelta, extraSHA); err != nil {
					bootErrs[idx] = fmt.Errorf("trial %d push extra files: %w", idx, err)
					return
				}
			}
			forkMS := float64(time.Since(t0).Milliseconds())
			active[idx].Status = st
			report.Trials[idx].MachineID = m.GetId()
			report.Trials[idx].ForkMS = forkMS
			report.Trials[idx].ShardNonce = st.GetShardNonceHex()
			report.Trials[idx].EBPFActive = st.GetEbpfActive()
			report.Trials[idx].FlightEventCount = st.GetFlightEventsCaptured()
		}(idx)
	}
	bootWG.Wait()

	defer func() {
		if opts.KeepVMs {
			return
		}
		var cwg sync.WaitGroup
		for _, a := range active {
			if a.MachineID == "" && a.BootDiskID == "" && a.NetworkID == "" {
				continue
			}
			cwg.Add(1)
			go func(a ActiveShard) {
				defer cwg.Done()
				o.cleanupMachine(ctx, a.MachineID, a.BootDiskID, a.NetworkID)
			}(a)
		}
		cwg.Wait()
	}()

	for _, berr := range bootErrs {
		if berr != nil {
			report.CompletedAt = time.Now()
			report.TotalWallMS = float64(time.Since(startedAt).Milliseconds())
			return report, berr
		}
	}

	mids := make([]string, 0, len(active))
	for _, a := range active {
		mids = append(mids, a.MachineID)
	}
	if cow, cowErr := telemetry.CollectVirtaxVMMs(procRoot, mids); cowErr == nil && cow.ShardCount > 0 {
		report.CoW = &cow
		logf("[kiln] flake CoW (%d live VMMs): RSS=%.1f MiB PSS=%.1f MiB (%.2fx dedup)",
			cow.ShardCount, float64(cow.TotalRSSKB)/1024.0, float64(cow.TotalPSSKB)/1024.0, cow.DedupRatio)
	} else if cowErr != nil {
		logf("[kiln] note: CoW smaps_rollup unavailable (%v)", cowErr)
	}

	var (
		runWG           sync.WaitGroup
		freezeOnce      sync.Once
		freezeMu        sync.Mutex
		failurePointID  string
		failureBootDisk string
		failureIdx      = -1
	)
	for idx := 0; idx < opts.Runs; idx++ {
		runWG.Add(1)
		go func(idx int) {
			defer runWG.Done()
			a := active[idx]
			env := make(map[string]string, len(opts.InjectEnv)+3)
			env["KILN_RUN_ID"] = runID
			env["KILN_FLAKE_TRIAL"] = strconv.Itoa(idx)
			env["KILN_BROKER_URL"] = "http://" + hostAddr
			for k, v := range opts.InjectEnv {
				env[k] = v
			}

			t0 := time.Now()
			var stepResp guestv1.RunStepReply
			err := o.Virtax.CallGuestService(ctx, a.MachineID, guestSvc, "/kiln.guest.v1.Runner/RunStep", &guestv1.RunStepRequest{
				StepId:     fmt.Sprintf("flake-%d", idx),
				Shell:      opts.Command,
				Cwd:        workspace,
				Env:        env,
				TimeoutSec: defaultExecTimeoutSec,
			}, &stepResp)
			execMS := float64(time.Since(t0).Milliseconds())
			report.Trials[idx].ExecMS = execMS
			if err != nil {
				report.Trials[idx].Status = "error"
				report.Trials[idx].ExitCode = -1
				report.Trials[idx].Error = err.Error()
				return
			}
			if nonce := stepResp.GetShardNonceHex(); nonce != "" {
				report.Trials[idx].ShardNonce = nonce
			}
			report.Trials[idx].ExitCode = int(stepResp.GetExitCode())
			if stepResp.GetExitCode() == 0 {
				report.Trials[idx].Status = "passed"
				return
			}
			report.Trials[idx].Status = "failed"
			report.Trials[idx].Error = tailString(append(stepResp.GetStdout(), stepResp.GetStderr()...), 1024)

			// Freeze only the first failing trial into an immutable Failure Point.
			freezeOnce.Do(func() {
				fpCtx, fpCancel := context.WithTimeout(context.WithoutCancel(ctx), failureFreezeLimit)
				defer fpCancel()
				fp, fpErr := o.Virtax.CaptureMachine(fpCtx, a.MachineID, fmt.Sprintf("kiln-flake-fail-%s-t%d", runID, idx), map[string]string{
					"kiln.run":     runID,
					"kiln.flake":   "true",
					"kiln.shard":   strconv.Itoa(idx),
					"kiln.failure": "true",
				}, []string{"kiln-failure"})
				if fpErr != nil {
					logf("[kiln] warn: freeze failing trial %d failed: %v", idx, fpErr)
					return
				}
				fp, fpErr = o.Virtax.WaitPointReady(fpCtx, fp.GetId(), defaultReadyTimeout)
				if fpErr != nil {
					_ = o.Virtax.RemovePoint(fpCtx, fp.GetId())
					logf("[kiln] warn: wait failure point %s ready: %v", fp.GetId(), fpErr)
					return
				}
				fpDisk := pointBootDiskID(fp)
				report.Trials[idx].PointID = fp.GetId()
				freezeMu.Lock()
				failurePointID = fp.GetId()
				failureBootDisk = fpDisk
				failureIdx = idx
				freezeMu.Unlock()
				if o.Store != nil {
					_ = o.Store.UpsertNode(fpCtx, &dag.DAGNode{
						CacheKey:   fmt.Sprintf("fail:%s:%d", runID, idx),
						StageName:  fmt.Sprintf("fail-shard-%d", idx),
						ParentKey:  parentKey,
						PointID:    fp.GetId(),
						BootDiskID: fpDisk,
						IsFailure:  true,
						RunID:      runID,
						ShardIdx:   idx,
						CreatedAt:  time.Now().UnixMilli(),
						LastUsedAt: time.Now().UnixMilli(),
					})
				}
				logf("[kiln] FROZE first failing trial %d -> point %s (attach: kiln attach %s --shard %d)",
					idx, fp.GetId(), runID, idx)
			})
		}(idx)
	}
	runWG.Wait()

	forkTimes := make([]float64, 0, len(report.Trials))
	for _, tr := range report.Trials {
		forkTimes = append(forkTimes, tr.ForkMS)
		switch tr.Status {
		case "passed":
			report.PassedRuns++
		case "failed":
			report.FailedRuns++
		default:
			report.ErrorRuns++
		}
	}
	validTrials := report.PassedRuns + report.FailedRuns
	if validTrials > 0 {
		report.FlakeRate = float64(report.FailedRuns) / float64(validTrials)
		report.WilsonLow95, report.WilsonHigh95 = WilsonInterval95(report.FailedRuns, validTrials)
	}
	report.MedianForkMS = medianFloat64(forkTimes)
	report.FailurePointID = failurePointID
	report.CompletedAt = time.Now()
	report.TotalWallMS = float64(time.Since(startedAt).Milliseconds())

	if o.Store != nil {
		sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer scancel()
		for _, tr := range report.Trials {
			fpDisk := ""
			if tr.Index == failureIdx {
				fpDisk = failureBootDisk
			}
			_ = o.Store.SaveShard(sctx, &dag.ShardRecord{
				RunID:             runID,
				ShardIdx:          tr.Index,
				MachineID:         tr.MachineID,
				Status:            tr.Status,
				ExitCode:          tr.ExitCode,
				ForkMS:            int64(tr.ForkMS),
				ExecMS:            int64(tr.ExecMS),
				FailurePointID:    tr.PointID,
				FailureBootDiskID: fpDisk,
				ShardNonce:        tr.ShardNonce,
				StdoutTail:        tr.Error,
			})
		}
		status := "passed"
		if report.FailedRuns > 0 {
			status = "failed"
		}
		sumRaw, _ := json.Marshal(report)
		_ = o.Store.UpdateRun(sctx, &dag.RunRecord{
			RunID:        runID,
			PipelineName: pipelineName,
			Status:       status,
			StartedAt:    startedAt.UnixMilli(),
			FinishedAt:   report.CompletedAt.UnixMilli(),
			SummaryJSON:  string(sumRaw),
		})
	}

	return report, nil
}
