package orchestrator

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"github.com/kabirrajsingh/kiln/internal/dag"
	"github.com/kabirrajsingh/kiln/internal/pipeline"
	"github.com/kabirrajsingh/kiln/internal/policy"
	"github.com/kabirrajsingh/kiln/internal/telemetry"
	"github.com/kabirrajsingh/kiln/internal/virtaxclient"
)

const (
	defaultHostServiceAddr = "169.254.169.254"
	defaultGuestService    = "kiln-guest"
	defaultWorkspace       = "/workspace"
	defaultReadyTimeout    = 3 * time.Minute
	defaultExecTimeoutSec  = uint32(300)
)

// RunOptions controls a single kiln pipeline execution.
type RunOptions struct {
	ConfigPath   string
	WorkDir      string
	ExtraFiles   map[string][]byte // extra files injected into workspace delta (e.g. bin/inventorysvc)
	NoCache      bool
	ShardCount   int // overrides cfg.Shards.Count when > 0
	InjectEnv    map[string]string
	ShardEnv     map[string]string
	SkipShards     bool
	KeepVMs        bool
	LegacyFork     bool   // deprecated alias for ForkMode="legacy"
	ForkMode       string // "events" (default: Cluster.Events stream), "fast-poll", or "legacy"
	PrewarmDisks   bool   // pre-copy shard boot disks concurrently before timing fork-to-ready
	SigningKey     string // optional HMAC fallback signing key (falls back to KILN_SIGNING_KEY)
	AttestationOut string // optional output path for signed SupplyChainAttestation JSON
	ProcRoot       string // defaults to /proc
	Logf         func(format string, args ...any)
	Broker       *BrokerAdminClient
	OnRunCreated func(runID string)
	// BeforeForkHook runs optionally right after shards are booted & running (for custom proof checks).
	AfterShardsRunning func(ctx context.Context, shards []ActiveShard) error
}

// ActiveShard identifies a live running forked microVM shard.
type ActiveShard struct {
	Index      int
	MachineID  string
	NetworkID  string
	BootDiskID string
	Status     *guestv1.StatusReply
}

// Orchestrator drives Virtax microVM build pipelines, DAG caching, parallel forks,
// lease scoping, CoW memory measurement, and failure freezing.
type Orchestrator struct {
	Virtax *virtaxclient.Client
	Store  *dag.Store
	Broker *BrokerAdminClient
}

// New constructs an Orchestrator.
func New(vc *virtaxclient.Client, store *dag.Store, broker *BrokerAdminClient) *Orchestrator {
	return &Orchestrator{
		Virtax: vc,
		Store:  store,
		Broker: broker,
	}
}

func newRunID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("run-%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}

func guestConfigJSON(cfg *pipeline.Config) string {
	ws := cfg.Cluster.Workspace
	if ws == "" {
		ws = defaultWorkspace
	}
	payload := map[string]any{
		"workspace_dir": ws,
		"quiesce_cmds":  cfg.Cluster.QuiesceCmds,
		"scrub_paths":   cfg.Cluster.ScrubPaths,
	}
	if len(cfg.Cluster.PostForkCmds) > 0 {
		payload["post_fork_cmds"] = cfg.Cluster.PostForkCmds
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func hostServiceAddr(cfg *pipeline.Config) string {
	if strings.TrimSpace(cfg.Cluster.HostServiceAddr) != "" {
		return strings.TrimSpace(cfg.Cluster.HostServiceAddr)
	}
	return defaultHostServiceAddr
}

func guestServiceName(cfg *pipeline.Config) string {
	if strings.TrimSpace(cfg.Cluster.GuestService) != "" {
		return strings.TrimSpace(cfg.Cluster.GuestService)
	}
	return defaultGuestService
}

func buildDevice(netID, policy, hostAddr string) *machinepb.Device {
	var nd *machinepb.NetDevice
	switch policy {
	case "allow-all":
		nd = virtaxclient.FullEgressNetDevice("eth0", netID, "")
	case "none":
		nd = virtaxclient.ZeroEgressNetDevice("eth0", netID, "", "")
	default: // "proxy-only"
		nd = virtaxclient.ZeroEgressNetDevice("eth0", netID, "", hostAddr)
	}
	return &machinepb.Device{Kind: &machinepb.Device_Net{Net: nd}}
}

func buildEgressSpec(policy, hostAddr string) *machinepb.Egress {
	switch policy {
	case "allow-all":
		return &machinepb.Egress{Egress: &machinepb.Egress_Everything{Everything: true}}
	case "none":
		return virtaxclient.ZeroEgressNetDevice("eth0", "", "", "").GetEgress()
	default:
		return virtaxclient.ZeroEgressNetDevice("eth0", "", "", hostAddr).GetEgress()
	}
}

func (o *Orchestrator) waitGuestReady(ctx context.Context, machineID, svc string, timeout time.Duration) (*guestv1.StatusReply, error) {
	return o.waitGuestReadyWithSchedule(ctx, machineID, svc, timeout, false)
}

func (o *Orchestrator) waitGuestReadyFast(ctx context.Context, machineID, svc string, timeout time.Duration) (*guestv1.StatusReply, error) {
	return o.waitGuestReadyWithSchedule(ctx, machineID, svc, timeout, true)
}

func (o *Orchestrator) waitGuestReadyWithSchedule(ctx context.Context, machineID, svc string, timeout time.Duration, fast bool) (*guestv1.StatusReply, error) {
	deadline := time.Now().Add(timeout)
	fastSchedule := []time.Duration{
		15 * time.Millisecond,
		25 * time.Millisecond,
		40 * time.Millisecond,
		75 * time.Millisecond,
		100 * time.Millisecond,
	}
	attempt := 0
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var st guestv1.StatusReply
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := o.Virtax.CallGuestService(cctx, machineID, svc, "/kiln.guest.v1.Runner/Status", &guestv1.StatusRequest{}, &st)
		cancel()
		if err == nil {
			return &st, nil
		}
		lastErr = err
		delay := 150 * time.Millisecond
		if fast {
			if attempt < len(fastSchedule) {
				delay = fastSchedule[attempt]
			} else {
				delay = fastSchedule[len(fastSchedule)-1]
			}
			attempt++
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
	return nil, fmt.Errorf("guest service %s on %s not ready after %s: %w", svc, machineID, timeout, lastErr)
}

// createNetAndCopyBootDisk concurrently creates an isolated network and clones/waits
// the CoW boot disk, cleaning up whichever resource succeeded if the other fails.
func (o *Orchestrator) createNetAndCopyBootDisk(
	ctx context.Context,
	netName, diskName, srcBootDiskID string,
	netLabels, diskLabels map[string]string,
) (netID, bootDiskID string, netMS, diskMS float64, err error) {
	var (
		netErr, diskErr error
		wg              sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		t := time.Now()
		n, e := o.Virtax.CreateNetwork(ctx, netName, netLabels)
		netMS = float64(time.Since(t).Milliseconds())
		if e != nil {
			netErr = e
			return
		}
		netID = n.GetId()
	}()
	go func() {
		defer wg.Done()
		t := time.Now()
		d, e := o.Virtax.CopyDisk(ctx, srcBootDiskID, diskName, diskLabels)
		if e != nil {
			diskMS = float64(time.Since(t).Milliseconds())
			diskErr = e
			return
		}
		id := d.GetId()
		if _, e := o.Virtax.WaitDiskReady(ctx, id, defaultReadyTimeout); e != nil {
			diskMS = float64(time.Since(t).Milliseconds())
			o.cleanupMachine(ctx, "", id, "")
			diskErr = e
			return
		}
		diskMS = float64(time.Since(t).Milliseconds())
		bootDiskID = id
	}()
	wg.Wait()
	if netErr != nil || diskErr != nil {
		o.cleanupMachine(ctx, "", bootDiskID, netID)
		if netErr != nil {
			return "", "", netMS, diskMS, fmt.Errorf("network: %w", netErr)
		}
		return "", "", netMS, diskMS, fmt.Errorf("boot disk: %w", diskErr)
	}
	return netID, bootDiskID, netMS, diskMS, nil
}

func (o *Orchestrator) cleanupMachine(ctx context.Context, machineID, bootDiskID, netID string) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if machineID != "" {
		_, _ = o.Virtax.StopMachine(cctx, machineID, true, 0)
		_, _ = o.Virtax.WaitMachineStopped(cctx, machineID, 20*time.Second)
		_, _ = o.Virtax.RemoveMachine(cctx, machineID)
	}
	if bootDiskID != "" {
		for i := 0; i < 10; i++ {
			if err := o.Virtax.RemoveDisk(cctx, bootDiskID); err == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	if netID != "" {
		_ = o.Virtax.RemoveNetwork(cctx, netID)
	}
}

func (o *Orchestrator) pointAlive(ctx context.Context, pointID string) bool {
	if pointID == "" {
		return false
	}
	p, err := o.Virtax.GetPoint(ctx, pointID)
	if err != nil {
		return false
	}
	return p.GetReady() && p.GetFailed() == ""
}

func tailString(b []byte, maxLen int) string {
	s := strings.TrimSpace(string(b))
	if len(s) <= maxLen {
		return s
	}
	return s[len(s)-maxLen:]
}

func (o *Orchestrator) detectWorkerArch(ctx context.Context) *machinepb.Architecture {
	nodes, err := o.Virtax.Nodes(ctx)
	if err != nil || nodes == nil {
		return nil
	}
	for _, m := range nodes.GetMembers() {
		if m.GetNode().GetWorker() == nil {
			continue
		}
		if has := m.GetHas(); has != nil {
			a := has.GetArchitecture()
			return &a
		}
	}
	return nil
}

func (o *Orchestrator) computeStageKeys(workDir string, cfg *pipeline.Config) ([]string, error) {
	memBytes, err := cfg.Cluster.MemoryBytes()
	if err != nil {
		return nil, err
	}
	cfgHashSum := sha256.Sum256([]byte(guestConfigJSON(cfg)))
	cfgHash := hex.EncodeToString(cfgHashSum[:])

	keys := make([]string, len(cfg.Stages))
	parentKey := ""
	for i, st := range cfg.Stages {
		spec := dag.StageHashSpec{
			ParentKey:       parentKey,
			BaseImage:       cfg.Cluster.BaseImage,
			StageName:       st.Name,
			Command:         st.Command,
			EnvKeys:         st.EnvKeys(),
			CPUs:            cfg.Cluster.CPUs,
			Memory:          fmt.Sprintf("%d", memBytes),
			GuestConfigHash: cfgHash,
		}
		k, err := dag.ComputeMerkleKey(workDir, st.Inputs, spec)
		if err != nil {
			return nil, fmt.Errorf("hash stage %q: %w", st.Name, err)
		}
		keys[i] = k
		parentKey = k
	}
	return keys, nil
}

// Run executes the full pipeline: Merkle prefix cache lookup, sequential miss stages
// with capability-scoped host-service leases, point capture & pinning, parallel N-shard
// CoW fan-out, VMM RSS/PSS measurement, failure-point freezing, and signed provenance collection.
func (o *Orchestrator) Run(ctx context.Context, opts RunOptions) (*telemetry.RunReport, error) {
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	broker := opts.Broker
	if broker == nil {
		broker = o.Broker
	}
	procRoot := opts.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}

	cfg, err := pipeline.Load(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	if opts.ShardCount > 0 {
		cfg.Shards.Count = opts.ShardCount
	}
	workDir := opts.WorkDir
	if workDir == "" {
		workDir = filepath.Dir(opts.ConfigPath)
	}
	memBytes, err := cfg.Cluster.MemoryBytes()
	if err != nil {
		return nil, err
	}
	guestSvc := guestServiceName(cfg)
	hostAddr := hostServiceAddr(cfg)
	guestCfg := guestConfigJSON(cfg)
	workspace := cfg.Cluster.Workspace
	if workspace == "" {
		workspace = defaultWorkspace
	}

	runID := newRunID()
	if opts.OnRunCreated != nil {
		opts.OnRunCreated(runID)
	}
	forkMode := strings.ToLower(strings.TrimSpace(opts.ForkMode))
	if forkMode == "" {
		if opts.LegacyFork {
			forkMode = "legacy"
		} else {
			forkMode = "events"
		}
	}
	switch forkMode {
	case "events", "fast-poll", "legacy":
	default:
		return nil, fmt.Errorf("invalid fork mode %q (want events, fast-poll, or legacy)", forkMode)
	}
	virtaxVersion := ""
	if ver, verr := o.Virtax.Version(ctx); verr == nil && ver != nil {
		virtaxVersion = formatVirtaxVersion(ver.GetBuild(), ver.GetRules(), os.Getenv("KILN_VIRTAX_VERSION"))
	}
	runStart := time.Now()
	report := &telemetry.RunReport{
		RunID:     runID,
		Project:   cfg.Project.Name,
		Status:    "running",
		StartedAt: runStart,
		Metadata: map[string]string{
			"base_image":     cfg.Cluster.BaseImage,
			"guest_svc":      guestSvc,
			"host_addr":      hostAddr,
			"fork_mode":      forkMode,
			"virtax_version": virtaxVersion,
		},
	}

	if o.Store != nil {
		_ = o.Store.SaveRun(ctx, &dag.RunRecord{
			RunID:        runID,
			PipelineName: cfg.Project.Name,
			Status:       "running",
			StartedAt:    runStart.UnixMilli(),
		})
	}

	// 1. Compute stage Merkle keys and resolve deepest valid cached Point.
	keys, err := o.computeStageKeys(workDir, cfg)
	if err != nil {
		return nil, err
	}

	hitCount := 0
	var deepestNode *dag.DAGNode
	if !opts.NoCache && o.Store != nil && len(keys) > 0 {
		hitCount, deepestNode, err = o.Store.ResolvePrefix(ctx, keys, func(pid string) bool {
			return o.pointAlive(ctx, pid)
		})
		if err != nil {
			return nil, fmt.Errorf("resolve DAG prefix: %w", err)
		}
	}

	currentPointID := ""
	currentBootDiskID := ""
	currentParentKey := ""
	if deepestNode != nil {
		currentPointID = deepestNode.PointID
		currentBootDiskID = deepestNode.BootDiskID
		currentParentKey = deepestNode.CacheKey
		logf("[kiln] DAG cache hit prefix: %d/%d stages (deepest point=%s)", hitCount, len(cfg.Stages), currentPointID)
	} else {
		logf("[kiln] DAG cache miss: executing all %d stages from base image %s", len(cfg.Stages), cfg.Cluster.BaseImage)
	}

	// Record cache-hit stages
	for i := 0; i < hitCount; i++ {
		st := cfg.Stages[i]
		var node *dag.DAGNode
		if o.Store != nil {
			node, _ = o.Store.GetNode(ctx, keys[i])
			_ = o.Store.RecordHit(ctx, keys[i])
		}
		sr := telemetry.StageResult{
			Name:      st.Name,
			CacheKey:  keys[i],
			CacheHit:  true,
			Pinned:    st.Pin,
			Status:    "hit",
			StartedAt: time.Now(),
			CompletedAt: time.Now(),
		}
		if node != nil {
			sr.PointID = node.PointID
			sr.DiskID = node.BootDiskID
			sr.ParentKey = node.ParentKey
		}
		report.Stages = append(report.Stages, sr)
	}

	// Build workspace delta once if any stage misses
	var deltaBytes []byte
	var deltaSHA string
	if hitCount < len(cfg.Stages) {
		deltaBytes, deltaSHA, err = BuildDeltaArchive(workDir, opts.ExtraFiles)
		if err != nil {
			return nil, fmt.Errorf("build workspace delta: %w", err)
		}
	}

	// 2. Execute missed sequential stages.
	var baseDiskToReuse string
	defer func() {
		if baseDiskToReuse != "" {
			_ = o.Virtax.RemoveDisk(context.WithoutCancel(ctx), baseDiskToReuse)
		}
	}()
	for i := hitCount; i < len(cfg.Stages); i++ {
		st := cfg.Stages[i]
		stageStart := time.Now()
		logf("[kiln] stage %q (MISS) starting...", st.Name)

		net, err := o.Virtax.CreateNetwork(ctx, fmt.Sprintf("kiln-%s-%s", runID, st.Name), map[string]string{
			"kiln.run":   runID,
			"kiln.stage": st.Name,
		})
		if err != nil {
			return nil, fmt.Errorf("create network for stage %s: %w", st.Name, err)
		}

		var bootDiskID string
		var stageMachineID string
		cleanupStage := func() {
			if !opts.KeepVMs {
				o.cleanupMachine(ctx, stageMachineID, bootDiskID, net.GetId())
			}
		}

		if currentPointID != "" {
			copied, err := o.Virtax.CopyDisk(ctx, currentBootDiskID, fmt.Sprintf("kiln-%s-%s-boot", runID, st.Name), map[string]string{"kiln.run": runID})
			if err != nil {
				cleanupStage()
				return nil, fmt.Errorf("copy boot disk from point %s: %w", currentPointID, err)
			}
			bootDiskID = copied.GetId()
			if _, err := o.Virtax.WaitDiskReady(ctx, bootDiskID, defaultReadyTimeout); err != nil {
				cleanupStage()
				return nil, fmt.Errorf("wait copied disk %s: %w", bootDiskID, err)
			}
			m, err := o.Virtax.CreateMachine(ctx, virtaxclient.CreateMachineOpts{
				FromPoint:  currentPointID,
				BootDiskID: bootDiskID,
				Devices:    []*machinepb.Device{buildDevice(net.GetId(), st.NetworkPolicy, hostAddr)},
				Name:       fmt.Sprintf("kiln-%s-%s", runID, st.Name),
				Labels:     map[string]string{"kiln.run": runID, "kiln.stage": st.Name},
			})
			if err != nil {
				cleanupStage()
				return nil, fmt.Errorf("fork stage %s from point %s: %w", st.Name, currentPointID, err)
			}
			stageMachineID = m.GetId()
			if _, err := o.Virtax.WaitMachinePhase(ctx, stageMachineID, machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout); err != nil {
				cleanupStage()
				return nil, fmt.Errorf("wait stage %s running: %w", st.Name, err)
			}
			enforced := 0
			for _, dev := range m.GetShape().GetDevices() {
				if nd := dev.GetNet(); nd != nil {
					if _, err := o.Virtax.SetEgress(ctx, stageMachineID, nd.GetName(), buildEgressSpec(st.NetworkPolicy, hostAddr)); err != nil {
						cleanupStage()
						return nil, fmt.Errorf("enforce egress on stage %s: %w", st.Name, err)
					}
					enforced++
				}
			}
			if enforced == 0 && st.NetworkPolicy != "allow-all" {
				cleanupStage()
				return nil, fmt.Errorf("stage %s: no network device found to enforce egress policy %q", st.Name, st.NetworkPolicy)
			}
		} else {
			if baseDiskToReuse == "" {
				arch := o.detectWorkerArch(ctx)
				bd, err := o.Virtax.CreateDiskFromImage(ctx, cfg.Cluster.BaseImage, fmt.Sprintf("kiln-%s-base", runID), map[string]string{"kiln.run": runID}, arch)
				if err != nil {
					cleanupStage()
					return nil, fmt.Errorf("create base disk from %s: %w", cfg.Cluster.BaseImage, err)
				}
				if _, err := o.Virtax.WaitDiskReady(ctx, bd.GetId(), defaultReadyTimeout); err != nil {
					_ = o.Virtax.RemoveDisk(ctx, bd.GetId())
					cleanupStage()
					return nil, fmt.Errorf("wait base disk ready: %w", err)
				}
				baseDiskToReuse = bd.GetId()
			}
			copied, err := o.Virtax.CopyDisk(ctx, baseDiskToReuse, fmt.Sprintf("kiln-%s-%s-boot", runID, st.Name), map[string]string{"kiln.run": runID})
			if err != nil {
				cleanupStage()
				return nil, fmt.Errorf("copy base disk: %w", err)
			}
			bootDiskID = copied.GetId()
			if _, err := o.Virtax.WaitDiskReady(ctx, bootDiskID, defaultReadyTimeout); err != nil {
				cleanupStage()
				return nil, fmt.Errorf("wait boot disk %s: %w", bootDiskID, err)
			}
			m, err := o.Virtax.CreateMachine(ctx, virtaxclient.CreateMachineOpts{
				FromOci:     bootDiskID,
				CPUs:        uint32(cfg.Cluster.CPUs),
				MemoryBytes: uint64(memBytes),
				Command:     []string{"/bin/sh", "-c", "mkdir -p " + workspace + " /run/kiln/ephemeral && exec sleep 86400"},
				Workdir:     "/",
				Services:    []virtaxclient.ServiceRef{{Name: guestSvc, Config: guestCfg}},
				Devices:     []*machinepb.Device{buildDevice(net.GetId(), st.NetworkPolicy, hostAddr)},
				Name:        fmt.Sprintf("kiln-%s-%s", runID, st.Name),
				Labels:      map[string]string{"kiln.run": runID, "kiln.stage": st.Name},
			})
			if err != nil {
				cleanupStage()
				return nil, fmt.Errorf("create stage %s machine: %w", st.Name, err)
			}
			stageMachineID = m.GetId()
			if _, err := o.Virtax.WaitMachinePhase(ctx, stageMachineID, machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout); err != nil {
				cleanupStage()
				return nil, fmt.Errorf("wait stage %s running: %w", st.Name, err)
			}
		}

		// Wait for kiln-guest service inside VM
		if _, err := o.waitGuestReady(ctx, stageMachineID, guestSvc, 45*time.Second); err != nil {
			cleanupStage()
			return nil, err
		}

		// Grant phase-scoped lease bound strictly to this stage's machine_id
		leasePhase := st.LeasePhase
		if leasePhase == "" {
			leasePhase = st.Name
		}
		if broker != nil {
			if err := broker.GrantLease(ctx, LeaseRequest{
				MachineID:        stageMachineID,
				Phase:            leasePhase,
				RunID:            runID,
				AllowedUpstreams: cfg.Proxy.Upstreams,
				AllowCASRead:     true,
				AllowCASWrite:    true,
				TTLSeconds:       600,
			}); err != nil {
				cleanupStage()
				return nil, fmt.Errorf("grant lease for stage %s: %w", st.Name, err)
			}
		}

		// Push workspace delta on first missed stage
		if i == hitCount && len(deltaBytes) > 0 {
			if _, err := PushDelta(ctx, o.Virtax, stageMachineID, guestSvc, fmt.Sprintf("%s-%s", runID, st.Name), workspace, false, deltaBytes, deltaSHA); err != nil {
				if broker != nil {
					_ = broker.RevokeLease(ctx, stageMachineID)
				}
				cleanupStage()
				return nil, err
			}
		}

		// Execute stage step via kiln-guest RunStep
		stepEnv := make(map[string]string, len(st.Env)+len(opts.InjectEnv)+2)
		stepEnv["KILN_RUN_ID"] = runID
		stepEnv["KILN_STAGE"] = st.Name
		stepEnv["KILN_BROKER_URL"] = "http://" + hostAddr
		for k, v := range st.Env {
			stepEnv[k] = v
		}
		for k, v := range opts.InjectEnv {
			stepEnv[k] = v
		}

		var stepResp guestv1.RunStepReply
		err = o.Virtax.CallGuestService(ctx, stageMachineID, guestSvc, "/kiln.guest.v1.Runner/RunStep", &guestv1.RunStepRequest{
			StepId:     st.Name,
			Shell:      st.Command,
			Cwd:        workspace,
			Env:        stepEnv,
			TimeoutSec: defaultExecTimeoutSec,
		}, &stepResp)

		// Immediately revoke build/deps lease before capturing Point!
		if broker != nil {
			_ = broker.RevokeLease(ctx, stageMachineID)
		}

		if err != nil {
			report.Status = "failed"
			report.CompletedAt = time.Now()
			report.TotalDurationMS = float64(time.Since(runStart).Milliseconds())
			if o.Store != nil {
				sumRaw, _ := json.Marshal(report)
				_ = o.Store.UpdateRun(context.WithoutCancel(ctx), &dag.RunRecord{
					RunID:        runID,
					PipelineName: cfg.Project.Name,
					Status:       "failed",
					StartedAt:    runStart.UnixMilli(),
					FinishedAt:   report.CompletedAt.UnixMilli(),
					SummaryJSON:  string(sumRaw),
				})
			}
			cleanupStage()
			return report, fmt.Errorf("RunStep stage %s: %w", st.Name, err)
		}
		if stepResp.GetExitCode() != 0 {
			cleanupStage()
			report.Status = "failed"
			report.CompletedAt = time.Now()
			report.TotalDurationMS = float64(time.Since(runStart).Milliseconds())
			return report, fmt.Errorf("stage %s failed (exit %d): %s\n%s", st.Name, stepResp.GetExitCode(), string(stepResp.GetStdout()), string(stepResp.GetStderr()))
		}

		// Capture Point (triggers kiln-guest HOOK_BEFORE_CAPTURE automatically!)
		var ptID string
		var ptBootDiskID string
		if st.Cache || i == len(cfg.Stages)-1 {
			pt, err := o.Virtax.CaptureMachine(ctx, stageMachineID, fmt.Sprintf("kiln-%s-%s", st.Name, keys[i][:12]), map[string]string{
				"kiln.run":   runID,
				"kiln.stage": st.Name,
				"kiln.key":   keys[i],
			}, []string{"kiln-cache"})
			if err != nil {
				cleanupStage()
				return nil, fmt.Errorf("capture point for stage %s: %w", st.Name, err)
			}
			ptID = pt.GetId()
			pt, err = o.Virtax.WaitPointReady(ctx, ptID, defaultReadyTimeout)
			if err != nil {
				cleanupStage()
				return nil, fmt.Errorf("wait point %s ready: %w", ptID, err)
			}
			for _, pd := range pt.GetDisks() {
				if pd.GetName() == "boot" || ptBootDiskID == "" {
					ptBootDiskID = pd.GetDisk()
				}
			}
			if st.Pin {
				_, _ = o.Virtax.PinPoint(ctx, ptID, nil)
			}
			if o.Store != nil {
				_ = o.Store.UpsertNode(ctx, &dag.DAGNode{
					CacheKey:   keys[i],
					StageName:  st.Name,
					ParentKey:  currentParentKey,
					PointID:    ptID,
					BootDiskID: ptBootDiskID,
					Pinned:     st.Pin,
					RunID:      runID,
					ShardIdx:   -1,
					CreatedAt:  time.Now().UnixMilli(),
					LastUsedAt: time.Now().UnixMilli(),
				})
			}
			prevParentKey := currentParentKey
			currentPointID = ptID
			currentBootDiskID = ptBootDiskID
			currentParentKey = keys[i]
			stageDur := float64(time.Since(stageStart).Milliseconds())
			report.Stages = append(report.Stages, telemetry.StageResult{
				Name:        st.Name,
				CacheKey:    keys[i],
				ParentKey:   prevParentKey,
				PointID:     ptID,
				DiskID:      ptBootDiskID,
				CacheHit:    false,
				Pinned:      st.Pin,
				DurationMS:  stageDur,
				StartedAt:   stageStart,
				CompletedAt: time.Now(),
				ExitCode:    0,
				Status:      "ok",
			})
			logf("[kiln] stage %q complete in %.0f ms (point=%s)", st.Name, stageDur, ptID)
			cleanupStage()
			continue
		}

		stageDur := float64(time.Since(stageStart).Milliseconds())
		report.Stages = append(report.Stages, telemetry.StageResult{
			Name:        st.Name,
			CacheKey:    keys[i],
			ParentKey:   currentParentKey,
			PointID:     ptID,
			DiskID:      ptBootDiskID,
			CacheHit:    false,
			Pinned:      st.Pin,
			DurationMS:  stageDur,
			StartedAt:   stageStart,
			CompletedAt: time.Now(),
			ExitCode:    0,
			Status:      "ok",
		})
		logf("[kiln] stage %q complete in %.0f ms (point=%s)", st.Name, stageDur, ptID)
		cleanupStage()
	}

	if baseDiskToReuse != "" {
		_ = o.Virtax.RemoveDisk(context.WithoutCancel(ctx), baseDiskToReuse)
		baseDiskToReuse = ""
	}

	// 3. Parallel N-shard fork fan-out from the post-build Point.
	if !opts.SkipShards && cfg.Shards.Count > 0 && currentPointID != "" {
		specs := cfg.PartitionShards()
		logf("[kiln] forking %d isolated shards simultaneously from point %s (mode=%s, prewarm=%t)...", len(specs), currentPointID, forkMode, opts.PrewarmDisks)

		// Optional warm DiskBank pre-copy before measuring fork-to-ready.
		prewarmedDisks := make([]string, len(specs))
		if opts.PrewarmDisks && forkMode != "legacy" {
			tpw := time.Now()
			var pwg sync.WaitGroup
			pwErrs := make([]error, len(specs))
			for idx, spec := range specs {
				pwg.Add(1)
				go func(idx int, spec pipeline.ShardSpec) {
					defer pwg.Done()
					copied, derr := o.Virtax.CopyDisk(ctx, currentBootDiskID, fmt.Sprintf("kiln-%s-s%d-boot", runID, spec.Index), map[string]string{"kiln.run": runID})
					if derr != nil {
						pwErrs[idx] = fmt.Errorf("shard %d prewarm copy disk: %w", spec.Index, derr)
						return
					}
					if _, werr := o.Virtax.WaitDiskReady(ctx, copied.GetId(), defaultReadyTimeout); werr != nil {
						_ = o.Virtax.RemoveDisk(context.WithoutCancel(ctx), copied.GetId())
						pwErrs[idx] = fmt.Errorf("shard %d prewarm wait disk: %w", spec.Index, werr)
						return
					}
					prewarmedDisks[idx] = copied.GetId()
				}(idx, spec)
			}
			pwg.Wait()
			report.Metadata["prewarm_disks_ms"] = fmt.Sprintf("%d", time.Since(tpw).Milliseconds())
			for _, perr := range pwErrs {
				if perr != nil {
					for _, did := range prewarmedDisks {
						if did != "" {
							_ = o.Virtax.RemoveDisk(context.WithoutCancel(ctx), did)
						}
					}
					report.Status = "failed"
					return report, perr
				}
			}
		}

		active := make([]ActiveShard, len(specs))
		shardResults := make([]telemetry.ShardResult, len(specs))
		forkPhaseStart := time.Now()

		// Fork all shards in parallel!
		var bootWG sync.WaitGroup
		bootErrs := make([]error, len(specs))
		for idx, spec := range specs {
			bootWG.Add(1)
			go func(idx int, spec pipeline.ShardSpec) {
				defer bootWG.Done()
				t0 := time.Now()
				bd := &telemetry.ForkBreakdown{Mode: forkMode}
				netLabels := map[string]string{
					"kiln.run":   runID,
					"kiln.shard": fmt.Sprintf("%d", spec.Index),
				}
				diskLabels := map[string]string{"kiln.run": runID}
				var (
					netID, bootDiskID string
					err               error
				)
				if forkMode == "legacy" {
					tn := time.Now()
					net, nerr := o.Virtax.CreateNetwork(ctx, fmt.Sprintf("kiln-%s-s%d", runID, spec.Index), netLabels)
					bd.NetMS = float64(time.Since(tn).Milliseconds())
					if nerr != nil {
						bootErrs[idx] = fmt.Errorf("shard %d network: %w", spec.Index, nerr)
						return
					}
					netID = net.GetId()
					td := time.Now()
					copied, derr := o.Virtax.CopyDisk(ctx, currentBootDiskID, fmt.Sprintf("kiln-%s-s%d-boot", runID, spec.Index), diskLabels)
					if derr != nil {
						bd.DiskCopyMS = float64(time.Since(td).Milliseconds())
						_ = o.Virtax.RemoveNetwork(context.WithoutCancel(ctx), netID)
						bootErrs[idx] = fmt.Errorf("shard %d copy disk: %w", spec.Index, derr)
						return
					}
					bootDiskID = copied.GetId()
					if _, werr := o.Virtax.WaitDiskReady(ctx, bootDiskID, defaultReadyTimeout); werr != nil {
						bd.DiskCopyMS = float64(time.Since(td).Milliseconds())
						o.cleanupMachine(ctx, "", bootDiskID, netID)
						bootErrs[idx] = fmt.Errorf("shard %d wait disk: %w", spec.Index, werr)
						return
					}
					bd.DiskCopyMS = float64(time.Since(td).Milliseconds())
				} else if prewarmedDisks[idx] != "" {
					tn := time.Now()
					net, nerr := o.Virtax.CreateNetwork(ctx, fmt.Sprintf("kiln-%s-s%d", runID, spec.Index), netLabels)
					bd.NetMS = float64(time.Since(tn).Milliseconds())
					if nerr != nil {
						_ = o.Virtax.RemoveDisk(context.WithoutCancel(ctx), prewarmedDisks[idx])
						bootErrs[idx] = fmt.Errorf("shard %d network: %w", spec.Index, nerr)
						return
					}
					netID = net.GetId()
					bootDiskID = prewarmedDisks[idx]
				} else {
					netID, bootDiskID, bd.NetMS, bd.DiskCopyMS, err = o.createNetAndCopyBootDisk(
						ctx,
						fmt.Sprintf("kiln-%s-s%d", runID, spec.Index),
						fmt.Sprintf("kiln-%s-s%d-boot", runID, spec.Index),
						currentBootDiskID,
						netLabels,
						diskLabels,
					)
					if err != nil {
						bootErrs[idx] = fmt.Errorf("shard %d %w", spec.Index, err)
						return
					}
				}

				tc := time.Now()
				m, err := o.Virtax.CreateMachine(ctx, virtaxclient.CreateMachineOpts{
					FromPoint:  currentPointID,
					BootDiskID: bootDiskID,
					Devices:    []*machinepb.Device{buildDevice(netID, spec.NetworkPolicy, hostAddr)},
					Name:       fmt.Sprintf("kiln-%s-s%d", runID, spec.Index),
					Labels:     netLabels,
				})
				bd.CreateMachineMS = float64(time.Since(tc).Milliseconds())
				if err != nil {
					o.cleanupMachine(ctx, "", bootDiskID, netID)
					bootErrs[idx] = fmt.Errorf("shard %d fork machine: %w", spec.Index, err)
					return
				}

				tw := time.Now()
				switch forkMode {
				case "legacy":
					_, err = o.Virtax.WaitMachinePhaseLegacy(ctx, m.GetId(), machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout)
				case "fast-poll":
					_, err = o.Virtax.WaitMachinePhaseFastPoll(ctx, m.GetId(), machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout)
				default:
					_, err = o.Virtax.WaitMachinePhase(ctx, m.GetId(), machinepb.Phase_PHASE_RUNNING, defaultReadyTimeout)
				}
				bd.WaitRunningMS = float64(time.Since(tw).Milliseconds())
				if err != nil {
					o.cleanupMachine(ctx, m.GetId(), bootDiskID, netID)
					bootErrs[idx] = fmt.Errorf("shard %d wait running: %w", spec.Index, err)
					return
				}

				enforceEgress := func() error {
					enforced := 0
					for _, dev := range m.GetShape().GetDevices() {
						if nd := dev.GetNet(); nd != nil {
							if _, eerr := o.Virtax.SetEgress(ctx, m.GetId(), nd.GetName(), buildEgressSpec(spec.NetworkPolicy, hostAddr)); eerr != nil {
								return fmt.Errorf("shard %d enforce egress: %w", spec.Index, eerr)
							}
							enforced++
						}
					}
					if enforced == 0 && spec.NetworkPolicy != "allow-all" {
						return fmt.Errorf("shard %d: no network device found to enforce egress policy %q", spec.Index, spec.NetworkPolicy)
					}
					return nil
				}
				grantShardLease := func() error {
					if broker == nil {
						return nil
					}
					if lerr := broker.GrantLease(ctx, LeaseRequest{
						MachineID:        m.GetId(),
						Phase:            spec.LeasePhase,
						RunID:            runID,
						AllowedUpstreams: nil,
						AllowCASRead:     true,
						AllowCASWrite:    false,
						TTLSeconds:       300,
					}); lerr != nil {
						return fmt.Errorf("shard %d grant lease: %w", spec.Index, lerr)
					}
					return nil
				}

				var st *guestv1.StatusReply
				tp := time.Now()
				if forkMode == "legacy" {
					te := time.Now()
					if eerr := enforceEgress(); eerr != nil {
						o.cleanupMachine(ctx, m.GetId(), bootDiskID, netID)
						bootErrs[idx] = eerr
						return
					}
					bd.EgressMS = float64(time.Since(te).Milliseconds())

					tg := time.Now()
					st, err = o.waitGuestReady(ctx, m.GetId(), guestSvc, 45*time.Second)
					bd.GuestReadyMS = float64(time.Since(tg).Milliseconds())
					if err != nil {
						o.cleanupMachine(ctx, m.GetId(), bootDiskID, netID)
						bootErrs[idx] = fmt.Errorf("shard %d guest ready: %w", spec.Index, err)
						return
					}

					tl := time.Now()
					if lerr := grantShardLease(); lerr != nil {
						o.cleanupMachine(ctx, m.GetId(), bootDiskID, netID)
						bootErrs[idx] = lerr
						return
					}
					bd.LeaseMS = float64(time.Since(tl).Milliseconds())
				} else {
					var (
						eErr, gErr, lErr error
						pwg              sync.WaitGroup
					)
					pwg.Add(3)
					go func() {
						defer pwg.Done()
						te := time.Now()
						eErr = enforceEgress()
						bd.EgressMS = float64(time.Since(te).Milliseconds())
					}()
					go func() {
						defer pwg.Done()
						tg := time.Now()
						st, gErr = o.waitGuestReadyFast(ctx, m.GetId(), guestSvc, 45*time.Second)
						bd.GuestReadyMS = float64(time.Since(tg).Milliseconds())
					}()
					go func() {
						defer pwg.Done()
						tl := time.Now()
						lErr = grantShardLease()
						bd.LeaseMS = float64(time.Since(tl).Milliseconds())
					}()
					pwg.Wait()
					if eErr != nil || gErr != nil || lErr != nil {
						if broker != nil && lErr == nil {
							_ = broker.RevokeLease(context.WithoutCancel(ctx), m.GetId())
						}
						o.cleanupMachine(ctx, m.GetId(), bootDiskID, netID)
						switch {
						case eErr != nil:
							bootErrs[idx] = eErr
						case gErr != nil:
							bootErrs[idx] = fmt.Errorf("shard %d guest ready: %w", spec.Index, gErr)
						default:
							bootErrs[idx] = lErr
						}
						return
					}
				}
				bd.PostBootMS = float64(time.Since(tp).Milliseconds())

				var hooks []string
				for _, ev := range st.GetHookEvents() {
					if ev.GetOk() {
						hooks = append(hooks, ev.GetMoment())
					}
				}
				forkMS := float64(time.Since(t0).Milliseconds())
				bd.TotalForkMS = forkMS
				active[idx] = ActiveShard{
					Index:      spec.Index,
					MachineID:  m.GetId(),
					NetworkID:  netID,
					BootDiskID: bootDiskID,
					Status:     st,
				}
				shardResults[idx] = telemetry.ShardResult{
					Index:         spec.Index,
					MachineID:     m.GetId(),
					OffsetMS:      float64(time.Since(forkPhaseStart).Milliseconds()),
					ForkLatencyMS: forkMS,
					ForkBreakdown: bd,
					Status:        "running",
					HookMoments:   hooks,
				}
			}(idx, spec)
		}
		bootWG.Wait()

		// Ensure cleanup of all booted shards at the end of phase 3
		defer func() {
			if opts.KeepVMs {
				return
			}
			var cwg sync.WaitGroup
			for _, a := range active {
				if a.MachineID == "" {
					continue
				}
				cwg.Add(1)
				go func(a ActiveShard) {
					defer cwg.Done()
					if broker != nil {
						_ = broker.RevokeLease(context.WithoutCancel(ctx), a.MachineID)
					}
					o.cleanupMachine(ctx, a.MachineID, a.BootDiskID, a.NetworkID)
				}(a)
			}
			cwg.Wait()
		}()

		for _, berr := range bootErrs {
			if berr != nil {
				report.Status = "failed"
				return report, berr
			}
		}

		// Measure REAL CoW memory dedup across all simultaneously running virtax-vmm processes!
		mids := make([]string, 0, len(active))
		for _, a := range active {
			mids = append(mids, a.MachineID)
		}
		if cow, cowErr := telemetry.CollectVirtaxVMMs(procRoot, mids); cowErr == nil && cow.ShardCount > 0 {
			report.CoW = &cow
			byMid := make(map[string]telemetry.MemorySample, len(cow.Samples))
			for _, sm := range cow.Samples {
				byMid[sm.MachineID] = sm
			}
			for i := range shardResults {
				if sm, ok := byMid[shardResults[i].MachineID]; ok {
					shardResults[i].RSSKB = sm.RSSKB
					shardResults[i].PSSKB = sm.PSSKB
				}
			}
			logf("[kiln] CoW memory (%d live VMMs): RSS=%.1f MiB PSS=%.1f MiB (%.2fx dedup, %.1f MiB saved)",
				cow.ShardCount, float64(cow.TotalRSSKB)/1024.0, float64(cow.TotalPSSKB)/1024.0, cow.DedupRatio, float64(cow.SavedKB)/1024.0)
		} else if cowErr != nil {
			logf("[kiln] note: CoW smaps_rollup unavailable (%v)", cowErr)
		}

		if opts.AfterShardsRunning != nil {
			if err := opts.AfterShardsRunning(ctx, active); err != nil {
				return report, fmt.Errorf("after-shards hook: %w", err)
			}
		}

		// Execute all shard test commands in parallel!
		var runWG sync.WaitGroup
		anyFailed := false
		var failMu sync.Mutex
		var artMu sync.Mutex
		shardArtifacts := make(map[int]map[string]string, len(specs))
		var (
			attKernelRel string
			attProgIDs   []uint32
		)
		for idx, spec := range specs {
			runWG.Add(1)
			go func(idx int, spec pipeline.ShardSpec) {
				defer runWG.Done()
				a := active[idx]
				var (
					baseSnap policy.FlightLogSnapshot
					baseErr  error
				)
				if cfg.Policy.Enabled {
					var baseFL guestv1.GetFlightLogReply
					if berr := o.Virtax.CallGuestService(ctx, a.MachineID, guestSvc, "/kiln.guest.v1.Runner/GetFlightLog", &guestv1.GetFlightLogRequest{
						MaxEvents:        4096,
						IncludePersisted: false,
					}, &baseFL); berr == nil {
						baseSnap = policy.FlightLogSnapshot{
							Events:  baseFL.GetEvents(),
							Active:  baseFL.GetEbpfActive(),
							Dropped: baseFL.GetDroppedEvents(),
						}
						shardResults[idx].BPFProgIDs = append([]uint32(nil), baseFL.GetBpfProgIds()...)
						artMu.Lock()
						if attKernelRel == "" && baseFL.GetKernelRelease() != "" {
							attKernelRel = baseFL.GetKernelRelease()
						}
						if len(attProgIDs) == 0 && len(baseFL.GetBpfProgIds()) > 0 {
							attProgIDs = append([]uint32(nil), baseFL.GetBpfProgIds()...)
						}
						artMu.Unlock()
					} else {
						baseErr = berr
						logf("[kiln] warn: shard %d baseline GetFlightLog failed: %v", spec.Index, berr)
					}
				}
				t0 := time.Now()
				env := make(map[string]string, len(spec.Env)+len(opts.ShardEnv)+2)
				env["KILN_RUN_ID"] = runID
				env["KILN_BROKER_URL"] = "http://" + hostAddr
				for k, v := range spec.Env {
					env[k] = v
				}
				for k, v := range opts.ShardEnv {
					env[k] = v
				}
				var stepResp guestv1.RunStepReply
				err := o.Virtax.CallGuestService(ctx, a.MachineID, guestSvc, "/kiln.guest.v1.Runner/RunStep", &guestv1.RunStepRequest{
					StepId:     fmt.Sprintf("shard-%d", spec.Index),
					Shell:      spec.Command,
					Cwd:        workspace,
					Env:        env,
					TimeoutSec: defaultExecTimeoutSec,
				}, &stepResp)
				execMS := time.Since(t0).Milliseconds()
				shardResults[idx].DurationMS = float64(execMS)
				if err != nil {
					shardResults[idx].Status = "error"
					shardResults[idx].ExitCode = -1
					shardResults[idx].Error = err.Error()
					failMu.Lock()
					anyFailed = true
					failMu.Unlock()
					return
				}
				shardResults[idx].ExitCode = int(stepResp.GetExitCode())
				if stepResp.GetExitCode() == 0 {
					shardResults[idx].Status = "passed"
				} else {
					shardResults[idx].Status = "failed"
					shardResults[idx].Error = tailString(append(stepResp.GetStdout(), stepResp.GetStderr()...), 1024)
					failMu.Lock()
					anyFailed = true
					failMu.Unlock()
				}

				// Post-step eBPF runtime policy check (fail-closed) & deterministic artifact collection.
				if cfg.Policy.Enabled {
					if cfg.Policy.Enforce && baseErr != nil {
						pFalse := false
						shardResults[idx].PolicyPassed = &pFalse
						shardResults[idx].PolicyViolations = append(shardResults[idx].PolicyViolations, telemetry.PolicyViolationSummary{
							Rule:     "telemetry_unavailable",
							Severity: "critical",
							Detail:   "baseline GetFlightLog failed: " + baseErr.Error(),
						})
						shardResults[idx].Status = "policy_violation"
						if shardResults[idx].Error == "" {
							shardResults[idx].Error = "eBPF baseline telemetry unavailable"
						}
						failMu.Lock()
						anyFailed = true
						failMu.Unlock()
					}
					var postFL guestv1.GetFlightLogReply
					if perr := o.Virtax.CallGuestService(ctx, a.MachineID, guestSvc, "/kiln.guest.v1.Runner/GetFlightLog", &guestv1.GetFlightLogRequest{
						MaxEvents:        4096,
						IncludePersisted: false,
					}, &postFL); perr != nil {
						logf("[kiln] warn: shard %d post GetFlightLog failed: %v", spec.Index, perr)
						if cfg.Policy.Enforce {
							pFalse := false
							shardResults[idx].PolicyPassed = &pFalse
							shardResults[idx].PolicyViolations = append(shardResults[idx].PolicyViolations, telemetry.PolicyViolationSummary{
								Rule:     "telemetry_unavailable",
								Severity: "critical",
								Detail:   perr.Error(),
							})
							shardResults[idx].Status = "policy_violation"
							failMu.Lock()
							anyFailed = true
							failMu.Unlock()
						}
					} else {
						postProgIDs := append([]uint32(nil), postFL.GetBpfProgIds()...)
						if len(postProgIDs) > 0 || len(shardResults[idx].BPFProgIDs) == 0 {
							shardResults[idx].BPFProgIDs = postProgIDs
						}
						artMu.Lock()
						if attKernelRel == "" && postFL.GetKernelRelease() != "" {
							attKernelRel = postFL.GetKernelRelease()
						}
						if len(attProgIDs) == 0 && len(postProgIDs) > 0 {
							attProgIDs = append([]uint32(nil), postProgIDs...)
						}
						artMu.Unlock()
						postSnap := policy.FlightLogSnapshot{
							Events:  postFL.GetEvents(),
							Active:  postFL.GetEbpfActive(),
							Dropped: postFL.GetDroppedEvents(),
						}
						verdict := policy.EvaluateFlightLogStrict(cfg.Policy, baseSnap, postSnap)
						prevFailed := shardResults[idx].PolicyPassed != nil && !*shardResults[idx].PolicyPassed
						passed := verdict.Passed && !prevFailed
						shardResults[idx].PolicyPassed = &passed
						for _, v := range verdict.Violations {
							shardResults[idx].PolicyViolations = append(shardResults[idx].PolicyViolations, telemetry.PolicyViolationSummary{
								Rule:     v.Rule,
								Severity: v.Severity,
								EventSeq: v.EventSeq,
								Comm:     v.Comm,
								Target:   v.Target,
								Detail:   v.Detail,
							})
						}
						if cfg.Policy.Enforce && !verdict.Passed {
							shardResults[idx].Status = "policy_violation"
							if shardResults[idx].Error == "" {
								shardResults[idx].Error = fmt.Sprintf("eBPF policy violation: %d rule(s) triggered", len(verdict.Violations))
							}
							failMu.Lock()
							anyFailed = true
							failMu.Unlock()
						}
					}

					if len(cfg.Policy.CollectArtifacts) > 0 {
						var artResp guestv1.CollectArtifactsReply
						if aerr := o.Virtax.CallGuestService(ctx, a.MachineID, guestSvc, "/kiln.guest.v1.Runner/CollectArtifacts", &guestv1.CollectArtifactsRequest{
							BaseDir:  workspace,
							Globs:    cfg.Policy.CollectArtifacts,
							MaxBytes: 16 << 20,
						}, &artResp); aerr == nil {
							hashes := make(map[string]string, len(artResp.GetEntries()))
							for _, ent := range artResp.GetEntries() {
								hashes[ent.GetPath()] = ent.GetSha256()
							}
							shardResults[idx].ArtifactHashes = hashes
							artMu.Lock()
							shardArtifacts[spec.Index] = hashes
							artMu.Unlock()
						} else {
							logf("[kiln] warn: shard %d CollectArtifacts failed: %v", spec.Index, aerr)
							if cfg.Policy.Enforce && cfg.Policy.RequireReproducibleArtifacts {
								pFalse := false
								shardResults[idx].PolicyPassed = &pFalse
								shardResults[idx].PolicyViolations = append(shardResults[idx].PolicyViolations, telemetry.PolicyViolationSummary{
									Rule:     "artifacts_unavailable",
									Severity: "critical",
									Detail:   aerr.Error(),
								})
								shardResults[idx].Status = "policy_violation"
								failMu.Lock()
								anyFailed = true
								failMu.Unlock()
							}
						}
					}
				}

				if shardResults[idx].Status == "failed" || shardResults[idx].Status == "policy_violation" {
					// Freeze live failing or policy-violating shard as an immutable Virtax Point!
					if cfg.Shards.FreezeOnFailure {
						fpCtx, fpCancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
						fp, fpErr := o.Virtax.CaptureMachine(fpCtx, a.MachineID, fmt.Sprintf("kiln-fail-%s-s%d", runID, spec.Index), map[string]string{
							"kiln.run":     runID,
							"kiln.shard":   fmt.Sprintf("%d", spec.Index),
							"kiln.failure": "true",
						}, []string{"kiln-failure"})
						if fpErr == nil {
							rawFPID := fp.GetId()
							fp, fpErr = o.Virtax.WaitPointReady(fpCtx, rawFPID, defaultReadyTimeout)
							if fpErr != nil {
								_ = o.Virtax.RemovePoint(fpCtx, rawFPID)
							} else {
								var fpDisk string
								for _, pd := range fp.GetDisks() {
									if pd.GetName() == "boot" || fpDisk == "" {
										fpDisk = pd.GetDisk()
									}
								}
								shardResults[idx].PointID = fp.GetId()
								shardResults[idx].Frozen = true
								shardResults[idx].AttachCmd = fmt.Sprintf("kiln attach %s --shard %d", runID, spec.Index)
								if o.Store != nil {
									_ = o.Store.UpsertNode(fpCtx, &dag.DAGNode{
										CacheKey:   fmt.Sprintf("fail:%s:%d", runID, spec.Index),
										StageName:  fmt.Sprintf("fail-shard-%d", spec.Index),
										ParentKey:  currentParentKey,
										PointID:    fp.GetId(),
										BootDiskID: fpDisk,
										IsFailure:  true,
										RunID:      runID,
										ShardIdx:   spec.Index,
										CreatedAt:  time.Now().UnixMilli(),
										LastUsedAt: time.Now().UnixMilli(),
									})
								}
								logf("[kiln] FROZE failing shard %d -> point %s (attach: kiln attach %s --shard %d)",
									spec.Index, fp.GetId(), runID, spec.Index)
							}
						}
						fpCancel()
					}
				}
				if o.Store != nil {
					var fpDisk string
					if shardResults[idx].PointID != "" {
						if p, perr := o.Virtax.GetPoint(ctx, shardResults[idx].PointID); perr == nil {
							for _, pd := range p.GetDisks() {
								if pd.GetName() == "boot" || fpDisk == "" {
									fpDisk = pd.GetDisk()
								}
							}
						}
					}
					_ = o.Store.SaveShard(ctx, &dag.ShardRecord{
						RunID:             runID,
						ShardIdx:          spec.Index,
						MachineID:         a.MachineID,
						Status:            shardResults[idx].Status,
						ExitCode:          shardResults[idx].ExitCode,
						ForkMS:            int64(shardResults[idx].ForkLatencyMS),
						ExecMS:            execMS,
						FailurePointID:    shardResults[idx].PointID,
						FailureBootDiskID: fpDisk,
						ShardNonce:        stepResp.GetShardNonceHex(),
						StdoutTail:        tailString(append(stepResp.GetStdout(), stepResp.GetStderr()...), 2048),
					})
				}
			}(idx, spec)
		}
		runWG.Wait()
		report.Shards = shardResults

		artifactsRepro := true
		var sharedArtifacts map[string]string
		if cfg.Policy.Enabled && len(cfg.Policy.CollectArtifacts) > 0 {
			var divergences []string
			artifactsRepro, sharedArtifacts, divergences = policy.CheckReproducibleArtifactsStrict(shardArtifacts, len(specs), cfg.Policy.RequireReproducibleArtifacts)
			if cfg.Policy.RequireReproducibleArtifacts && !artifactsRepro {
				anyFailed = true
				report.Metadata["reproducibility_error"] = strings.Join(divergences, "; ")
				logf("[kiln] FAIL: artifact reproducibility divergence: %s", strings.Join(divergences, "; "))
			}
		}

		if anyFailed {
			report.Status = "failed"
		} else {
			report.Status = "passed"
		}

		// Sign supply-chain attestation (prefer broker-hosted Ed25519 DSSE; HMAC fallback).
		if cfg.Policy.Enabled || opts.AttestationOut != "" {
			stageKeys := make(map[string]string, len(report.Stages))
			for _, sr := range report.Stages {
				stageKeys[sr.Name] = sr.CacheKey
			}
			allPolicyPassed := true
			attShards := make([]policy.ShardAttestation, 0, len(shardResults))
			for _, sr := range shardResults {
				sp := sr.PolicyPassed == nil || *sr.PolicyPassed
				if !sp {
					allPolicyPassed = false
				}
				attShards = append(attShards, policy.ShardAttestation{
					Index:          sr.Index,
					MachineID:      sr.MachineID,
					Status:         sr.Status,
					PolicyPassed:   sp,
					ViolationCount: len(sr.PolicyViolations),
					Artifacts:      sr.ArtifactHashes,
					BPFProgIDs:     append([]uint32(nil), sr.BPFProgIDs...),
				})
			}
			provHead := ""
			if broker != nil {
				if prov, perr := broker.GetProvenance(ctx, runID); perr == nil && prov != nil && len(prov.Entries) > 0 {
					provHead = prov.Entries[len(prov.Entries)-1].EntryHash
				}
			}
			attReq := policy.SupplyChainAttestation{
				RunID:                 runID,
				Project:               cfg.Project.Name,
				StageMerkleKeys:       stageKeys,
				BasePointID:           currentPointID,
				KernelRelease:         attKernelRel,
				BPFProgIDs:            attProgIDs,
				PolicySHA256:          policy.ComputePolicySHA256(cfg.Policy),
				VirtaxVersion:         virtaxVersion,
				PolicyEnforced:        cfg.Policy.Enforce,
				PolicyPassed:          allPolicyPassed,
				ArtifactsReproducible: artifactsRepro,
				ReproducibleArtifacts: sharedArtifacts,
				ProvenanceChainHead:   provHead,
				Shards:                attShards,
			}

			var (
				signedAtt *policy.SupplyChainAttestation
				signErr   error
			)
			if broker != nil {
				if dsseAtt, berr := broker.SignAttestation(ctx, attReq); berr == nil {
					signedAtt = dsseAtt
				} else {
					signErr = berr
					logf("[kiln] warn: broker Ed25519 DSSE attestation failed: %v", berr)
				}
			}
			if signedAtt == nil {
				signingKeyStr := opts.SigningKey
				if signingKeyStr == "" {
					signingKeyStr = os.Getenv("KILN_SIGNING_KEY")
				}
				if signingKeyStr != "" {
					hmacAtt, serr := policy.BuildSignedAttestation(attReq, []byte(signingKeyStr))
					if serr != nil {
						signErr = serr
						logf("[kiln] warn: build HMAC attestation failed: %v", serr)
					} else {
						signedAtt = &hmacAtt
					}
				}
			}
			if signedAtt != nil {
				report.Attestation = *signedAtt
				if opts.AttestationOut != "" {
					if werr := telemetry.WriteJSONAtomic(opts.AttestationOut, signedAtt); werr != nil {
						return report, fmt.Errorf("write attestation %s: %w", opts.AttestationOut, werr)
					}
				}
			} else if opts.AttestationOut != "" {
				if signErr == nil {
					signErr = fmt.Errorf("neither broker Ed25519 signing nor KILN_SIGNING_KEY is available")
				}
				report.Status = "failed"
				return report, fmt.Errorf("sign attestation for %s: %w", opts.AttestationOut, signErr)
			}
		}
	} else {
		report.Status = "passed"
	}

	// 4. Collect HMAC-signed provenance from kiln-host
	if broker != nil {
		if prov, err := broker.GetProvenance(ctx, runID); err == nil && prov != nil {
			for _, pe := range prov.Entries {
				ts, _ := time.Parse(time.RFC3339Nano, pe.Timestamp)
				te := telemetry.ProvenanceEntry{
					Seq:              pe.Seq,
					RunID:            pe.RunID,
					Timestamp:        ts,
					Method:           pe.Method,
					Target:           pe.Path,
					StatusCode:       pe.Status,
					Decision:         "ALLOW",
					CacheStatus:      pe.CacheStatus,
					Reason:           pe.Reason,
					BytesTransferred: pe.Bytes,
					PrevHMAC:         pe.PrevHash,
					HMAC:             pe.EntryHash,
				}
				if pe.Status >= 400 {
					te.Decision = "DENY"
				}
				report.Provenance = append(report.Provenance, te)
				if o.Store != nil {
					raw, _ := json.Marshal(pe)
					_ = o.Store.SaveProvenance(ctx, &dag.ProvenanceRef{
						RunID:     runID,
						Seq:       pe.Seq,
						EntryJSON: string(raw),
					})
				}
			}
		}
	}

	report.CompletedAt = time.Now()
	report.TotalDurationMS = float64(time.Since(runStart).Milliseconds())
	if o.Store != nil {
		sumRaw, _ := json.Marshal(report)
		_ = o.Store.UpdateRun(ctx, &dag.RunRecord{
			RunID:        runID,
			PipelineName: cfg.Project.Name,
			Status:       report.Status,
			StartedAt:    runStart.UnixMilli(),
			FinishedAt:   report.CompletedAt.UnixMilli(),
			SummaryJSON:  string(sumRaw),
		})
	}
	sort.Slice(report.Shards, func(i, j int) bool { return report.Shards[i].Index < report.Shards[j].Index })
	return report, nil
}

func formatVirtaxVersion(build string, rules uint32, envSemver string) string {
	build = strings.TrimSpace(build)
	envSemver = strings.TrimSpace(envSemver)
	if build == "" {
		if rules > 0 {
			if envSemver != "" {
				return fmt.Sprintf("%s (rules-%d)", envSemver, rules)
			}
			return fmt.Sprintf("rules-%d", rules)
		}
		return envSemver
	}
	if envSemver != "" && !strings.Contains(build, ".") {
		return fmt.Sprintf("%s (%s)", envSemver, build)
	}
	return build
}
