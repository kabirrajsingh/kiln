package virtaxclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	clusterpb "github.com/kabirrajsingh/kiln/gen/virtax/cluster"
	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/control/machine"
	machinemodelpb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
)

const (
	pollInitialBackoff = 50 * time.Millisecond
	pollMaxBackoff     = 500 * time.Millisecond

	fastPollBurstWindow = 3 * time.Second
	fastPollMaxBackoff  = 250 * time.Millisecond

	readyInitialBackoff = 15 * time.Millisecond
	readyMaxBackoff     = 250 * time.Millisecond
)

var fastPollSchedule = [...]time.Duration{
	15 * time.Millisecond,
	25 * time.Millisecond,
	40 * time.Millisecond,
	60 * time.Millisecond,
	100 * time.Millisecond,
}

// ServiceRef attaches a named Virtax guest service and optional JSON config to a machine.
type ServiceRef struct {
	Name   string
	Config string
}

// CreateMachineOpts describes how to create either an OCI microVM or a forked machine from a Point.
type CreateMachineOpts struct {
	// FromOci is the boot disk ID when creating a fresh OCI microVM.
	FromOci string
	// FromPoint is the point ID when forking from a captured point.
	FromPoint string
	// BootDiskID is the boot disk ID paired with FromPoint.
	BootDiskID string

	CPUs           uint32
	MemoryBytes    uint64
	MaxCPUs        uint32
	MaxMemoryBytes uint64

	Command    []string
	Args       []string
	Workdir    string
	User       string
	WhenItEnds *machinemodelpb.WhenItEnds
	StopSignal string

	Env      map[string]string
	Services []ServiceRef
	Devices  []*machinemodelpb.Device

	Name     string
	Labels   map[string]string
	Tags     []string
	OnWorker string
}

// MachineCalledOffError is returned by WaitMachinePhase when Virtax aborts a
// machine start, move, or hibernation.
type MachineCalledOffError struct {
	MachineID string
	Doing     clusterpb.Doing
	Why       string
	At        time.Time
}

func (e *MachineCalledOffError) Error() string {
	return fmt.Sprintf("virtaxclient: machine %s %s called off: %s", e.MachineID, e.Doing.String(), e.Why)
}

// CreateMachine creates a machine from either an OCI boot disk or a captured Point.
func (c *Client) CreateMachine(ctx context.Context, opts CreateMachineOpts) (*clusterpb.Placed, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()

	if opts.FromOci == "" && opts.FromPoint == "" {
		return nil, errors.New("virtaxclient: CreateMachine requires either FromOci or FromPoint")
	}
	if opts.FromOci != "" && opts.FromPoint != "" {
		return nil, errors.New("virtaxclient: CreateMachine accepts only one of FromOci or FromPoint")
	}

	var start *machinemodelpb.Start
	if opts.FromOci != "" {
		if opts.CPUs == 0 {
			return nil, errors.New("virtaxclient: CreateMachine FromOci requires CPUs > 0")
		}
		if opts.MemoryBytes == 0 {
			return nil, errors.New("virtaxclient: CreateMachine FromOci requires MemoryBytes > 0")
		}
		size := &machinemodelpb.Size{
			Cpus:   opts.CPUs,
			Memory: opts.MemoryBytes,
		}
		if opts.MaxCPUs > 0 || opts.MaxMemoryBytes > 0 {
			most := &machinemodelpb.MostGiven{}
			if opts.MaxCPUs > 0 {
				v := opts.MaxCPUs
				most.Cpus = &v
			}
			if opts.MaxMemoryBytes > 0 {
				v := opts.MaxMemoryBytes
				most.Memory = &v
			}
			size.Most = most
		}

		inside := buildInside(opts)
		start = &machinemodelpb.Start{
			From: &machinemodelpb.Start_Oci{
				Oci: &machinemodelpb.FromOci{
					Disk:   opts.FromOci,
					Size:   size,
					Inside: inside,
				},
			},
		}
	} else {
		if opts.BootDiskID == "" {
			return nil, errors.New("virtaxclient: CreateMachine FromPoint requires BootDiskID")
		}
		start = &machinemodelpb.Start{
			From: &machinemodelpb.Start_Point{
				Point: &machinemodelpb.FromPoint{
					Point: opts.FromPoint,
					Disk:  opts.BootDiskID,
				},
			},
		}
	}

	req := &machinepb.CreateRequest{
		Start:     start,
		Described: makeDescribed(opts.Name, opts.Labels, opts.Tags),
		Devices:   opts.Devices,
	}
	if opts.OnWorker != "" {
		on := opts.OnWorker
		req.On = &on
	}
	return c.machineClient().Create(ctx, req)
}

func buildInside(opts CreateMachineOpts) *machinemodelpb.Inside {
	var run *machinemodelpb.Run
	if len(opts.Command) > 0 || len(opts.Args) > 0 || opts.Workdir != "" || opts.User != "" || opts.WhenItEnds != nil || opts.StopSignal != "" {
		run = &machinemodelpb.Run{
			Command: opts.Command,
			Args:    opts.Args,
		}
		if opts.Workdir != "" {
			w := opts.Workdir
			run.Workdir = &w
		}
		if opts.User != "" {
			u := opts.User
			run.User = &u
		}
		if opts.WhenItEnds != nil {
			w := *opts.WhenItEnds
			run.WhenItEnds = &w
		}
		if opts.StopSignal != "" {
			s := opts.StopSignal
			run.StopSignal = &s
		}
	}

	var env *machinemodelpb.Environment
	if len(opts.Env) > 0 {
		m := make(map[string]*machinemodelpb.EnvValue, len(opts.Env))
		for k, v := range opts.Env {
			m[k] = &machinemodelpb.EnvValue{
				EnvValue: &machinemodelpb.EnvValue_Value{Value: v},
			}
		}
		env = &machinemodelpb.Environment{Env: m}
	}

	var services []*machinemodelpb.UsesService
	if len(opts.Services) > 0 {
		services = make([]*machinemodelpb.UsesService, 0, len(opts.Services))
		for _, svc := range opts.Services {
			us := &machinemodelpb.UsesService{Service: svc.Name}
			if svc.Config != "" {
				cfg := svc.Config
				us.Config = &cfg
			}
			services = append(services, us)
		}
	}

	if run == nil && env == nil && len(services) == 0 {
		return nil
	}
	return &machinemodelpb.Inside{
		Run:         run,
		Environment: env,
		Services:    services,
	}
}

// GetMachine fetches the current state of a machine.
func (c *Client) GetMachine(ctx context.Context, id string) (*clusterpb.Placed, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Get(ctx, &machinepb.GetRequest{Machine: id})
}

// ListMachines returns machines matching req (or all machines if req is nil).
func (c *Client) ListMachines(ctx context.Context, req *machinepb.ListRequest) ([]*clusterpb.Placed, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	if req == nil {
		req = &machinepb.ListRequest{}
	}
	ans, err := c.machineClient().List(ctx, req)
	if err != nil {
		return nil, err
	}
	return ans.GetMachines(), nil
}

// UpdateMachine updates a machine's name, labels, and tags.
func (c *Client) UpdateMachine(ctx context.Context, id, name string, labels map[string]string, tags []string) (*clusterpb.Placed, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Update(ctx, &machinepb.UpdateRequest{
		Machine:   id,
		Described: makeDescribed(name, labels, tags),
	})
}

// RemoveMachine removes a machine and returns the answer (including left block disks).
func (c *Client) RemoveMachine(ctx context.Context, id string) (*machinepb.RemoveAnswer, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Remove(ctx, &machinepb.RemoveRequest{Machine: id})
}

// StartMachine requests starting a stopped machine.
func (c *Client) StartMachine(ctx context.Context, id string) (*clusterpb.Wanted, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Start(ctx, &machinepb.StartRequest{Machine: id})
}

// StopMachine requests stopping a machine.
func (c *Client) StopMachine(ctx context.Context, id string, force bool, graceSec uint64) (*clusterpb.Wanted, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	req := &machinepb.StopRequest{
		Machine: id,
		Force:   &force,
	}
	if graceSec > 0 {
		req.Grace = &graceSec
	}
	return c.machineClient().Stop(ctx, req)
}

// PauseMachine pauses a running machine.
func (c *Client) PauseMachine(ctx context.Context, id string) (*clusterpb.Wanted, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Pause(ctx, &machinepb.PauseRequest{Machine: id})
}

// ResumeMachine resumes a paused machine.
func (c *Client) ResumeMachine(ctx context.Context, id string) (*clusterpb.Wanted, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Resume(ctx, &machinepb.ResumeRequest{Machine: id})
}

// HibernateMachine hibernates a machine.
func (c *Client) HibernateMachine(ctx context.Context, id string) (*clusterpb.Wanted, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Hibernate(ctx, &machinepb.HibernateRequest{Machine: id})
}

// WakeMachine wakes a hibernated machine.
func (c *Client) WakeMachine(ctx context.Context, id string) (*clusterpb.Wanted, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Wake(ctx, &machinepb.WakeRequest{Machine: id})
}

// CaptureMachine captures a point (snapshot) from a machine.
func (c *Client) CaptureMachine(ctx context.Context, id, name string, labels map[string]string, tags []string) (*machinemodelpb.Point, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Capture(ctx, &machinepb.CaptureRequest{
		Machine:   id,
		Described: makeDescribed(name, labels, tags),
	})
}

// SetEgress replaces the egress policy for a machine's named network device.
func (c *Client) SetEgress(ctx context.Context, machineID, netName string, egress *machinemodelpb.Egress) (*clusterpb.Placed, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.machineClient().Egress(ctx, &machinepb.EgressRequest{
		Machine: machineID,
		Net:     netName,
		Egress:  egress,
	})
}

// WaitMachinePhaseFastPoll polls GetMachine with a low-latency backoff schedule
// (15ms -> 25ms -> 40ms -> 60ms -> 100ms during the first 3s, then capped at 250ms)
// until the machine reaches target. If Virtax records a CalledOff failure (e.g.
// aborted start/move/hibernate), WaitMachinePhaseFastPoll immediately returns a
// *MachineCalledOffError.
func (c *Client) WaitMachinePhaseFastPoll(ctx context.Context, id string, target machinemodelpb.Phase, timeout time.Duration) (*clusterpb.Placed, error) {
	return c.waitMachinePhaseWithBackoff(ctx, id, target, timeout, fastMachinePollBackoff)
}

// WaitMachinePhaseLegacy preserves the original exponential polling schedule
// (50ms initial, doubling up to 500ms) for back-to-back latency comparisons.
func (c *Client) WaitMachinePhaseLegacy(ctx context.Context, id string, target machinemodelpb.Phase, timeout time.Duration) (*clusterpb.Placed, error) {
	backoff := pollInitialBackoff
	return c.waitMachinePhaseWithBackoff(ctx, id, target, timeout, func(_ int, _ time.Duration) time.Duration {
		d := backoff
		backoff = nextBackoff(backoff)
		return d
	})
}

type calledOffBaseline struct {
	has   bool
	doing clusterpb.Doing
	why   string
	at    time.Time
}

func (b *calledOffBaseline) check(id string, m *clusterpb.Placed) *MachineCalledOffError {
	if co := m.GetCalledOff(); co != nil {
		var at time.Time
		if co.GetAt() != nil {
			at = co.GetAt().AsTime()
		}
		isNew := b.has && (co.GetDoing() != b.doing || co.GetWhy() != b.why || !at.Equal(b.at))
		settled := m.GetWanted() == m.GetPhase()
		if isNew || settled {
			return &MachineCalledOffError{
				MachineID: id,
				Doing:     co.GetDoing(),
				Why:       co.GetWhy(),
				At:        at,
			}
		}
		if !b.has {
			b.has = true
			b.doing = co.GetDoing()
			b.why = co.GetWhy()
			b.at = at
		}
	} else if !b.has {
		b.has = true
	}
	return nil
}

func (c *Client) waitMachinePhaseFastPollFromBaseline(
	ctx context.Context,
	id string,
	target machinemodelpb.Phase,
	base calledOffBaseline,
) (*clusterpb.Placed, error) {
	return c.waitMachinePhaseWithBackoffAndBaseline(ctx, id, target, fastMachinePollBackoff, base)
}

func (c *Client) waitMachinePhaseWithBackoff(
	ctx context.Context,
	id string,
	target machinemodelpb.Phase,
	timeout time.Duration,
	backoffFn func(step int, elapsed time.Duration) time.Duration,
) (*clusterpb.Placed, error) {
	wctx, cancel := withOptionalTimeout(ctx, timeout)
	defer cancel()
	return c.waitMachinePhaseWithBackoffAndBaseline(wctx, id, target, backoffFn, calledOffBaseline{})
}

func (c *Client) waitMachinePhaseWithBackoffAndBaseline(
	wctx context.Context,
	id string,
	target machinemodelpb.Phase,
	backoffFn func(step int, elapsed time.Duration) time.Duration,
	base calledOffBaseline,
) (*clusterpb.Placed, error) {
	start := time.Now()
	step := 0

	for {
		m, err := c.GetMachine(wctx, id)
		if err != nil {
			return nil, err
		}
		if m.GetPhase() == target {
			return m, nil
		}

		if coErr := base.check(id, m); coErr != nil {
			return m, coErr
		}

		if err := sleepWithContext(wctx, backoffFn(step, time.Since(start))); err != nil {
			return nil, fmt.Errorf("virtaxclient: waiting for machine %s phase %s: %w", id, target.String(), err)
		}
		step++
	}
}

// WaitMachineStopped waits until the machine reaches PHASE_STOPPED.
func (c *Client) WaitMachineStopped(ctx context.Context, id string, timeout time.Duration) (*clusterpb.Placed, error) {
	return c.WaitMachinePhase(ctx, id, machinemodelpb.Phase_PHASE_STOPPED, timeout)
}

func withOptionalTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func fastMachinePollBackoff(step int, elapsed time.Duration) time.Duration {
	if elapsed >= fastPollBurstWindow {
		return fastPollMaxBackoff
	}
	if step < len(fastPollSchedule) {
		return fastPollSchedule[step]
	}
	return fastPollSchedule[len(fastPollSchedule)-1]
}

func nextBackoff(cur time.Duration) time.Duration {
	return nextBackoffCapped(cur, pollMaxBackoff)
}

func nextBackoffCapped(cur, max time.Duration) time.Duration {
	next := cur * 2
	if next > max {
		return max
	}
	return next
}
