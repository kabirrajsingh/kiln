package virtaxclient

import (
	"context"
	"fmt"
	"time"

	clusterpb "github.com/kabirrajsingh/kiln/gen/virtax/cluster"
	clusterctlpb "github.com/kabirrajsingh/kiln/gen/virtax/control/cluster"
	machinemodelpb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
)

// WaitMachinePhase watches Cluster.Events for machine phase transitions and
// CalledOff notifications, falling back transparently to WaitMachinePhaseFastPoll
// if the Events stream is unavailable (e.g. Unimplemented), closes with EOF, or
// errors before target is reached.
//
// Ordering invariant: Cluster.Events is opened BEFORE calling GetMachine so no
// transition occurring between the snapshot read and subscription can be missed.
func (c *Client) WaitMachinePhase(ctx context.Context, id string, target machinemodelpb.Phase, timeout time.Duration) (*clusterpb.Placed, error) {
	wctx, cancel := withOptionalTimeout(ctx, timeout)
	defer cancel()

	sctx, cancelStream := context.WithCancel(wctx)
	defer cancelStream()

	// Intentionally leave After nil and never resume with after=<last_at>:
	// per boxd-sh/virtax#2176, multiple cluster events can share a single `at`
	// sequence number, so resuming with after=<last_at> can silently skip sibling
	// events. On EOF or stream error we fall back directly to GetMachine + fast-poll.
	followTrue := true
	machineFilter := id
	stream, err := c.clusterClient().Events(sctx, &clusterctlpb.EventsRequest{
		Follow:  &followTrue,
		Machine: &machineFilter,
	})
	if err != nil {
		cancelStream()
		if wctx.Err() != nil {
			return nil, fmt.Errorf("virtaxclient: waiting for machine %s phase %s: %w", id, target.String(), wctx.Err())
		}
		return c.waitMachinePhaseFastPollFromBaseline(wctx, id, target, calledOffBaseline{})
	}

	m, err := c.GetMachine(wctx, id)
	if err != nil {
		cancelStream()
		return nil, err
	}
	if m.GetPhase() == target {
		cancelStream()
		return m, nil
	}

	var base calledOffBaseline
	if coErr := base.check(id, m); coErr != nil {
		cancelStream()
		return m, coErr
	}

	for {
		ev, err := stream.Recv()
		if err != nil {
			cancelStream()
			if wctx.Err() != nil {
				return nil, fmt.Errorf("virtaxclient: waiting for machine %s phase %s: %w", id, target.String(), wctx.Err())
			}
			return c.waitMachinePhaseFastPollFromBaseline(wctx, id, target, base)
		}

		switch what := ev.GetWhat().(type) {
		case *clusterctlpb.Event_MachinePhase:
			mp := what.MachinePhase
			if mp.GetMachine() == id && mp.GetTo() == target {
				cancelStream()
				finalM, gerr := c.GetMachine(wctx, id)
				if gerr != nil {
					return nil, gerr
				}
				return finalM, nil
			}
		case *clusterctlpb.Event_MachineCalledOff:
			co := what.MachineCalledOff
			if co.GetMachine() == id {
				cancelStream()
				var at time.Time
				if ev.GetTime() != nil {
					at = ev.GetTime().AsTime()
				}
				finalM, _ := c.GetMachine(wctx, id)
				return finalM, &MachineCalledOffError{
					MachineID: id,
					Doing:     convertCalledOffDoing(co.GetDoing()),
					Why:       co.GetWhy(),
					At:        at,
				}
			}
		}
	}
}

func convertCalledOffDoing(d clusterctlpb.MachineCalledOff_Doing) clusterpb.Doing {
	switch d {
	case clusterctlpb.MachineCalledOff_DOING_MOVE:
		return clusterpb.Doing_DOING_MOVE
	case clusterctlpb.MachineCalledOff_DOING_HIBERNATION:
		return clusterpb.Doing_DOING_HIBERNATION
	case clusterctlpb.MachineCalledOff_DOING_START:
		return clusterpb.Doing_DOING_START
	default:
		return clusterpb.Doing(d)
	}
}
