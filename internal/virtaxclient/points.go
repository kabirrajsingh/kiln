package virtaxclient

import (
	"context"
	"fmt"
	"time"

	pointpb "github.com/kabirrajsingh/kiln/gen/virtax/control/point"
	machinemodelpb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// GetPoint fetches point metadata by ID.
func (c *Client) GetPoint(ctx context.Context, id string) (*machinemodelpb.Point, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.pointClient().Get(ctx, &pointpb.GetRequest{Point: id})
}

// ListPoints returns captured points, optionally filtered to a single machine ID.
func (c *Client) ListPoints(ctx context.Context, ofMachineID string) ([]*machinemodelpb.Point, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	req := &pointpb.ListRequest{}
	if ofMachineID != "" {
		of := ofMachineID
		req.Of = &of
	}
	ans, err := c.pointClient().List(ctx, req)
	if err != nil {
		return nil, err
	}
	return ans.GetPoints(), nil
}

// RemovePoint removes a point by ID.
func (c *Client) RemovePoint(ctx context.Context, id string) error {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	_, err := c.pointClient().Remove(ctx, &pointpb.RemoveRequest{Point: id})
	return err
}

// PinPoint pins a point to the given workers (or all workers of its architecture when empty).
func (c *Client) PinPoint(ctx context.Context, id string, workers []string) (*machinemodelpb.Point, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.pointClient().Pin(ctx, &pointpb.PinRequest{
		Point: id,
		On:    workers,
	})
}

// UnpinPoint removes pinning from a point.
func (c *Client) UnpinPoint(ctx context.Context, id string) (*machinemodelpb.Point, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.pointClient().Unpin(ctx, &pointpb.UnpinRequest{Point: id})
}

// WaitPointReady waits until a point becomes ready or fails. It first tries
// Point/Ready and falls back to polling GetPoint if Ready is not supported or
// temporarily unavailable.
func (c *Client) WaitPointReady(ctx context.Context, id string, timeout time.Duration) (*machinemodelpb.Point, error) {
	wctx, cancel := withOptionalTimeout(ctx, timeout)
	defer cancel()

	point, err := c.pointClient().Ready(wctx, &pointpb.ReadyRequest{Point: id})
	if err == nil {
		if point.GetFailed() != "" {
			return point, fmt.Errorf("virtaxclient: point %s failed: %s", id, point.GetFailed())
		}
		if point.GetReady() {
			return point, nil
		}
	} else {
		if wctx.Err() != nil {
			return nil, fmt.Errorf("virtaxclient: waiting for point %s ready: %w", id, wctx.Err())
		}
		code := status.Code(err)
		if code != codes.Unimplemented && code != codes.Unavailable {
			return nil, err
		}
	}

	backoff := readyInitialBackoff
	for {
		point, err = c.GetPoint(wctx, id)
		if err != nil {
			return nil, err
		}
		if point.GetFailed() != "" {
			return point, fmt.Errorf("virtaxclient: point %s failed: %s", id, point.GetFailed())
		}
		if point.GetReady() {
			return point, nil
		}
		if err := sleepWithContext(wctx, backoff); err != nil {
			return nil, fmt.Errorf("virtaxclient: waiting for point %s ready: %w", id, err)
		}
		backoff = nextBackoffCapped(backoff, readyMaxBackoff)
	}
}
