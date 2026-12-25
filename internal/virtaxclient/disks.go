package virtaxclient

import (
	"context"
	"fmt"
	"time"

	diskpb "github.com/kabirrajsingh/kiln/gen/virtax/control/disk"
	machinemodelpb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CreateDiskFromImage pulls an OCI image into a new disk. Architecture is only
// sent when arch is non-nil (defaulting to the cluster default otherwise).
func (c *Client) CreateDiskFromImage(
	ctx context.Context,
	image, name string,
	labels map[string]string,
	arch *machinemodelpb.Architecture,
) (*machinemodelpb.Disk, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()

	req := &diskpb.FromImageRequest{
		Image:     image,
		Described: makeDescribed(name, labels, nil),
	}
	if arch != nil {
		a := *arch
		req.Architecture = &a
	}
	return c.diskClient().FromImage(ctx, req)
}

// CreateEmptyDisk creates a new empty disk of sizeBytes.
func (c *Client) CreateEmptyDisk(
	ctx context.Context,
	sizeBytes uint64,
	name string,
	labels map[string]string,
) (*machinemodelpb.Disk, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.diskClient().Create(ctx, &diskpb.CreateRequest{
		Size:      sizeBytes,
		Described: makeDescribed(name, labels, nil),
	})
}

// CopyDisk creates a copy-on-write clone of srcDiskID.
func (c *Client) CopyDisk(
	ctx context.Context,
	srcDiskID, name string,
	labels map[string]string,
) (*machinemodelpb.Disk, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.diskClient().Copy(ctx, &diskpb.CopyRequest{
		Disk:      srcDiskID,
		Described: makeDescribed(name, labels, nil),
	})
}

// RemoveDisk deletes a disk by ID.
func (c *Client) RemoveDisk(ctx context.Context, id string) error {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	_, err := c.diskClient().Remove(ctx, &diskpb.RemoveRequest{Disk: id})
	return err
}

// GetDisk fetches disk metadata by ID.
func (c *Client) GetDisk(ctx context.Context, id string) (*machinemodelpb.Disk, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.diskClient().Get(ctx, &diskpb.GetRequest{Disk: id})
}

// ListDisks returns disks matching req (or all disks if req is nil).
func (c *Client) ListDisks(ctx context.Context, req *diskpb.ListRequest) ([]*machinemodelpb.Disk, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	if req == nil {
		req = &diskpb.ListRequest{}
	}
	ans, err := c.diskClient().List(ctx, req)
	if err != nil {
		return nil, err
	}
	return ans.GetDisks(), nil
}

// PinDisk pins a disk to the given workers (or all workers of its architecture when empty).
func (c *Client) PinDisk(ctx context.Context, id string, workers []string) (*machinemodelpb.Disk, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.diskClient().Pin(ctx, &diskpb.PinRequest{
		Disk: id,
		On:   workers,
	})
}

// UnpinDisk removes pinning from a disk.
func (c *Client) UnpinDisk(ctx context.Context, id string) (*machinemodelpb.Disk, error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	return c.diskClient().Unpin(ctx, &diskpb.UnpinRequest{Disk: id})
}

// WaitDiskReady waits until a disk becomes ready or fails. It first tries the
// blocking Disk/Ready RPC and falls back to polling GetDisk if Ready is not
// supported or temporarily unavailable.
func (c *Client) WaitDiskReady(ctx context.Context, id string, timeout time.Duration) (*machinemodelpb.Disk, error) {
	wctx, cancel := withOptionalTimeout(ctx, timeout)
	defer cancel()

	disk, err := c.diskClient().Ready(wctx, &diskpb.ReadyRequest{Disk: id})
	if err == nil {
		if disk.GetFailed() != "" {
			return disk, fmt.Errorf("virtaxclient: disk %s failed: %s", id, disk.GetFailed())
		}
		if disk.GetReady() {
			return disk, nil
		}
	} else {
		if wctx.Err() != nil {
			return nil, fmt.Errorf("virtaxclient: waiting for disk %s ready: %w", id, wctx.Err())
		}
		code := status.Code(err)
		if code != codes.Unimplemented && code != codes.Unavailable {
			return nil, err
		}
	}

	backoff := readyInitialBackoff
	for {
		disk, err = c.GetDisk(wctx, id)
		if err != nil {
			return nil, err
		}
		if disk.GetFailed() != "" {
			return disk, fmt.Errorf("virtaxclient: disk %s failed: %s", id, disk.GetFailed())
		}
		if disk.GetReady() {
			return disk, nil
		}
		if err := sleepWithContext(wctx, backoff); err != nil {
			return nil, fmt.Errorf("virtaxclient: waiting for disk %s ready: %w", id, err)
		}
		backoff = nextBackoffCapped(backoff, readyMaxBackoff)
	}
}
