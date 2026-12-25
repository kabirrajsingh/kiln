//go:build !linux

package guest

import (
	"fmt"
	"runtime"
)

type platformRecorder struct{}

func kernelRelease() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

func (fr *FlightRecorder) startPlatform() (*platformRecorder, []uint32, error) {
	return nil, nil, fmt.Errorf("eBPF raw_tracepoint flight recorder unavailable on %s/%s (requires Linux 5.8+ with CAP_BPF)", runtime.GOOS, runtime.GOARCH)
}

func closePlatform(_ *platformRecorder) error {
	return nil
}
