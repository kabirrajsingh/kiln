//go:build linux

package guest

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const maxVerifierErrLen = 2048

type platformRecorder struct {
	ringbufMap *ebpf.Map
	pendingMap *ebpf.Map
	progs      []*ebpf.Program
	links      []link.Link
	reader     *ringbuf.Reader
	done       chan struct{}
}

func kernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return runtime.GOOS + "/" + runtime.GOARCH
	}
	buf := make([]byte, 0, len(uts.Release))
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		buf = append(buf, byte(c))
	}
	if len(buf) == 0 {
		return runtime.GOOS + "/" + runtime.GOARCH
	}
	return string(buf)
}

func (fr *FlightRecorder) startPlatform() (*platformRecorder, []uint32, error) {
	abi, err := flightABIForArch(runtime.GOARCH)
	if err != nil {
		return nil, nil, err
	}

	// Best-effort for kernels <5.11; Linux 5.11+ uses memcg accounting for BPF.
	_ = rlimit.RemoveMemlock()

	pr := &platformRecorder{}
	rollback := func() {
		_ = closePlatform(pr)
	}

	rbMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "kiln_flight_rb",
		Type:       ebpf.RingBuf,
		MaxEntries: flightRingBufBytes,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create eBPF ringbuf map (requires CAP_BPF/root on Linux 5.8+): %w", err)
	}
	pr.ringbufMap = rbMap

	pendingMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "kiln_pend_conn",
		Type:       ebpf.Hash,
		KeySize:    8,
		ValueSize:  pendingConnValueSize,
		MaxEntries: flightPendingMax,
	})
	if err != nil {
		rollback()
		return nil, nil, fmt.Errorf("create pending_connects hash map: %w", err)
	}
	pr.pendingMap = pendingMap

	specs := []*ebpf.ProgramSpec{
		{
			Name:         "kiln_sys_enter",
			Type:         ebpf.RawTracepoint,
			AttachTo:     "sys_enter",
			License:      "GPL",
			Instructions: buildSysEnterProgram(abi, rbMap.FD(), pendingMap.FD()),
		},
		{
			Name:         "kiln_sys_exit",
			Type:         ebpf.RawTracepoint,
			AttachTo:     "sys_exit",
			License:      "GPL",
			Instructions: buildSysExitProgram(abi, rbMap.FD(), pendingMap.FD()),
		},
		{
			Name:         "kiln_sig_gen",
			Type:         ebpf.RawTracepoint,
			AttachTo:     "signal_generate",
			License:      "GPL",
			Instructions: buildSignalGenerateProgram(rbMap.FD()),
		},
	}

	progIDs := make([]uint32, 0, len(specs))
	for _, spec := range specs {
		prog, err := ebpf.NewProgram(spec)
		if err != nil {
			rollback()
			return nil, nil, fmt.Errorf("load eBPF program %s (%s): %s", spec.Name, spec.AttachTo, formatBPFError(err))
		}
		pr.progs = append(pr.progs, prog)

		if info, infoErr := prog.Info(); infoErr == nil {
			if id, ok := info.ID(); ok {
				progIDs = append(progIDs, uint32(id))
			}
		}

		lnk, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    spec.AttachTo,
			Program: prog,
		})
		if err != nil {
			rollback()
			return nil, nil, fmt.Errorf("attach raw_tracepoint/%s: %w", spec.AttachTo, err)
		}
		pr.links = append(pr.links, lnk)
	}

	reader, err := ringbuf.NewReader(rbMap)
	if err != nil {
		rollback()
		return nil, nil, fmt.Errorf("open eBPF ringbuf reader: %w", err)
	}
	pr.reader = reader
	pr.done = make(chan struct{})

	go fr.readLoop(reader, pr.done)
	return pr, progIDs, nil
}

func (fr *FlightRecorder) readLoop(reader *ringbuf.Reader, done chan struct{}) {
	defer close(done)
	var rec ringbuf.Record
	consecutiveErrs := 0
	for {
		err := reader.ReadInto(&rec)
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			fr.recordDrop()
			consecutiveErrs++
			if errors.Is(err, syscall.EBADF) || errors.Is(err, syscall.EINVAL) || consecutiveErrs >= 16 {
				fr.mu.Lock()
				fr.active = false
				fr.errMsg = fmt.Sprintf("eBPF ringbuf reader stopped: %v", err)
				fr.mu.Unlock()
				return
			}
			time.Sleep(25 * time.Millisecond)
			continue
		}
		consecutiveErrs = 0
		fr.ingestRaw(rec.RawSample)
	}
}

func closePlatform(pr *platformRecorder) error {
	if pr == nil {
		return nil
	}
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if pr.reader != nil {
		recordErr(pr.reader.Close())
		pr.reader = nil
	}
	if pr.done != nil {
		<-pr.done
		pr.done = nil
	}
	for i := len(pr.links) - 1; i >= 0; i-- {
		recordErr(pr.links[i].Close())
	}
	pr.links = nil
	for i := len(pr.progs) - 1; i >= 0; i-- {
		recordErr(pr.progs[i].Close())
	}
	pr.progs = nil
	if pr.pendingMap != nil {
		recordErr(pr.pendingMap.Close())
		pr.pendingMap = nil
	}
	if pr.ringbufMap != nil {
		recordErr(pr.ringbufMap.Close())
		pr.ringbufMap = nil
	}
	return firstErr
}

func formatBPFError(err error) string {
	var verr *ebpf.VerifierError
	if errors.As(err, &verr) {
		msg := fmt.Sprintf("%+v", verr)
		if len(msg) > maxVerifierErrLen {
			msg = "..." + msg[len(msg)-maxVerifierErrLen:]
		}
		return strings.TrimSpace(msg)
	}
	return err.Error()
}
