package guest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	"google.golang.org/protobuf/proto"
)

const (
	flightEventSize     = 192
	flightEventCommLen  = 16
	flightEventPathLen  = 128
	flightRingBufBytes  = 512 << 10 // 512 KiB; power of 2 and multiple of 4K/16K/64K pages
	flightPendingMax    = 4096
	defaultMaxFlightLog = 4096
	maxPersistedLineLen = 1 << 20 // 1 MiB scanner cap

	// rawFlightEvent.kind values (offset 20..24).
	flightKindExecve         uint32 = 1
	flightKindFileWrite      uint32 = 2
	flightKindConnectAttempt uint32 = 3
	flightKindConnectResult  uint32 = 4
	flightKindSignal         uint32 = 5
	flightKindKill           uint32 = 6

	// Byte offsets within the fixed 192-byte rawFlightEvent record.
	offFlightTsNs      = 0
	offFlightPid       = 8
	offFlightTgid      = 12
	offFlightUid       = 16
	offFlightKind      = 20
	offFlightSyscallNr = 24
	offFlightRet       = 32
	offFlightPort      = 40
	offFlightSignal    = 44
	offFlightComm      = 48
	offFlightPath      = 64
)

// flightEventKindName maps kernel wire event kinds to proto strings.
func flightEventKindName(kind uint32) string {
	switch kind {
	case flightKindExecve:
		return "EXECVE"
	case flightKindFileWrite:
		return "FILE_WRITE"
	case flightKindConnectAttempt:
		return "CONNECT_ATTEMPT"
	case flightKindConnectResult:
		return "CONNECT_RESULT"
	case flightKindSignal:
		return "SIGNAL"
	case flightKindKill:
		return "KILL"
	default:
		return fmt.Sprintf("UNKNOWN_%d", kind)
	}
}

// decodeRawFlightEvent parses one 192-byte little-endian rawFlightEvent from
// the eBPF ring buffer into a protobuf FlightEvent.
func decodeRawFlightEvent(raw []byte, seq, forkGen uint64, nonce string) (*guestv1.FlightEvent, error) {
	if len(raw) < flightEventSize {
		return nil, fmt.Errorf("short flight event: got %d bytes, want %d", len(raw), flightEventSize)
	}

	kind := binary.LittleEndian.Uint32(raw[offFlightKind : offFlightKind+4])
	rawPort := binary.LittleEndian.Uint32(raw[offFlightPort : offFlightPort+4])
	ev := &guestv1.FlightEvent{
		Seq:            seq,
		TsNs:           binary.LittleEndian.Uint64(raw[offFlightTsNs : offFlightTsNs+8]),
		Pid:            binary.LittleEndian.Uint32(raw[offFlightPid : offFlightPid+4]),
		Tgid:           binary.LittleEndian.Uint32(raw[offFlightTgid : offFlightTgid+4]),
		Uid:            binary.LittleEndian.Uint32(raw[offFlightUid : offFlightUid+4]),
		Kind:           flightEventKindName(kind),
		SyscallNr:      int64(binary.LittleEndian.Uint64(raw[offFlightSyscallNr : offFlightSyscallNr+8])),
		Ret:            int64(binary.LittleEndian.Uint64(raw[offFlightRet : offFlightRet+8])),
		Port:           rawPort,
		Signal:         int32(binary.LittleEndian.Uint32(raw[offFlightSignal : offFlightSignal+4])),
		Comm:           cString(raw[offFlightComm : offFlightComm+flightEventCommLen]),
		ForkGeneration: forkGen,
		ShardNonce:     nonce,
	}

	switch kind {
	case flightKindExecve, flightKindFileWrite:
		ev.PathOrAddr = cString(raw[offFlightPath : offFlightPath+flightEventPathLen])
	case flightKindConnectAttempt, flightKindConnectResult:
		family := rawPort >> 16
		ev.Port = rawPort & 0xffff
		switch family {
		case uint32(afInet6):
			var addr [16]byte
			copy(addr[:], raw[offFlightPath:offFlightPath+16])
			ev.PathOrAddr = netip.AddrFrom16(addr).String()
		case uint32(afInet), 0:
			var addr [4]byte
			copy(addr[:], raw[offFlightPath:offFlightPath+4])
			ev.PathOrAddr = netip.AddrFrom4(addr).String()
		}
	}

	return ev, nil
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

// flightRing is a fixed-capacity circular buffer of FlightEvent pointers.
type flightRing struct {
	buf   []*guestv1.FlightEvent
	head  int
	count int
}

func newFlightRing(capacity int) flightRing {
	return flightRing{
		buf: make([]*guestv1.FlightEvent, capacity),
	}
}

// push appends ev to the ring, returning true if an older event was evicted.
func (r *flightRing) push(ev *guestv1.FlightEvent) bool {
	if len(r.buf) == 0 {
		return true
	}
	evicted := false
	if r.count < len(r.buf) {
		idx := (r.head + r.count) % len(r.buf)
		r.buf[idx] = ev
		r.count++
	} else {
		r.buf[r.head] = ev
		r.head = (r.head + 1) % len(r.buf)
		evicted = true
	}
	return evicted
}

// snapshot returns cloned events in chronological order.
func (r *flightRing) snapshot() []*guestv1.FlightEvent {
	if r.count == 0 {
		return nil
	}
	out := make([]*guestv1.FlightEvent, r.count)
	for i := 0; i < r.count; i++ {
		idx := (r.head + i) % len(r.buf)
		out[i] = proto.Clone(r.buf[idx]).(*guestv1.FlightEvent)
	}
	return out
}

// FlightRecorder captures kernel-level syscall and signal events via pure-Go,
// zero-BTF eBPF raw tracepoints on Linux 6.18+ microVMs, and degrades cleanly
// on unsupported platforms or unprivileged hosts.
type FlightRecorder struct {
	lifecycleMu   sync.Mutex
	mu            sync.RWMutex
	maxEvents     int
	live          flightRing
	persisted     []*guestv1.FlightEvent
	nextSeq       uint64
	totalCaptured uint64
	dropped       uint64
	forkGen       uint64
	shardNonce    string
	active        bool
	closed        bool
	progIDs       []uint32
	errMsg        string
	kernelRel     string
	platform      *platformRecorder
}

// NewFlightRecorder constructs a recorder retaining up to maxEvents live events
// (defaulting to 4096 when maxEvents <= 0).
func NewFlightRecorder(maxEvents int) *FlightRecorder {
	if maxEvents <= 0 {
		maxEvents = defaultMaxFlightLog
	}
	return &FlightRecorder{
		maxEvents: maxEvents,
		live:      newFlightRing(maxEvents),
		kernelRel: kernelRelease(),
	}
}

// Start loads and attaches the raw-tracepoint eBPF programs and starts draining
// the kernel ring buffer. On failure (e.g., non-Linux or missing CAP_BPF), the
// friendly error message is stored in Error() and returned.
func (fr *FlightRecorder) Start() error {
	fr.lifecycleMu.Lock()
	defer fr.lifecycleMu.Unlock()

	fr.mu.Lock()
	if fr.closed {
		fr.mu.Unlock()
		return errors.New("flight recorder is closed")
	}
	if fr.active {
		fr.mu.Unlock()
		return nil
	}
	fr.errMsg = ""
	fr.progIDs = nil
	fr.mu.Unlock()

	plat, progIDs, err := fr.startPlatform()
	fr.mu.Lock()
	if err != nil {
		fr.active = false
		fr.progIDs = nil
		fr.platform = nil
		fr.errMsg = err.Error()
		fr.mu.Unlock()
		return err
	}
	if fr.closed {
		fr.mu.Unlock()
		_ = closePlatform(plat)
		return errors.New("flight recorder closed during start")
	}
	fr.active = true
	fr.platform = plat
	fr.progIDs = append([]uint32(nil), progIDs...)
	fr.errMsg = ""
	fr.mu.Unlock()
	return nil
}

// Active reports whether eBPF programs are currently attached and running.
func (fr *FlightRecorder) Active() bool {
	fr.mu.RLock()
	defer fr.mu.RUnlock()
	return fr.active
}

// ProgIDs returns a copy of the kernel BPF program IDs attached by this recorder.
func (fr *FlightRecorder) ProgIDs() []uint32 {
	fr.mu.RLock()
	defer fr.mu.RUnlock()
	if len(fr.progIDs) == 0 {
		return nil
	}
	out := make([]uint32, len(fr.progIDs))
	copy(out, fr.progIDs)
	return out
}

// Error returns the last non-fatal initialization error string, if any.
func (fr *FlightRecorder) Error() string {
	fr.mu.RLock()
	defer fr.mu.RUnlock()
	return fr.errMsg
}

// KernelRelease returns the guest OS kernel release (or GOOS/GOARCH on non-Linux).
func (fr *FlightRecorder) KernelRelease() string {
	fr.mu.RLock()
	defer fr.mu.RUnlock()
	return fr.kernelRel
}

// SetContext updates the fork generation and shard nonce stamped onto new events.
func (fr *FlightRecorder) SetContext(forkGen uint64, nonce string) {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	fr.forkGen = forkGen
	fr.shardNonce = nonce
}

// Snapshot returns up to max most recent events (all retained when max <= 0),
// optionally prepending events loaded via LoadPersisted.
func (fr *FlightRecorder) Snapshot(max int, includePersisted bool) ([]*guestv1.FlightEvent, uint64, uint64) {
	fr.mu.RLock()
	defer fr.mu.RUnlock()

	var combined []*guestv1.FlightEvent
	if includePersisted && len(fr.persisted) > 0 {
		combined = make([]*guestv1.FlightEvent, 0, len(fr.persisted)+fr.live.count)
		for _, ev := range fr.persisted {
			combined = append(combined, proto.Clone(ev).(*guestv1.FlightEvent))
		}
		combined = append(combined, fr.live.snapshot()...)
	} else {
		combined = fr.live.snapshot()
	}

	if max > 0 && len(combined) > max {
		combined = combined[len(combined)-max:]
	}
	return combined, fr.totalCaptured, fr.dropped
}

// Checkpoint atomically writes the currently retained events (persisted + live,
// capped to maxEvents latest) as JSONL to path.
func (fr *FlightRecorder) Checkpoint(path string) error {
	if path == "" {
		return errors.New("checkpoint path is empty")
	}
	events, _, _ := fr.Snapshot(fr.maxEvents, true)

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create checkpoint dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".flight-checkpoint-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp checkpoint: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	bw := bufio.NewWriter(tmp)
	for _, ev := range events {
		line, err := json.Marshal(ev)
		if err != nil {
			_ = tmp.Close()
			return fmt.Errorf("marshal flight event: %w", err)
		}
		if _, err := bw.Write(line); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("write flight event: %w", err)
		}
		if err := bw.WriteByte('\n'); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("write newline: %w", err)
		}
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("flush checkpoint: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync checkpoint: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close checkpoint: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename checkpoint: %w", err)
	}
	cleanup = false
	return nil
}

// LoadPersisted loads checkpointed JSONL events from path (missing file is a
// no-op), retaining up to the latest maxEvents entries and advancing nextSeq.
func (fr *FlightRecorder) LoadPersisted(path string) error {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open persisted flight log: %w", err)
	}
	defer f.Close()

	var loaded []*guestv1.FlightEvent
	var maxSeq uint64
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), maxPersistedLineLen)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev guestv1.FlightEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("parse persisted flight log line %d: %w", lineNo, err)
		}
		if ev.Seq > maxSeq {
			maxSeq = ev.Seq
		}
		loaded = append(loaded, &ev)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan persisted flight log: %w", err)
	}

	fr.mu.Lock()
	defer fr.mu.Unlock()
	if len(loaded) > fr.maxEvents {
		loaded = loaded[len(loaded)-fr.maxEvents:]
	}
	fr.persisted = loaded
	if maxSeq > fr.nextSeq {
		fr.nextSeq = maxSeq
	}
	return nil
}

// RecordSynthetic inserts a synthetic event into the live buffer (for tests only).
func (fr *FlightRecorder) RecordSynthetic(ev *guestv1.FlightEvent) {
	if ev == nil {
		return
	}
	cp := proto.Clone(ev).(*guestv1.FlightEvent)

	fr.mu.Lock()
	defer fr.mu.Unlock()
	if cp.Seq == 0 {
		fr.nextSeq++
		cp.Seq = fr.nextSeq
	} else if cp.Seq > fr.nextSeq {
		fr.nextSeq = cp.Seq
	}
	if cp.ForkGeneration == 0 {
		cp.ForkGeneration = fr.forkGen
	}
	if cp.ShardNonce == "" {
		cp.ShardNonce = fr.shardNonce
	}
	fr.totalCaptured++
	if fr.live.push(cp) {
		fr.dropped++
	}
}

// Close stops the ring-buffer reader and detaches/closes all eBPF resources.
func (fr *FlightRecorder) Close() error {
	fr.lifecycleMu.Lock()
	defer fr.lifecycleMu.Unlock()

	fr.mu.Lock()
	fr.closed = true
	plat := fr.platform
	fr.platform = nil
	fr.active = false
	fr.progIDs = nil
	fr.mu.Unlock()

	if plat == nil {
		return nil
	}
	return closePlatform(plat)
}

func (fr *FlightRecorder) setError(msg string) {
	fr.mu.Lock()
	fr.errMsg = msg
	fr.mu.Unlock()
}

func (fr *FlightRecorder) ingestRaw(raw []byte) {
	fr.mu.Lock()
	defer fr.mu.Unlock()

	seq := fr.nextSeq + 1
	ev, err := decodeRawFlightEvent(raw, seq, fr.forkGen, fr.shardNonce)
	if err != nil {
		fr.dropped++
		return
	}
	fr.nextSeq = seq
	fr.totalCaptured++
	if fr.live.push(ev) {
		fr.dropped++
	}
}

func (fr *FlightRecorder) recordDrop() {
	fr.mu.Lock()
	fr.dropped++
	fr.mu.Unlock()
}
