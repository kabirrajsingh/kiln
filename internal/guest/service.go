package guest

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	initpb "github.com/kabirrajsingh/kiln/gen/virtax/init"
	"github.com/klauspost/compress/zstd"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// HookTimeout enforces a strict 4-second budget inside Virtax lifecycle hooks
	// (virtax-init enforces HOOK_WAIT = 5 seconds in v0.1.20).
	HookTimeout = 4 * time.Second

	defaultRunDir            = "/run/kiln"
	defaultWorkspaceDir      = "/workspace"
	defaultMaxDeltaBytes     = 128 << 20 // 128 MiB compressed payload cap
	defaultMaxExtractBytes   = 512 << 20 // 512 MiB extracted payload cap (zip-bomb guard)
	defaultStepTimeout       = 300 * time.Second
	defaultMaxOutputBytes    = 512 << 10 // 512 KiB per stream
	defaultMaxArtifactsBytes = 64 << 20  // 64 MiB compressed artifacts cap
	maxHookEvents            = 128
	maxScrubbedHistory       = 256
	zeroChunkSize            = 64 << 10
)

// Config represents the JSON configuration delivered via virtax.init.Guest/Configure.
type Config struct {
	WorkspaceDir string   `json:"workspace_dir"`
	QuiesceCmds  []string `json:"quiesce_cmds"`
	PostForkCmds []string `json:"post_fork_cmds,omitempty"`
	ScrubPaths   []string `json:"scrub_paths"`
}

type deltaTransfer struct {
	totalChunks    uint32
	targetDir      string
	resetDir       bool
	expectedSHA256 string
	chunks         map[uint32][]byte
	totalBytes     int64
	lastUpdated    time.Time
}

// Options configures a guest Service (primarily for testing overrides).
type Options struct {
	RunDir         string
	HookTimeout    time.Duration
	MaxDeltaBytes  int64
	MaxExtractSize int64
	BootIDPath     string
	UrandomPath    string
	SkipGlobalSync bool
	SyncFunc       func()
	DisableEBPF    bool
}

// Service implements both virtax.init.GuestServer and kiln.guest.v1.RunnerServer.
type Service struct {
	initpb.UnimplementedGuestServer
	guestv1.UnimplementedRunnerServer

	mu             sync.RWMutex
	machineID      string
	cfg            Config
	rawConfigJSON  string
	forkGeneration uint64
	shardNonceHex  string
	bootID         string
	entropyStirred bool
	hookEvents     []*guestv1.HookEvent
	scrubbedPaths  []string
	startedAt      time.Time

	runDir         string
	hookTimeout    time.Duration
	maxDeltaBytes  int64
	maxExtractSize int64
	bootIDPath     string
	urandomPath    string
	skipGlobalSync bool
	syncFn         func()

	recorder *FlightRecorder

	transfersMu sync.Mutex
	transfers   map[string]*deltaTransfer
}

// NewService constructs a new kiln-guest Service.
func NewService(opts ...Options) *Service {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.RunDir == "" {
		o.RunDir = defaultRunDir
	}
	if o.HookTimeout <= 0 {
		o.HookTimeout = HookTimeout
	}
	if o.MaxDeltaBytes <= 0 {
		o.MaxDeltaBytes = defaultMaxDeltaBytes
	}
	if o.MaxExtractSize <= 0 {
		o.MaxExtractSize = defaultMaxExtractBytes
	}
	if o.BootIDPath == "" {
		o.BootIDPath = "/proc/sys/kernel/random/boot_id"
	}
	if o.UrandomPath == "" {
		o.UrandomPath = "/dev/urandom"
	}

	rec := NewFlightRecorder(4096)
	_ = rec.LoadPersisted(filepath.Join(o.RunDir, "flight_recorder.jsonl"))
	if !o.DisableEBPF {
		_ = rec.Start()
	}

	return &Service{
		cfg: Config{
			WorkspaceDir: defaultWorkspaceDir,
		},
		startedAt:      time.Now(),
		runDir:         o.RunDir,
		hookTimeout:    o.HookTimeout,
		maxDeltaBytes:  o.MaxDeltaBytes,
		maxExtractSize: o.MaxExtractSize,
		bootIDPath:     o.BootIDPath,
		urandomPath:    o.UrandomPath,
		skipGlobalSync: o.SkipGlobalSync,
		syncFn:         o.SyncFunc,
		recorder:       rec,
		transfers:      make(map[string]*deltaTransfer),
	}
}

// Close releases background kernel eBPF resources owned by the guest service.
func (s *Service) Close() error {
	if s.recorder != nil {
		return s.recorder.Close()
	}
	return nil
}

// Configure parses the JSON config and updates machine identity.
func (s *Service) Configure(_ context.Context, req *initpb.ConfigureRequest) (*initpb.ConfigureAnswer, error) {
	cfg := Config{
		WorkspaceDir: defaultWorkspaceDir,
	}
	raw := strings.TrimSpace(req.GetConfig())
	if raw != "" && raw != "null" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "parse guest config: %v", err)
		}
	}
	if strings.TrimSpace(cfg.WorkspaceDir) == "" {
		cfg.WorkspaceDir = defaultWorkspaceDir
	}

	s.mu.Lock()
	if req.GetMachine() != "" {
		s.machineID = req.GetMachine()
	}
	s.cfg = cfg
	s.rawConfigJSON = raw
	s.mu.Unlock()

	return &initpb.ConfigureAnswer{Configured: true}, nil
}

// Hook handles Virtax lifecycle hooks under a strict 4-second context timeout.
func (s *Service) Hook(ctx context.Context, req *initpb.HookRequest) (*initpb.HookAnswer, error) {
	hookCtx, cancel := context.WithTimeout(ctx, s.hookTimeout)
	defer cancel()

	start := time.Now()
	moment := req.GetMoment()
	var (
		ok     = true
		detail string
	)

	switch moment {
	case initpb.Hook_HOOK_BEFORE_CAPTURE:
		var ckptWarn string
		if s.recorder != nil {
			if cerr := s.recorder.Checkpoint(filepath.Join(s.runDir, "flight_recorder.jsonl")); cerr != nil {
				ckptWarn = fmt.Sprintf(" ebpf_checkpoint_err=%v", cerr)
			}
		}
		cmdResults, scrubbed, err := s.quiesceAndScrub(hookCtx, nil, nil)
		if err != nil {
			ok = false
			detail = fmt.Sprintf("quiesce/scrub error: %v (cmds=%d scrubbed=%d)%s", err, len(cmdResults), len(scrubbed), ckptWarn)
		} else {
			detail = fmt.Sprintf("cmds=%d scrubbed=%d%s", len(cmdResults), len(scrubbed), ckptWarn)
			if summary := compactQuiesceSummaries(cmdResults, 180); summary != "" {
				detail += fmt.Sprintf(" [%s]", summary)
			}
		}

	case initpb.Hook_HOOK_AFTER_START_FROM_POINT:
		nonce, gen, stirred, crngReseeded, wroteDir, postCmdResults, err := s.afterStartFromPoint(hookCtx)
		shortNonce := nonce
		if len(shortNonce) > 12 {
			shortNonce = shortNonce[:12]
		}
		detail = fmt.Sprintf("gen=%d nonce=%s.. entropy_stirred=%t crng_reseeded=%t dir=%s", gen, shortNonce, stirred, crngReseeded, wroteDir)
		if len(postCmdResults) > 0 {
			detail += fmt.Sprintf(" post_cmds=%d", len(postCmdResults))
			if summary := compactQuiesceSummaries(postCmdResults, 180); summary != "" {
				detail += fmt.Sprintf(" [%s]", summary)
			}
		}
		if err != nil {
			ok = false
			detail = fmt.Sprintf("post-fork error: %v (%s)", err, detail)
		}

	case initpb.Hook_HOOK_AFTER_WAKE:
		s.mu.RLock()
		ws := s.cfg.WorkspaceDir
		s.mu.RUnlock()
		if _, err := os.Stat(ws); err != nil {
			detail = fmt.Sprintf("workspace=%s stat=%v", ws, err)
		} else {
			detail = fmt.Sprintf("workspace=%s ok", ws)
		}

	default:
		ok = false
		detail = fmt.Sprintf("unknown hook moment %v", moment)
	}

	s.recordHookEvent(&guestv1.HookEvent{
		Moment:          moment.String(),
		TimestampUnixMs: start.UnixMilli(),
		DurationMs:      time.Since(start).Milliseconds(),
		Detail:          detail,
		Ok:              ok,
	})

	return &initpb.HookAnswer{Done: ok}, nil
}

func (s *Service) afterStartFromPoint(ctx context.Context) (nonceHex string, nextGen uint64, stirred bool, crngReseeded bool, wroteDir string, postCmdResults []string, err error) {
	s.mu.RLock()
	machineID := s.machineID
	workspaceDir := s.cfg.WorkspaceDir
	postForkCmds := append([]string(nil), s.cfg.PostForkCmds...)
	curGen := s.forkGeneration
	s.mu.RUnlock()

	nextGen = curGen + 1
	bootID := readTrimmedFile(s.bootIDPath)
	hostname, _ := os.Hostname()
	eth0MAC := readTrimmedFile("/sys/class/net/eth0/address")

	randBytes := make([]byte, 32)
	if _, err := rand.Read(randBytes); err != nil {
		return "", nextGen, false, false, "", nil, fmt.Errorf("crypto/rand: %w", err)
	}

	h := sha256.New()
	h.Write(randBytes)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(time.Now().UnixNano()))
	h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(os.Getpid()))
	h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], nextGen)
	h.Write(buf[:])
	h.Write([]byte(machineID))
	h.Write([]byte{0})
	h.Write([]byte(bootID))
	h.Write([]byte{0})
	h.Write([]byte(hostname))
	h.Write([]byte{0})
	h.Write([]byte(eth0MAC))
	nonceHex = hex.EncodeToString(h.Sum(nil))

	// Attempt graceful entropy stir into /dev/urandom + RNDRESEEDCRNG ioctl; do not fail if unprivileged.
	stirRand := make([]byte, 32)
	if _, rerr := rand.Read(stirRand); rerr == nil {
		sh := sha256.New()
		sh.Write([]byte(nonceHex))
		sh.Write(stirRand)
		var tbuf [8]byte
		binary.BigEndian.PutUint64(tbuf[:], uint64(time.Now().UnixNano()))
		sh.Write(tbuf[:])
		sh.Write([]byte(eth0MAC))
		stirBytes := sh.Sum(nil)
		if f, ferr := os.OpenFile(s.urandomPath, os.O_WRONLY, 0); ferr == nil {
			if n, werr := f.Write(stirBytes); werr == nil && n > 0 {
				stirred = true
			}
			crngReseeded = tryReseedKernelCRNG(f.Fd())
			_ = f.Close()
		}
	}

	// Write shard_nonce and fork_generation to /run/kiln, falling back to <workspace>/.kiln.
	candidates := []string{s.runDir}
	if workspaceDir != "" {
		candidates = append(candidates, filepath.Join(workspaceDir, ".kiln"))
	}
	var lastWriteErr error
	for _, dir := range candidates {
		if err := writeForkState(dir, nonceHex, nextGen); err == nil {
			wroteDir = dir
			lastWriteErr = nil
			break
		} else {
			lastWriteErr = err
		}
	}

	s.mu.Lock()
	s.forkGeneration = nextGen
	s.shardNonceHex = nonceHex
	s.bootID = bootID
	s.entropyStirred = stirred
	s.mu.Unlock()
	if s.recorder != nil {
		s.recorder.SetContext(nextGen, nonceHex)
	}

	if lastWriteErr != nil {
		return nonceHex, nextGen, stirred, crngReseeded, "", nil, lastWriteErr
	}

	var firstCmdErr error
	for _, cmdStr := range postForkCmds {
		if strings.TrimSpace(cmdStr) == "" {
			continue
		}
		if ctx.Err() != nil {
			if firstCmdErr == nil {
				firstCmdErr = ctx.Err()
			}
			postCmdResults = append(postCmdResults, fmt.Sprintf("skipped(%s): %v", cmdStr, ctx.Err()))
			break
		}
		cmd := exec.Command("sh", "-c", cmdStr)
		if workspaceDir != "" {
			if st, serr := os.Stat(workspaceDir); serr == nil && st.IsDir() {
				cmd.Dir = workspaceDir
			}
		}
		cmd.Env = append(
			os.Environ(),
			"KILN_SHARD_NONCE="+nonceHex,
			"KILN_FORK_GENERATION="+strconv.FormatUint(nextGen, 10),
			"KILN_RUN_DIR="+wroteDir,
		)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out

		if serr := cmd.Start(); serr != nil {
			postCmdResults = append(postCmdResults, fmt.Sprintf("err(%s): %v", cmdStr, serr))
			if firstCmdErr == nil {
				firstCmdErr = serr
			}
			continue
		}

		done := make(chan error, 1)
		go func() {
			done <- cmd.Wait()
		}()

		select {
		case werr := <-done:
			if werr != nil {
				errTail := lastNonEmptyLine(out.String(), 160)
				if errTail != "" {
					postCmdResults = append(postCmdResults, fmt.Sprintf("fail(%s): %v (%s)", cmdStr, werr, errTail))
				} else {
					postCmdResults = append(postCmdResults, fmt.Sprintf("fail(%s): %v", cmdStr, werr))
				}
				if firstCmdErr == nil {
					firstCmdErr = werr
				}
			} else {
				summary := lastNonEmptyLine(out.String(), 160)
				if summary != "" {
					postCmdResults = append(postCmdResults, fmt.Sprintf("ok(%s): %s", cmdStr, summary))
				} else {
					postCmdResults = append(postCmdResults, fmt.Sprintf("ok(%s)", cmdStr))
				}
			}
		case <-ctx.Done():
			killProcessGroup(cmd.Process)
			<-done
			postCmdResults = append(postCmdResults, fmt.Sprintf("timeout(%s): %v", cmdStr, ctx.Err()))
			if firstCmdErr == nil {
				firstCmdErr = ctx.Err()
			}
		}
	}

	return nonceHex, nextGen, stirred, crngReseeded, wroteDir, postCmdResults, firstCmdErr
}

func writeForkState(dir, nonceHex string, gen uint64) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, "shard_nonce"), []byte(nonceHex+"\n"), 0o644); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, "fork_generation"), []byte(strconv.FormatUint(gen, 10)+"\n"), 0o644); err != nil {
		return err
	}
	return nil
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	keep = true
	return nil
}

func (s *Service) recordHookEvent(ev *guestv1.HookEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hookEvents) >= maxHookEvents {
		copy(s.hookEvents, s.hookEvents[1:])
		s.hookEvents[len(s.hookEvents)-1] = ev
	} else {
		s.hookEvents = append(s.hookEvents, ev)
	}
}

func (s *Service) quiesceAndScrub(ctx context.Context, extraCmds, extraScrub []string) ([]string, []string, error) {
	s.mu.RLock()
	cmds := append(append([]string(nil), s.cfg.QuiesceCmds...), extraCmds...)
	scrubs := append(append([]string(nil), s.cfg.ScrubPaths...), extraScrub...)
	ws := s.cfg.WorkspaceDir
	s.mu.RUnlock()

	var cmdResults []string
	var firstErr error
	ranCmds := 0
	cleanSkips := 0

	for _, cmdStr := range cmds {
		if strings.TrimSpace(cmdStr) == "" {
			continue
		}
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			cmdResults = append(cmdResults, fmt.Sprintf("skipped(%s): %v", cmdStr, ctx.Err()))
			break
		}
		ranCmds++
		cmd := exec.Command("sh", "-c", cmdStr)
		if ws != "" {
			if st, err := os.Stat(ws); err == nil && st.IsDir() {
				cmd.Dir = ws
			}
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out

		if err := cmd.Start(); err != nil {
			cmdResults = append(cmdResults, fmt.Sprintf("err(%s): %v", cmdStr, err))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		done := make(chan error, 1)
		go func() {
			done <- cmd.Wait()
		}()

		select {
		case err := <-done:
			if err != nil {
				cmdResults = append(cmdResults, fmt.Sprintf("fail(%s): %v", cmdStr, err))
				if firstErr == nil {
					firstErr = err
				}
			} else {
				summary := lastNonEmptyLine(out.String(), 160)
				if summary != "" {
					cmdResults = append(cmdResults, fmt.Sprintf("ok(%s): %s", cmdStr, summary))
					if strings.Contains(summary, "skip-clean") && strings.Contains(summary, "sync=0") {
						cleanSkips++
					}
				} else {
					cmdResults = append(cmdResults, fmt.Sprintf("ok(%s)", cmdStr))
				}
			}
		case <-ctx.Done():
			killProcessGroup(cmd.Process)
			<-done
			cmdResults = append(cmdResults, fmt.Sprintf("timeout(%s): %v", cmdStr, ctx.Err()))
			if firstErr == nil {
				firstErr = ctx.Err()
			}
		}
	}

	var scrubbed []string
	for _, p := range scrubs {
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			break
		}
		removed, err := scrubPath(p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		scrubbed = append(scrubbed, removed...)
	}

	if len(scrubbed) > 0 {
		s.mu.Lock()
		s.scrubbedPaths = append(s.scrubbedPaths, scrubbed...)
		if len(s.scrubbedPaths) > maxScrubbedHistory {
			s.scrubbedPaths = s.scrubbedPaths[len(s.scrubbedPaths)-maxScrubbedHistory:]
		}
		s.mu.Unlock()
	}

	// Skip fsync/global sync only when every configured quiesce hook explicitly
	// reported a clean skip-if-clean no-op (skip-clean + sync=0) AND no secrets
	// were scrubbed in this pass (fail-closed: always flush after scrubbing).
	if !(ranCmds > 0 && cleanSkips == ranCmds && len(scrubbed) == 0) {
		// Flush workspace filesystem buffers before snapshot capture without stalling indefinitely on unrelated mounts.
		if ws != "" {
			if df, derr := os.Open(ws); derr == nil {
				_ = df.Sync()
				_ = df.Close()
			}
		}
		if ctx.Err() == nil && (s.syncFn != nil || !s.skipGlobalSync) {
			syncDone := make(chan struct{})
			go func() {
				if s.syncFn != nil {
					s.syncFn()
				} else {
					syscall.Sync()
				}
				close(syncDone)
			}()
			select {
			case <-syncDone:
			case <-ctx.Done():
				if firstErr == nil {
					firstErr = ctx.Err()
				}
			}
		}
	}

	return cmdResults, scrubbed, firstErr
}

// scrubPath zeros and unlinks only explicitly configured files or contents of
// explicitly configured directories. Symlinks are unlinked without following.
func scrubPath(rawPath string) ([]string, error) {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return nil, nil
	}
	clean := filepath.Clean(rawPath)
	if clean == "/" || clean == "." {
		return nil, fmt.Errorf("refusing to scrub unsafe path %q", rawPath)
	}

	info, err := os.Lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	if info.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(clean); err != nil {
			return nil, err
		}
		return []string{clean}, nil
	}

	if !info.IsDir() {
		if err := zeroAndRemoveFile(clean, info.Size()); err != nil {
			return nil, err
		}
		return []string{clean}, nil
	}

	// For directories: zero & remove all files and nested directories inside,
	// preserving the configured root directory itself (safe for mountpoints).
	var removed []string
	var dirs []string
	err = filepath.WalkDir(clean, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == clean {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if err := os.Remove(p); err != nil {
				return err
			}
			removed = append(removed, p)
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if err := zeroAndRemoveFile(p, fi.Size()); err != nil {
			return err
		}
		removed = append(removed, p)
		return nil
	})
	if err != nil {
		return removed, err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Remove(dirs[i])
	}
	return removed, nil
}

func zeroAndRemoveFile(p string, size int64) error {
	if size > 0 {
		f, err := os.OpenFile(p, os.O_WRONLY, 0)
		if err == nil {
			zeros := make([]byte, zeroChunkSize)
			remaining := size
			for remaining > 0 {
				n := int64(len(zeros))
				if remaining < n {
					n = remaining
				}
				if _, werr := f.Write(zeros[:n]); werr != nil {
					break
				}
				remaining -= n
			}
			_ = f.Sync()
			_ = f.Close()
		}
	}
	return os.Remove(p)
}

// Status returns live identity, hook trail, entropy state, and RSS.
func (s *Service) Status(_ context.Context, _ *guestv1.StatusRequest) (*guestv1.StatusReply, error) {
	hostname, _ := os.Hostname()
	s.mu.RLock()
	events := make([]*guestv1.HookEvent, len(s.hookEvents))
	copy(events, s.hookEvents)
	scrubbed := make([]string, len(s.scrubbedPaths))
	copy(scrubbed, s.scrubbedPaths)
	reply := &guestv1.StatusReply{
		MachineId:      s.machineID,
		Hostname:       hostname,
		ShardNonceHex:  s.shardNonceHex,
		ForkGeneration: s.forkGeneration,
		EntropyStirred: s.entropyStirred,
		WorkspaceDir:   s.cfg.WorkspaceDir,
		ConfigJson:     s.rawConfigJSON,
		HookEvents:     events,
		MemRssKb:       readProcVmRSSKB(),
		Pid:            int32(os.Getpid()),
		UptimeMs:       time.Since(s.startedAt).Milliseconds(),
		ScrubbedPaths:  scrubbed,
		BootId:         s.bootID,
	}
	s.mu.RUnlock()
	if s.recorder != nil {
		_, total, _ := s.recorder.Snapshot(0, true)
		reply.EbpfActive = s.recorder.Active()
		reply.BpfProgIds = s.recorder.ProgIDs()
		reply.EbpfError = s.recorder.Error()
		reply.FlightEventsCaptured = total
	}
	return reply, nil
}

// GetFlightLog returns kernel-level eBPF raw-tracepoint events captured inside this microVM.
func (s *Service) GetFlightLog(_ context.Context, req *guestv1.GetFlightLogRequest) (*guestv1.GetFlightLogReply, error) {
	if s.recorder == nil {
		return &guestv1.GetFlightLogReply{
			EbpfActive: false,
			EbpfError:  "flight recorder disabled",
		}, nil
	}
	maxEvents := int(req.GetMaxEvents())
	if maxEvents <= 0 {
		maxEvents = 256
	}
	events, total, dropped := s.recorder.Snapshot(maxEvents, req.GetIncludePersisted())
	return &guestv1.GetFlightLogReply{
		EbpfActive:    s.recorder.Active(),
		BpfProgIds:    s.recorder.ProgIDs(),
		EbpfError:     s.recorder.Error(),
		KernelRelease: s.recorder.KernelRelease(),
		TotalCaptured: total,
		DroppedEvents: dropped,
		Events:        events,
	}, nil
}

// ApplyDelta buffers chunked zstd-compressed tar payloads and extracts safely
// once all chunks have arrived.
func (s *Service) ApplyDelta(_ context.Context, req *guestv1.ApplyDeltaRequest) (*guestv1.ApplyDeltaReply, error) {
	transferID := strings.TrimSpace(req.GetTransferId())
	if transferID == "" {
		return nil, status.Error(codes.InvalidArgument, "transfer_id is required")
	}
	totalChunks := req.GetTotalChunks()
	chunkIdx := req.GetChunkIndex()
	if totalChunks == 0 || chunkIdx >= totalChunks {
		return nil, status.Errorf(codes.InvalidArgument, "invalid chunk_index=%d total_chunks=%d", chunkIdx, totalChunks)
	}
	targetDir := strings.TrimSpace(req.GetTargetDir())
	if targetDir == "" {
		s.mu.RLock()
		targetDir = s.cfg.WorkspaceDir
		s.mu.RUnlock()
	}

	s.transfersMu.Lock()
	now := time.Now()
	for id, stale := range s.transfers {
		if now.Sub(stale.lastUpdated) > 2*time.Minute {
			delete(s.transfers, id)
		}
	}
	tx, exists := s.transfers[transferID]
	if !exists {
		if len(s.transfers) >= 16 {
			s.transfersMu.Unlock()
			return nil, status.Error(codes.ResourceExhausted, "too many concurrent delta transfers")
		}
		tx = &deltaTransfer{
			totalChunks:    totalChunks,
			targetDir:      targetDir,
			resetDir:       req.GetResetDir(),
			expectedSHA256: strings.ToLower(strings.TrimSpace(req.GetExpectedSha256())),
			chunks:         make(map[uint32][]byte, totalChunks),
			lastUpdated:    now,
		}
		s.transfers[transferID] = tx
	} else {
		if tx.totalChunks != totalChunks || tx.targetDir != targetDir {
			s.transfersMu.Unlock()
			return nil, status.Error(codes.InvalidArgument, "conflicting transfer metadata")
		}
		incomingSHA := strings.ToLower(strings.TrimSpace(req.GetExpectedSha256()))
		if incomingSHA != "" && tx.expectedSHA256 != "" && incomingSHA != tx.expectedSHA256 {
			s.transfersMu.Unlock()
			return nil, status.Error(codes.InvalidArgument, "conflicting expected_sha256 across delta chunks")
		}
		if tx.expectedSHA256 == "" && incomingSHA != "" {
			tx.expectedSHA256 = incomingSHA
		}
		if chunkIdx == 0 && req.GetResetDir() {
			tx.resetDir = true
		}
		tx.lastUpdated = now
	}

	prevSize := int64(len(tx.chunks[chunkIdx]))
	newTotal := tx.totalBytes - prevSize + int64(len(req.GetData()))
	if newTotal > s.maxDeltaBytes {
		delete(s.transfers, transferID)
		s.transfersMu.Unlock()
		return nil, status.Errorf(codes.ResourceExhausted, "delta transfer exceeds max %d bytes", s.maxDeltaBytes)
	}
	chunkCopy := make([]byte, len(req.GetData()))
	copy(chunkCopy, req.GetData())
	tx.chunks[chunkIdx] = chunkCopy
	tx.totalBytes = newTotal

	received := uint32(len(tx.chunks))
	if received < tx.totalChunks {
		s.transfersMu.Unlock()
		return &guestv1.ApplyDeltaReply{
			Complete:       false,
			ReceivedChunks: received,
		}, nil
	}

	// All chunks received: detach from map and assemble.
	delete(s.transfers, transferID)
	s.transfersMu.Unlock()

	var payload bytes.Buffer
	payload.Grow(int(tx.totalBytes))
	for i := uint32(0); i < tx.totalChunks; i++ {
		payload.Write(tx.chunks[i])
	}
	raw := payload.Bytes()

	sum := sha256.Sum256(raw)
	actualSHA := hex.EncodeToString(sum[:])
	if tx.expectedSHA256 != "" {
		if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(tx.expectedSHA256)) != 1 {
			return nil, status.Errorf(codes.InvalidArgument, "delta sha256 mismatch: got %s want %s", actualSHA, tx.expectedSHA256)
		}
	}

	bytesWritten, filesExtracted, err := extractZstdTarSafe(raw, tx.targetDir, tx.resetDir, s.maxExtractSize)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "extract delta: %v", err)
	}

	return &guestv1.ApplyDeltaReply{
		Complete:       true,
		ReceivedChunks: received,
		BytesWritten:   bytesWritten,
		FilesExtracted: filesExtracted,
		ActualSha256:   actualSHA,
	}, nil
}

func extractZstdTarSafe(zstdData []byte, targetDir string, resetDir bool, maxExtractBytes int64) (uint64, uint32, error) {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return 0, 0, err
	}
	absTarget = filepath.Clean(absTarget)
	if absTarget == "/" || absTarget == "." {
		return 0, 0, fmt.Errorf("refusing to extract into unsafe target_dir %q", targetDir)
	}

	parent := filepath.Dir(absTarget)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return 0, 0, fmt.Errorf("create target parent: %w", err)
	}
	stageDir, err := os.MkdirTemp(parent, ".kiln-delta-stage-*")
	if err != nil {
		return 0, 0, fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	zr, err := zstd.NewReader(bytes.NewReader(zstdData))
	if err != nil {
		return 0, 0, fmt.Errorf("open zstd reader: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	var (
		totalWritten   int64
		filesExtracted uint32
	)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, 0, fmt.Errorf("read tar entry: %w", err)
		}

		cleanRel, dstPath, err := validateTarPath(stageDir, hdr.Name)
		if err != nil {
			return 0, 0, err
		}
		if cleanRel == "." {
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			mode := os.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o755
			}
			if err := os.MkdirAll(dstPath, mode); err != nil {
				return 0, 0, err
			}

		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 {
				return 0, 0, fmt.Errorf("negative file size for %q", hdr.Name)
			}
			if hdr.Size > maxExtractBytes-totalWritten {
				return 0, 0, fmt.Errorf("extracted archive exceeds max %d bytes", maxExtractBytes)
			}
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				return 0, 0, err
			}
			mode := os.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o644
			}
			f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return 0, 0, err
			}
			limited := io.LimitReader(tr, maxExtractBytes-totalWritten+1)
			n, copyErr := io.Copy(f, limited)
			closeErr := f.Close()
			if copyErr != nil {
				return 0, 0, copyErr
			}
			if closeErr != nil {
				return 0, 0, closeErr
			}
			if totalWritten+n > maxExtractBytes {
				return 0, 0, fmt.Errorf("extracted archive exceeds max %d bytes", maxExtractBytes)
			}
			totalWritten += n
			filesExtracted++

		case tar.TypeSymlink:
			if err := validateTarLinkTarget(stageDir, dstPath, hdr.Linkname, false); err != nil {
				return 0, 0, fmt.Errorf("unsafe symlink %q -> %q: %w", hdr.Name, hdr.Linkname, err)
			}
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				return 0, 0, err
			}
			_ = os.Remove(dstPath)
			if err := os.Symlink(hdr.Linkname, dstPath); err != nil {
				return 0, 0, err
			}

		case tar.TypeLink:
			if err := validateTarLinkTarget(stageDir, dstPath, hdr.Linkname, true); err != nil {
				return 0, 0, fmt.Errorf("unsafe hardlink %q -> %q: %w", hdr.Name, hdr.Linkname, err)
			}
			_, targetLinkPath, err := validateTarPath(stageDir, hdr.Linkname)
			if err != nil {
				return 0, 0, fmt.Errorf("unsafe hardlink target %q: %w", hdr.Linkname, err)
			}
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				return 0, 0, err
			}
			_ = os.Remove(dstPath)
			if err := os.Link(targetLinkPath, dstPath); err != nil {
				return 0, 0, err
			}

		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue

		default:
			return 0, 0, fmt.Errorf("disallowed tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
	}

	if err := validateStagedSymlinks(stageDir); err != nil {
		return 0, 0, err
	}

	if resetDir {
		if err := swapDirectoryAtomic(stageDir, absTarget); err != nil {
			return 0, 0, err
		}
	} else {
		if err := overlayDirectoryAtomic(stageDir, absTarget); err != nil {
			return 0, 0, err
		}
	}

	return uint64(totalWritten), filesExtracted, nil
}

func validateTarPath(root, name string) (string, string, error) {
	if strings.ContainsRune(name, '\x00') {
		return "", "", fmt.Errorf("tar path %q contains NUL byte", name)
	}
	if strings.Contains(name, "\\") {
		return "", "", fmt.Errorf("tar path %q contains backslash", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", "", fmt.Errorf("tar path %q must not be absolute", name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", "", fmt.Errorf("tar path %q contains path traversal", name)
		}
	}
	cleanRel := path.Clean(name)
	if cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, "/") {
		return "", "", fmt.Errorf("tar path %q escapes root", name)
	}

	absRoot := filepath.Clean(root)
	full := filepath.Join(absRoot, filepath.FromSlash(cleanRel))
	if full != absRoot && !strings.HasPrefix(full, absRoot+string(filepath.Separator)) {
		return "", "", fmt.Errorf("tar path %q escapes target directory", name)
	}
	return cleanRel, full, nil
}

func validateTarLinkTarget(root, linkPath, target string, isHardLink bool) error {
	if strings.ContainsRune(target, '\x00') || strings.Contains(target, "\\") {
		return errors.New("invalid link target characters")
	}
	if strings.HasPrefix(target, "/") {
		return errors.New("absolute link target forbidden")
	}
	absRoot := filepath.Clean(root)
	var resolved string
	if isHardLink {
		resolved = filepath.Clean(filepath.Join(absRoot, filepath.FromSlash(target)))
	} else {
		resolved = filepath.Clean(filepath.Join(filepath.Dir(linkPath), filepath.FromSlash(target)))
	}
	if resolved != absRoot && !strings.HasPrefix(resolved, absRoot+string(filepath.Separator)) {
		return errors.New("link target escapes target directory")
	}
	return nil
}

func swapDirectoryAtomic(stageDir, targetDir string) error {
	if _, err := os.Stat(targetDir); errors.Is(err, os.ErrNotExist) {
		return os.Rename(stageDir, targetDir)
	}
	backupDir := filepath.Join(filepath.Dir(targetDir), fmt.Sprintf(".kiln-old-%d", time.Now().UnixNano()))
	if err := os.Rename(targetDir, backupDir); err != nil {
		// Fallback for mountpoints where renaming targetDir itself returns EBUSY.
		entries, rerr := os.ReadDir(targetDir)
		if rerr != nil {
			return err
		}
		for _, e := range entries {
			if err := os.RemoveAll(filepath.Join(targetDir, e.Name())); err != nil {
				return err
			}
		}
		return overlayDirectoryAtomic(stageDir, targetDir)
	}
	if err := os.Rename(stageDir, targetDir); err != nil {
		_ = os.Rename(backupDir, targetDir)
		return err
	}
	_ = os.RemoveAll(backupDir)
	return nil
}

func validateStagedSymlinks(stageDir string) error {
	absRoot := filepath.Clean(stageDir)
	return filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		// Iteratively resolve symlink target component-by-component without
		// lexically collapsing `symlink/..` via filepath.Join/Clean.
		rel, rerr := filepath.Rel(absRoot, p)
		if rerr != nil {
			return fmt.Errorf("unsafe chained symlink %q: %w", p, rerr)
		}
		if err := ensureContainedParts(absRoot, absRoot, strings.Split(filepath.ToSlash(rel), "/"), 0); err != nil {
			return fmt.Errorf("unsafe chained symlink %q: %w", p, err)
		}
		return nil
	})
}

func ensureContainedParts(absRoot, startDir string, parts []string, depth int) error {
	if depth > 16 {
		return errors.New("symlink depth limit exceeded")
	}
	cur := startDir
	for i := 0; i < len(parts); i++ {
		seg := parts[i]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if cur == absRoot {
				return errors.New("symlink traversal escapes staging root")
			}
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, seg)
		fi, lerr := os.Lstat(next)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				cur = next
				continue
			}
			return lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(next)
			if rerr != nil {
				return rerr
			}
			if strings.HasPrefix(target, "/") || strings.Contains(target, "\\") || strings.ContainsRune(target, '\x00') {
				return errors.New("disallowed symlink target")
			}
			tParts := strings.Split(filepath.ToSlash(target), "/")
			rest := make([]string, 0, len(tParts)+len(parts)-i-1)
			rest = append(rest, tParts...)
			rest = append(rest, parts[i+1:]...)
			return ensureContainedParts(absRoot, cur, rest, depth+1)
		}
		cur = next
	}
	return nil
}

func checkNoSymlinkParents(targetDir, dst string) error {
	absRoot := filepath.Clean(targetDir)
	rel, err := filepath.Rel(absRoot, filepath.Dir(dst))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("destination %q escapes target", dst)
	}
	if rel == "." {
		return nil
	}
	cur := absRoot
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse symlink parent %q", cur)
		}
	}
	return nil
}

func overlayDirectoryAtomic(stageDir, targetDir string) error {
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return err
	}
	return filepath.WalkDir(stageDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == stageDir {
			return nil
		}
		rel, err := filepath.Rel(stageDir, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(targetDir, rel)
		if !strings.HasPrefix(filepath.Clean(dst), filepath.Clean(targetDir)+string(filepath.Separator)) {
			return fmt.Errorf("destination %q escapes target", dst)
		}
		if err := checkNoSymlinkParents(targetDir, dst); err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			_ = os.Remove(dst)
			return os.Symlink(linkTarget, dst)
		}
		if d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			return os.MkdirAll(dst, info.Mode().Perm())
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		// Replace any existing symlink/file atomically via rename.
		if err := os.Rename(p, dst); err != nil {
			_ = os.Remove(dst)
			return os.Rename(p, dst)
		}
		return nil
	})
}

// RunStep executes a command or shell script with bounded stdout/stderr,
// strict process-group timeout termination, and POSIX rusage reporting.
func (s *Service) RunStep(ctx context.Context, req *guestv1.RunStepRequest) (*guestv1.RunStepReply, error) {
	var args []string
	if len(req.GetCommand()) > 0 {
		args = req.GetCommand()
	} else if strings.TrimSpace(req.GetShell()) != "" {
		args = []string{"sh", "-c", req.GetShell()}
	} else {
		return nil, status.Error(codes.InvalidArgument, "either command or shell must be specified")
	}

	timeout := defaultStepTimeout
	if req.GetTimeoutSec() > 0 {
		timeout = time.Duration(req.GetTimeoutSec()) * time.Second
	}
	maxOut := int(defaultMaxOutputBytes)
	if req.GetMaxOutputBytes() > 0 {
		maxOut = int(req.GetMaxOutputBytes())
	}

	s.mu.RLock()
	machineID := s.machineID
	nonceHex := s.shardNonceHex
	ws := s.cfg.WorkspaceDir
	s.mu.RUnlock()

	cwd := strings.TrimSpace(req.GetCwd())
	if cwd == "" {
		cwd = ws
	}

	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(args[0], args[1:]...)
	if cwd != "" {
		if st, err := os.Stat(cwd); err == nil && st.IsDir() {
			cmd.Dir = cwd
		}
	}
	cmd.Env = mergeEnv(os.Environ(), req.GetEnv())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutBuf := newBoundedBuffer(maxOut)
	stderrBuf := newBoundedBuffer(maxOut)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, status.Errorf(codes.Internal, "start step %q: %v", req.GetStepId(), err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var (
		waitErr  error
		timedOut bool
	)
	select {
	case waitErr = <-waitCh:
	case <-stepCtx.Done():
		timedOut = true
		killProcessGroup(cmd.Process)
		waitErr = <-waitCh
	}
	durationMs := time.Since(start).Milliseconds()

	exitCode := int32(0)
	if timedOut {
		exitCode = -1
	} else if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = int32(exitErr.ExitCode())
		} else {
			exitCode = -1
		}
	}

	var userMs, sysMs, maxRSSKB int64
	if cmd.ProcessState != nil {
		if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && ru != nil {
			userMs = ru.Utime.Sec*1000 + int64(ru.Utime.Usec)/1000
			sysMs = ru.Stime.Sec*1000 + int64(ru.Stime.Usec)/1000
			maxRSSKB = int64(ru.Maxrss)
			if runtime.GOOS == "darwin" {
				// Darwin reports ru_maxrss in bytes; Linux reports KiB.
				maxRSSKB /= 1024
			}
		}
	}

	outBytes, outTrunc := stdoutBuf.snapshot()
	errBytes, errTrunc := stderrBuf.snapshot()

	return &guestv1.RunStepReply{
		StepId:          req.GetStepId(),
		ExitCode:        exitCode,
		TimedOut:        timedOut,
		Stdout:          outBytes,
		Stderr:          errBytes,
		StdoutTruncated: outTrunc,
		StderrTruncated: errTrunc,
		DurationMs:      durationMs,
		UserMs:          userMs,
		SysMs:           sysMs,
		MaxRssKb:        maxRSSKB,
		MachineId:       machineID,
		ShardNonceHex:   nonceHex,
	}, nil
}

// CollectArtifacts matches globs under base_dir, archives them as zstd-compressed tar,
// and returns a SHA-256 manifest.
func (s *Service) CollectArtifacts(_ context.Context, req *guestv1.CollectArtifactsRequest) (*guestv1.CollectArtifactsReply, error) {
	baseDir := strings.TrimSpace(req.GetBaseDir())
	if baseDir == "" {
		s.mu.RLock()
		baseDir = s.cfg.WorkspaceDir
		s.mu.RUnlock()
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "resolve base_dir: %v", err)
	}
	absBase = filepath.Clean(absBase)

	maxBytes := int64(defaultMaxArtifactsBytes)
	if req.GetMaxBytes() > 0 {
		maxBytes = int64(req.GetMaxBytes())
	}

	matchedSet := make(map[string]struct{})
	for _, g := range req.GetGlobs() {
		g = strings.TrimSpace(g)
		if g == "" || strings.Contains(g, "..") || strings.HasPrefix(g, "/") {
			return nil, status.Errorf(codes.InvalidArgument, "invalid glob %q", g)
		}
		if strings.Contains(g, "**") {
			if err := matchDoubleStar(absBase, g, matchedSet); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "glob %q: %v", g, err)
			}
			continue
		}
		matches, err := filepath.Glob(filepath.Join(absBase, filepath.FromSlash(g)))
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "glob %q: %v", g, err)
		}
		for _, m := range matches {
			clean := filepath.Clean(m)
			if !strings.HasPrefix(clean, absBase+string(filepath.Separator)) {
				continue
			}
			fi, err := os.Lstat(clean)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			matchedSet[clean] = struct{}{}
		}
	}

	files := make([]string, 0, len(matchedSet))
	for f := range matchedSet {
		files = append(files, f)
	}
	sort.Strings(files)

	var compressed bytes.Buffer
	zw, err := zstd.NewWriter(&compressed)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "init zstd writer: %v", err)
	}
	tw := tar.NewWriter(zw)

	entries := make([]*guestv1.ArtifactEntry, 0, len(files))
	for _, fullPath := range files {
		rel, err := filepath.Rel(absBase, fullPath)
		if err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, status.Errorf(codes.Internal, "rel path: %v", err)
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, status.Errorf(codes.Internal, "read artifact %q: %v", rel, err)
		}
		fi, err := os.Stat(fullPath)
		if err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, status.Errorf(codes.Internal, "stat artifact %q: %v", rel, err)
		}
		sum := sha256.Sum256(data)
		slashRel := filepath.ToSlash(rel)
		hdr := &tar.Header{
			Name: slashRel,
			Mode: int64(fi.Mode().Perm()),
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, status.Errorf(codes.Internal, "tar header: %v", err)
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, status.Errorf(codes.Internal, "tar write: %v", err)
		}
		entries = append(entries, &guestv1.ArtifactEntry{
			Path:   slashRel,
			Size:   uint64(len(data)),
			Sha256: hex.EncodeToString(sum[:]),
		})
	}
	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return nil, status.Errorf(codes.Internal, "close tar: %v", err)
	}
	if err := zw.Close(); err != nil {
		return nil, status.Errorf(codes.Internal, "close zstd: %v", err)
	}
	if int64(compressed.Len()) > maxBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "artifacts archive (%d bytes) exceeds max_bytes (%d)", compressed.Len(), maxBytes)
	}

	archiveBytes := compressed.Bytes()
	archiveSum := sha256.Sum256(archiveBytes)
	return &guestv1.CollectArtifactsReply{
		Entries:       entries,
		ZstdTar:       archiveBytes,
		ArchiveSha256: hex.EncodeToString(archiveSum[:]),
	}, nil
}

func matchDoubleStar(absBase, pattern string, out map[string]struct{}) error {
	parts := strings.SplitN(pattern, "**", 2)
	prefix := strings.TrimSuffix(parts[0], "/")
	suffix := strings.TrimPrefix(parts[1], "/")
	searchRoot := absBase
	if prefix != "" {
		searchRoot = filepath.Join(absBase, filepath.FromSlash(prefix))
	}
	return filepath.WalkDir(searchRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		clean := filepath.Clean(p)
		if !strings.HasPrefix(clean, absBase+string(filepath.Separator)) {
			return nil
		}
		if suffix == "" || suffix == "*" {
			out[clean] = struct{}{}
			return nil
		}
		rel, err := filepath.Rel(searchRoot, clean)
		if err != nil {
			return err
		}
		if ok, _ := path.Match(suffix, filepath.ToSlash(rel)); ok {
			out[clean] = struct{}{}
			return nil
		}
		if ok, _ := path.Match(suffix, d.Name()); ok {
			out[clean] = struct{}{}
		}
		return nil
	})
}

// Quiesce executes the pre-capture flush + scratch scrub routine on demand.
func (s *Service) Quiesce(ctx context.Context, req *guestv1.QuiesceRequest) (*guestv1.QuiesceReply, error) {
	hookCtx, cancel := context.WithTimeout(ctx, s.hookTimeout)
	defer cancel()

	start := time.Now()
	cmdResults, scrubbed, err := s.quiesceAndScrub(hookCtx, req.GetExtraCommands(), req.GetExtraScrubPaths())
	return &guestv1.QuiesceReply{
		Ok:             err == nil,
		DurationMs:     time.Since(start).Milliseconds(),
		CommandResults: cmdResults,
		ScrubbedPaths:  scrubbed,
	}, nil
}

type boundedBuffer struct {
	mu        sync.Mutex
	maxBytes  int
	buf       bytes.Buffer
	truncated bool
}

func newBoundedBuffer(maxBytes int) *boundedBuffer {
	return &boundedBuffer{maxBytes: maxBytes}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.maxBytes - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *boundedBuffer) snapshot() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out, b.truncated
}

func mergeEnv(base []string, overrides map[string]string) []string {
	if len(overrides) == 0 {
		return base
	}
	m := make(map[string]string, len(base)+len(overrides))
	for _, kv := range base {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			m[kv[:idx]] = kv[idx+1:]
		}
	}
	for k, v := range overrides {
		m[k] = v
	}
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func killProcessGroup(proc *os.Process) {
	if proc == nil {
		return
	}
	if err := syscall.Kill(-proc.Pid, syscall.SIGKILL); err != nil {
		_ = proc.Kill()
	}
}

func readTrimmedFile(p string) string {
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func lastNonEmptyLine(s string, maxLen int) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if maxLen > 0 && len(line) > maxLen {
			return line[:maxLen]
		}
		return line
	}
	return ""
}

func compactQuiesceSummaries(cmdResults []string, maxLen int) string {
	var parts []string
	for _, r := range cmdResults {
		if idx := strings.Index(r, ": "); idx >= 0 {
			s := strings.TrimSpace(r[idx+2:])
			if s != "" {
				parts = append(parts, s)
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	joined := strings.Join(parts, "; ")
	if maxLen > 0 && len(joined) > maxLen {
		return joined[:maxLen]
	}
	return joined
}

func readProcVmRSSKB() uint64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				val, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil {
					return val
				}
			}
		}
	}
	return 0
}
