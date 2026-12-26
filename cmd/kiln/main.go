package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kabirrajsingh/kiln/internal/dag"
	"github.com/kabirrajsingh/kiln/internal/orchestrator"
	"github.com/kabirrajsingh/kiln/internal/pipeline"
	"github.com/kabirrajsingh/kiln/internal/policy"
	"github.com/kabirrajsingh/kiln/internal/telemetry"
	"github.com/kabirrajsingh/kiln/internal/ui"
	"github.com/kabirrajsingh/kiln/internal/virtaxclient"
	"golang.org/x/term"
)

func defaultStateDB() string {
	if v := os.Getenv("KILN_STATE_DB"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".kiln", "kiln.db")
}

func connectVirtax(ctx context.Context) (*virtaxclient.Client, error) {
	endpoint := os.Getenv("VIRTAX_API")
	apiKey := os.Getenv("VIRTAX_API_KEY")
	ca := os.Getenv("VIRTAX_CA_CERT")
	if endpoint == "" {
		return nil, fmt.Errorf("VIRTAX_API is required")
	}
	return virtaxclient.Connect(ctx, virtaxclient.Config{
		Endpoint:   endpoint,
		APIKey:     apiKey,
		CACertPath: ca,
	})
}

func newBrokerClient() *orchestrator.BrokerAdminClient {
	url := os.Getenv("KILN_BROKER_URL")
	tok := os.Getenv("KILN_ADMIN_TOKEN")
	if url == "" {
		return nil
	}
	return orchestrator.NewBrokerAdminClient(url, tok)
}

func parseKVFlags(vals []string) map[string]string {
	out := make(map[string]string)
	for _, s := range vals {
		k, v, ok := strings.Cut(s, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type exitCodeError int

func (e exitCodeError) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(ctx, os.Args[2:])
	case "attach":
		err = cmdAttach(ctx, os.Args[2:])
	case "flake-check":
		err = cmdFlakeCheck(ctx, os.Args[2:])
	case "bisect":
		err = cmdBisect(ctx, os.Args[2:])
	case "diff":
		err = cmdDiff(ctx, os.Args[2:])
	case "report":
		err = cmdReport(os.Args[2:])
	case "verify-attestation":
		err = cmdVerifyAttestation(os.Args[2:])
	case "dag":
		err = cmdDAG(ctx, os.Args[2:])
	case "gc":
		err = cmdGC(ctx, os.Args[2:])
	case "import-gha":
		err = cmdImportGHA(os.Args[2:])
	case "ui":
		err = cmdUI(ctx, os.Args[2:])
	case "status":
		err = cmdStatus(ctx, os.Args[2:])
	case "version":
		fmt.Println("kiln v0.4.5 (Virtax v0.1.21 compatible)")
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		var ec exitCodeError
		if errors.As(err, &ec) {
			os.Exit(int(ec))
		}
		fmt.Fprintf(os.Stderr, "kiln error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `kiln — Fork-Tree Build & Test Engine for Virtax

Usage:
  kiln run [-f kiln.toml] [--work-dir DIR] [--no-cache] [--shards N] [--fork-mode events|fast-poll|legacy] [--prewarm-disks] [--legacy-fork] [--attestation-out PATH] [--json-out PATH] [--inject-file dst=src] [--env K=V] [--shard-env K=V]
  kiln attach <run-id> --shard N [--exec "cmd"] [--pty]
  kiln flake-check [-f kiln.toml] [--runs 8] [--cmd "cmd"] [--base-point ID] [--base-disk ID] [--json-out PATH]
  kiln bisect --base-point ID --base-disk ID --candidates candidates.json --cmd "cmd" [--workspace /workspace] [--json-out PATH]
  kiln diff <point-A> <point-B> [--workspace /workspace] [--health-url URL] [--html-out PATH] [--md-out PATH] [--json-out PATH]
  kiln report --diff diff.json [--html-out report.html] [--md-out pr-comment.md]
  kiln verify-attestation --file attestation.json --pub-key ed25519.pub [--allow-self-signed]
  kiln dag [--state-db PATH] [--json]
  kiln gc [--keep-recent N] [--keep-failures=true] [--keep-pinned=true] [--apply]
  kiln import-gha <workflow.yml> [-o kiln.toml]
  kiln ui [--addr 127.0.0.1:8088] [--results-dir results] [--state-db PATH]
  kiln status`)
}

func runExitError(rep *telemetry.RunReport, err error) error {
	if err != nil {
		return err
	}
	if rep != nil && rep.Status != "passed" {
		return exitCodeError(1)
	}
	return nil
}

func cmdRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("f", "kiln.toml", "path to kiln.toml")
	workDir := fs.String("work-dir", "", "workspace directory to hash and push")
	stateDB := fs.String("state-db", defaultStateDB(), "path to SQLite DAG state DB")
	noCache := fs.Bool("no-cache", false, "bypass Merkle DAG cache")
	shards := fs.Int("shards", 0, "override shard count")
	skipShards := fs.Bool("skip-shards", false, "stop after cached stages")
	legacyFork := fs.Bool("legacy-fork", false, "alias for --fork-mode=legacy (v2.0 serial fork fan-out and legacy polling backoff)")
	forkMode := fs.String("fork-mode", "", "fork phase wait strategy: events (default Cluster.Events stream), fast-poll, or legacy")
	prewarmDisks := fs.Bool("prewarm-disks", false, "pre-copy shard boot disks before timing fork-to-ready")
	attestationOut := fs.String("attestation-out", "", "write signed SupplyChainAttestation JSON to path")
	jsonOut := fs.String("json-out", "", "write JSON RunReport to path")
	var injectFiles, stageEnv, shardEnv multiFlag
	fs.Var(&injectFiles, "inject-file", "extra file dst=src injected into delta")
	fs.Var(&stageEnv, "env", "extra K=V for stage execution")
	fs.Var(&shardEnv, "shard-env", "extra K=V for shard execution")
	if err := fs.Parse(args); err != nil {
		return err
	}

	extras := make(map[string][]byte)
	for _, spec := range injectFiles {
		dst, src, ok := strings.Cut(spec, "=")
		if !ok {
			return fmt.Errorf("invalid --inject-file %q (expected dst=src)", spec)
		}
		raw, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("read inject file %s: %w", src, err)
		}
		extras[dst] = raw
	}

	store, err := dag.Open(*stateDB)
	if err != nil {
		return err
	}
	defer store.Close()

	vc, err := connectVirtax(ctx)
	if err != nil {
		return err
	}
	defer vc.Close()

	orch := orchestrator.New(vc, store, newBrokerClient())
	rep, err := orch.Run(ctx, orchestrator.RunOptions{
		ConfigPath: *cfgPath,
		WorkDir:    *workDir,
		ExtraFiles: extras,
		NoCache:        *noCache,
		ShardCount:     *shards,
		SkipShards:     *skipShards,
		LegacyFork:     *legacyFork,
		ForkMode:       *forkMode,
		PrewarmDisks:   *prewarmDisks,
		AttestationOut: *attestationOut,
		InjectEnv:      parseKVFlags(stageEnv),
		ShardEnv:   parseKVFlags(shardEnv),
		Logf:       func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	})
	if rep != nil && *jsonOut != "" {
		if werr := telemetry.WriteJSONAtomic(*jsonOut, rep); werr != nil {
			return werr
		}
	}
	if rep != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	}
	return runExitError(rep, err)
}

func cmdAttach(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: kiln attach <run-id> --shard N [--exec cmd] [--pty]")
	}
	runID := args[0]
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	shardIdx := fs.Int("shard", 0, "shard index")
	execCmd := fs.String("exec", "", "command to run inside frozen failure VM")
	forcePTY := fs.Bool("pty", false, "attach interactive streaming PTY shell")
	stateDB := fs.String("state-db", defaultStateDB(), "path to SQLite DAG state DB")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	store, err := dag.Open(*stateDB)
	if err != nil {
		return err
	}
	defer store.Close()
	vc, err := connectVirtax(ctx)
	if err != nil {
		return err
	}
	defer vc.Close()
	orch := orchestrator.New(vc, store, newBrokerClient())
	if *forcePTY || (*execCmd == "" && term.IsTerminal(int(os.Stdin.Fd()))) {
		res, err := orch.AttachInteractive(ctx, runID, *shardIdx, *execCmd, os.Stdin, os.Stdout, os.Stderr)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return exitCodeError(res.ExitCode)
		}
		return nil
	}
	res, err := orch.Attach(ctx, runID, *shardIdx, *execCmd)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func cmdFlakeCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("flake-check", flag.ContinueOnError)
	cfgPath := fs.String("f", "kiln.toml", "path to kiln.toml")
	workDir := fs.String("work-dir", "", "workspace directory")
	runs := fs.Int("runs", 8, "number of simultaneous CoW forks")
	cmd := fs.String("cmd", "", "test command to execute in every fork")
	basePoint := fs.String("base-point", "", "warm Virtax Point ID to fork from")
	baseDisk := fs.String("base-disk", "", "boot disk ID paired with --base-point")
	stateDB := fs.String("state-db", defaultStateDB(), "path to SQLite DAG state DB")
	jsonOut := fs.String("json-out", "", "write JSON FlakeReport to path")
	var injectFiles multiFlag
	fs.Var(&injectFiles, "inject-file", "extra file dst=src injected into forks")
	if err := fs.Parse(args); err != nil {
		return err
	}
	extras := make(map[string][]byte)
	for _, spec := range injectFiles {
		dst, src, ok := strings.Cut(spec, "=")
		if !ok {
			return fmt.Errorf("invalid --inject-file %q (expected dst=src)", spec)
		}
		raw, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		extras[dst] = raw
	}
	var store *dag.Store
	if *stateDB != "" {
		var err error
		store, err = dag.Open(*stateDB)
		if err != nil {
			return err
		}
		defer store.Close()
	}
	vc, err := connectVirtax(ctx)
	if err != nil {
		return err
	}
	defer vc.Close()
	orch := orchestrator.New(vc, store, newBrokerClient())
	rep, err := orch.FlakeCheck(ctx, orchestrator.FlakeCheckOpts{
		ConfigPath:     *cfgPath,
		WorkDir:        *workDir,
		Command:        *cmd,
		Runs:           *runs,
		BasePointID:    *basePoint,
		BaseBootDiskID: *baseDisk,
		ExtraFiles:     extras,
		Logf:           func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	})
	if rep != nil && *jsonOut != "" {
		if werr := telemetry.WriteJSONAtomic(*jsonOut, rep); werr != nil {
			return werr
		}
	}
	if rep != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	}
	return err
}

func cmdBisect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bisect", flag.ContinueOnError)
	basePoint := fs.String("base-point", "", "warm Virtax Point ID")
	baseDisk := fs.String("base-disk", "", "boot disk ID paired with --base-point")
	candFile := fs.String("candidates", "", "JSON array of BisectCandidate entries")
	cmd := fs.String("cmd", "", "test command to run for each probe")
	workspace := fs.String("workspace", "/workspace", "workspace directory inside VM")
	cfgPath := fs.String("f", "", "optional kiln.toml for guest service config")
	jsonOut := fs.String("json-out", "", "write JSON BisectReport to path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *candFile == "" || *basePoint == "" || *baseDisk == "" || *cmd == "" {
		return fmt.Errorf("usage: kiln bisect --base-point ID --base-disk ID --candidates file.json --cmd \"...\"")
	}
	raw, err := os.ReadFile(*candFile)
	if err != nil {
		return err
	}
	type jsonCandidate struct {
		CommitID     string            `json:"commit_id"`
		Description  string            `json:"description"`
		OverlayFiles map[string]string `json:"overlay_files"`
	}
	var rawCands []jsonCandidate
	if err := json.Unmarshal(raw, &rawCands); err != nil {
		return fmt.Errorf("parse candidates: %w", err)
	}
	cands := make([]orchestrator.BisectCandidate, 0, len(rawCands))
	for _, rc := range rawCands {
		ov := make(map[string][]byte, len(rc.OverlayFiles))
		for k, v := range rc.OverlayFiles {
			ov[k] = []byte(v)
		}
		cands = append(cands, orchestrator.BisectCandidate{
			CommitID:     rc.CommitID,
			Description:  rc.Description,
			OverlayFiles: ov,
		})
	}
	var guestSvc, hostAddr, netPolicy string
	if *cfgPath != "" {
		cfg, err := pipeline.Load(*cfgPath)
		if err != nil {
			return err
		}
		guestSvc = cfg.Cluster.GuestService
		hostAddr = cfg.Cluster.HostServiceAddr
		netPolicy = cfg.Shards.NetworkPolicy
	}
	vc, err := connectVirtax(ctx)
	if err != nil {
		return err
	}
	defer vc.Close()
	orch := orchestrator.New(vc, nil, newBrokerClient())
	rep, err := orch.Bisect(ctx, orchestrator.BisectOpts{
		BasePointID:    *basePoint,
		BaseBootDiskID: *baseDisk,
		WorkspaceDir:   *workspace,
		GuestService:   guestSvc,
		HostAddr:       hostAddr,
		NetworkPolicy:  netPolicy,
		Command:        *cmd,
		Candidates:     cands,
		Logf:           func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	})
	if rep != nil && *jsonOut != "" {
		if werr := telemetry.WriteJSONAtomic(*jsonOut, rep); werr != nil {
			return werr
		}
	}
	if rep != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	}
	return err
}

func buildForensicInput(rep *orchestrator.PointDiffReport) telemetry.ForensicReportInput {
	in := telemetry.ForensicReportInput{
		Title:          fmt.Sprintf("kiln Forensic Diff: %s → %s", rep.PointA, rep.PointB),
		PointA:         rep.PointA,
		PointB:         rep.PointB,
		FailurePointID: rep.PointB,
		AttachCmd:      fmt.Sprintf("kiln attach <run-id> --shard <N>  # point %s", rep.PointB),
		HealthA:        rep.HealthA,
		HealthB:        rep.HealthB,
		GeneratedAt:    rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
	if rep.EBPFB != nil {
		in.EBPFActive = rep.EBPFB.GetEbpfActive()
		in.BPFProgIDs = rep.EBPFB.GetBpfProgIds()
		in.EBPFError = rep.EBPFB.GetEbpfError()
		in.KernelRelease = rep.EBPFB.GetKernelRelease()
		in.TotalEvents = rep.EBPFB.GetTotalCaptured()
		in.DroppedEvents = rep.EBPFB.GetDroppedEvents()
		for _, ev := range rep.EBPFB.GetEvents() {
			in.Events = append(in.Events, telemetry.ForensicEvent{
				Seq:         ev.GetSeq(),
				TimestampNS: ev.GetTsNs(),
				PID:         ev.GetPid(),
				TGID:        ev.GetTgid(),
				Kind:        ev.GetKind(),
				Comm:        ev.GetComm(),
				Target:      ev.GetPathOrAddr(),
				Port:        ev.GetPort(),
				ReturnCode:  ev.GetRet(),
				Signal:      ev.GetSignal(),
			})
		}
	}
	for _, f := range rep.FilesAdded {
		in.FileChanges = append(in.FileChanges, telemetry.ForensicFileChange{Status: "ADDED", Path: f.Path, HashB: f.HashB})
	}
	for _, f := range rep.FilesModified {
		in.FileChanges = append(in.FileChanges, telemetry.ForensicFileChange{Status: "MODIFIED", Path: f.Path, HashA: f.HashA, HashB: f.HashB})
	}
	for _, f := range rep.FilesRemoved {
		in.FileChanges = append(in.FileChanges, telemetry.ForensicFileChange{Status: "REMOVED", Path: f.Path, HashA: f.HashA})
	}
	return in
}

func cmdDiff(ctx context.Context, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: kiln diff <point-A> <point-B> [--workspace /workspace] [--health-url URL] [--html-out PATH] [--md-out PATH] [--json-out PATH]")
	}
	pointA, pointB := args[0], args[1]
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	workspace := fs.String("workspace", "/workspace", "workspace directory to manifest")
	healthURL := fs.String("health-url", "", "optional guest HTTP health URL")
	maxEvents := fs.Uint("max-events", 512, "max eBPF flight events per point")
	htmlOut := fs.String("html-out", "", "write self-contained forensic HTML report")
	mdOut := fs.String("md-out", "", "write GitHub PR comment Markdown report")
	jsonOut := fs.String("json-out", "", "write JSON PointDiffReport")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if *maxEvents > math.MaxUint32 {
		return fmt.Errorf("--max-events %d exceeds uint32 max", *maxEvents)
	}
	vc, err := connectVirtax(ctx)
	if err != nil {
		return err
	}
	defer vc.Close()
	orch := orchestrator.New(vc, nil, newBrokerClient())
	rep, err := orch.DiffPoints(ctx, orchestrator.DiffOpts{
		PointA:          pointA,
		PointB:          pointB,
		WorkspaceDir:    *workspace,
		HealthURL:       *healthURL,
		MaxFlightEvents: uint32(*maxEvents),
		Logf:            func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	})
	if err != nil {
		return err
	}
	if *jsonOut != "" {
		if err := telemetry.WriteJSONAtomic(*jsonOut, rep); err != nil {
			return err
		}
	}
	fin := buildForensicInput(rep)
	if *htmlOut != "" {
		htmlStr, err := telemetry.RenderForensicHTML(fin)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*htmlOut, []byte(htmlStr), 0o644); err != nil {
			return err
		}
	}
	if *mdOut != "" {
		mdStr := telemetry.RenderForensicPRComment(fin)
		if err := os.WriteFile(*mdOut, []byte(mdStr), 0o644); err != nil {
			return err
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	diffPath := fs.String("diff", "", "path to PointDiffReport JSON")
	htmlOut := fs.String("html-out", "", "output HTML report path")
	mdOut := fs.String("md-out", "", "output Markdown PR comment path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *diffPath == "" {
		return fmt.Errorf("usage: kiln report --diff diff.json [--html-out report.html] [--md-out pr-comment.md]")
	}
	raw, err := os.ReadFile(*diffPath)
	if err != nil {
		return err
	}
	var rep orchestrator.PointDiffReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return err
	}
	fin := buildForensicInput(&rep)
	if *htmlOut != "" {
		htmlStr, err := telemetry.RenderForensicHTML(fin)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*htmlOut, []byte(htmlStr), 0o644); err != nil {
			return err
		}
	}
	if *mdOut != "" {
		if err := os.WriteFile(*mdOut, []byte(telemetry.RenderForensicPRComment(fin)), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func cmdDAG(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dag", flag.ContinueOnError)
	stateDB := fs.String("state-db", defaultStateDB(), "path to SQLite DAG state DB")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	store, err := dag.Open(*stateDB)
	if err != nil {
		return err
	}
	defer store.Close()
	nodes, err := store.ListNodes(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(nodes)
	}
	fmt.Printf("%-14s %-16s %-26s %-6s %-6s %-5s\n", "KEY", "STAGE", "POINT", "HITS", "PINNED", "FAIL")
	for _, n := range nodes {
		shortKey := n.CacheKey
		if len(shortKey) > 12 {
			shortKey = shortKey[:12]
		}
		fmt.Printf("%-14s %-16s %-26s %-6d %-6v %-5v\n", shortKey, n.StageName, n.PointID, n.HitCount, n.Pinned, n.IsFailure)
	}
	return nil
}

func cmdGC(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	stateDB := fs.String("state-db", defaultStateDB(), "path to SQLite DAG state DB")
	keepRecent := fs.Int("keep-recent", 2, "keep top N recent non-failure nodes")
	keepFailures := fs.Bool("keep-failures", true, "keep failure points")
	keepPinned := fs.Bool("keep-pinned", true, "keep pinned points and their ancestors")
	apply := fs.Bool("apply", false, "execute deletions against Virtax and local DB")
	if err := fs.Parse(args); err != nil {
		return err
	}
	store, err := dag.Open(*stateDB)
	if err != nil {
		return err
	}
	defer store.Close()
	plan, err := store.PlanGC(ctx, dag.GCOptions{
		KeepRecent:   *keepRecent,
		KeepFailures: *keepFailures,
		KeepPinned:   *keepPinned,
	})
	if err != nil {
		return err
	}
	if *apply {
		vc, err := connectVirtax(ctx)
		if err != nil {
			return err
		}
		defer vc.Close()
		failedPoints := make(map[string]bool)
		for _, pid := range plan.RemovePoints {
			if err := vc.RemovePoint(ctx, pid); err != nil && !strings.Contains(strings.ToLower(err.Error()), "notfound") && !strings.Contains(strings.ToLower(err.Error()), "not found") {
				fmt.Fprintf(os.Stderr, "warn: remove point %s: %v\n", pid, err)
				failedPoints[pid] = true
			}
		}
		for _, did := range plan.RemoveDisks {
			if err := vc.RemoveDisk(ctx, did); err != nil {
				fmt.Fprintf(os.Stderr, "warn: remove disk %s: %v\n", did, err)
			}
		}
		for _, key := range plan.RemoveKeys {
			if node, gerr := store.GetNode(ctx, key); gerr == nil && node.PointID != "" && failedPoints[node.PointID] {
				fmt.Fprintf(os.Stderr, "warn: keeping DB node %s because remote point %s removal failed\n", key, node.PointID)
				continue
			}
			_ = store.DeleteNode(ctx, key)
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(plan)
}

func cmdVerifyAttestation(args []string) error {
	fs := flag.NewFlagSet("verify-attestation", flag.ContinueOnError)
	filePath := fs.String("file", "", "path to signed SupplyChainAttestation JSON")
	pubKeyPath := fs.String("pub-key", "", "path to Ed25519 public key PEM (zero-secret offline DSSE verification)")
	allowSelfSigned := fs.Bool("allow-self-signed", false, "UNSAFE: trust public_key_pem embedded in the attestation JSON (marks trusted=false)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *filePath == "" {
		return fmt.Errorf("usage: kiln verify-attestation --file attestation.json --pub-key ed25519.pub [--allow-self-signed]")
	}
	raw, err := os.ReadFile(*filePath)
	if err != nil {
		return fmt.Errorf("read attestation %s: %w", *filePath, err)
	}
	var att policy.SupplyChainAttestation
	if err := json.Unmarshal(raw, &att); err != nil {
		return fmt.Errorf("parse attestation %s: %w", *filePath, err)
	}
	alg := att.SigningAlg
	if alg == "" {
		if att.DSSE != nil {
			alg = "ed25519-dsse"
		} else {
			alg = "hmac-sha256"
		}
	}
	trusted := true
	switch alg {
	case "ed25519-dsse":
		var pubPEM []byte
		if *pubKeyPath != "" {
			pubPEM, err = os.ReadFile(*pubKeyPath)
			if err != nil {
				return fmt.Errorf("read public key %s: %w", *pubKeyPath, err)
			}
		} else if *allowSelfSigned && att.PublicKeyPEM != "" {
			pubPEM = []byte(att.PublicKeyPEM)
			trusted = false
		} else {
			return fmt.Errorf("--pub-key is required to verify ed25519-dsse attestation (refusing untrusted embedded public_key_pem; pass --allow-self-signed to override)")
		}
		pub, err := policy.ParseEd25519PublicKeyPEM(pubPEM)
		if err != nil {
			return fmt.Errorf("parse ed25519 public key: %w", err)
		}
		if err := policy.VerifyAttestationEd25519(att, pub); err != nil {
			return err
		}
	case "hmac-sha256":
		key := os.Getenv("KILN_SIGNING_KEY")
		if key == "" {
			return fmt.Errorf("KILN_SIGNING_KEY is required for hmac-sha256 attestation")
		}
		if err := policy.VerifyAttestation(att, []byte(key)); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported attestation signing_alg %q", alg)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"verified":               true,
		"trusted":                trusted,
		"signing_alg":            alg,
		"key_id":                 att.KeyID,
		"run_id":                 att.RunID,
		"project":                att.Project,
		"virtax_version":         att.VirtaxVersion,
		"policy_sha256":          att.PolicySHA256,
		"policy_passed":          att.PolicyPassed,
		"artifacts_reproducible": att.ArtifactsReproducible,
		"statement_sha256":       att.StatementSHA256,
		"bpf_prog_ids":           att.BPFProgIDs,
	})
}

func cmdImportGHA(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: kiln import-gha <workflow.yml> [-o kiln.toml]")
	}
	src := args[0]
	fs := flag.NewFlagSet("import-gha", flag.ContinueOnError)
	out := fs.String("o", "kiln.toml", "output kiln.toml path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	rep, err := pipeline.ImportGHAReport(src)
	if err != nil {
		return err
	}
	if err := rep.WriteTOML(*out); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d stages, %d shards, %d services)\n", *out, len(rep.Config.Stages), rep.Config.Shards.Count, len(rep.Services))
	return nil
}

func cmdUI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8088", "HTTP listen address")
	stateDB := fs.String("state-db", defaultStateDB(), "path to SQLite DAG state DB")
	resultsDir := fs.String("results-dir", "results", "path to results/*.json directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var store *dag.Store
	if _, err := os.Stat(*stateDB); err == nil {
		store, err = dag.Open(*stateDB)
		if err != nil {
			return err
		}
		defer store.Close()
	}
	fmt.Fprintf(os.Stderr, "kiln ui listening on http://%s\n", *addr)
	return ui.ListenAndServe(ctx, *addr, &orchestrator.UIDataSource{
		Store:      store,
		ResultsDir: *resultsDir,
	})
}

func cmdStatus(ctx context.Context, args []string) error {
	vc, err := connectVirtax(ctx)
	if err != nil {
		return err
	}
	defer vc.Close()
	ver, err := vc.Version(ctx)
	if err != nil {
		return err
	}
	nodes, err := vc.Nodes(ctx)
	if err != nil {
		return err
	}
	hs, _ := vc.ListHostServices(ctx)
	gs, _ := vc.ListGuestServices(ctx)
	out := map[string]any{
		"version":        ver,
		"nodes":          nodes,
		"host_services":  hs,
		"guest_services": gs,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
