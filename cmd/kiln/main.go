package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kabirrajsingh/kiln/internal/dag"
	"github.com/kabirrajsingh/kiln/internal/orchestrator"
	"github.com/kabirrajsingh/kiln/internal/pipeline"
	"github.com/kabirrajsingh/kiln/internal/telemetry"
	"github.com/kabirrajsingh/kiln/internal/ui"
	"github.com/kabirrajsingh/kiln/internal/virtaxclient"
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
		fmt.Println("kiln v0.1.0 (Virtax v0.1.20 compatible)")
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "kiln error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `kiln — Fork-Tree Build & Test Engine for Virtax

Usage:
  kiln run [-f kiln.toml] [--work-dir DIR] [--no-cache] [--shards N] [--json-out PATH] [--inject-file dst=src] [--env K=V] [--shard-env K=V]
  kiln attach <run-id> --shard N [--exec "cmd"]
  kiln dag [--state-db PATH] [--json]
  kiln gc [--keep-recent N] [--keep-failures=true] [--keep-pinned=true] [--apply]
  kiln import-gha <workflow.yml> [-o kiln.toml]
  kiln ui [--addr 127.0.0.1:8088] [--results-dir results] [--state-db PATH]
  kiln status`)
}

func cmdRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("f", "kiln.toml", "path to kiln.toml")
	workDir := fs.String("work-dir", "", "workspace directory to hash and push")
	stateDB := fs.String("state-db", defaultStateDB(), "path to SQLite DAG state DB")
	noCache := fs.Bool("no-cache", false, "bypass Merkle DAG cache")
	shards := fs.Int("shards", 0, "override shard count")
	skipShards := fs.Bool("skip-shards", false, "stop after cached stages")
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
		NoCache:    *noCache,
		ShardCount: *shards,
		SkipShards: *skipShards,
		InjectEnv:  parseKVFlags(stageEnv),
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
	return err
}

func cmdAttach(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: kiln attach <run-id> --shard N [--exec cmd]")
	}
	runID := args[0]
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	shardIdx := fs.Int("shard", 0, "shard index")
	execCmd := fs.String("exec", "", "command to run inside frozen failure VM")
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
	res, err := orch.Attach(ctx, runID, *shardIdx, *execCmd)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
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
	cfg, err := pipeline.ImportGHA(src)
	if err != nil {
		return err
	}
	if err := cfg.WriteTOML(*out); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d stages, %d shards)\n", *out, len(cfg.Stages), cfg.Shards.Count)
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
