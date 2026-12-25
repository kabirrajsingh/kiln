package pipeline

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadExampleConfig(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "examples", "stateful-service-ci", "kiln.toml")
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(%s): %v", cfgPath, err)
	}

	if cfg.Project.Name != "stateful-service-ci" {
		t.Fatalf("project.name = %q, want stateful-service-ci", cfg.Project.Name)
	}
	memBytes, err := cfg.Cluster.MemoryBytes()
	if err != nil {
		t.Fatalf("MemoryBytes(): %v", err)
	}
	const wantMem = int64(1024 * 1024 * 1024)
	if memBytes != wantMem {
		t.Fatalf("MemoryBytes() = %d, want %d", memBytes, wantMem)
	}
	if len(cfg.Stages) != 2 {
		t.Fatalf("len(stages) = %d, want 2", len(cfg.Stages))
	}
	if cfg.Stages[0].Name != "deps" || cfg.Stages[1].Name != "build" {
		t.Fatalf("unexpected stages: %+v", cfg.Stages)
	}

	shards := cfg.PartitionShards()
	if len(shards) != 4 {
		t.Fatalf("len(shards) = %d, want 4", len(shards))
	}
	for i, sh := range shards {
		if sh.Index != i || sh.Total != 4 {
			t.Fatalf("shard %d index/total mismatch: %+v", i, sh)
		}
		if sh.NetworkPolicy != "proxy-only" || sh.LeasePhase != "test" {
			t.Fatalf("shard %d unexpected defaults: %+v", i, sh)
		}
	}

	// WriteTOML round-trip preserves validity and shape.
	outPath := filepath.Join(t.TempDir(), "roundtrip.toml")
	if err := cfg.WriteTOML(outPath); err != nil {
		t.Fatalf("WriteTOML: %v", err)
	}
	reloaded, err := Load(outPath)
	if err != nil {
		t.Fatalf("Load roundtrip: %v", err)
	}
	if !reflect.DeepEqual(reloaded.Project, cfg.Project) ||
		!reflect.DeepEqual(reloaded.Stages, cfg.Stages) ||
		!reflect.DeepEqual(reloaded.Shards, cfg.Shards) {
		t.Fatalf("roundtrip mismatch:\ngot:  %+v\nwant: %+v", reloaded, cfg)
	}
}

func TestParseMemory(t *testing.T) {
	tests := []struct {
		in   string
		want int64
	}{
		{"512MiB", 512 * 1024 * 1024},
		{"1GiB", 1024 * 1024 * 1024},
		{"2G", 2 * 1024 * 1024 * 1024},
		{"256m", 256 * 1024 * 1024},
		{"1024KiB", 1024 * 1024},
		{"1GB", 1_000_000_000},
		{"512MB", 512_000_000},
		{"4096B", 4096},
		{"8192", 8192},
	}
	for _, tc := range tests {
		got, err := ParseMemory(tc.in)
		if err != nil {
			t.Errorf("ParseMemory(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseMemory(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	invalid := []string{"", "0", "-1GiB", "abc", "10ZB", "1.5GiB", "999999999999TiB"}
	for _, in := range invalid {
		if _, err := ParseMemory(in); err == nil {
			t.Errorf("ParseMemory(%q) expected error, got nil", in)
		}
	}
}

func TestConfigValidationErrors(t *testing.T) {
	base := func() *Config {
		c := &Config{
			Project: Project{Name: "demo"},
			Cluster: Cluster{
				BaseImage: "alpine:3.21",
				CPUs:      2,
				Memory:    "512MiB",
			},
			Stages: []Stage{
				{Name: "deps", Command: "echo deps"},
			},
			Shards: Shards{
				Count:         2,
				SplitStrategy: SplitStrategyList,
				Commands:      []string{"test 0", "test 1"},
			},
		}
		c.applyDefaults()
		return c
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"empty project name", func(c *Config) { c.Project.Name = "" }},
		{"empty base image", func(c *Config) { c.Cluster.BaseImage = "" }},
		{"zero cpus", func(c *Config) { c.Cluster.CPUs = 0 }},
		{"bad memory", func(c *Config) { c.Cluster.Memory = "huge" }},
		{"duplicate stage names", func(c *Config) {
			c.Stages = append(c.Stages, Stage{Name: "deps", Command: "echo again", NetworkPolicy: "proxy-only"})
		}},
		{"empty stage command", func(c *Config) { c.Stages[0].Command = "" }},
		{"invalid stage network policy", func(c *Config) { c.Stages[0].NetworkPolicy = "open" }},
		{"zero shard count", func(c *Config) { c.Shards.Count = 0 }},
		{"invalid shard network policy", func(c *Config) { c.Shards.NetworkPolicy = "yolo" }},
		{"invalid split strategy", func(c *Config) { c.Shards.SplitStrategy = "hash" }},
		{"list fewer commands than count", func(c *Config) { c.Shards.Commands = []string{"only-one"} }},
		{"glob missing globs", func(c *Config) {
			c.Shards.SplitStrategy = SplitStrategyGlob
			c.Shards.Globs = nil
		}},
		{"env missing template and commands", func(c *Config) {
			c.Shards.SplitStrategy = SplitStrategyEnv
			c.Shards.CommandTemplate = ""
			c.Shards.Commands = nil
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestPartitionShardsStrategies(t *testing.T) {
	// 1. list strategy with more commands than shards (round-robin balanced).
	listCfg := &Config{
		Shards: Shards{
			Count:         2,
			SplitStrategy: SplitStrategyList,
			Commands:      []string{"c0", "c1", "c2", "c3", "c4"},
		},
	}
	listShards := listCfg.PartitionShards()
	if len(listShards) != 2 {
		t.Fatalf("list len = %d, want 2", len(listShards))
	}
	if listShards[0].Command != "c0 && c2 && c4" || listShards[1].Command != "c1 && c3" {
		t.Fatalf("unexpected list balancing: %+v", listShards)
	}

	// 2. glob strategy round-robin balanced with template rendering.
	globCfg := &Config{
		Shards: Shards{
			Count:           3,
			SplitStrategy:   SplitStrategyGlob,
			Globs:           []string{"t0_test.go", "t1_test.go", "t2_test.go", "t3_test.go", "t4_test.go"},
			CommandTemplate: "go test {targets}",
		},
	}
	globShards := globCfg.PartitionShards()
	if len(globShards) != 3 {
		t.Fatalf("glob len = %d, want 3", len(globShards))
	}
	if globShards[0].Command != "go test t0_test.go t3_test.go" {
		t.Fatalf("glob shard 0 cmd = %q", globShards[0].Command)
	}
	if globShards[1].Command != "go test t1_test.go t4_test.go" {
		t.Fatalf("glob shard 1 cmd = %q", globShards[1].Command)
	}
	if globShards[2].Command != "go test t2_test.go" {
		t.Fatalf("glob shard 2 cmd = %q", globShards[2].Command)
	}
	if globShards[0].Env["KILN_SHARD_TARGETS"] != "t0_test.go t3_test.go" {
		t.Fatalf("glob shard 0 env targets = %q", globShards[0].Env["KILN_SHARD_TARGETS"])
	}

	// 3. env strategy sets KILN_SHARD_INDEX and KILN_SHARD_TOTAL.
	envCfg := &Config{
		Shards: Shards{
			Count:           3,
			SplitStrategy:   SplitStrategyEnv,
			CommandTemplate: "pytest --shard={index}/{total}",
		},
	}
	envShards := envCfg.PartitionShards()
	if len(envShards) != 3 {
		t.Fatalf("env len = %d, want 3", len(envShards))
	}
	for i, sh := range envShards {
		if sh.Env["KILN_SHARD_INDEX"] != string(rune('0'+i)) || sh.Env["KILN_SHARD_TOTAL"] != "3" {
			t.Fatalf("env shard %d bad env: %+v", i, sh.Env)
		}
		if !strings.Contains(sh.Command, "--shard="+string(rune('0'+i))+"/3") {
			t.Fatalf("env shard %d bad command: %q", i, sh.Command)
		}
	}
}

func TestImportGHASampleWorkflow(t *testing.T) {
	ymlPath := filepath.Join("..", "..", "examples", "stateful-service-ci", ".github", "workflows", "sample-ci.yml")
	cfg, err := ImportGHA(ymlPath)
	if err != nil {
		t.Fatalf("ImportGHA(%s): %v", ymlPath, err)
	}

	if cfg.Project.Name != "sample-stateful-service-ci" {
		t.Fatalf("project.name = %q, want sample-stateful-service-ci", cfg.Project.Name)
	}
	if cfg.Cluster.Memory != "512MiB" {
		t.Fatalf("cluster.memory = %q, want 512MiB", cfg.Cluster.Memory)
	}
	hasEphemeralScrub := false
	for _, p := range cfg.Cluster.ScrubPaths {
		if p == "/run/kiln/ephemeral" {
			hasEphemeralScrub = true
			break
		}
	}
	if !hasEphemeralScrub {
		t.Fatalf("cluster.scrub_paths = %v, want /run/kiln/ephemeral included", cfg.Cluster.ScrubPaths)
	}
	if len(cfg.Stages) != 2 {
		t.Fatalf("len(stages) = %d, want 2 (%+v)", len(cfg.Stages), cfg.Stages)
	}
	if cfg.Stages[0].Name != "deps" || !strings.Contains(cfg.Stages[0].Command, "deps.sh") {
		t.Fatalf("unexpected deps stage: %+v", cfg.Stages[0])
	}
	if cfg.Stages[1].Name != "build" || !strings.Contains(cfg.Stages[1].Command, "build_and_warm.sh") {
		t.Fatalf("unexpected build stage: %+v", cfg.Stages[1])
	}
	if cfg.Shards.Count != 4 || cfg.Shards.SplitStrategy != SplitStrategyList {
		t.Fatalf("unexpected shards config: %+v", cfg.Shards)
	}
	if strings.Contains(cfg.Shards.CommandTemplate, "matrix.") {
		t.Fatalf("raw matrix expression leaked into command_template: %q", cfg.Shards.CommandTemplate)
	}
	for i, cmd := range cfg.Shards.Commands {
		if strings.Contains(cmd, "${{") {
			t.Fatalf("unresolved expression in shard cmd %d: %q", i, cmd)
		}
		if !strings.HasSuffix(cmd, "test_shard.sh "+string(rune('0'+i))) {
			t.Fatalf("shard cmd %d = %q", i, cmd)
		}
	}

	// WriteTOML & reload succeeds.
	outPath := filepath.Join(t.TempDir(), "imported.toml")
	if err := cfg.WriteTOML(outPath); err != nil {
		t.Fatalf("WriteTOML: %v", err)
	}
	if _, err := Load(outPath); err != nil {
		t.Fatalf("Load imported toml: %v", err)
	}
}

func TestImportGHAClassificationAndMatrixEdgeCases(t *testing.T) {
	// Ensure "ci" inside "microservice" does not misclassify as deps.
	if got := classifyGHAStep("Run microservice tests", "./run_tests.sh"); got != "shard" {
		t.Fatalf("classifyGHAStep got %q, want shard", got)
	}
	if got := classifyGHAStep("npm ci", "npm ci"); got != "deps" {
		t.Fatalf("classifyGHAStep npm ci got %q, want deps", got)
	}
	if got := classifyGHAStep("go mod download", "go mod download"); got != "deps" {
		t.Fatalf("classifyGHAStep go mod download got %q, want deps", got)
	}
	if got := classifyGHAStep("Compile binary", "go build ./..."); got != "build" {
		t.Fatalf("classifyGHAStep compile got %q, want build", got)
	}

	// Unresolved matrix expression falls back to env strategy with {index} placeholder.
	shards := buildImportedShards(
		[]string{"./test.sh ${{ matrix.partition }}"},
		nil,
		map[string][]string{},
	)
	if shards.SplitStrategy != SplitStrategyEnv || shards.Count != 1 {
		t.Fatalf("unexpected fallback shards: %+v", shards)
	}
	if strings.Contains(shards.CommandTemplate, "matrix.") || !strings.Contains(shards.CommandTemplate, "{index}") {
		t.Fatalf("unexpected command template: %q", shards.CommandTemplate)
	}
}

func TestImportGHAMultiServiceEnvWorkdirAndMatrixIncludeExclude(t *testing.T) {
	fixture := `name: Multi Service CI
jobs:
  integration:
    runs-on: ubuntu-latest
    env:
      LOG_LEVEL: debug
      API_TOKEN: ${{ secrets.API_TOKEN }}
    defaults:
      run:
        working-directory: services/api
    services:
      postgres:
        image: postgres:16
        ports:
          - 5432:5432
        env:
          POSTGRES_DB: app_test
          POSTGRES_PASSWORD: ${{ secrets.PG_PASSWORD }}
      redis:
        image: redis:7
        ports:
          - 6379:6379
      valkey:
        ports:
          - 6380:6380
    strategy:
      matrix:
        suite: [unit, api]
        shard: [0, 1]
        exclude:
          - suite: unit
            shard: 1
        include:
          - suite: api
            shard: 1
            extra_flag: --race
          - suite: e2e
            shard: 0
            extra_flag: --smoke
    steps:
      - uses: actions/checkout@v4
      - name: Install deps
        env:
          PIP_NO_CACHE_DIR: "1"
        run: pip install -r requirements.txt
      - name: Build artifacts
        working-directory: services/web
        run: npm run build
      - name: Run shard tests
        run: ./run_tests.sh ${{ matrix.suite }} ${{ matrix.shard }} ${{ matrix.extra_flag }}
`
	tmpDir := t.TempDir()
	wfPath := filepath.Join(tmpDir, "multi-service.yml")
	if err := os.WriteFile(wfPath, []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	rep, err := ImportGHAReport(wfPath)
	if err != nil {
		t.Fatalf("ImportGHAReport: %v", err)
	}
	cfg := rep.Config

	// Services detected with recommended images and zero secret leaks.
	if len(rep.Services) != 3 {
		t.Fatalf("len(services) = %d, want 3 (%+v)", len(rep.Services), rep.Services)
	}
	byName := make(map[string]ImportedService, len(rep.Services))
	for _, s := range rep.Services {
		byName[s.Name] = s
	}
	if byName["postgres"].Kind != "postgres" || byName["postgres"].RecommendedImage != "docker.io/library/postgres:16" {
		t.Fatalf("unexpected postgres service: %+v", byName["postgres"])
	}
	if _, leaked := byName["postgres"].Env["POSTGRES_PASSWORD"]; leaked {
		t.Fatalf("POSTGRES_PASSWORD secret leaked into service env: %+v", byName["postgres"].Env)
	}
	if byName["postgres"].Env["POSTGRES_DB"] != "app_test" {
		t.Fatalf("expected POSTGRES_DB=app_test, got %+v", byName["postgres"].Env)
	}
	if byName["redis"].Kind != "redis" || byName["redis"].RecommendedImage != "docker.io/library/redis:7" {
		t.Fatalf("unexpected redis service: %+v", byName["redis"])
	}
	if byName["valkey"].Kind != "valkey" || byName["valkey"].RecommendedImage != "docker.io/valkey/valkey:8-alpine" {
		t.Fatalf("unexpected valkey service: %+v", byName["valkey"])
	}

	// Secrets recorded as warnings and omitted from stage envs and shard commands.
	if !reflect.DeepEqual(rep.SecretRefs, []string{"API_TOKEN", "PG_PASSWORD"}) {
		t.Fatalf("SecretRefs = %v, want [API_TOKEN PG_PASSWORD]", rep.SecretRefs)
	}
	if len(rep.Warnings) < 2 {
		t.Fatalf("expected >=2 secret warnings, got %v", rep.Warnings)
	}

	// Job-level env propagated to deps/build stages without leaking API_TOKEN.
	if len(cfg.Stages) != 2 {
		t.Fatalf("len(stages) = %d, want 2", len(cfg.Stages))
	}
	if cfg.Stages[0].Env["LOG_LEVEL"] != "debug" || cfg.Stages[0].Env["PIP_NO_CACHE_DIR"] != "1" {
		t.Fatalf("unexpected deps env: %+v", cfg.Stages[0].Env)
	}
	if _, leaked := cfg.Stages[0].Env["API_TOKEN"]; leaked {
		t.Fatalf("API_TOKEN leaked into deps env: %+v", cfg.Stages[0].Env)
	}
	if !strings.Contains(cfg.Stages[0].Command, "cd 'services/api'") {
		t.Fatalf("expected job working-directory in deps command, got %q", cfg.Stages[0].Command)
	}
	// Step-level working-directory overrides job-level working-directory.
	if !strings.Contains(cfg.Stages[1].Command, "cd 'services/web'") || strings.Contains(cfg.Stages[1].Command, "services/api") {
		t.Fatalf("expected step working-directory override in build command, got %q", cfg.Stages[1].Command)
	}

	// Matrix: 2x2 (4) - 1 exclude (unit/1) + 1 new include (e2e/0) = 4 shards,
	// with api/1 augmented with extra_flag=--race.
	if cfg.Shards.Count != 4 || len(cfg.Shards.Commands) != 4 {
		t.Fatalf("shards count = %d cmds = %v, want 4", cfg.Shards.Count, cfg.Shards.Commands)
	}
	if strings.Contains(cfg.Shards.CommandTemplate, "matrix.") {
		t.Fatalf("raw matrix expression leaked into command_template: %q", cfg.Shards.CommandTemplate)
	}
	joinedCmds := strings.Join(cfg.Shards.Commands, "\n")
	if strings.Contains(joinedCmds, "secrets.") || strings.Contains(joinedCmds, "API_TOKEN") || strings.Contains(joinedCmds, "PG_PASSWORD") {
		t.Fatalf("secret reference leaked into shard commands:\n%s", joinedCmds)
	}
	if strings.Contains(joinedCmds, "./run_tests.sh unit 1") {
		t.Fatalf("excluded combo unit/1 should not appear:\n%s", joinedCmds)
	}
	if !strings.Contains(joinedCmds, "./run_tests.sh api 1 --race") {
		t.Fatalf("expected augmented api/1 --race combo:\n%s", joinedCmds)
	}
	if !strings.Contains(joinedCmds, "./run_tests.sh e2e 0 --smoke") {
		t.Fatalf("expected included e2e/0 --smoke combo:\n%s", joinedCmds)
	}
	if !strings.Contains(joinedCmds, "cd 'services/api'") || !strings.Contains(joinedCmds, "LOG_LEVEL='debug'") {
		t.Fatalf("expected workdir and job env in shard commands:\n%s", joinedCmds)
	}

	// Verify TOML comments and reloadability.
	outPath := filepath.Join(tmpDir, "kiln.toml")
	if err := rep.WriteTOML(outPath); err != nil {
		t.Fatalf("rep.WriteTOML: %v", err)
	}
	rawTOML, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read written toml: %v", err)
	}
	text := string(rawTOML)
	for _, wantSub := range []string{
		"# NOTE: service postgres detected",
		"# NOTE: service redis detected",
		"# NOTE: service valkey detected",
		"# WARNING:",
	} {
		if !strings.Contains(text, wantSub) {
			t.Fatalf("expected %q in written kiln.toml:\n%s", wantSub, text)
		}
	}
	if _, err := Load(outPath); err != nil {
		t.Fatalf("Load commented kiln.toml: %v", err)
	}
}
