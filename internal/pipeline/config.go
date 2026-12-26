package pipeline

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
)

const (
	DefaultWorkspace     = "/workspace"
	DefaultNetworkPolicy = "proxy-only"
	DefaultTestPhase     = "test"

	SplitStrategyList = "list"
	SplitStrategyGlob = "glob"
	SplitStrategyEnv  = "env"
)

var validNetworkPolicies = map[string]struct{}{
	"proxy-only": {},
	"none":       {},
	"allow-all":  {},
}

var validSplitStrategies = map[string]struct{}{
	SplitStrategyList: {},
	SplitStrategyGlob: {},
	SplitStrategyEnv:  {},
}

// Config maps a kiln.toml pipeline configuration file.
type Config struct {
	Project Project      `toml:"project"`
	Cluster Cluster      `toml:"cluster"`
	Stages  []Stage      `toml:"stages"`
	Shards  Shards       `toml:"shards"`
	Proxy   Proxy        `toml:"proxy,omitempty"`
	Policy  PolicyConfig `toml:"policy,omitempty"`
}

// PolicyConfig configures eBPF flight-log policy evaluation, artifact collection,
// and reproducibility requirements.
type PolicyConfig struct {
	Enabled                      bool     `toml:"enabled,omitempty"`
	Enforce                      bool     `toml:"enforce,omitempty"`
	AllowedExecPrefixes          []string `toml:"allowed_exec_prefixes,omitempty"`
	AllowedWritePrefixes         []string `toml:"allowed_write_prefixes,omitempty"`
	DenyUnexpectedConnect        bool     `toml:"deny_unexpected_connect,omitempty"`
	AllowedConnectCIDRs          []string `toml:"allowed_connect_cidrs,omitempty"`
	DenyFatalSignals             bool     `toml:"deny_fatal_signals,omitempty"`
	CollectArtifacts             []string `toml:"collect_artifacts,omitempty"`
	RequireReproducibleArtifacts bool     `toml:"require_reproducible_artifacts,omitempty"`
}

// Project describes the pipeline identity.
type Project struct {
	Name        string `toml:"name"`
	Description string `toml:"description,omitempty"`
}

// Cluster configures the Virtax microVM resources and lifecycle hooks.
type Cluster struct {
	BaseImage       string   `toml:"base_image"`
	CPUs            int      `toml:"cpus"`
	Memory          string   `toml:"memory"`
	Workspace       string   `toml:"workspace,omitempty"`
	QuiesceCmds     []string `toml:"quiesce_cmds,omitempty"`
	PostForkCmds    []string `toml:"post_fork_cmds,omitempty"`
	ScrubPaths      []string `toml:"scrub_paths,omitempty"`
	GuestService    string   `toml:"guest_service,omitempty"`
	HostServiceAddr string   `toml:"host_service_addr,omitempty"`
	HostServiceName string   `toml:"host_service_name,omitempty"`
}

// MemoryBytes parses Cluster.Memory into bytes.
func (c Cluster) MemoryBytes() (int64, error) {
	return ParseMemory(c.Memory)
}

// Stage describes a sequential cached DAG stage (e.g. deps, build).
type Stage struct {
	Name          string            `toml:"name"`
	Inputs        []string          `toml:"inputs,omitempty"`
	Command       string            `toml:"command"`
	LeasePhase    string            `toml:"lease_phase,omitempty"`
	NetworkPolicy string            `toml:"network_policy,omitempty"`
	Cache         bool              `toml:"cache"`
	Pin           bool              `toml:"pin"`
	Env           map[string]string `toml:"env,omitempty"`
}

// EnvKeys returns the sorted environment variable names configured for the stage
// without exposing any values.
func (s Stage) EnvKeys() []string {
	if len(s.Env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Shards configures parallel forked test shards spawned from the deepest stage Point.
type Shards struct {
	Count           int      `toml:"count"`
	SplitStrategy   string   `toml:"split_strategy"`
	Commands        []string `toml:"commands,omitempty"`
	Globs           []string `toml:"globs,omitempty"`
	CommandTemplate string   `toml:"command_template,omitempty"`
	FreezeOnFailure bool     `toml:"freeze_on_failure,omitempty"`
	LeasePhase      string   `toml:"lease_phase,omitempty"`
	NetworkPolicy   string   `toml:"network_policy,omitempty"`
}

// Proxy configures the host-side egress proxy and response caching prefixes.
type Proxy struct {
	Upstreams         []string `toml:"upstreams,omitempty"`
	CacheablePrefixes []string `toml:"cacheable_prefixes,omitempty"`
}

// ShardSpec describes the resolved execution spec for a single parallel shard.
type ShardSpec struct {
	Index         int
	Total         int
	Command       string
	Targets       []string
	Env           map[string]string
	LeasePhase    string
	NetworkPolicy string
}

// Load reads, decodes, applies defaults to, and validates a kiln.toml file.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("load pipeline config: path must not be empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load pipeline config %q: %w", path, err)
	}

	var cfg Config
	if _, err := toml.Decode(string(data), &cfg); err != nil {
		return nil, fmt.Errorf("parse pipeline config %q: %w", path, err)
	}

	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate pipeline config %q: %w", path, err)
	}
	return &cfg, nil
}

// WriteTOML encodes cfg as TOML and writes it atomically to path.
func (c *Config) WriteTOML(path string) error {
	if c == nil {
		return fmt.Errorf("write pipeline toml: config must not be nil")
	}
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("write pipeline toml: path must not be empty")
	}

	var buf bytes.Buffer
	enc := toml.NewEncoder(&buf)
	if err := enc.Encode(c); err != nil {
		return fmt.Errorf("encode pipeline toml: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".kiln-toml-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file %q: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file %q: %w", tmpPath, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %q to %q: %w", tmpPath, path, err)
	}
	cleanup = false
	return nil
}

// applyDefaults fills in standard defaults without overwriting explicit settings.
func (c *Config) applyDefaults() {
	if strings.TrimSpace(c.Cluster.Workspace) == "" {
		c.Cluster.Workspace = DefaultWorkspace
	}
	for i := range c.Stages {
		if strings.TrimSpace(c.Stages[i].NetworkPolicy) == "" {
			c.Stages[i].NetworkPolicy = DefaultNetworkPolicy
		}
		if strings.TrimSpace(c.Stages[i].LeasePhase) == "" {
			c.Stages[i].LeasePhase = c.Stages[i].Name
		}
	}
	if strings.TrimSpace(c.Shards.LeasePhase) == "" {
		c.Shards.LeasePhase = DefaultTestPhase
	}
	if strings.TrimSpace(c.Shards.NetworkPolicy) == "" {
		c.Shards.NetworkPolicy = DefaultNetworkPolicy
	}
	if strings.TrimSpace(c.Shards.SplitStrategy) == "" {
		switch {
		case len(c.Shards.Commands) > 0:
			c.Shards.SplitStrategy = SplitStrategyList
		case len(c.Shards.Globs) > 0:
			c.Shards.SplitStrategy = SplitStrategyGlob
		case strings.TrimSpace(c.Shards.CommandTemplate) != "":
			c.Shards.SplitStrategy = SplitStrategyEnv
		}
	}
}

// Validate checks structural, semantic, and policy invariants across the config.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config must not be nil")
	}
	if strings.TrimSpace(c.Project.Name) == "" {
		return fmt.Errorf("project.name must not be empty")
	}
	if strings.TrimSpace(c.Cluster.BaseImage) == "" {
		return fmt.Errorf("cluster.base_image must not be empty")
	}
	if c.Cluster.CPUs < 1 {
		return fmt.Errorf("cluster.cpus must be >= 1, got %d", c.Cluster.CPUs)
	}
	if _, err := ParseMemory(c.Cluster.Memory); err != nil {
		return fmt.Errorf("cluster.memory: %w", err)
	}

	seenStages := make(map[string]struct{}, len(c.Stages))
	for i, st := range c.Stages {
		name := strings.TrimSpace(st.Name)
		if name == "" {
			return fmt.Errorf("stages[%d].name must not be empty", i)
		}
		if _, dup := seenStages[name]; dup {
			return fmt.Errorf("duplicate stage name %q", name)
		}
		seenStages[name] = struct{}{}

		if strings.TrimSpace(st.Command) == "" {
			return fmt.Errorf("stage %q command must not be empty", name)
		}
		if _, ok := validNetworkPolicies[st.NetworkPolicy]; !ok {
			return fmt.Errorf("stage %q has invalid network_policy %q (want proxy-only|none|allow-all)", name, st.NetworkPolicy)
		}
	}

	if c.Shards.Count < 1 {
		return fmt.Errorf("shards.count must be >= 1, got %d", c.Shards.Count)
	}
	if _, ok := validNetworkPolicies[c.Shards.NetworkPolicy]; !ok {
		return fmt.Errorf("shards.network_policy %q is invalid (want proxy-only|none|allow-all)", c.Shards.NetworkPolicy)
	}
	if _, ok := validSplitStrategies[c.Shards.SplitStrategy]; !ok {
		return fmt.Errorf("shards.split_strategy %q is invalid (want list|glob|env)", c.Shards.SplitStrategy)
	}

	switch c.Shards.SplitStrategy {
	case SplitStrategyList:
		if len(c.Shards.Commands) < c.Shards.Count {
			return fmt.Errorf("shards.commands has %d entries, need at least shards.count (%d) for list strategy",
				len(c.Shards.Commands), c.Shards.Count)
		}
		for i, cmd := range c.Shards.Commands {
			if strings.TrimSpace(cmd) == "" {
				return fmt.Errorf("shards.commands[%d] must not be empty", i)
			}
		}
	case SplitStrategyGlob:
		if len(c.Shards.Globs) == 0 {
			return fmt.Errorf("shards.globs must not be empty for glob strategy")
		}
		for i, g := range c.Shards.Globs {
			if strings.TrimSpace(g) == "" {
				return fmt.Errorf("shards.globs[%d] must not be empty", i)
			}
		}
	case SplitStrategyEnv:
		if strings.TrimSpace(c.Shards.CommandTemplate) == "" && len(c.Shards.Commands) == 0 {
			return fmt.Errorf("shards.command_template (or shards.commands[0]) must not be empty for env strategy")
		}
		if strings.TrimSpace(c.Shards.CommandTemplate) == "" && strings.TrimSpace(c.Shards.Commands[0]) == "" {
			return fmt.Errorf("shards.commands[0] must not be empty for env strategy")
		}
	}

	if c.Policy.Enabled {
		for i, raw := range c.Policy.AllowedConnectCIDRs {
			if _, err := netip.ParsePrefix(raw); err != nil {
				return fmt.Errorf("policy.allowed_connect_cidrs[%d] %q is invalid: %w", i, raw, err)
			}
		}
		for i, p := range c.Policy.AllowedExecPrefixes {
			if strings.TrimSpace(p) == "" {
				return fmt.Errorf("policy.allowed_exec_prefixes[%d] must not be empty", i)
			}
		}
		for i, p := range c.Policy.AllowedWritePrefixes {
			if strings.TrimSpace(p) == "" {
				return fmt.Errorf("policy.allowed_write_prefixes[%d] must not be empty", i)
			}
		}
		for i, p := range c.Policy.CollectArtifacts {
			if strings.TrimSpace(p) == "" {
				return fmt.Errorf("policy.collect_artifacts[%d] must not be empty", i)
			}
		}
	}

	return nil
}

// PartitionShards expands the shard configuration into Count deterministic ShardSpecs.
//
// Supported strategies:
//   - "list": assigns commands 1:1 when len(Commands) == Count, or balances round-robin
//     (joined with " && ") when len(Commands) > Count.
//   - "glob": balances Globs round-robin across shards and renders CommandTemplate.
//   - "env":  passes KILN_SHARD_INDEX and KILN_SHARD_TOTAL to each shard with CommandTemplate.
func (c *Config) PartitionShards() []ShardSpec {
	if c == nil || c.Shards.Count < 1 {
		return nil
	}

	count := c.Shards.Count
	leasePhase := c.Shards.LeasePhase
	if leasePhase == "" {
		leasePhase = DefaultTestPhase
	}
	netPolicy := c.Shards.NetworkPolicy
	if netPolicy == "" {
		netPolicy = DefaultNetworkPolicy
	}

	specs := make([]ShardSpec, count)

	switch c.Shards.SplitStrategy {
	case SplitStrategyList:
		buckets := make([][]string, count)
		for idx, cmd := range c.Shards.Commands {
			b := idx % count
			buckets[b] = append(buckets[b], cmd)
		}
		for i := 0; i < count; i++ {
			specs[i] = ShardSpec{
				Index:         i,
				Total:         count,
				Command:       strings.Join(buckets[i], " && "),
				Targets:       buckets[i],
				Env:           baseShardEnv(i, count),
				LeasePhase:    leasePhase,
				NetworkPolicy: netPolicy,
			}
		}

	case SplitStrategyGlob:
		buckets := make([][]string, count)
		for idx, glob := range c.Shards.Globs {
			b := idx % count
			buckets[b] = append(buckets[b], glob)
		}
		for i := 0; i < count; i++ {
			targets := buckets[i]
			env := baseShardEnv(i, count)
			env["KILN_SHARD_TARGETS"] = strings.Join(targets, " ")
			cmd := renderGlobCommand(c.Shards.CommandTemplate, targets, i, count)
			specs[i] = ShardSpec{
				Index:         i,
				Total:         count,
				Command:       cmd,
				Targets:       targets,
				Env:           env,
				LeasePhase:    leasePhase,
				NetworkPolicy: netPolicy,
			}
		}

	case SplitStrategyEnv:
		tmpl := c.Shards.CommandTemplate
		if strings.TrimSpace(tmpl) == "" && len(c.Shards.Commands) > 0 {
			tmpl = c.Shards.Commands[0]
		}
		for i := 0; i < count; i++ {
			specs[i] = ShardSpec{
				Index:         i,
				Total:         count,
				Command:       renderShardPlaceholders(tmpl, i, count),
				Env:           baseShardEnv(i, count),
				LeasePhase:    leasePhase,
				NetworkPolicy: netPolicy,
			}
		}

	default:
		return nil
	}

	return specs
}

func baseShardEnv(index, total int) map[string]string {
	return map[string]string{
		"KILN_SHARD_INDEX": strconv.Itoa(index),
		"KILN_SHARD_TOTAL": strconv.Itoa(total),
	}
}

func renderShardPlaceholders(tmpl string, index, total int) string {
	idxStr := strconv.Itoa(index)
	totStr := strconv.Itoa(total)
	r := strings.NewReplacer(
		"{index}", idxStr,
		"{shard}", idxStr,
		"{{index}}", idxStr,
		"{{shard}}", idxStr,
		"{total}", totStr,
		"{{total}}", totStr,
	)
	return r.Replace(tmpl)
}

func renderGlobCommand(tmpl string, targets []string, index, total int) string {
	joined := strings.Join(targets, " ")
	if strings.TrimSpace(tmpl) == "" {
		return joined
	}
	rendered := renderShardPlaceholders(tmpl, index, total)
	hasTargetPlaceholder := strings.Contains(rendered, "{targets}") ||
		strings.Contains(rendered, "{{targets}}") ||
		strings.Contains(rendered, "${TARGETS}")
	if hasTargetPlaceholder {
		r := strings.NewReplacer(
			"{targets}", joined,
			"{{targets}}", joined,
			"${TARGETS}", joined,
		)
		return strings.TrimSpace(r.Replace(rendered))
	}
	if joined == "" {
		return strings.TrimSpace(rendered)
	}
	return strings.TrimSpace(rendered) + " " + joined
}

// ParseMemory parses memory size strings such as "512MiB", "1GiB", "2G",
// "256MB", or raw integer bytes into an int64 byte count.
func ParseMemory(s string) (int64, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return 0, fmt.Errorf("memory value must not be empty")
	}

	splitIdx := 0
	for splitIdx < len(raw) {
		ch := rune(raw[splitIdx])
		if unicode.IsDigit(ch) {
			splitIdx++
			continue
		}
		break
	}
	if splitIdx == 0 {
		return 0, fmt.Errorf("invalid memory value %q: missing numeric prefix", s)
	}

	numStr := raw[:splitIdx]
	unit := strings.ToUpper(strings.TrimSpace(raw[splitIdx:]))

	val, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid memory value %q: %w", s, err)
	}
	if val <= 0 {
		return 0, fmt.Errorf("memory value %q must be > 0", s)
	}

	var mult int64
	switch unit {
	case "", "B":
		mult = 1
	case "K", "KI", "KIB":
		mult = 1024
	case "M", "MI", "MIB":
		mult = 1024 * 1024
	case "G", "GI", "GIB":
		mult = 1024 * 1024 * 1024
	case "T", "TI", "TIB":
		mult = 1024 * 1024 * 1024 * 1024
	case "KB":
		mult = 1000
	case "MB":
		mult = 1000 * 1000
	case "GB":
		mult = 1000 * 1000 * 1000
	case "TB":
		mult = 1000 * 1000 * 1000 * 1000
	default:
		return 0, fmt.Errorf("invalid memory unit %q in %q", raw[splitIdx:], s)
	}

	if val > math.MaxInt64/mult {
		return 0, fmt.Errorf("memory value %q overflows int64", s)
	}
	return val * mult, nil
}
