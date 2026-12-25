package pipeline

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

type ghaWorkflow struct {
	Name string            `yaml:"name"`
	Jobs map[string]ghaJob `yaml:"jobs"`
}

type ghaJob struct {
	RunsOn   any         `yaml:"runs-on"`
	Strategy ghaStrategy `yaml:"strategy"`
	Steps    []ghaStep   `yaml:"steps"`
}

type ghaStrategy struct {
	Matrix map[string]any `yaml:"matrix"`
}

type ghaStep struct {
	Name string            `yaml:"name"`
	Run  string            `yaml:"run"`
	Uses string            `yaml:"uses"`
	Env  map[string]string `yaml:"env"`
}

var (
	matrixExprRe  = regexp.MustCompile(`\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}`)
	nonSlugCharRe = regexp.MustCompile(`[^a-z0-9]+`)
)

// ImportGHA converts a GitHub Actions workflow YAML file into a validated kiln Config.
//
// Steps are automatically partitioned into:
//   - "deps" stage (steps mentioning install, mod, download, ci, deps)
//   - "build" stage (steps mentioning build, compile, seed, warm, test-setup)
//   - [shards] (matrix-driven commands or test/shard steps)
//
// Any "${{ matrix.* }}" expression is stripped into kiln shard placeholders or
// expanded into concrete shard commands when matrix values are defined.
func ImportGHA(yamlPath string) (*Config, error) {
	if strings.TrimSpace(yamlPath) == "" {
		return nil, fmt.Errorf("import gha: yamlPath must not be empty")
	}
	data, err := os.ReadFile(yamlPath)
	if err != nil {
		return nil, fmt.Errorf("import gha %q: %w", yamlPath, err)
	}

	var wf ghaWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, fmt.Errorf("parse gha workflow %q: %w", yamlPath, err)
	}

	if len(wf.Jobs) == 0 {
		return nil, fmt.Errorf("import gha %q: workflow contains no jobs", yamlPath)
	}

	jobNames := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		jobNames = append(jobNames, name)
	}
	sort.Strings(jobNames)

	var (
		depsCmds   []string
		buildCmds  []string
		shardCmds  []string
		matrixVals = make(map[string][]string)
		matrixKeys []string
	)

	seenMatrixKeys := make(map[string]struct{})
	depsEnv := make(map[string]string)
	buildEnv := make(map[string]string)

	for _, jName := range jobNames {
		job := wf.Jobs[jName]
		extractedKeys, extractedVals := extractMatrixValues(job.Strategy.Matrix)
		for _, mk := range extractedKeys {
			if _, seen := seenMatrixKeys[mk]; !seen {
				seenMatrixKeys[mk] = struct{}{}
				matrixKeys = append(matrixKeys, mk)
			}
			matrixVals[mk] = appendUniqueStrings(matrixVals[mk], extractedVals[mk])
		}

		for _, step := range job.Steps {
			run := strings.TrimSpace(step.Run)
			if run == "" {
				// Pure `uses:` action step (e.g. actions/checkout@v4).
				continue
			}

			category := classifyGHAStep(step.Name, run)
			switch category {
			case "deps":
				depsCmds = append(depsCmds, run)
				mergeEnv(depsEnv, step.Env)
			case "build":
				buildCmds = append(buildCmds, run)
				mergeEnv(buildEnv, step.Env)
			default:
				shardCmds = append(shardCmds, run)
			}
		}
	}

	projectName := slugify(wf.Name)
	if projectName == "" {
		base := filepath.Base(yamlPath)
		base = strings.TrimSuffix(base, filepath.Ext(base))
		projectName = slugify(base)
	}
	if projectName == "" {
		projectName = "imported-ci"
	}

	cfg := &Config{
		Project: Project{
			Name:        projectName,
			Description: fmt.Sprintf("Imported from GitHub Actions workflow %s", filepath.Base(yamlPath)),
		},
		Cluster: Cluster{
			BaseImage:  "docker.io/library/alpine:3.21",
			CPUs:       2,
			Memory:     "512MiB",
			Workspace:  DefaultWorkspace,
			ScrubPaths: []string{"/run/kiln/ephemeral"},
		},
	}

	if len(depsCmds) > 0 {
		st := Stage{
			Name:          "deps",
			Command:       strings.Join(depsCmds, " && "),
			LeasePhase:    "deps",
			NetworkPolicy: DefaultNetworkPolicy,
			Cache:         true,
			Pin:           true,
		}
		if len(depsEnv) > 0 {
			st.Env = depsEnv
		}
		cfg.Stages = append(cfg.Stages, st)
	}
	if len(buildCmds) > 0 {
		st := Stage{
			Name:          "build",
			Command:       strings.Join(buildCmds, " && "),
			LeasePhase:    "build",
			NetworkPolicy: DefaultNetworkPolicy,
			Cache:         true,
			Pin:           true,
		}
		if len(buildEnv) > 0 {
			st.Env = buildEnv
		}
		cfg.Stages = append(cfg.Stages, st)
	}

	cfg.Shards = buildImportedShards(shardCmds, matrixKeys, matrixVals)
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("import gha %q: generated invalid config: %w", yamlPath, err)
	}
	return cfg, nil
}

func buildImportedShards(rawShardCmds []string, matrixKeys []string, matrixVals map[string][]string) Shards {
	shards := Shards{
		FreezeOnFailure: true,
		LeasePhase:      DefaultTestPhase,
		NetworkPolicy:   DefaultNetworkPolicy,
	}

	// If no explicit shard/test commands exist, fall back to a single env shard placeholder.
	if len(rawShardCmds) == 0 {
		shards.Count = 1
		shards.SplitStrategy = SplitStrategyEnv
		shards.CommandTemplate = "true"
		return shards
	}

	// Check if any shard command uses `${{ matrix.* }}` expressions.
	usedMatrixKeys := collectUsedMatrixKeys(rawShardCmds)
	if len(usedMatrixKeys) > 0 {
		combos := matrixCombinations(usedMatrixKeys, matrixVals)
		// Always store a clean template with kiln placeholders and zero raw matrix expressions.
		joinedRaw := strings.Join(rawShardCmds, " && ")
		shards.CommandTemplate = stripMatrixToPlaceholder(joinedRaw)

		if len(combos) > 0 {
			expanded := make([]string, 0, len(combos))
			for _, combo := range combos {
				cmd := expandMatrixExprs(joinedRaw, combo)
				// Ensure no unresolved `${{ matrix.* }}` remains.
				cmd = stripMatrixToPlaceholder(cmd)
				expanded = append(expanded, cmd)
			}
			shards.Count = len(expanded)
			shards.SplitStrategy = SplitStrategyList
			shards.Commands = expanded
			return shards
		}

		// Matrix keys were referenced but concrete values were absent.
		shards.Count = 1
		shards.SplitStrategy = SplitStrategyEnv
		return shards
	}

	// If matrix keys were defined on the job even without `${{ matrix.* }}` in run lines,
	// determine shard count from the first matrix axis if present.
	if len(rawShardCmds) > 1 {
		shards.Count = len(rawShardCmds)
		shards.SplitStrategy = SplitStrategyList
		shards.Commands = rawShardCmds
		return shards
	}

	if len(matrixKeys) > 0 && len(matrixVals[matrixKeys[0]]) > 1 {
		count := len(matrixVals[matrixKeys[0]])
		shards.Count = count
		shards.SplitStrategy = SplitStrategyEnv
		shards.CommandTemplate = rawShardCmds[0]
		return shards
	}

	shards.Count = 1
	shards.SplitStrategy = SplitStrategyList
	shards.Commands = rawShardCmds
	return shards
}

func classifyGHAStep(name, run string) string {
	combined := strings.ToLower(name + " " + run)

	// Steps referencing matrix expressions are shard executions.
	if matrixExprRe.MatchString(run) {
		return "shard"
	}

	depsTokens := []string{"install", "mod", "download", "ci", "deps", "dependencies", "fetch"}
	buildTokens := []string{"build", "compile", "seed", "warm", "test-setup"}
	shardTokens := []string{"shard", "test", "pytest", "jest", "vitest", "integration", "e2e", "spec"}

	if containsAnyKeyword(combined, depsTokens) {
		return "deps"
	}
	if containsAnyKeyword(combined, buildTokens) {
		return "build"
	}
	if containsAnyKeyword(combined, shardTokens) {
		return "shard"
	}
	return "shard"
}

// containsAnyKeyword matches whole words or hyphen/underscore-delimited tokens
// so short tokens like "ci" or "mod" do not falsely match substrings like "service".
func containsAnyKeyword(text string, keywords []string) bool {
	// Tokenize on non-alphanumeric characters while keeping hyphenated keywords checkable.
	for _, kw := range keywords {
		if strings.Contains(kw, "-") || strings.Contains(kw, "_") {
			if strings.Contains(text, kw) {
				return true
			}
			continue
		}
		if matchesWord(text, kw) {
			return true
		}
	}
	return false
}

func matchesWord(text, word string) bool {
	start := 0
	for {
		idx := strings.Index(text[start:], word)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(word)

		leftOK := pos == 0 || !isWordChar(rune(text[pos-1]))
		rightOK := end == len(text) || !isWordChar(rune(text[end]))
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func isWordChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func extractMatrixValues(matrix map[string]any) ([]string, map[string][]string) {
	if len(matrix) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(matrix))
	vals := make(map[string][]string)
	for k, raw := range matrix {
		if k == "include" || k == "exclude" {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			continue
		}
		strItems := make([]string, 0, len(items))
		for _, item := range items {
			strItems = append(strItems, strings.TrimSpace(fmt.Sprint(item)))
		}
		if len(strItems) == 0 {
			continue
		}
		keys = append(keys, k)
		vals[k] = strItems
	}
	sort.Strings(keys)
	return keys, vals
}

func collectUsedMatrixKeys(cmds []string) []string {
	seen := make(map[string]struct{})
	var keys []string
	for _, cmd := range cmds {
		for _, m := range matrixExprRe.FindAllStringSubmatch(cmd, -1) {
			k := m[1]
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	return keys
}

func matrixCombinations(keys []string, vals map[string][]string) []map[string]string {
	var validKeys []string
	for _, k := range keys {
		if len(vals[k]) > 0 {
			validKeys = append(validKeys, k)
		}
	}
	if len(validKeys) == 0 {
		return nil
	}

	combos := []map[string]string{{}}
	for _, k := range validKeys {
		var next []map[string]string
		for _, base := range combos {
			for _, v := range vals[k] {
				cp := make(map[string]string, len(base)+1)
				for bk, bv := range base {
					cp[bk] = bv
				}
				cp[k] = v
				next = append(next, cp)
			}
		}
		combos = next
	}
	return combos
}

func expandMatrixExprs(cmd string, combo map[string]string) string {
	return matrixExprRe.ReplaceAllStringFunc(cmd, func(match string) string {
		sub := matrixExprRe.FindStringSubmatch(match)
		if len(sub) == 2 {
			if val, ok := combo[sub[1]]; ok {
				return val
			}
		}
		return "{index}"
	})
}

func stripMatrixToPlaceholder(cmd string) string {
	return matrixExprRe.ReplaceAllString(cmd, "{index}")
}

func appendUniqueStrings(dst, src []string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, s := range dst {
		seen[s] = struct{}{}
	}
	for _, s := range src {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			dst = append(dst, s)
		}
	}
	return dst
}

func mergeEnv(dst, src map[string]string) {
	for k, v := range src {
		dst[k] = v
	}
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonSlugCharRe.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}
