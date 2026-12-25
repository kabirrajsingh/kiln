package pipeline

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

type ghaWorkflow struct {
	Name string            `yaml:"name"`
	Env  map[string]string `yaml:"env"`
	Jobs map[string]ghaJob `yaml:"jobs"`
}

type ghaJob struct {
	RunsOn           any                   `yaml:"runs-on"`
	Env              map[string]string     `yaml:"env"`
	Defaults         ghaDefaults           `yaml:"defaults"`
	WorkingDirectory string                `yaml:"working-directory"`
	Services         map[string]ghaService `yaml:"services"`
	Strategy         ghaStrategy           `yaml:"strategy"`
	Steps            []ghaStep             `yaml:"steps"`
}

type ghaDefaults struct {
	Run ghaRunDefaults `yaml:"run"`
}

type ghaRunDefaults struct {
	WorkingDirectory string `yaml:"working-directory"`
}

type ghaService struct {
	Image   string            `yaml:"image"`
	Ports   []any             `yaml:"ports"`
	Env     map[string]string `yaml:"env"`
	Options string            `yaml:"options"`
}

type ghaStrategy struct {
	Matrix map[string]any `yaml:"matrix"`
}

type ghaStep struct {
	Name             string            `yaml:"name"`
	Run              string            `yaml:"run"`
	Uses             string            `yaml:"uses"`
	Env              map[string]string `yaml:"env"`
	WorkingDirectory string            `yaml:"working-directory"`
}

// ImportedService describes a GitHub Actions job service container detected during import.
type ImportedService struct {
	Job              string            `json:"job"`
	Name             string            `json:"name"`
	Kind             string            `json:"kind"`
	Image            string            `json:"image,omitempty"`
	RecommendedImage string            `json:"recommended_image,omitempty"`
	Ports            []string          `json:"ports,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
}

// ImportReport returns the generated kiln Config alongside imported service metadata,
// resolved shard environments, secret references omitted for safety, and human-readable
// notes/warnings suitable for emitting as kiln.toml comments.
type ImportReport struct {
	Config     *Config
	Services   []ImportedService
	ShardEnvs  []map[string]string
	SecretRefs []string
	Notes      []string
	Warnings   []string
}

type ghaShardStep struct {
	run     string
	workdir string
	env     map[string]string
}

var (
	matrixExprRe  = regexp.MustCompile(`\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}`)
	secretExprRe  = regexp.MustCompile(`\$\{\{\s*secrets\.([A-Za-z0-9_.-]+)\s*\}\}`)
	nonSlugCharRe = regexp.MustCompile(`[^a-z0-9]+`)
)

// ImportGHA converts a GitHub Actions workflow YAML file into a validated kiln Config.
//
// Steps are automatically partitioned into:
//   - "deps" stage (steps mentioning install, mod, download, ci, deps)
//   - "build" stage (steps mentioning build, compile, seed, warm, test-setup)
//   - [shards] (matrix-driven commands or test/shard steps)
//
// Job-level and step-level env vars (excluding `${{ secrets.* }}`), working directories,
// job `services:` metadata, and `strategy.matrix.include`/`exclude` rules are all handled.
func ImportGHA(yamlPath string) (*Config, error) {
	rep, err := ImportGHAReport(yamlPath)
	if err != nil {
		return nil, err
	}
	return rep.Config, nil
}

// ImportGHAReport converts a GitHub Actions workflow YAML file into a validated
// kiln Config plus structured metadata for detected services, secret omissions,
// shard environments, and `# NOTE:` / `# WARNING:` comments.
func ImportGHAReport(yamlPath string) (*ImportReport, error) {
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

	rep := &ImportReport{}
	seenSecrets := make(map[string]struct{})
	addSecret := func(name string) {
		if _, ok := seenSecrets[name]; !ok {
			seenSecrets[name] = struct{}{}
			rep.SecretRefs = append(rep.SecretRefs, name)
		}
	}

	wfEnv := filterSecretEnv("workflow", wf.Env, rep, addSecret)

	jobNames := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		jobNames = append(jobNames, name)
	}
	sort.Strings(jobNames)

	var (
		depsCmds   []string
		buildCmds  []string
		shardCmds  []string
		shardTmpls []string
		shardEnvs  []map[string]string
		hasMatrix  bool
	)

	depsEnv := make(map[string]string)
	buildEnv := make(map[string]string)

	for _, jName := range jobNames {
		job := wf.Jobs[jName]
		jobBaseEnv := make(map[string]string, len(wfEnv))
		mergeEnv(jobBaseEnv, wfEnv)
		filteredJobEnv := filterSecretEnv(fmt.Sprintf("job %q", jName), job.Env, rep, addSecret)
		mergeEnv(jobBaseEnv, filteredJobEnv)

		jobWorkdir := strings.TrimSpace(job.Defaults.Run.WorkingDirectory)
		if jobWorkdir == "" {
			jobWorkdir = strings.TrimSpace(job.WorkingDirectory)
		}

		// Inspect job services (postgres/postgresql/redis/valkey, plus generic services).
		detectJobServices(jName, job.Services, rep, addSecret)

		// Compute matrix combinations with exclude/include applied per job.
		matrixKeys, matrixVals, combos := resolveMatrixCombinations(job.Strategy.Matrix)

		var jobShardSteps []ghaShardStep
		for _, step := range job.Steps {
			run := strings.TrimSpace(step.Run)
			if run == "" {
				// Pure `uses:` action step (e.g. actions/checkout@v4).
				continue
			}
			run = redactSecretRefsInCommand(fmt.Sprintf("job %q step %q", jName, step.Name), run, rep, addSecret)

			stepWorkdir := strings.TrimSpace(step.WorkingDirectory)
			if stepWorkdir == "" {
				stepWorkdir = jobWorkdir
			}
			stepEnv := filterSecretEnv(fmt.Sprintf("job %q step %q", jName, step.Name), step.Env, rep, addSecret)

			category := classifyGHAStep(step.Name, run)
			switch category {
			case "deps":
				depsCmds = append(depsCmds, wrapStepCommand(run, stepWorkdir, nil))
				mergeEnv(depsEnv, jobBaseEnv)
				mergeEnv(depsEnv, stepEnv)
			case "build":
				buildCmds = append(buildCmds, wrapStepCommand(run, stepWorkdir, nil))
				mergeEnv(buildEnv, jobBaseEnv)
				mergeEnv(buildEnv, stepEnv)
			default:
				mergedStepEnv := make(map[string]string, len(jobBaseEnv)+len(stepEnv))
				mergeEnv(mergedStepEnv, jobBaseEnv)
				mergeEnv(mergedStepEnv, stepEnv)
				jobShardSteps = append(jobShardSteps, ghaShardStep{
					run:     run,
					workdir: stepWorkdir,
					env:     mergedStepEnv,
				})
			}
		}

		cmds, tmpl, envs, usedMatrix := expandJobShards(jobShardSteps, matrixKeys, matrixVals, combos)
		if usedMatrix {
			hasMatrix = true
		}
		if tmpl != "" {
			shardTmpls = append(shardTmpls, tmpl)
		}
		shardCmds = append(shardCmds, cmds...)
		shardEnvs = append(shardEnvs, envs...)
	}

	sort.Strings(rep.SecretRefs)

	projectName := slugify(wf.Name)
	if projectName == "" {
		base := filepath.Base(yamlPath)
		base = strings.TrimSuffix(base, filepath.Ext(base))
		projectName = slugify(base)
	}
	if projectName == "" {
		projectName = "imported-ci"
	}

	desc := fmt.Sprintf("Imported from GitHub Actions workflow %s", filepath.Base(yamlPath))
	if len(rep.Services) > 0 {
		svcNames := make([]string, 0, len(rep.Services))
		for _, svc := range rep.Services {
			svcNames = append(svcNames, svc.Name)
		}
		desc += fmt.Sprintf(" (services: %s)", strings.Join(svcNames, ", "))
	}

	cfg := &Config{
		Project: Project{
			Name:        projectName,
			Description: desc,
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

	cfg.Shards = finalizeImportedShards(shardCmds, shardTmpls, hasMatrix)
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("import gha %q: generated invalid config: %w", yamlPath, err)
	}

	rep.Config = cfg
	rep.ShardEnvs = shardEnvs
	return rep, nil
}

// FormatTOML renders the imported Config as TOML preceded by `# NOTE:` and
// `# WARNING:` comments for detected services and omitted secret references.
func (r *ImportReport) FormatTOML() ([]byte, error) {
	if r == nil || r.Config == nil {
		return nil, fmt.Errorf("format imported toml: report config must not be nil")
	}
	var buf bytes.Buffer
	for _, note := range r.Notes {
		fmt.Fprintf(&buf, "# NOTE: %s\n", strings.ReplaceAll(note, "\n", " "))
	}
	for _, warn := range r.Warnings {
		fmt.Fprintf(&buf, "# WARNING: %s\n", strings.ReplaceAll(warn, "\n", " "))
	}
	if len(r.Notes) > 0 || len(r.Warnings) > 0 {
		buf.WriteByte('\n')
	}
	enc := toml.NewEncoder(&buf)
	if err := enc.Encode(r.Config); err != nil {
		return nil, fmt.Errorf("encode imported toml: %w", err)
	}
	return buf.Bytes(), nil
}

// WriteTOML writes FormatTOML output atomically to path.
func (r *ImportReport) WriteTOML(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("write imported toml: path must not be empty")
	}
	data, err := r.FormatTOML()
	if err != nil {
		return err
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func detectJobServices(jobName string, services map[string]ghaService, rep *ImportReport, addSecret func(string)) {
	if len(services) == 0 {
		return
	}
	svcNames := make([]string, 0, len(services))
	for name := range services {
		svcNames = append(svcNames, name)
	}
	sort.Strings(svcNames)

	for _, name := range svcNames {
		svc := services[name]
		kind, recImg := classifyService(name, svc.Image)
		ports := make([]string, 0, len(svc.Ports))
		for _, p := range svc.Ports {
			ports = append(ports, strings.TrimSpace(fmt.Sprint(p)))
		}
		safeEnv := filterSecretEnv(fmt.Sprintf("job %q service %q", jobName, name), svc.Env, rep, addSecret)
		if len(safeEnv) == 0 {
			safeEnv = nil
		}
		rep.Services = append(rep.Services, ImportedService{
			Job:              jobName,
			Name:             name,
			Kind:             kind,
			Image:            strings.TrimSpace(svc.Image),
			RecommendedImage: recImg,
			Ports:            ports,
			Env:              safeEnv,
		})

		displayImg := strings.TrimSpace(svc.Image)
		if displayImg == "" {
			displayImg = recImg
		}
		note := fmt.Sprintf("service %s detected in job %q (kind=%s, image=%s)", name, jobName, kind, displayImg)
		if recImg != "" {
			note += fmt.Sprintf("; recommended container image: %s", recImg)
		}
		rep.Notes = append(rep.Notes, note)
	}
}

func classifyService(name, image string) (kind, recommendedImage string) {
	lowerName := strings.ToLower(strings.TrimSpace(name))
	lowerImg := strings.ToLower(strings.TrimSpace(image))
	combined := lowerName + " " + lowerImg
	trimmedImg := strings.TrimSpace(image)

	switch {
	case strings.Contains(combined, "postgres"):
		if trimmedImg == "" {
			return "postgres", "docker.io/library/postgres:16-alpine"
		}
		if !strings.Contains(trimmedImg, "/") {
			return "postgres", "docker.io/library/" + trimmedImg
		}
		return "postgres", trimmedImg
	case strings.Contains(combined, "valkey"):
		if trimmedImg == "" {
			return "valkey", "docker.io/valkey/valkey:8-alpine"
		}
		if !strings.Contains(trimmedImg, "/") {
			return "valkey", "docker.io/valkey/" + trimmedImg
		}
		return "valkey", trimmedImg
	case strings.Contains(combined, "redis"):
		if trimmedImg == "" {
			return "redis", "docker.io/library/redis:7-alpine"
		}
		if !strings.Contains(trimmedImg, "/") {
			return "redis", "docker.io/library/" + trimmedImg
		}
		return "redis", trimmedImg
	default:
		if trimmedImg == "" {
			return lowerName, ""
		}
		return lowerName, trimmedImg
	}
}

func expandJobShards(steps []ghaShardStep, matrixKeys []string, matrixVals map[string][]string, combos []map[string]string) (cmds []string, tmpl string, envs []map[string]string, usedMatrix bool) {
	if len(steps) == 0 {
		return nil, "", nil, false
	}

	referencesMatrix := false
	for _, st := range steps {
		if matrixExprRe.MatchString(st.run) {
			referencesMatrix = true
		}
		for _, v := range st.env {
			if matrixExprRe.MatchString(v) {
				referencesMatrix = true
			}
		}
	}

	if referencesMatrix {
		// Always store a clean template with kiln placeholders and zero raw matrix expressions.
		tmplParts := make([]string, 0, len(steps))
		for _, st := range steps {
			tmplParts = append(tmplParts, stripMatrixToPlaceholder(wrapStepCommand(st.run, st.workdir, nil)))
		}
		tmpl = strings.Join(tmplParts, " && ")

		if len(combos) > 0 {
			knownKeys := make(map[string]struct{}, len(matrixKeys))
			for _, k := range matrixKeys {
				knownKeys[k] = struct{}{}
			}
			for _, combo := range combos {
				for k := range combo {
					knownKeys[k] = struct{}{}
				}
			}

			for _, combo := range combos {
				parts := make([]string, 0, len(steps))
				shardEnv := cloneStringMap(combo)
				if shardEnv == nil {
					shardEnv = make(map[string]string)
				}
				for _, st := range steps {
					expandedEnv := expandEnvMatrix(st.env, combo, knownKeys)
					mergeEnv(shardEnv, expandedEnv)
					cmd := expandMatrixExprsWithKnown(st.run, combo, knownKeys)
					cmd = strings.TrimSpace(stripMatrixToPlaceholder(cmd))
					parts = append(parts, wrapStepCommand(cmd, st.workdir, expandedEnv))
				}
				cmds = append(cmds, strings.Join(parts, " && "))
				envs = append(envs, shardEnv)
			}
			return cmds, tmpl, envs, true
		}

		// Matrix keys were referenced but concrete values were absent.
		return nil, tmpl, nil, true
	}

	// No `${{ matrix.* }}` expressions: if matrix combos exist with >1 entry, replicate
	// the job's shard steps once per matrix combination (respecting include/exclude).
	if len(combos) > 1 {
		baseParts := make([]string, 0, len(steps))
		mergedEnv := make(map[string]string)
		for _, st := range steps {
			baseParts = append(baseParts, wrapStepCommand(st.run, st.workdir, st.env))
			mergeEnv(mergedEnv, st.env)
		}
		joined := strings.Join(baseParts, " && ")
		for _, combo := range combos {
			env := make(map[string]string, len(combo)+len(mergedEnv))
			mergeEnv(env, combo)
			mergeEnv(env, mergedEnv)
			cmds = append(cmds, joined)
			envs = append(envs, env)
		}
		return cmds, joined, envs, true
	}

	// No matrix expansion: preserve each shard step as its own command entry.
	for _, st := range steps {
		cmds = append(cmds, wrapStepCommand(st.run, st.workdir, st.env))
		env := cloneStringMap(st.env)
		if len(combos) == 1 {
			if env == nil {
				env = make(map[string]string)
			}
			for k, v := range combos[0] {
				if _, exists := env[k]; !exists {
					env[k] = v
				}
			}
		}
		envs = append(envs, env)
	}
	return cmds, "", envs, false
}

func finalizeImportedShards(shardCmds, shardTmpls []string, hasMatrix bool) Shards {
	shards := Shards{
		FreezeOnFailure: true,
		LeasePhase:      DefaultTestPhase,
		NetworkPolicy:   DefaultNetworkPolicy,
	}

	if len(shardCmds) == 0 {
		if hasMatrix && len(shardTmpls) > 0 {
			shards.Count = 1
			shards.SplitStrategy = SplitStrategyEnv
			shards.CommandTemplate = stripMatrixToPlaceholder(strings.Join(shardTmpls, " && "))
			return shards
		}
		shards.Count = 1
		shards.SplitStrategy = SplitStrategyEnv
		shards.CommandTemplate = "true"
		return shards
	}

	if len(shardTmpls) > 0 {
		shards.CommandTemplate = stripMatrixToPlaceholder(strings.Join(shardTmpls, " && "))
	}
	shards.Count = len(shardCmds)
	shards.SplitStrategy = SplitStrategyList
	shards.Commands = shardCmds
	return shards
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

func resolveMatrixCombinations(matrix map[string]any) ([]string, map[string][]string, []map[string]string) {
	if len(matrix) == 0 {
		return nil, nil, nil
	}

	baseKeys, baseVals := extractMatrixValues(matrix)
	baseKeySet := make(map[string]struct{}, len(baseKeys))
	for _, k := range baseKeys {
		baseKeySet[k] = struct{}{}
	}

	combos := matrixCombinations(baseKeys, baseVals)

	// Apply excludes before includes (matching GitHub Actions semantics).
	if rawExclude, ok := matrix["exclude"].([]any); ok {
		for _, item := range rawExclude {
			exMap := toStringMap(item)
			if len(exMap) == 0 {
				continue
			}
			filtered := combos[:0]
			for _, combo := range combos {
				if matchesAllPairs(combo, exMap) {
					continue
				}
				filtered = append(filtered, combo)
			}
			combos = filtered
		}
	}

	// Apply includes: merge extra fields into matching combinations, otherwise append a new combo.
	if rawInclude, ok := matrix["include"].([]any); ok {
		for _, item := range rawInclude {
			incMap := toStringMap(item)
			if len(incMap) == 0 {
				continue
			}

			overlap := make(map[string]string)
			for k, v := range incMap {
				if _, isBase := baseKeySet[k]; isBase {
					overlap[k] = v
				}
			}

			matched := false
			if len(overlap) > 0 {
				for i := range combos {
					if matchesAllPairs(combos[i], overlap) {
						matched = true
						for k, v := range incMap {
							combos[i][k] = v
						}
					}
				}
			}
			if !matched {
				combos = append(combos, incMap)
			}
		}
	}

	return baseKeys, baseVals, combos
}

func matchesAllPairs(combo, filter map[string]string) bool {
	for k, want := range filter {
		got, ok := combo[k]
		if !ok || got != want {
			return false
		}
	}
	return true
}

func toStringMap(raw any) map[string]string {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = strings.TrimSpace(fmt.Sprint(v))
	}
	return out
}

func wrapStepCommand(run, workdir string, env map[string]string) string {
	wd := strings.TrimSpace(workdir)
	if wd == "" && len(env) == 0 {
		return run
	}
	var parts []string
	if wd != "" {
		parts = append(parts, "cd "+shellQuote(wd))
	}
	if len(env) > 0 {
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		assignments := make([]string, 0, len(keys))
		for _, k := range keys {
			assignments = append(assignments, k+"="+shellQuote(env[k]))
		}
		parts = append(parts, "export "+strings.Join(assignments, " "))
	}
	parts = append(parts, run)
	return "(" + strings.Join(parts, " && ") + ")"
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func filterSecretEnv(scope string, env map[string]string, rep *ImportReport, addSecret func(string)) map[string]string {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string]string, len(env))
	for _, k := range keys {
		v := env[k]
		if matches := secretExprRe.FindAllStringSubmatch(v, -1); len(matches) > 0 {
			var names []string
			for _, m := range matches {
				names = append(names, m[1])
				addSecret(m[1])
			}
			rep.Warnings = append(rep.Warnings,
				fmt.Sprintf("%s env %s references GitHub secret (%s); omitted (configure via kiln-host broker secret_env)",
					scope, k, strings.Join(names, ", ")))
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func redactSecretRefsInCommand(scope, cmd string, rep *ImportReport, addSecret func(string)) string {
	matches := secretExprRe.FindAllStringSubmatch(cmd, -1)
	if len(matches) == 0 {
		return cmd
	}
	var names []string
	for _, m := range matches {
		names = append(names, m[1])
		addSecret(m[1])
	}
	rep.Warnings = append(rep.Warnings,
		fmt.Sprintf("%s references GitHub secret (%s) in run command; replaced with env var placeholder (inject via kiln-host broker)",
			scope, strings.Join(names, ", ")))
	return secretExprRe.ReplaceAllStringFunc(cmd, func(match string) string {
		sub := secretExprRe.FindStringSubmatch(match)
		if len(sub) == 2 {
			return "${" + sub[1] + "}"
		}
		return ""
	})
}

func expandEnvMatrix(env, combo map[string]string, knownKeys map[string]struct{}) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		out[k] = expandMatrixExprsWithKnown(v, combo, knownKeys)
	}
	return out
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

func expandMatrixExprsWithKnown(cmd string, combo map[string]string, knownKeys map[string]struct{}) string {
	return matrixExprRe.ReplaceAllStringFunc(cmd, func(match string) string {
		sub := matrixExprRe.FindStringSubmatch(match)
		if len(sub) == 2 {
			key := sub[1]
			if val, ok := combo[key]; ok {
				return val
			}
			if _, known := knownKeys[key]; known {
				return ""
			}
		}
		return "{index}"
	})
}

func stripMatrixToPlaceholder(cmd string) string {
	return matrixExprRe.ReplaceAllString(cmd, "{index}")
}

func cloneStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func mergeEnv(dst, src map[string]string) {
	if len(src) == 0 {
		return
	}
	for k, v := range src {
		dst[k] = v
	}
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonSlugCharRe.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}
