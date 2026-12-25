package dag

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// StageHashSpec captures the deterministic execution inputs for a pipeline stage
// that must contribute to its Merkle cache key.
//
// EnvKeys MUST contain only environment variable names, never secret values.
type StageHashSpec struct {
	ParentKey       string
	BaseImage       string
	StageName       string
	Command         string
	EnvKeys         []string
	CPUs            int
	Memory          string
	GuestConfigHash string
}

// ignoredDirs lists workspace directories excluded from Merkle hashing.
var ignoredDirs = map[string]struct{}{
	".git":          {},
	".kiln":         {},
	".virtax-state": {},
}

// ComputeMerkleKey computes a deterministic 64-character lowercase hex SHA-256
// cache key over matched workspace files and spec metadata.
//
// Files are matched against inputGlobs (supporting "**" recursive globs),
// sorted by normalized relative slash path, and hashed with path, mode bits,
// and SHA-256 of file contents (or symlink target for symlinks). Directories
// named ".git", ".kiln", and ".virtax-state" are always skipped.
func ComputeMerkleKey(rootDir string, inputGlobs []string, spec StageHashSpec) (string, error) {
	if strings.TrimSpace(rootDir) == "" {
		return "", fmt.Errorf("compute merkle key: rootDir must not be empty")
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", fmt.Errorf("compute merkle key: abs %q: %w", rootDir, err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return "", fmt.Errorf("compute merkle key: stat %q: %w", absRoot, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("compute merkle key: %q is not a directory", absRoot)
	}

	matchers, err := compileGlobs(inputGlobs)
	if err != nil {
		return "", fmt.Errorf("compute merkle key: %w", err)
	}

	matched := make(map[string]fs.DirEntry)
	if len(matchers) > 0 {
		walkErr := filepath.WalkDir(absRoot, func(fullPath string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if fullPath == absRoot {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if _, skip := ignoredDirs[name]; skip {
					return filepath.SkipDir
				}
				return nil
			}

			relOS, err := filepath.Rel(absRoot, fullPath)
			if err != nil {
				return fmt.Errorf("rel path for %q: %w", fullPath, err)
			}
			rel := normalizeRelPath(filepath.ToSlash(relOS))
			if isIgnoredRelPath(rel) {
				return nil
			}

			for _, re := range matchers {
				if re.MatchString(rel) {
					matched[rel] = d
					break
				}
			}
			return nil
		})
		if walkErr != nil {
			return "", fmt.Errorf("compute merkle key: walk %q: %w", absRoot, walkErr)
		}
	}

	relPaths := make([]string, 0, len(matched))
	for rel := range matched {
		relPaths = append(relPaths, rel)
	}
	sort.Strings(relPaths)

	h := sha256.New()
	writeHashField(h, "version", "kiln-merkle-v1")
	writeHashField(h, "parent_key", spec.ParentKey)
	writeHashField(h, "base_image", spec.BaseImage)
	writeHashField(h, "stage_name", spec.StageName)
	writeHashField(h, "command", spec.Command)
	writeHashField(h, "cpus", strconv.Itoa(spec.CPUs))
	writeHashField(h, "memory", spec.Memory)
	writeHashField(h, "guest_config_hash", spec.GuestConfigHash)

	// Sort and deduplicate env keys without mutating caller's slice.
	envKeys := sortedUnique(spec.EnvKeys)
	writeHashField(h, "env_key_count", strconv.Itoa(len(envKeys)))
	for _, k := range envKeys {
		writeHashField(h, "env_key", k)
	}

	writeHashField(h, "file_count", strconv.Itoa(len(relPaths)))
	for _, rel := range relPaths {
		fullPath := filepath.Join(absRoot, filepath.FromSlash(rel))
		entryDigest, modeBits, entryKind, err := hashWorkspaceEntry(fullPath)
		if err != nil {
			return "", fmt.Errorf("compute merkle key: hash %q: %w", rel, err)
		}
		writeHashField(h, "path", rel)
		writeHashField(h, "kind", entryKind)
		writeHashField(h, "mode", strconv.FormatUint(uint64(modeBits), 8))
		writeHashField(h, "digest", entryDigest)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashWorkspaceEntry computes the SHA-256 hex digest of a file's contents or
// a symlink's target without following symlinks.
func hashWorkspaceEntry(fullPath string) (digest string, modeBits uint32, kind string, err error) {
	linfo, err := os.Lstat(fullPath)
	if err != nil {
		return "", 0, "", err
	}
	mode := linfo.Mode()
	modeBits = uint32(mode)

	if mode&os.ModeSymlink != 0 {
		target, err := os.Readlink(fullPath)
		if err != nil {
			return "", 0, "", fmt.Errorf("readlink: %w", err)
		}
		sum := sha256.Sum256([]byte(target))
		return hex.EncodeToString(sum[:]), modeBits, "symlink", nil
	}

	if !mode.IsRegular() {
		// Non-regular entries (e.g. FIFO/socket) are keyed by mode metadata only.
		sum := sha256.Sum256([]byte(mode.String()))
		return hex.EncodeToString(sum[:]), modeBits, "special", nil
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return "", 0, "", fmt.Errorf("open: %w", err)
	}
	defer f.Close()

	fh := sha256.New()
	if _, err := io.Copy(fh, f); err != nil {
		return "", 0, "", fmt.Errorf("read: %w", err)
	}
	return hex.EncodeToString(fh.Sum(nil)), modeBits, "file", nil
}

// writeHashField writes a length-prefixed label and value into h so field
// boundaries are unambiguous.
func writeHashField(h io.Writer, label, value string) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(label)))
	_, _ = h.Write(lenBuf[:])
	_, _ = io.WriteString(h, label)

	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(value)))
	_, _ = h.Write(lenBuf[:])
	_, _ = io.WriteString(h, value)
}

func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := make([]string, len(in))
	copy(cp, in)
	sort.Strings(cp)
	out := cp[:0]
	for i, s := range cp {
		if i == 0 || s != cp[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func normalizeRelPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = path.Clean(p)
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	if p == "." {
		return ""
	}
	return p
}

func isIgnoredRelPath(rel string) bool {
	if rel == "" {
		return true
	}
	for _, seg := range strings.Split(rel, "/") {
		if _, skip := ignoredDirs[seg]; skip {
			return true
		}
	}
	return false
}

func compileGlobs(patterns []string) ([]*regexp.Regexp, error) {
	matchers := make([]*regexp.Regexp, 0, len(patterns))
	for _, raw := range patterns {
		pat := normalizeRelPath(raw)
		if pat == "" {
			continue
		}
		expr, err := globToRegexp(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid glob %q: %w", raw, err)
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("compile glob %q: %w", raw, err)
		}
		matchers = append(matchers, re)
	}
	return matchers, nil
}

// globToRegexp translates a normalized slash-separated glob pattern supporting
// "**", "*", "?", and "[...]" character classes into an anchored regular expression.
func globToRegexp(pattern string) (string, error) {
	var b strings.Builder
	b.WriteString("^")

	for i := 0; i < len(pattern); {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				// Consume consecutive '*' chars (e.g. "***" behaves like "**").
				for i < len(pattern) && pattern[i] == '*' {
					i++
				}
				if i < len(pattern) && pattern[i] == '/' {
					// "**/..." matches zero or more directory segments.
					b.WriteString("(?:.*/)?")
					i++
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
				i++
			}
		case '?':
			b.WriteString("[^/]")
			i++
		case '[':
			end := i + 1
			if end < len(pattern) && (pattern[end] == '!' || pattern[end] == '^') {
				end++
			}
			if end < len(pattern) && pattern[end] == ']' {
				end++
			}
			for end < len(pattern) && pattern[end] != ']' {
				end++
			}
			if end >= len(pattern) {
				return "", fmt.Errorf("unclosed character class")
			}
			b.WriteByte('[')
			j := i + 1
			if pattern[j] == '!' || pattern[j] == '^' {
				b.WriteByte('^')
				j++
			}
			for j < end {
				ch := pattern[j]
				if ch == '\\' || ch == '[' {
					b.WriteByte('\\')
				}
				b.WriteByte(ch)
				j++
			}
			b.WriteByte(']')
			i = end + 1
		case '\\':
			if i+1 < len(pattern) {
				b.WriteString(regexp.QuoteMeta(string(pattern[i+1])))
				i += 2
			} else {
				b.WriteString(`\\`)
				i++
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
			i++
		}
	}

	b.WriteString("$")
	return b.String(), nil
}
