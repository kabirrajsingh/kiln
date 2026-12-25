package broker

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrInvalidSHA256 indicates a digest is not a 64-character lowercase hex string.
	ErrInvalidSHA256 = errors.New("invalid sha256 digest")
	// ErrHashMismatch indicates uploaded/stored bytes do not match the expected SHA-256.
	ErrHashMismatch = errors.New("sha256 mismatch")
	// ErrObjectTooLarge indicates an object exceeds the configured CAS size cap.
	ErrObjectTooLarge = errors.New("cas object exceeds max size")
)

// IsValidSHA256 validates that s is exactly 64 lowercase hexadecimal characters.
func IsValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// HashKey computes a domain-separated lowercase hex SHA-256 key over parts.
func HashKey(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CAS is a worker-local, disk-backed SHA-256 content-addressed store.
type CAS struct {
	dir            string
	maxObjectBytes int64
}

// NewCAS creates a CAS rooted at dir with the given max object size cap.
func NewCAS(dir string, maxObjectBytes int64) (*CAS, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("cas directory is required")
	}
	if maxObjectBytes <= 0 {
		maxObjectBytes = DefaultMaxCASObjectBytes
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve cas dir: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("create cas dir %q: %w", absDir, err)
	}
	return &CAS{
		dir:            absDir,
		maxObjectBytes: maxObjectBytes,
	}, nil
}

func (c *CAS) objectPath(digest string) (string, error) {
	if !IsValidSHA256(digest) {
		return "", ErrInvalidSHA256
	}
	full := filepath.Join(c.dir, digest[:2], digest)
	clean := filepath.Clean(full)
	if !strings.HasPrefix(clean, c.dir+string(filepath.Separator)) {
		return "", ErrInvalidSHA256
	}
	return clean, nil
}

// Put streams data from r into a temporary file, enforces maxObjectBytes,
// verifies its SHA-256 equals expectedHash, and atomically commits it to disk.
func (c *CAS) Put(expectedHash string, r io.Reader) (int64, error) {
	dst, err := c.objectPath(expectedHash)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, fmt.Errorf("create cas shard dir: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return 0, fmt.Errorf("create cas temp file: %w", err)
	}
	tmpName := tmp.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	limited := io.LimitReader(r, c.maxObjectBytes+1)
	n, err := io.Copy(io.MultiWriter(tmp, h), limited)
	if err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("write cas object: %w", err)
	}
	if n > c.maxObjectBytes {
		_ = tmp.Close()
		return 0, ErrObjectTooLarge
	}

	actual := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) != 1 {
		_ = tmp.Close()
		return 0, fmt.Errorf("%w: got %s want %s", ErrHashMismatch, actual, expectedHash)
	}

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("chmod cas temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("sync cas temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("close cas temp file: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return 0, fmt.Errorf("commit cas object: %w", err)
	}
	keepTmp = true
	return n, nil
}

// PutBytes stores data under expectedHash after validating size and SHA-256.
func (c *CAS) PutBytes(expectedHash string, data []byte) error {
	_, err := c.Put(expectedHash, bytes.NewReader(data))
	return err
}

// Open opens a stored CAS object for reading.
// Returns (nil, 0, false, nil) when the object is absent.
func (c *CAS) Open(digest string) (*os.File, int64, bool, error) {
	path, err := c.objectPath(digest)
	if err != nil {
		return nil, 0, false, err
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, false, nil
		}
		return nil, 0, false, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, false, err
	}
	return f, st.Size(), true, nil
}

// Get reads the entire CAS object into memory.
func (c *CAS) Get(digest string) ([]byte, bool, error) {
	f, _, ok, err := c.Open(digest)
	if err != nil || !ok {
		return nil, ok, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, c.maxObjectBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > c.maxObjectBytes {
		return nil, false, ErrObjectTooLarge
	}
	return data, true, nil
}

// Has reports whether digest is present in the CAS.
func (c *CAS) Has(digest string) bool {
	path, err := c.objectPath(digest)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

// PutCacheEntry stores data content-addressed by its SHA-256 and indexes it
// under cacheKey (a 64-char lowercase hex key) for proxy GET caching.
func (c *CAS) PutCacheEntry(cacheKey string, data []byte) (string, error) {
	if !IsValidSHA256(cacheKey) {
		return "", ErrInvalidSHA256
	}
	if int64(len(data)) > c.maxObjectBytes {
		return "", ErrObjectTooLarge
	}
	sum := sha256.Sum256(data)
	contentHash := hex.EncodeToString(sum[:])
	if !c.Has(contentHash) {
		if err := c.PutBytes(contentHash, data); err != nil {
			return "", err
		}
	}
	keyPath := filepath.Join(c.dir, "keys", cacheKey[:2], cacheKey)
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return "", fmt.Errorf("create cas key dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(keyPath), ".tmp-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.WriteString(contentHash); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, keyPath); err != nil {
		return "", err
	}
	keep = true
	return contentHash, nil
}

// OpenCacheEntry resolves cacheKey to its content-addressed object and opens it.
func (c *CAS) OpenCacheEntry(cacheKey string) (*os.File, int64, bool, error) {
	if !IsValidSHA256(cacheKey) {
		return nil, 0, false, ErrInvalidSHA256
	}
	keyPath := filepath.Join(c.dir, "keys", cacheKey[:2], cacheKey)
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, false, nil
		}
		return nil, 0, false, err
	}
	contentHash := strings.TrimSpace(string(raw))
	return c.Open(contentHash)
}
