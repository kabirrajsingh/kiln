package broker

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// GenesisPrevHash is the PrevHash of sequence entry 1.
var GenesisPrevHash = strings.Repeat("0", 64)

// ProvenanceEntry records one allowed or denied broker event in an
// HMAC-SHA256 hash-chained audit ledger.
type ProvenanceEntry struct {
	Seq         uint64    `json:"seq"`
	RunID       string    `json:"run_id,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
	MachineID   string    `json:"machine_id,omitempty"`
	SrcIP       string    `json:"src_ip,omitempty"`
	LeasePhase  string    `json:"lease_phase,omitempty"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Upstream    string    `json:"upstream,omitempty"`
	Status      int       `json:"status"`
	CacheStatus string    `json:"cache_status,omitempty"`
	Bytes       int64     `json:"bytes,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	PrevHash    string    `json:"prev_hash"`
	EntryHash   string    `json:"entry_hash"`
}

// canonicalProvenancePayload fixes timestamp formatting so JSON round-tripping
// never alters HMAC verification.
type canonicalProvenancePayload struct {
	Seq         uint64 `json:"seq"`
	RunID       string `json:"run_id"`
	Timestamp   string `json:"timestamp"`
	MachineID   string `json:"machine_id"`
	SrcIP       string `json:"src_ip"`
	LeasePhase  string `json:"lease_phase"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Upstream    string `json:"upstream"`
	Status      int    `json:"status"`
	CacheStatus string `json:"cache_status"`
	Bytes       int64  `json:"bytes"`
	Reason      string `json:"reason"`
	PrevHash    string `json:"prev_hash"`
}

// ComputeEntryHash calculates the HMAC-SHA256 digest of e using signingKey.
func ComputeEntryHash(e ProvenanceEntry, signingKey []byte) (string, error) {
	if len(signingKey) == 0 {
		return "", errors.New("signing key is required")
	}
	p := canonicalProvenancePayload{
		Seq:         e.Seq,
		RunID:       e.RunID,
		Timestamp:   e.Timestamp.UTC().Format(time.RFC3339Nano),
		MachineID:   e.MachineID,
		SrcIP:       e.SrcIP,
		LeasePhase:  e.LeasePhase,
		Method:      e.Method,
		Path:        e.Path,
		Upstream:    e.Upstream,
		Status:      e.Status,
		CacheStatus: e.CacheStatus,
		Bytes:       e.Bytes,
		Reason:      e.Reason,
		PrevHash:    e.PrevHash,
	}
	encoded, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("marshal canonical provenance entry: %w", err)
	}
	mac := hmac.New(sha256.New, signingKey)
	mac.Write(encoded)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyChain validates sequential ordering, prev_hash linkage, and HMAC-SHA256
// signatures for every entry in entries. Returns (true, -1, nil) on success, or
// (false, badIndex, err) at the first tampered or broken entry.
func VerifyChain(entries []ProvenanceEntry, signingKey []byte) (bool, int, error) {
	if len(signingKey) == 0 {
		return false, -1, errors.New("signing key is required")
	}
	if len(entries) == 0 {
		return true, -1, nil
	}

	var expectedPrev string
	var expectedSeq uint64
	for i, e := range entries {
		if i == 0 {
			if e.Seq == 1 {
				expectedPrev = GenesisPrevHash
			} else {
				expectedPrev = e.PrevHash
			}
			expectedSeq = e.Seq
		}
		if e.Seq != expectedSeq {
			return false, i, fmt.Errorf("sequence break at index %d: got %d want %d", i, e.Seq, expectedSeq)
		}
		if subtle.ConstantTimeCompare([]byte(e.PrevHash), []byte(expectedPrev)) != 1 {
			return false, i, fmt.Errorf("prev_hash mismatch at seq %d", e.Seq)
		}
		wantHash, err := ComputeEntryHash(e, signingKey)
		if err != nil {
			return false, i, err
		}
		if subtle.ConstantTimeCompare([]byte(e.EntryHash), []byte(wantHash)) != 1 {
			return false, i, fmt.Errorf("entry_hash mismatch at seq %d", e.Seq)
		}
		expectedPrev = e.EntryHash
		expectedSeq++
	}
	return true, -1, nil
}

// ProvenanceLedger is an append-only, bounded in-memory HMAC-SHA256 chained audit log.
type ProvenanceLedger struct {
	mu         sync.Mutex
	signingKey []byte
	limit      int
	nextSeq    uint64
	lastHash   string
	entries    []ProvenanceEntry
}

// NewProvenanceLedger constructs a ProvenanceLedger with the given HMAC signing key
// and maximum retained entries (ring-evicting oldest entries while preserving chain linkage).
func NewProvenanceLedger(signingKey []byte, limit int) (*ProvenanceLedger, error) {
	if len(signingKey) == 0 {
		return nil, errors.New("signing key is required")
	}
	if limit <= 0 {
		limit = DefaultProvenanceLimit
	}
	keyCopy := make([]byte, len(signingKey))
	copy(keyCopy, signingKey)
	return &ProvenanceLedger{
		signingKey: keyCopy,
		limit:      limit,
		nextSeq:    1,
		lastHash:   GenesisPrevHash,
		entries:    make([]ProvenanceEntry, 0, min(limit, 256)),
	}, nil
}

// Append records e into the ledger, filling Seq, Timestamp (if zero), PrevHash, and EntryHash.
func (l *ProvenanceLedger) Append(e ProvenanceEntry) ProvenanceEntry {
	l.mu.Lock()
	defer l.mu.Unlock()

	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	} else {
		e.Timestamp = e.Timestamp.UTC()
	}
	e.Seq = l.nextSeq
	e.PrevHash = l.lastHash

	hash, err := ComputeEntryHash(e, l.signingKey)
	if err == nil {
		e.EntryHash = hash
	}
	l.nextSeq++
	l.lastHash = e.EntryHash

	if len(l.entries) >= l.limit {
		copy(l.entries, l.entries[1:])
		l.entries[len(l.entries)-1] = e
	} else {
		l.entries = append(l.entries, e)
	}
	return e
}

// List returns a snapshot copy of entries, optionally filtered by runID.
func (l *ProvenanceLedger) List(runID string) []ProvenanceEntry {
	l.mu.Lock()
	defer l.mu.Unlock()

	if runID == "" {
		out := make([]ProvenanceEntry, len(l.entries))
		copy(out, l.entries)
		return out
	}

	out := make([]ProvenanceEntry, 0)
	for _, e := range l.entries {
		if e.RunID == runID {
			out = append(out, e)
		}
	}
	return out
}

// Len returns the number of currently retained entries.
func (l *ProvenanceLedger) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// VerifyFull verifies the currently retained chain against the ledger's signing key.
func (l *ProvenanceLedger) VerifyFull() (bool, int, error) {
	l.mu.Lock()
	snapshot := make([]ProvenanceEntry, len(l.entries))
	copy(snapshot, l.entries)
	keyCopy := make([]byte, len(l.signingKey))
	copy(keyCopy, l.signingKey)
	l.mu.Unlock()
	return VerifyChain(snapshot, keyCopy)
}
