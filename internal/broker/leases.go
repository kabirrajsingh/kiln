package broker

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

const defaultLeaseTTL = 15 * time.Minute

// Lease grants a specific microVM machine_id scoped, time-bounded access to
// broker upstreams and worker-local CAS storage.
type Lease struct {
	MachineID        string    `json:"machine_id"`
	Phase            string    `json:"phase"`
	RunID            string    `json:"run_id,omitempty"`
	AllowedUpstreams []string  `json:"allowed_upstreams,omitempty"`
	AllowCASRead     bool      `json:"allow_cas_read"`
	AllowCASWrite    bool      `json:"allow_cas_write"`
	ExpiresAt        time.Time `json:"expires_at"`
	CreatedAt        time.Time `json:"created_at"`
}

// AllowsUpstream reports whether this lease authorizes access to upstream.
func (l Lease) AllowsUpstream(upstream string) bool {
	for _, allowed := range l.AllowedUpstreams {
		if allowed == upstream {
			return true
		}
	}
	return false
}

// IsExpired reports whether this lease has expired as of now.
func (l Lease) IsExpired(now time.Time) bool {
	return !l.ExpiresAt.IsZero() && !now.Before(l.ExpiresAt)
}

func (l Lease) clone() Lease {
	cp := l
	if l.AllowedUpstreams != nil {
		cp.AllowedUpstreams = make([]string, len(l.AllowedUpstreams))
		copy(cp.AllowedUpstreams, l.AllowedUpstreams)
	}
	return cp
}

// LeaseStore is a thread-safe in-memory registry keyed by machine_id.
type LeaseStore struct {
	mu      sync.RWMutex
	leases  map[string]Lease
	nowFunc func() time.Time
}

// NewLeaseStore creates a new LeaseStore.
func NewLeaseStore() *LeaseStore {
	return &LeaseStore{
		leases:  make(map[string]Lease),
		nowFunc: time.Now,
	}
}

func (s *LeaseStore) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc().UTC()
	}
	return time.Now().UTC()
}

// Grant stores or replaces the lease for l.MachineID.
func (s *LeaseStore) Grant(l Lease) (Lease, error) {
	l.MachineID = strings.TrimSpace(l.MachineID)
	if l.MachineID == "" {
		return Lease{}, errors.New("machine_id is required")
	}
	l.Phase = strings.TrimSpace(l.Phase)
	if l.Phase == "" {
		l.Phase = "default"
	}

	now := s.now()
	if l.CreatedAt.IsZero() {
		l.CreatedAt = now
	} else {
		l.CreatedAt = l.CreatedAt.UTC()
	}
	if l.ExpiresAt.IsZero() {
		l.ExpiresAt = now.Add(defaultLeaseTTL)
	} else {
		l.ExpiresAt = l.ExpiresAt.UTC()
	}

	stored := l.clone()
	s.mu.Lock()
	s.leases[stored.MachineID] = stored
	s.mu.Unlock()
	return stored.clone(), nil
}

// Revoke removes the lease for machineID, returning true if one existed.
func (s *LeaseStore) Revoke(machineID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.leases[machineID]; !ok {
		return false
	}
	delete(s.leases, machineID)
	return true
}

// Get returns the active lease for machineID if one exists and has not expired.
func (s *LeaseStore) Get(machineID string) (Lease, bool) {
	l, active, _ := s.GetState(machineID)
	return l, active
}

// GetState distinguishes between a missing lease and an expired lease so audit
// logs and error responses can report exact denial reasons.
func (s *LeaseStore) GetState(machineID string) (lease Lease, active bool, expired bool) {
	now := s.now()
	s.mu.RLock()
	l, ok := s.leases[machineID]
	s.mu.RUnlock()
	if !ok {
		return Lease{}, false, false
	}
	if l.IsExpired(now) {
		return l.clone(), false, true
	}
	return l.clone(), true, false
}

// List prunes expired leases and returns all active leases sorted by machine_id.
func (s *LeaseStore) List() []Lease {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Lease, 0, len(s.leases))
	for id, l := range s.leases {
		if l.IsExpired(now) {
			delete(s.leases, id)
			continue
		}
		out = append(out, l.clone())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].MachineID < out[j].MachineID
	})
	return out
}
