package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	"github.com/kabirrajsingh/kiln/internal/pipeline"
)

// Violation describes a single policy violation triggered by a net-new FlightEvent.
type Violation struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	EventSeq uint64 `json:"event_seq"`
	Comm     string `json:"comm,omitempty"`
	Target   string `json:"target,omitempty"`
	Detail   string `json:"detail"`
}

// Verdict summarizes the outcome of evaluating a post-run flight log against a baseline.
type Verdict struct {
	Passed        bool        `json:"passed"`
	Violations    []Violation `json:"violations,omitempty"`
	BaselineCount int         `json:"baseline_count"`
	PostCount     int         `json:"post_count"`
	NetNewCount   int         `json:"net_new_count"`
}

type flightEventKey struct {
	kind       string
	pathOrAddr string
	port       uint32
	signal     int32
}

// fatalSignals enumerates process-terminating/fatal signals monitored when
// DenyFatalSignals is enabled. Signal 0 (probe) and SIGURG (23, Go async
// preemption) are intentionally excluded.
var fatalSignals = map[int32]string{
	2:  "SIGINT",
	4:  "SIGILL",
	6:  "SIGABRT",
	7:  "SIGBUS",
	8:  "SIGFPE",
	9:  "SIGKILL",
	11: "SIGSEGV",
	15: "SIGTERM",
}

// EvaluateFlightLog multiset-subtracts baseline from after keyed by
// (strings.ToUpper(kind), path_or_addr, port, signal) and evaluates configured
// policy rules against only the net-new events.
func EvaluateFlightLog(cfg pipeline.PolicyConfig, baseline, after []*guestv1.FlightEvent) Verdict {
	baseCounts := make(map[flightEventKey]int, len(baseline))
	verdict := Verdict{}

	for _, ev := range baseline {
		if ev == nil {
			continue
		}
		verdict.BaselineCount++
		baseCounts[eventKey(ev)]++
	}

	var allowedPrefixes []netip.Prefix
	if cfg.DenyUnexpectedConnect {
		allowedPrefixes = make([]netip.Prefix, 0, len(cfg.AllowedConnectCIDRs))
		for _, raw := range cfg.AllowedConnectCIDRs {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				allowedPrefixes = append(allowedPrefixes, p)
			}
		}
	}

	for _, ev := range after {
		if ev == nil {
			continue
		}
		verdict.PostCount++

		key := eventKey(ev)
		if baseCounts[key] > 0 {
			baseCounts[key]--
			continue
		}
		verdict.NetNewCount++

		target := ev.GetPathOrAddr()
		switch key.kind {
		case "EXECVE":
			if len(cfg.AllowedExecPrefixes) > 0 && target != "" && !hasAnyPrefix(target, cfg.AllowedExecPrefixes) {
				verdict.Violations = append(verdict.Violations, Violation{
					Rule:     "unexpected_exec",
					Severity: "high",
					EventSeq: ev.GetSeq(),
					Comm:     ev.GetComm(),
					Target:   target,
					Detail:   fmt.Sprintf("exec target %q does not match allowed prefixes", target),
				})
			}

		case "FILE_WRITE":
			if len(cfg.AllowedWritePrefixes) > 0 && target != "" && !hasAnyPrefix(target, cfg.AllowedWritePrefixes) {
				verdict.Violations = append(verdict.Violations, Violation{
					Rule:     "unauthorized_write",
					Severity: "high",
					EventSeq: ev.GetSeq(),
					Comm:     ev.GetComm(),
					Target:   target,
					Detail:   fmt.Sprintf("write target %q does not match allowed prefixes", target),
				})
			}

		case "CONNECT_ATTEMPT", "CONNECT_RESULT":
			if !cfg.DenyUnexpectedConnect || target == "" {
				continue
			}
			addr, err := netip.ParseAddr(target)
			if err != nil {
				continue
			}
			if !addrAllowed(addr, allowedPrefixes) {
				detail := fmt.Sprintf("connect to %s is outside allowed CIDRs", target)
				if port := ev.GetPort(); port > 0 {
					detail = fmt.Sprintf("connect to %s:%d is outside allowed CIDRs", target, port)
				}
				verdict.Violations = append(verdict.Violations, Violation{
					Rule:     "unauthorized_connect",
					Severity: "critical",
					EventSeq: ev.GetSeq(),
					Comm:     ev.GetComm(),
					Target:   target,
					Detail:   detail,
				})
			}

		case "SIGNAL", "KILL":
			if !cfg.DenyFatalSignals {
				continue
			}
			sig := ev.GetSignal()
			if sigName, isFatal := fatalSignals[sig]; isFatal {
				verdict.Violations = append(verdict.Violations, Violation{
					Rule:     "fatal_signal",
					Severity: "high",
					EventSeq: ev.GetSeq(),
					Comm:     ev.GetComm(),
					Target:   target,
					Detail:   fmt.Sprintf("received fatal signal %s (%d)", sigName, sig),
				})
			}
		}
	}

	verdict.Passed = len(verdict.Violations) == 0
	return verdict
}

func eventKey(ev *guestv1.FlightEvent) flightEventKey {
	return flightEventKey{
		kind:       strings.ToUpper(ev.GetKind()),
		pathOrAddr: ev.GetPathOrAddr(),
		port:       ev.GetPort(),
		signal:     ev.GetSignal(),
	}
}

func hasAnyPrefix(target string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if strings.HasPrefix(target, p) {
			return true
		}
	}
	return false
}

func addrAllowed(addr netip.Addr, allowed []netip.Prefix) bool {
	unmapped := addr.Unmap()
	for _, p := range allowed {
		if p.Contains(addr) || (addr.Is4In6() && p.Contains(unmapped)) {
			return true
		}
	}
	return false
}

// CheckReproducibleArtifacts verifies that all shards produced identical artifact
// path sets and SHA-256 digests, comparing sorted shard indices deterministically.
func CheckReproducibleArtifacts(shardArtifacts map[int]map[string]string) (reproducible bool, sharedHashes map[string]string, divergences []string) {
	if len(shardArtifacts) == 0 {
		return true, nil, nil
	}

	indices := make([]int, 0, len(shardArtifacts))
	pathSet := make(map[string]struct{})
	for idx, artifacts := range shardArtifacts {
		indices = append(indices, idx)
		for p := range artifacts {
			pathSet[p] = struct{}{}
		}
	}
	sort.Ints(indices)

	paths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	refIdx := indices[0]
	ref := shardArtifacts[refIdx]

	for _, p := range paths {
		refHash, refOK := ref[p]
		allMatch := refOK
		for _, idx := range indices[1:] {
			gotHash, gotOK := shardArtifacts[idx][p]
			switch {
			case refOK && !gotOK:
				allMatch = false
				divergences = append(divergences, fmt.Sprintf("artifact %q missing on shard %d (shard %d=%s)", p, idx, refIdx, refHash))
			case !refOK && gotOK:
				allMatch = false
				divergences = append(divergences, fmt.Sprintf("artifact %q missing on shard %d (shard %d=%s)", p, refIdx, idx, gotHash))
			case refOK && gotOK && gotHash != refHash:
				allMatch = false
				divergences = append(divergences, fmt.Sprintf("artifact %q digest mismatch: shard %d=%s, shard %d=%s", p, refIdx, refHash, idx, gotHash))
			}
		}
		if allMatch {
			if sharedHashes == nil {
				sharedHashes = make(map[string]string, len(paths))
			}
			sharedHashes[p] = refHash
		}
	}

	return len(divergences) == 0, sharedHashes, divergences
}
