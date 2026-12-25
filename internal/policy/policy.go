package policy

import (
	"fmt"
	"net/netip"
	"path"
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

// FlightLogSnapshot captures flight-log events alongside recorder liveness and drop counters.
type FlightLogSnapshot struct {
	Events  []*guestv1.FlightEvent
	Active  bool
	Dropped uint64
}

// EvaluateFlightLog evaluates post-step flight events against a baseline.
// When sequence numbers are populated (maxBaseSeq > 0), evaluation is strictly
// gated on ev.GetSeq() > maxBaseSeq; legacy all-zero-seq synthetic logs fall back
// to multiset subtraction keyed by (strings.ToUpper(kind), path_or_addr, port, signal).
// Path traversal ("..") and relative paths are always rejected for EXECVE/FILE_WRITE.
func EvaluateFlightLog(cfg pipeline.PolicyConfig, baseline, after []*guestv1.FlightEvent) Verdict {
	return evaluateFlightLog(
		cfg,
		FlightLogSnapshot{Events: baseline, Active: true},
		FlightLogSnapshot{Events: after, Active: true},
		false,
	)
}

// EvaluateFlightLogStrict evaluates post-step flight events against baseline and
// fails closed when telemetry is inactive, events were dropped, or a sequence gap
// occurred between baseline and post-step snapshots.
func EvaluateFlightLogStrict(cfg pipeline.PolicyConfig, base, post FlightLogSnapshot) Verdict {
	return evaluateFlightLog(cfg, base, post, true)
}

func evaluateFlightLog(cfg pipeline.PolicyConfig, base, post FlightLogSnapshot, strictTelemetry bool) Verdict {
	verdict := Verdict{}
	baseCounts := make(map[flightEventKey]int, len(base.Events))

	var maxBaseSeq uint64
	allZeroSeq := true
	for _, ev := range base.Events {
		if ev == nil {
			continue
		}
		verdict.BaselineCount++
		baseCounts[eventKey(ev)]++
		if seq := ev.GetSeq(); seq > 0 {
			allZeroSeq = false
			if seq > maxBaseSeq {
				maxBaseSeq = seq
			}
		}
	}

	var minPostSeq uint64
	hasPostSeq := false
	for _, ev := range post.Events {
		if ev == nil {
			continue
		}
		if seq := ev.GetSeq(); seq > 0 {
			allZeroSeq = false
			if !hasPostSeq || seq < minPostSeq {
				minPostSeq = seq
				hasPostSeq = true
			}
		}
	}

	if strictTelemetry {
		if !post.Active {
			verdict.Violations = append(verdict.Violations, Violation{
				Rule:     "telemetry_inactive",
				Severity: "critical",
				Detail:   "eBPF flight recorder is not active at post-step evaluation",
			})
		}
		if post.Dropped > base.Dropped {
			verdict.Violations = append(verdict.Violations, Violation{
				Rule:     "telemetry_dropped",
				Severity: "critical",
				Detail:   fmt.Sprintf("eBPF flight recorder dropped %d event(s) (baseline=%d, post=%d)", post.Dropped-base.Dropped, base.Dropped, post.Dropped),
			})
		}
		if len(post.Events) > 0 && maxBaseSeq > 0 && hasPostSeq && minPostSeq > maxBaseSeq+1 {
			verdict.Violations = append(verdict.Violations, Violation{
				Rule:     "telemetry_gap",
				Severity: "critical",
				EventSeq: minPostSeq,
				Detail:   fmt.Sprintf("flight-log sequence gap detected between baseline max seq %d and post min seq %d", maxBaseSeq, minPostSeq),
			})
		}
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

	for _, ev := range post.Events {
		if ev == nil {
			continue
		}
		verdict.PostCount++

		key := eventKey(ev)
		switch {
		case maxBaseSeq > 0:
			if ev.GetSeq() <= maxBaseSeq {
				continue
			}
		case allZeroSeq:
			if baseCounts[key] > 0 {
				baseCounts[key]--
				continue
			}
		}
		verdict.NetNewCount++

		target := ev.GetPathOrAddr()
		switch key.kind {
		case "EXECVE":
			if len(cfg.AllowedExecPrefixes) > 0 && target != "" {
				if ok, reason := checkAllowedPath(target, cfg.AllowedExecPrefixes); !ok {
					verdict.Violations = append(verdict.Violations, Violation{
						Rule:     "unexpected_exec",
						Severity: "high",
						EventSeq: ev.GetSeq(),
						Comm:     ev.GetComm(),
						Target:   target,
						Detail:   fmt.Sprintf("exec %s", reason),
					})
				}
			}

		case "FILE_WRITE":
			if len(cfg.AllowedWritePrefixes) > 0 && target != "" {
				if ok, reason := checkAllowedPath(target, cfg.AllowedWritePrefixes); !ok {
					verdict.Violations = append(verdict.Violations, Violation{
						Rule:     "unauthorized_write",
						Severity: "high",
						EventSeq: ev.GetSeq(),
						Comm:     ev.GetComm(),
						Target:   target,
						Detail:   fmt.Sprintf("write %s", reason),
					})
				}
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

func checkAllowedPath(target string, prefixes []string) (bool, string) {
	if !strings.HasPrefix(target, "/") {
		return false, fmt.Sprintf("target %q is not an absolute path", target)
	}
	for _, seg := range strings.Split(target, "/") {
		if seg == ".." {
			return false, fmt.Sprintf("target %q contains path traversal segment \"..\"", target)
		}
	}
	cleaned := path.Clean(target)
	for _, rawPrefix := range prefixes {
		if strings.TrimSpace(rawPrefix) == "" {
			continue
		}
		if rawPrefix == "/" {
			return true, ""
		}
		if strings.HasSuffix(rawPrefix, "/") {
			trimmed := path.Clean(strings.TrimSuffix(rawPrefix, "/"))
			if trimmed == "/" || cleaned == trimmed || strings.HasPrefix(cleaned, trimmed+"/") {
				return true, ""
			}
			continue
		}
		cleanPrefix := path.Clean(rawPrefix)
		if cleanPrefix == "/" || cleaned == cleanPrefix || strings.HasPrefix(cleaned, cleanPrefix+"/") {
			return true, ""
		}
	}
	return false, fmt.Sprintf("target %q does not match allowed prefixes", target)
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
		return false, nil, []string{"no shard artifact maps collected"}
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

// CheckReproducibleArtifactsStrict verifies shard coverage and digest agreement
// across expectedShards, optionally requiring at least one reproducible artifact.
func CheckReproducibleArtifactsStrict(shardArtifacts map[int]map[string]string, expectedShards int, requireNonEmpty bool) (reproducible bool, sharedHashes map[string]string, divergences []string) {
	if len(shardArtifacts) == 0 {
		return false, nil, []string{"no shard artifact maps collected"}
	}
	if expectedShards > 0 && len(shardArtifacts) < expectedShards {
		divergences = append(divergences, fmt.Sprintf("collected artifact maps from %d shard(s), expected %d", len(shardArtifacts), expectedShards))
	}
	ok, shared, innerDivs := CheckReproducibleArtifacts(shardArtifacts)
	divergences = append(divergences, innerDivs...)
	if requireNonEmpty && ok && len(shared) == 0 {
		divergences = append(divergences, "no reproducible artifacts collected across shards")
	}
	return ok && len(divergences) == 0, shared, divergences
}
