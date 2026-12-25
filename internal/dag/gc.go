package dag

import (
	"context"
	"fmt"
	"sort"
)

// GCOptions controls retention roots for CoW-lineage-safe garbage collection.
type GCOptions struct {
	// KeepRecent retains the top N non-failure nodes ordered by last_used_at DESC.
	KeepRecent int
	// KeepFailures retains all nodes marked is_failure=1.
	KeepFailures bool
	// KeepPinned retains all nodes marked pinned=1.
	KeepPinned bool
}

// GCPlan describes the deterministic retention and deletion plan computed by PlanGC.
// RemoveKeys, RemovePoints, and RemoveDisks are ordered child-before-parent
// (deepest lineage depth first) so deleting them never violates CoW parent order.
type GCPlan struct {
	KeepKeys     []string
	RemovePoints []string
	RemoveDisks  []string
	RemoveKeys   []string
}

// PlanGC computes a CoW-lineage-safe garbage collection plan without mutating
// the store or deleting remote Points.
//
// Roots are marked from (1) pinned nodes when KeepPinned is true, (2) failure
// nodes when KeepFailures is true, and (3) the top KeepRecent non-failure nodes
// ordered by last_used_at DESC. Every ancestor along parent_key is then
// transitively marked so no live Point's CoW parent is ever scheduled for removal.
// Any PointID or BootDiskID still referenced by a kept node is also excluded
// from RemovePoints / RemoveDisks.
func (s *Store) PlanGC(ctx context.Context, opts GCOptions) (*GCPlan, error) {
	if opts.KeepRecent < 0 {
		return nil, fmt.Errorf("plan gc: KeepRecent must be >= 0, got %d", opts.KeepRecent)
	}

	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("plan gc: %w", err)
	}

	byKey := make(map[string]*DAGNode, len(nodes))
	var nonFailures []*DAGNode
	for _, n := range nodes {
		byKey[n.CacheKey] = n
		if !n.IsFailure {
			nonFailures = append(nonFailures, n)
		}
	}

	keep := make(map[string]bool)
	queue := make([]string, 0)
	mark := func(key string) {
		if !keep[key] {
			keep[key] = true
			queue = append(queue, key)
		}
	}

	// 1. Pinned and failure roots.
	for _, n := range nodes {
		if opts.KeepPinned && n.Pinned {
			mark(n.CacheKey)
		}
		if opts.KeepFailures && n.IsFailure {
			mark(n.CacheKey)
		}
	}

	// 2. Top KeepRecent non-failure nodes by last_used_at DESC (deterministic tie-break).
	if opts.KeepRecent > 0 && len(nonFailures) > 0 {
		sort.Slice(nonFailures, func(i, j int) bool {
			if nonFailures[i].LastUsedAt != nonFailures[j].LastUsedAt {
				return nonFailures[i].LastUsedAt > nonFailures[j].LastUsedAt
			}
			if nonFailures[i].CreatedAt != nonFailures[j].CreatedAt {
				return nonFailures[i].CreatedAt > nonFailures[j].CreatedAt
			}
			return nonFailures[i].CacheKey < nonFailures[j].CacheKey
		})
		limit := opts.KeepRecent
		if limit > len(nonFailures) {
			limit = len(nonFailures)
		}
		for i := 0; i < limit; i++ {
			mark(nonFailures[i].CacheKey)
		}
	}

	// 3. Transitively follow parent_key from every marked root to protect CoW lineage.
	// Using a queue with mark() checking keep[key] prevents infinite loops on cycles.
	for len(queue) > 0 {
		currKey := queue[0]
		queue = queue[1:]
		curr, ok := byKey[currKey]
		if !ok || curr.ParentKey == "" {
			continue
		}
		if _, parentExists := byKey[curr.ParentKey]; parentExists {
			mark(curr.ParentKey)
		}
	}

	// Compute lineage depth for every node (cycle-safe).
	depth := make(map[string]int, len(byKey))
	visiting := make(map[string]bool)
	var nodeDepth func(key string) int
	nodeDepth = func(key string) int {
		if d, ok := depth[key]; ok {
			return d
		}
		if visiting[key] {
			// Break any malformed cycle safely.
			return 0
		}
		visiting[key] = true
		d := 0
		if n, ok := byKey[key]; ok && n.ParentKey != "" {
			if _, parentExists := byKey[n.ParentKey]; parentExists {
				d = nodeDepth(n.ParentKey) + 1
			}
		}
		delete(visiting, key)
		depth[key] = d
		return d
	}
	for key := range byKey {
		nodeDepth(key)
	}

	plan := &GCPlan{}
	keepPoints := make(map[string]struct{})
	keepDisks := make(map[string]struct{})
	var removeNodes []*DAGNode

	for _, n := range nodes {
		if keep[n.CacheKey] {
			plan.KeepKeys = append(plan.KeepKeys, n.CacheKey)
			if n.PointID != "" {
				keepPoints[n.PointID] = struct{}{}
			}
			if n.BootDiskID != "" {
				keepDisks[n.BootDiskID] = struct{}{}
			}
		} else {
			removeNodes = append(removeNodes, n)
		}
	}

	sort.Strings(plan.KeepKeys)

	// Sort unreachable nodes in safe child-before-parent topological order (deepest first).
	sort.Slice(removeNodes, func(i, j int) bool {
		di, dj := depth[removeNodes[i].CacheKey], depth[removeNodes[j].CacheKey]
		if di != dj {
			return di > dj
		}
		if removeNodes[i].LastUsedAt != removeNodes[j].LastUsedAt {
			return removeNodes[i].LastUsedAt < removeNodes[j].LastUsedAt
		}
		return removeNodes[i].CacheKey < removeNodes[j].CacheKey
	})

	seenPoints := make(map[string]struct{})
	seenDisks := make(map[string]struct{})
	for _, n := range removeNodes {
		plan.RemoveKeys = append(plan.RemoveKeys, n.CacheKey)
		if n.PointID != "" {
			if _, protected := keepPoints[n.PointID]; !protected {
				if _, added := seenPoints[n.PointID]; !added {
					seenPoints[n.PointID] = struct{}{}
					plan.RemovePoints = append(plan.RemovePoints, n.PointID)
				}
			}
		}
		if n.BootDiskID != "" {
			if _, protected := keepDisks[n.BootDiskID]; !protected {
				if _, added := seenDisks[n.BootDiskID]; !added {
					seenDisks[n.BootDiskID] = struct{}{}
					plan.RemoveDisks = append(plan.RemoveDisks, n.BootDiskID)
				}
			}
		}
	}

	return plan, nil
}
