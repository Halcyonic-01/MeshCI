package ledger

import (
	"sync"
	"time"
)

// Store is the gossip-replicated task ledger. There is no leader and no
// authoritative copy: every node holds a full replica, mutates it locally,
// and lets Merge reconcile. Convergence comes from Task.supersedes being a
// total, deterministic order — the same two records merge to the same winner
// on every node regardless of arrival order.
type Store struct {
	mu    sync.RWMutex
	self  string
	tasks map[string]Task

	// OnChange fires for every locally-originated mutation so the transport
	// can gossip it immediately instead of waiting for the next push/pull.
	// It must not call back into the Store.
	OnChange func(Task)
}

func NewStore(selfID string) *Store {
	return &Store{self: selfID, tasks: make(map[string]Task)}
}

func (s *Store) emit(t Task) {
	if s.OnChange != nil {
		s.OnChange(t)
	}
}

// Submit adds new work. Any node may submit; the entry gossips outward from
// wherever it was created.
func (s *Store) Submit(id string, spec Spec) Task {
	if spec.Origin == "" {
		spec.Origin = s.self
	}
	t := Task{
		ID:        id,
		Spec:      spec,
		Version:   Version{Epoch: 1},
		State:     StatePending,
		UpdatedAt: time.Now().UTC(),
	}

	s.mu.Lock()
	s.tasks[id] = t
	s.mu.Unlock()

	s.emit(t)
	return t
}

// Claim optimistically takes ownership of one pending task this node can run.
//
// This is deliberately not a lock. Two nodes can claim the same task in the
// same gossip round; both write Epoch+1 and the loser finds out on the next
// merge. The caller must therefore confirm ownership after letting gossip
// settle (see scheduler.Worker) before doing anything expensive or
// side-effecting.
func (s *Store) Claim(runnable func(Spec) bool) (Task, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, t := range s.tasks {
		if !t.Claimable() || (runnable != nil && !runnable(t.Spec)) {
			continue
		}
		t.Version = Version{Epoch: t.Version.Epoch + 1}
		t.State = StateClaimed
		t.Owner = s.self
		t.Attempts++
		t.UpdatedAt = time.Now().UTC()
		t.Note = ""
		s.tasks[t.ID] = t

		defer s.emit(t)
		return t, true
	}
	return Task{}, false
}

// Advance reports progress on a task this node owns. It fails if ownership
// moved on — which is exactly what happens after a partition heals and the
// swarm has already reassigned the work elsewhere.
func (s *Store) Advance(id string, state State, note string) (Task, bool) {
	s.mu.Lock()
	cur, ok := s.tasks[id]
	if !ok || cur.Owner != s.self {
		s.mu.Unlock()
		return Task{}, false
	}
	cur.Version.Seq++
	cur.State = state
	cur.Note = note
	cur.UpdatedAt = time.Now().UTC()
	if state.Terminal() {
		cur.Owner = s.self // keep attribution on the record
	}
	s.tasks[id] = cur
	s.mu.Unlock()

	s.emit(cur)
	return cur, true
}

// Owns reports whether this node still holds the task at the given version.
// The version check matters: if we were released and re-claimed the same task
// later, the old execution goroutine must not be fooled into continuing.
func (s *Store) Owns(id string, v Version) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[id]
	return ok && t.Owner == s.self && t.Version.Epoch == v.Epoch
}

// ReleaseOwnedBy returns every unfinished task owned by the given nodes to the
// pending pool. This is the split-brain recovery path: memberlist declares a
// node dead, and its in-flight work becomes stealable again within one gossip
// round.
//
// The Epoch bump is the safety mechanism. The released node may still be alive
// on the other side of a partition, happily running the task and gossiping
// about it — every one of those updates carries the old epoch and will be
// discarded by every node that has seen the release.
func (s *Store) ReleaseOwnedBy(nodeIDs []string, reason string) []Task {
	dead := make(map[string]struct{}, len(nodeIDs))
	for _, id := range nodeIDs {
		dead[id] = struct{}{}
	}

	s.mu.Lock()
	var released []Task
	for id, t := range s.tasks {
		if _, isDead := dead[t.Owner]; !isDead || t.State.Terminal() {
			continue
		}
		t.Version = Version{Epoch: t.Version.Epoch + 1}
		t.State = StatePending
		t.Owner = ""
		t.Note = reason
		t.UpdatedAt = time.Now().UTC()
		s.tasks[id] = t
		released = append(released, t)
	}
	s.mu.Unlock()

	for _, t := range released {
		s.emit(t)
	}
	return released
}

// Merge folds remote records into the local replica and returns those that
// actually changed something. Used for both incremental broadcasts and the
// full-state push/pull that heals a partition.
func (s *Store) Merge(remote []Task) []Task {
	s.mu.Lock()
	defer s.mu.Unlock()

	var changed []Task
	for _, r := range remote {
		cur, ok := s.tasks[r.ID]
		if ok && !r.supersedes(cur) {
			continue
		}
		s.tasks[r.ID] = r
		changed = append(changed, r)
	}
	return changed
}

// Get returns a single task record.
func (s *Store) Get(id string) (Task, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[id]
	return t, ok
}

// Snapshot returns the full replica, for push/pull and for display.
func (s *Store) Snapshot() []Task {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Task, 0, len(s.tasks))
	for _, t := range s.tasks {
		out = append(out, t)
	}
	return out
}

// Stats counts tasks by state.
func (s *Store) Stats() map[State]int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make(map[State]int, 5)
	for _, t := range s.tasks {
		out[t.State]++
	}
	return out
}
