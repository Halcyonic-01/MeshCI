package ledger

import (
	"fmt"
	"time"
)

// State is where a task sits in its lifecycle. Only Pending tasks are
// claimable; Succeeded and Failed are terminal.
type State string

const (
	StatePending   State = "pending"
	StateClaimed   State = "claimed"
	StateRunning   State = "running"
	StateSucceeded State = "succeeded"
	StateFailed    State = "failed"
)

func (s State) Terminal() bool {
	return s == StateSucceeded || s == StateFailed
}

// Version orders concurrent updates to the same task across the swarm.
//
// Epoch counts *ownership changes*: it is bumped only when a task is claimed
// or forcibly released. Seq counts progress reported by the current owner
// (claimed -> running -> succeeded) and resets with each new epoch.
//
// The split of the two is what makes the split-brain case safe. When a node
// dies mid-execution we release its task at Epoch+1. If that node was merely
// partitioned and later rejoins still insisting the task is Running, its
// update carries the stale epoch and loses the merge unconditionally — no
// clock comparison, no wall-time skew to reason about.
type Version struct {
	Epoch uint64 `json:"epoch"`
	Seq   uint64 `json:"seq"`
}

// After reports whether v supersedes other.
func (v Version) After(other Version) bool {
	if v.Epoch != other.Epoch {
		return v.Epoch > other.Epoch
	}
	return v.Seq > other.Seq
}

func (v Version) String() string { return fmt.Sprintf("e%d.s%d", v.Epoch, v.Seq) }

// Spec is the immutable description of work. It never changes after the task
// is submitted, so it takes no part in conflict resolution.
type Spec struct {
	Repo string `json:"repo"`
	Cmd  string `json:"cmd"`
	// Image is the container image the task runs in. Empty means the executing
	// node's configured default.
	Image string `json:"image,omitempty"`
	// Origin is the node ID that submitted the task and holds the source tree.
	// Whoever steals the task dials this node to pull the workspace, so a task
	// is only runnable while its origin is reachable.
	Origin string `json:"origin"`
	// Platform pins the task to an OCI platform ("linux/amd64") when the work
	// is architecture-sensitive — a release build, a cgo target. Empty means
	// arch-agnostic, and the scheduler is free to run it natively anywhere.
	Platform string `json:"platform,omitempty"`
}

// Task is one replicated ledger entry. Every field below Spec is mutable and
// converges via Merge.
type Task struct {
	ID   string `json:"id"`
	Spec Spec   `json:"spec"`

	Version Version `json:"version"`
	State   State   `json:"state"`
	Owner   string  `json:"owner,omitempty"` // node ID currently responsible

	UpdatedAt time.Time `json:"updated_at"`
	Attempts  int       `json:"attempts"`
	Note      string    `json:"note,omitempty"` // why it was last released, exit error, etc.
}

// supersedes decides which of two observations of the same task survives.
// Both sides run this and must reach the same answer, so every tiebreak is
// deterministic and derived only from the records themselves.
func (t Task) supersedes(other Task) bool {
	if t.Version.After(other.Version) {
		return true
	}
	if other.Version.After(t.Version) {
		return false
	}

	// Identical versions. This happens when two nodes claim the same pending
	// task in the same gossip round: both write Epoch+1, Seq 0.
	if t.State.Terminal() != other.State.Terminal() {
		// A finished result is worth more than an in-flight claim at the same
		// version — never throw away completed work.
		return t.State.Terminal()
	}
	// Break the remaining tie on owner ID. Arbitrary but stable, which is all
	// that is required: every node picks the same winner, and the loser sees
	// its claim evaporate on the next merge and gives up the task.
	return t.Owner > other.Owner
}

// Claimable reports whether this node may attempt to steal the task.
func (t Task) Claimable() bool {
	return t.State == StatePending && t.Owner == ""
}

func (t Task) String() string {
	owner := t.Owner
	if owner == "" {
		owner = "-"
	}
	if len(owner) > 8 {
		owner = owner[:8]
	}
	return fmt.Sprintf("%s %s owner=%s %s try=%d", t.ID, t.State, owner, t.Version, t.Attempts)
}
