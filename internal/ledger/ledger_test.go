package ledger

import (
	"testing"
)

func find(tasks []Task, id string) Task {
	for _, t := range tasks {
		if t.ID == id {
			return t
		}
	}
	return Task{}
}

// Two nodes claiming the same pending task in the same gossip round must end
// up agreeing on exactly one owner, regardless of which side merges first.
func TestConcurrentClaimConverges(t *testing.T) {
	spec := Spec{Cmd: "go test ./..."}

	a := NewStore("node-aaa")
	b := NewStore("node-bbb")
	a.Submit("t1", spec)
	b.Merge(a.Snapshot())

	ca, ok := a.Claim(nil)
	if !ok {
		t.Fatal("node a failed to claim")
	}
	cb, ok := b.Claim(nil)
	if !ok {
		t.Fatal("node b failed to claim")
	}
	if ca.Version != cb.Version {
		t.Fatalf("expected a genuine conflict at equal versions, got %v and %v", ca.Version, cb.Version)
	}

	// Cross-gossip in both directions.
	a.Merge([]Task{cb})
	b.Merge([]Task{ca})

	got, want := find(a.Snapshot(), "t1"), find(b.Snapshot(), "t1")
	if got.Owner != want.Owner {
		t.Fatalf("replicas diverged: a=%q b=%q", got.Owner, want.Owner)
	}
	if got.Owner != "node-bbb" {
		t.Fatalf("tiebreak should favour the higher owner ID, got %q", got.Owner)
	}

	// The loser must be able to detect that it no longer holds the task.
	if a.Owns("t1", ca.Version) {
		t.Fatal("losing node still believes it owns the task")
	}
}

// The split-brain case: a node is declared dead and its task released, but the
// node was only partitioned and keeps reporting progress at the old epoch.
func TestReleasedTaskRejectsStaleOwner(t *testing.T) {
	worker := NewStore("node-worker")
	survivor := NewStore("node-survivor")

	worker.Submit("t1", Spec{Cmd: "make test"})
	survivor.Merge(worker.Snapshot())

	claimed, _ := worker.Claim(nil)
	survivor.Merge([]Task{claimed})
	running, _ := worker.Advance("t1", StateRunning, "")
	survivor.Merge([]Task{running})

	// Partition. The survivor reaps the worker and frees its task.
	released := survivor.ReleaseOwnedBy([]string{"node-worker"}, "declared dead")
	if len(released) != 1 || released[0].State != StatePending {
		t.Fatalf("expected one released pending task, got %+v", released)
	}
	if released[0].Version.Epoch != claimed.Version.Epoch+1 {
		t.Fatalf("release must bump the epoch, got %v", released[0].Version)
	}

	// A healthy node picks the work up again.
	reclaimed, ok := survivor.Claim(nil)
	if !ok {
		t.Fatal("released task was not claimable")
	}

	// Meanwhile the partitioned worker finished and gossips a success at the
	// stale epoch. It must lose.
	stale, _ := worker.Advance("t1", StateSucceeded, "finished on the wrong side")
	survivor.Merge([]Task{stale})

	final := find(survivor.Snapshot(), "t1")
	if final.Owner != "node-survivor" || final.State == StateSucceeded {
		t.Fatalf("stale result from a released owner was accepted: %+v", final)
	}
	if !survivor.Owns("t1", reclaimed.Version) {
		t.Fatal("survivor lost ownership of the task it legitimately reclaimed")
	}

	// And when the partition heals, the worker adopts the swarm's view.
	worker.Merge(survivor.Snapshot())
	if got := find(worker.Snapshot(), "t1"); got.Owner != "node-survivor" {
		t.Fatalf("worker did not converge after heal: %+v", got)
	}
	if worker.Owns("t1", claimed.Version) {
		t.Fatal("resurrected worker still thinks it owns the task")
	}
}

// A completed result must not be clobbered by a same-version claim.
func TestTerminalStateWinsTie(t *testing.T) {
	done := Task{ID: "t1", Version: Version{Epoch: 2}, State: StateSucceeded, Owner: "node-aaa"}
	claim := Task{ID: "t1", Version: Version{Epoch: 2}, State: StateClaimed, Owner: "node-zzz"}

	if !done.supersedes(claim) {
		t.Fatal("terminal result lost to a concurrent claim")
	}
	if claim.supersedes(done) {
		t.Fatal("claim wrongly beat a terminal result")
	}
}

// Merge must be idempotent and order-independent, or push/pull would flap.
func TestMergeIsIdempotentAndCommutative(t *testing.T) {
	older := Task{ID: "t1", Version: Version{Epoch: 1, Seq: 2}, State: StateRunning, Owner: "node-aaa"}
	newer := Task{ID: "t1", Version: Version{Epoch: 3}, State: StatePending}

	forward := NewStore("s")
	forward.Merge([]Task{older})
	forward.Merge([]Task{newer})

	backward := NewStore("s")
	backward.Merge([]Task{newer})
	backward.Merge([]Task{older})

	if find(forward.Snapshot(), "t1").Version != find(backward.Snapshot(), "t1").Version {
		t.Fatal("merge is not commutative")
	}
	if changed := forward.Merge([]Task{newer}); len(changed) != 0 {
		t.Fatalf("re-merging a known record reported %d changes", len(changed))
	}
}
