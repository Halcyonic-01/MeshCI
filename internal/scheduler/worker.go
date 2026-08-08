package scheduler

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kushagrasingh/meshci/internal/cluster"
	"github.com/kushagrasingh/meshci/internal/ledger"
	"github.com/kushagrasingh/meshci/internal/transport"
)

// Worker is the work-stealing loop. Every node runs one; there is no
// dispatcher handing out assignments.
type Worker struct {
	ID      string
	Store   *ledger.Store
	Cluster *cluster.Cluster
	Sandbox transport.Sandbox
	Slots   int
	Logger  *slog.Logger
	// TLS is the swarm credential presented when dialling an origin.
	TLS *tls.Config

	// SettleDelay is how long to wait after claiming before committing to
	// execution, giving a competing claim time to gossip in and win.
	SettleDelay time.Duration
	// PollInterval is how often an idle worker looks for stealable work.
	PollInterval time.Duration

	active atomic.Int64
	wg     sync.WaitGroup
}

func (w *Worker) defaults() {
	if w.Logger == nil {
		w.Logger = slog.Default()
	}
	if w.Slots <= 0 {
		w.Slots = 1
	}
	if w.SettleDelay == 0 {
		w.SettleDelay = 600 * time.Millisecond
	}
	if w.PollInterval == 0 {
		w.PollInterval = 250 * time.Millisecond
	}
}

// Run steals and executes work until ctx is cancelled, then waits for
// in-flight tasks to unwind.
func (w *Worker) Run(ctx context.Context) {
	w.defaults()
	defer w.wg.Wait()

	ticker := time.NewTicker(w.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		for int(w.active.Load()) < w.Slots {
			t, ok := w.steal()
			if !ok {
				break
			}
			w.active.Add(1)
			w.Cluster.SetLoad(int(w.active.Load()))

			w.wg.Add(1)
			go func(t ledger.Task) {
				defer w.wg.Done()
				defer func() {
					w.active.Add(-1)
					w.Cluster.SetLoad(int(w.active.Load()))
				}()
				w.execute(ctx, t)
			}(t)
		}
	}
}

// steal takes a pending task, preferring work this node can run on its own CPU
// architecture. Only if there is nothing native left does it accept an emulated
// task — running linux/amd64 under Rosetta on an M4, or worse, linux/arm64
// under qemu on an Intel box, is several times slower, so it is a last resort
// rather than a default.
func (w *Worker) steal() (ledger.Task, bool) {
	meta := w.Cluster.Meta()

	// A task is only runnable while its origin is reachable, because the
	// origin is the only node holding the source tree. Claiming work we cannot
	// fetch would just churn the ledger.
	reachable := func(s ledger.Spec) bool {
		_, ok := w.Cluster.RunnerAddr(s.Origin)
		return ok
	}

	if t, ok := w.Store.Claim(func(s ledger.Spec) bool {
		return reachable(s) && meta.CanRunNatively(s.Platform)
	}); ok {
		return t, true
	}
	return w.Store.Claim(reachable)
}

func (w *Worker) execute(ctx context.Context, t ledger.Task) {
	log := w.Logger.With("task", t.ID, "version", t.Version.String())

	// Claiming is optimistic: two nodes can grab the same pending task in the
	// same gossip round. Pause long enough for the competing claim to arrive
	// and for the deterministic tiebreak to resolve, then check whether we
	// actually still hold it. Jitter keeps repeat collisions from syncing up.
	jitter := time.Duration(rand.Int63n(int64(w.SettleDelay / 2)))
	select {
	case <-ctx.Done():
		return
	case <-time.After(w.SettleDelay + jitter):
	}

	if !w.Store.Owns(t.ID, t.Version) {
		log.Info("claim lost during settle, backing off")
		return
	}

	addr, ok := w.Cluster.RunnerAddr(t.Spec.Origin)
	if !ok {
		w.release(t, "origin unreachable")
		log.Warn("origin went away before we could fetch the workspace")
		return
	}

	// Cancel execution the instant we stop owning the task. That covers the
	// partition case: we get declared dead, the swarm reassigns our work, and
	// we must not keep burning CPU on a job someone else now owns.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go w.watchOwnership(runCtx, t, cancel)

	if _, ok := w.Store.Advance(t.ID, ledger.StateRunning, ""); !ok {
		log.Info("ownership gone before start")
		return
	}
	log.Info("executing", "cmd", t.Spec.Cmd, "platform", w.platformFor(t), "origin", addr)

	attempt := &transport.Attempt{
		WorkerID: w.ID,
		Task:     t,
		Platform: w.platformFor(t),
		Sandbox:  w.Sandbox,
		Logger:   w.Logger,
		TLS:      w.TLS,
	}
	exitCode, err := attempt.Execute(runCtx, addr)

	// Re-check before reporting. If we were released mid-run, the ledger has
	// already moved to a higher epoch and Advance will refuse — which is
	// exactly right, since another node is redoing this work and our result can
	// no longer be trusted.
	if !w.Store.Owns(t.ID, t.Version) {
		log.Warn("task was reassigned mid-execution, discarding result")
		return
	}

	switch {
	case errors.Is(err, transport.ErrRevoked):
		log.Warn("attempt revoked by origin")
	case err != nil:
		// An infrastructure failure, not a test failure. Put the task back so
		// another node can try, rather than burning the attempt.
		w.release(t, err.Error())
		log.Error("attempt failed, returning task to the pool", "err", err)
	case exitCode == 0:
		w.Store.Advance(t.ID, ledger.StateSucceeded, "")
		log.Info("task succeeded")
	default:
		w.Store.Advance(t.ID, ledger.StateFailed, fmt.Sprintf("exit code %d", exitCode))
		log.Warn("task failed", "exit_code", exitCode)
	}
}

// release hands a task we hold back to the pending pool at a new epoch, so a
// straggling attempt of our own cannot later report against it.
func (w *Worker) release(t ledger.Task, reason string) {
	if !w.Store.Owns(t.ID, t.Version) {
		return
	}
	w.Store.ReleaseOwnedBy([]string{w.ID}, reason)
}

func (w *Worker) watchOwnership(ctx context.Context, t ledger.Task, cancel context.CancelFunc) {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !w.Store.Owns(t.ID, t.Version) {
				cancel()
				return
			}
		}
	}
}

// platformFor reports the platform this task will actually execute under, and
// whether that requires emulation. Milestone 4 passes this to the Docker SDK.
func (w *Worker) platformFor(t ledger.Task) string {
	meta := w.Cluster.Meta()
	if t.Spec.Platform == "" || t.Spec.Platform == meta.NativePlatform() {
		return meta.NativePlatform()
	}
	return t.Spec.Platform
}
