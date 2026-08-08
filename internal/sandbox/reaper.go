package sandbox

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/kushagrasingh/meshci/internal/ledger"
)

func ownerPID() string { return strconv.Itoa(os.Getpid()) }

// Reaper destroys containers MeshCI started that nothing is watching any more.
//
// There are two ways to be orphaned, and they need different answers:
//
//   - The node process died (crash, kill -9, power loss). Its deferred cleanup
//     never ran, and on restart the node has a brand-new random ID, so it cannot
//     recognise its own leftovers. Sweep() handles this by checking whether the
//     PID recorded on each container is still alive.
//
//   - The node is alive but lost the task — declared dead by gossip while
//     merely partitioned, so the swarm reassigned the work. Watch() handles this
//     by comparing running containers against the ledger.
//
// The first is why containers are labelled at all: cleanup has to be possible
// by a process with no memory of creating them.
type Reaper struct {
	Docker *Docker
	Store  *ledger.Store
	NodeID string
	Logger *slog.Logger
}

func managedFilter() filters.Args {
	return filters.NewArgs(filters.Arg("label", LabelManaged+"=true"))
}

// Sweep removes every MeshCI container whose owning process is gone. Run it at
// startup, before accepting any work.
func (r *Reaper) Sweep(ctx context.Context) (int, error) {
	list, err := r.Docker.Client.ContainerList(ctx, container.ListOptions{
		All:     true, // include exited ones; they hold disk, not just CPU
		Filters: managedFilter(),
	})
	if err != nil {
		return 0, err
	}

	var reaped int
	for _, c := range list {
		pidLabel := c.Labels[LabelOwnerPID]
		nodeLabel := c.Labels[LabelNodeID]

		// Our own containers from this very process are legitimately running.
		if nodeLabel == r.NodeID {
			continue
		}
		pid, err := strconv.Atoi(pidLabel)
		if err == nil && processAlive(pid) {
			// Another meshci node is running on this host and still owns it.
			// This is the common case during local multi-node testing.
			continue
		}

		r.Logger.Warn("reaping orphaned container",
			"id", c.ID[:12], "task", c.Labels[LabelTaskID], "state", c.State, "dead_owner_pid", pidLabel)
		if err := r.Docker.Client.ContainerRemove(ctx, c.ID, container.RemoveOptions{
			Force: true, RemoveVolumes: true,
		}); err != nil {
			r.Logger.Error("could not reap container", "id", c.ID[:12], "err", err)
			continue
		}
		reaped++
	}
	return reaped, nil
}

// Watch periodically kills containers for tasks this node no longer owns.
//
// The ownership watchdog in the scheduler already cancels the attempt, which
// tears the container down through the normal path. This is the backstop for
// when that path is wedged — a hung Docker API call, a goroutine blocked on a
// log stream — so a reassigned task cannot keep consuming this machine.
func (r *Reaper) Watch(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r.sweepDisowned(ctx)
	}
}

func (r *Reaper) sweepDisowned(ctx context.Context) {
	list, err := r.Docker.Client.ContainerList(ctx, container.ListOptions{Filters: managedFilter()})
	if err != nil {
		r.Logger.Debug("reaper list failed", "err", err)
		return
	}

	for _, c := range list {
		if c.Labels[LabelNodeID] != r.NodeID {
			continue
		}
		taskID := c.Labels[LabelTaskID]
		task, ok := r.Store.Get(taskID)
		if !ok {
			continue
		}

		// Still ours at the same epoch: leave it alone.
		epoch, _ := strconv.ParseUint(c.Labels[LabelEpoch], 10, 64)
		if task.Owner == r.NodeID && task.Version.Epoch == epoch {
			continue
		}

		r.Logger.Warn("killing container for a task we no longer own",
			"id", c.ID[:12], "task", taskID, "container_epoch", epoch, "ledger", task.String())
		if err := r.Docker.Client.ContainerRemove(ctx, c.ID, container.RemoveOptions{
			Force: true, RemoveVolumes: true,
		}); err != nil {
			r.Logger.Error("could not remove disowned container", "id", c.ID[:12], "err", err)
		}
	}
}

// processAlive reports whether a PID is currently running. Signal 0 performs
// the permission and existence checks without delivering anything.
//
// PIDs are recycled, so in principle this could see an unrelated process that
// inherited the number. The consequence is a container surviving one extra
// restart cycle rather than anything being destroyed wrongly, and the disowned
// sweep catches it either way — the conservative failure direction.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}
