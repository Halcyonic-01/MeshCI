package cluster

import (
	"encoding/json"

	"github.com/hashicorp/memberlist"
	"github.com/kushagrasingh/meshci/internal/ledger"
)

// wire is the envelope for every user message we push through gossip. Only
// task records travel this way today; the tag leaves room for log-offset or
// capacity messages later without a flag day.
type wire struct {
	Kind  string        `json:"k"`
	Tasks []ledger.Task `json:"t,omitempty"`
}

const kindTasks = "tasks"

// taskBroadcast carries one task record through memberlist's gossip fanout.
//
// It implements NamedBroadcast so that a queued update for a task is replaced
// when a newer one arrives. Without that, a task moving pending -> claimed ->
// running -> succeeded in quick succession would put four messages on the wire
// when only the last one matters. Naming it also lets memberlist do the
// invalidation with a map lookup instead of scanning the whole queue.
type taskBroadcast struct {
	id   string
	data []byte
}

func (b *taskBroadcast) Name() string { return b.id }

func (b *taskBroadcast) Invalidates(other memberlist.Broadcast) bool {
	o, ok := other.(*taskBroadcast)
	return ok && o.id == b.id
}

func (b *taskBroadcast) Message() []byte { return b.data }
func (b *taskBroadcast) Finished()       {}

// delegate wires the ledger into memberlist's gossip and push/pull machinery.
type delegate struct {
	c *Cluster
}

// NodeMeta publishes this node's capabilities and busy/idle state. memberlist
// re-broadcasts it whenever UpdateNode is called.
func (d *delegate) NodeMeta(limit int) []byte {
	buf, err := json.Marshal(d.c.Meta())
	if err != nil || len(buf) > limit {
		// Never exceed the protocol limit: an oversized meta would be
		// rejected and the node would look metadata-less to the swarm.
		return nil
	}
	return buf
}

// NotifyMsg receives incremental task updates gossiped by other nodes.
func (d *delegate) NotifyMsg(buf []byte) {
	if len(buf) == 0 {
		return
	}
	var w wire
	if err := json.Unmarshal(buf, &w); err != nil || w.Kind != kindTasks {
		return
	}
	for _, t := range d.c.ledger.Merge(w.Tasks) {
		d.c.logger.Debug("task merged from gossip", "task", t.String())
	}
}

func (d *delegate) GetBroadcasts(overhead, limit int) [][]byte {
	return d.c.broadcasts.GetBroadcasts(overhead, limit)
}

// LocalState ships the entire replica during a TCP push/pull. This is the
// anti-entropy channel: incremental UDP broadcasts can be lost, and a node
// that was partitioned away missed them entirely. Push/pull guarantees that
// two nodes which can talk at all eventually agree.
func (d *delegate) LocalState(join bool) []byte {
	buf, err := json.Marshal(wire{Kind: kindTasks, Tasks: d.c.ledger.Snapshot()})
	if err != nil {
		return nil
	}
	return buf
}

// MergeRemoteState is the other half of push/pull, and the reason a healed
// partition converges without any special-case reconciliation code: the merge
// rule is the same one used for live gossip.
func (d *delegate) MergeRemoteState(buf []byte, join bool) {
	var w wire
	if err := json.Unmarshal(buf, &w); err != nil || w.Kind != kindTasks {
		return
	}
	changed := d.c.ledger.Merge(w.Tasks)
	if len(changed) > 0 {
		d.c.logger.Info("state reconciled via push/pull", "tasks", len(changed), "on_join", join)
	}
}

// events turns memberlist membership changes into roster updates and ledger
// actions.
//
// These callbacks fire while memberlist holds its node lock, which is what
// makes it safe to copy fields off the *memberlist.Node here. Reading those
// same fields later — as Memberlist.Members() invites you to, since it hands
// back pointers into its live state — races with the gossip receive loop. So
// this is the only place we ever touch a *memberlist.Node, and everything
// downstream reads Cluster's own roster instead.
type events struct {
	c *Cluster
}

func (e *events) NotifyJoin(n *memberlist.Node) {
	m := toMember(n)
	e.c.putMember(m)
	if n.Name == e.c.id {
		return
	}
	e.c.logger.Info("node alive", "node", m.String())
}

// NotifyLeave fires for both a graceful Leave and a failure detected by the
// SWIM probe. Either way the node is no longer running our work, so its
// in-flight tasks go back in the pool immediately.
//
// Every surviving node runs this independently and computes the same release
// — same epoch, same pending state, no owner — so the duplicate releases merge
// to an identical record rather than fighting.
func (e *events) NotifyLeave(n *memberlist.Node) {
	m := toMember(n)
	e.c.dropMember(m.ID)
	if n.Name == e.c.id {
		return
	}
	e.c.logger.Warn("node dead", "node", m.String())

	released := e.c.ledger.ReleaseOwnedBy([]string{n.Name}, "owner "+short(n.Name)+" declared dead")
	for _, t := range released {
		e.c.logger.Warn("task released back to pool", "task", t.String())
	}
	if len(released) > 0 {
		e.c.logger.Info("reclaimed tasks from dead node", "count", len(released), "node", m.Meta.Name)
	}
}

func (e *events) NotifyUpdate(n *memberlist.Node) {
	m := toMember(n)
	e.c.putMember(m)
	if n.Name == e.c.id {
		return
	}
	e.c.logger.Debug("node state changed", "node", m.String())
}
