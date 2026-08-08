package cluster

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/memberlist"
	"github.com/kushagrasingh/meshci/internal/ledger"
)

// Config describes this node's participation in the gossip cluster.
type Config struct {
	ID        string // must be unique swarm-wide; doubles as the memberlist node name
	Name      string
	BindPort  int
	Advertise net.IP // LAN address peers should reach us on
	GRPCPort  int
	Slots     int // concurrent tasks this node will accept

	// GossipKey encrypts and authenticates every gossip packet. It is
	// required: without it any machine on the network could join the ring and
	// read the task ledger straight off the wire.
	GossipKey []byte

	Ledger *ledger.Store
	Logger *slog.Logger
}

// Cluster owns the memberlist instance, this node's gossiped metadata, and the
// broadcast queue that carries ledger updates.
type Cluster struct {
	id     string
	logger *slog.Logger
	ledger *ledger.Store

	ml         *memberlist.Memberlist
	broadcasts *memberlist.TransmitLimitedQueue

	mu   sync.RWMutex
	meta Meta

	// roster is our own copy of the membership, populated from the event
	// callbacks. See the comment on `events` for why we do not read
	// memberlist's Members() directly.
	rosterMu sync.RWMutex
	roster   map[string]Member
}

func (c *Cluster) putMember(m Member) {
	c.rosterMu.Lock()
	c.roster[m.ID] = m
	c.rosterMu.Unlock()
}

func (c *Cluster) dropMember(id string) {
	c.rosterMu.Lock()
	delete(c.roster, id)
	c.rosterMu.Unlock()
}

func New(cfg Config) (*Cluster, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Slots <= 0 {
		cfg.Slots = 1
	}
	if len(cfg.GossipKey) != 32 {
		return nil, fmt.Errorf("cluster: gossip key must be 32 bytes, got %d", len(cfg.GossipKey))
	}

	c := &Cluster{
		id:     cfg.ID,
		logger: cfg.Logger,
		ledger: cfg.Ledger,
		meta:   localMeta(cfg.Name, cfg.GRPCPort, cfg.Slots),
		roster: make(map[string]Member),
	}
	c.broadcasts = &memberlist.TransmitLimitedQueue{
		// Reads our roster rather than ml.NumMembers(). Broadcasts are queued
		// from inside NotifyLeave, which runs under memberlist's node lock —
		// reaching back into memberlist from there would be asking for a
		// re-entrant deadlock the first time its internals change.
		NumNodes:       c.NumMembers,
		RetransmitMult: 4,
	}

	mlCfg := memberlist.DefaultLANConfig()
	mlCfg.Name = cfg.ID
	mlCfg.BindAddr = "0.0.0.0"
	mlCfg.BindPort = cfg.BindPort
	mlCfg.AdvertisePort = cfg.BindPort
	if cfg.Advertise != nil {
		mlCfg.AdvertiseAddr = cfg.Advertise.String()
	}
	mlCfg.Delegate = &delegate{c: c}
	mlCfg.Events = &events{c: c}

	// AES-GCM on every packet, both directions, with no plaintext fallback.
	// A node that does not hold the swarm key cannot join the ring, cannot be
	// joined by us, and cannot read the ledger off the wire.
	mlCfg.SecretKey = cfg.GossipKey
	mlCfg.GossipVerifyIncoming = true
	mlCfg.GossipVerifyOutgoing = true
	// memberlist writes to a plain io.Writer; we surface what matters through
	// our own delegates instead.
	mlCfg.LogOutput = io.Discard

	// A CI swarm is a handful of laptops on one WiFi network, not a 1000-node
	// datacenter fleet. Tightening the failure detector trades a little more
	// background chatter for a much shorter window where a dead node's task is
	// still stranded. Detection lands around 2-3s instead of ~10s.
	mlCfg.ProbeInterval = 500 * time.Millisecond
	mlCfg.ProbeTimeout = 300 * time.Millisecond
	mlCfg.SuspicionMult = 3
	mlCfg.GossipInterval = 100 * time.Millisecond
	// Full-state anti-entropy. This is what repairs a healed partition, so we
	// run it far more often than the 30s LAN default.
	mlCfg.PushPullInterval = 5 * time.Second

	ml, err := memberlist.Create(mlCfg)
	if err != nil {
		return nil, fmt.Errorf("cluster: create memberlist on port %d: %w", cfg.BindPort, err)
	}
	c.ml = ml

	// Local ledger mutations gossip out immediately rather than waiting for
	// the next push/pull round.
	cfg.Ledger.OnChange = c.gossipTask

	return c, nil
}

func (c *Cluster) gossipTask(t ledger.Task) {
	buf, err := json.Marshal(wire{Kind: kindTasks, Tasks: []ledger.Task{t}})
	if err != nil {
		c.logger.Error("encode task broadcast", "task", t.ID, "err", err)
		return
	}
	c.broadcasts.QueueBroadcast(&taskBroadcast{id: t.ID, data: buf})
}

// Join contacts seed addresses discovered over mDNS. Returns the number of
// hosts successfully reached; a partial failure is not fatal, because one
// reachable peer is enough to pull in the whole membership.
func (c *Cluster) Join(seeds []string) (int, error) {
	if len(seeds) == 0 {
		return 0, nil
	}
	return c.ml.Join(seeds)
}

// Reconcile re-joins peers that mDNS can see but gossip currently cannot.
//
// This is the partition-healing path. When WiFi drops and comes back, both
// halves of a split swarm have already written each other off as dead;
// memberlist will not spontaneously retry a node it has reaped. mDNS keeps
// finding them, so we feed those addresses back in and let push/pull merge
// the two divergent ledgers.
func (c *Cluster) Reconcile(seeds []string) int {
	known := make(map[string]struct{})
	for _, m := range c.Members() {
		known[net.JoinHostPort(m.Addr.String(), fmt.Sprint(m.Port))] = struct{}{}
	}

	var missing []string
	for _, s := range seeds {
		if _, ok := known[s]; !ok {
			missing = append(missing, s)
		}
	}
	if len(missing) == 0 {
		return 0
	}

	n, err := c.ml.Join(missing)
	if err != nil && n == 0 {
		c.logger.Debug("rejoin attempt failed", "seeds", missing, "err", err)
		return 0
	}
	c.logger.Info("rejoined partitioned peers", "count", n)
	return n
}

// Meta returns this node's currently advertised metadata.
func (c *Cluster) Meta() Meta {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.meta
}

// SetLoad updates the active-slot count and busy/idle state, then re-broadcasts
// the metadata so peers stop targeting a saturated node.
func (c *Cluster) SetLoad(active int) {
	c.mu.Lock()
	if c.meta.Active == active {
		c.mu.Unlock()
		return
	}
	c.meta.Active = active
	if c.meta.State != StateDraining {
		c.meta.State = StateIdle
		if active >= c.meta.Slots {
			c.meta.State = StateBusy
		}
	}
	c.mu.Unlock()

	// UpdateNode does a synchronous broadcast; keep it off the caller's path.
	go func() {
		if err := c.ml.UpdateNode(2 * time.Second); err != nil {
			c.logger.Debug("meta broadcast failed", "err", err)
		}
	}()
}

// Members returns every node gossip currently believes is alive, including us.
func (c *Cluster) Members() []Member {
	c.rosterMu.RLock()
	defer c.rosterMu.RUnlock()

	out := make([]Member, 0, len(c.roster))
	for _, m := range c.roster {
		out = append(out, m)
	}
	return out
}

// Lookup returns a single member by node ID.
func (c *Cluster) Lookup(id string) (Member, bool) {
	c.rosterMu.RLock()
	defer c.rosterMu.RUnlock()
	m, ok := c.roster[id]
	return m, ok
}

// RunnerAddr returns the gRPC address of a node, if gossip still considers it
// alive.
func (c *Cluster) RunnerAddr(id string) (string, bool) {
	m, ok := c.Lookup(id)
	if !ok || m.Meta.GRPCPort == 0 {
		return "", false
	}
	return net.JoinHostPort(m.Addr.String(), fmt.Sprint(m.Meta.GRPCPort)), true
}

func (c *Cluster) NumMembers() int {
	c.rosterMu.RLock()
	defer c.rosterMu.RUnlock()
	n := len(c.roster)
	if n == 0 {
		return 1 // we always count ourselves, even before the first event
	}
	return n
}

// Shutdown announces a graceful departure before tearing down. The Leave tells
// peers to reclaim our tasks now instead of waiting for the failure detector.
func (c *Cluster) Shutdown() {
	c.mu.Lock()
	c.meta.State = StateDraining
	c.mu.Unlock()

	if err := c.ml.Leave(3 * time.Second); err != nil {
		c.logger.Debug("leave announcement failed", "err", err)
	}
	if err := c.ml.Shutdown(); err != nil {
		c.logger.Debug("memberlist shutdown failed", "err", err)
	}
}
