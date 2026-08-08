package discovery

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// Peer is a single MeshCI node observed on the local network. Everything here
// is learned from mDNS TXT records, so it must be treated as a hint: a peer is
// only *really* alive once memberlist (Milestone 2) has gossiped with it.
type Peer struct {
	ID         string // stable random identity, survives IP changes
	Name       string // human-readable, e.g. "kushagra-air"
	Addr       net.IP
	GRPCPort   int    // Milestone 3 talks here
	GossipPort int    // Milestone 2 joins here
	OS         string // "darwin", "linux", "windows"
	Arch       string // "arm64", "amd64" -- drives the Docker --platform decision
	LastSeen   time.Time
}

// TargetPlatform is the OCI platform string a task should carry when it is
// scheduled onto this peer. Milestone 4 passes this to the Docker SDK.
func (p Peer) TargetPlatform() string {
	return fmt.Sprintf("linux/%s", p.Arch)
}

func (p Peer) String() string {
	return fmt.Sprintf("%s (%s) %s:%d [%s/%s]", p.Name, shortID(p.ID), p.Addr, p.GRPCPort, p.OS, p.Arch)
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// Registry is the in-memory view of the swarm. mDNS only ever tells us about
// arrivals, never departures, so we expire peers we have not heard from within
// ttl. Milestone 2 replaces this expiry with memberlist's failure detector.
type Registry struct {
	mu    sync.RWMutex
	self  string
	ttl   time.Duration
	peers map[string]Peer

	OnJoin  func(Peer)
	OnLeave func(Peer)
}

func NewRegistry(selfID string, ttl time.Duration) *Registry {
	return &Registry{
		self:  selfID,
		ttl:   ttl,
		peers: make(map[string]Peer),
	}
}

// Upsert records a sighting. It ignores our own broadcast, which we will
// always receive because we are listening on the same multicast group we
// advertise on. Returns true if this was a peer we had not seen before.
func (r *Registry) Upsert(p Peer) bool {
	if p.ID == "" || p.ID == r.self {
		return false
	}
	p.LastSeen = time.Now()

	r.mu.Lock()
	_, existed := r.peers[p.ID]
	r.peers[p.ID] = p
	r.mu.Unlock()

	if !existed && r.OnJoin != nil {
		r.OnJoin(p)
	}
	return !existed
}

// Reap drops peers whose last sighting is older than the TTL and returns them.
func (r *Registry) Reap() []Peer {
	cutoff := time.Now().Add(-r.ttl)

	r.mu.Lock()
	var gone []Peer
	for id, p := range r.peers {
		if p.LastSeen.Before(cutoff) {
			gone = append(gone, p)
			delete(r.peers, id)
		}
	}
	r.mu.Unlock()

	if r.OnLeave != nil {
		for _, p := range gone {
			r.OnLeave(p)
		}
	}
	return gone
}

// Snapshot returns the currently known peers.
func (r *Registry) Snapshot() []Peer {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]Peer, 0, len(r.peers))
	for _, p := range r.peers {
		out = append(out, p)
	}
	return out
}

// GossipSeeds returns "host:port" strings suitable for memberlist.Join.
func (r *Registry) GossipSeeds() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]string, 0, len(r.peers))
	for _, p := range r.peers {
		out = append(out, net.JoinHostPort(p.Addr.String(), fmt.Sprint(p.GossipPort)))
	}
	return out
}
