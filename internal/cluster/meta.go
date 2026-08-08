package cluster

import (
	"encoding/json"
	"fmt"
	"net"
	"runtime"

	"github.com/hashicorp/memberlist"
)

// NodeState is the coarse availability signal every node gossips about itself.
type NodeState string

const (
	StateIdle     NodeState = "idle"
	StateBusy     NodeState = "busy"     // at capacity, do not send work
	StateDraining NodeState = "draining" // shutting down, finish what you have
)

// Meta is what rides along in memberlist's per-node metadata, piggybacked on
// every alive message. It is capped at 512 bytes by the protocol, so it holds
// only what a scheduler needs to make a placement decision without opening a
// connection first.
type Meta struct {
	Name     string    `json:"n"`
	OS       string    `json:"o"`
	Arch     string    `json:"a"`
	GRPCPort int       `json:"g"`
	State    NodeState `json:"s"`
	Slots    int       `json:"c"` // total execution slots
	Active   int       `json:"x"` // slots currently in use
}

func (m Meta) Free() int {
	if m.Active >= m.Slots {
		return 0
	}
	return m.Slots - m.Active
}

// NativePlatform is the OCI platform this node runs without emulation.
func (m Meta) NativePlatform() string { return "linux/" + m.Arch }

// CanRunNatively reports whether a task pinned to the given platform lands on
// this node's own CPU architecture. An empty platform means the task is
// architecture-agnostic, which is the common case for a test suite.
func (m Meta) CanRunNatively(platform string) bool {
	return platform == "" || platform == m.NativePlatform()
}

func localMeta(name string, grpcPort, slots int) Meta {
	return Meta{
		Name:     name,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		GRPCPort: grpcPort,
		State:    StateIdle,
		Slots:    slots,
	}
}

// Member pairs memberlist's transport-level view of a node with our decoded
// metadata.
type Member struct {
	ID   string // memberlist node name; the MeshCI node ID
	Addr net.IP
	Port uint16
	Meta Meta
}

func (m Member) String() string {
	return fmt.Sprintf("%s (%s) %s:%d [%s/%s] %s %d/%d slots",
		m.Meta.Name, short(m.ID), m.Addr, m.Meta.GRPCPort, m.Meta.OS, m.Meta.Arch,
		m.Meta.State, m.Meta.Active, m.Meta.Slots)
}

// toMember copies a memberlist node into a value we own. net.IP is a slice, so
// it is cloned rather than aliased — keeping a reference into memberlist's
// internal state is what makes the roster race in the first place.
func toMember(n *memberlist.Node) Member {
	m := Member{ID: n.Name, Port: n.Port, Addr: append(net.IP(nil), n.Addr...)}
	// A node whose meta fails to decode is still a real member — it just gets
	// no work until it gossips something we understand.
	_ = json.Unmarshal(n.Meta, &m.Meta)
	return m
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
