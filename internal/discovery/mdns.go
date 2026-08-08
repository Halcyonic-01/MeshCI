package discovery

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/mdns"
)

// ServiceName is the DNS-SD service type every MeshCI node advertises under.
const ServiceName = "_meshci._tcp"

// Config describes how this node presents itself to the swarm.
type Config struct {
	ID         string
	Name       string
	GRPCPort   int
	GossipPort int

	// BrowseInterval is how often we re-query the network. hashicorp/mdns is
	// one-shot: it has no continuous browse mode, so we poll.
	BrowseInterval time.Duration
	// PeerTTL is how long a peer survives without being seen in a query.
	PeerTTL time.Duration

	Logger *slog.Logger
}

func (c *Config) withDefaults() {
	if c.BrowseInterval == 0 {
		c.BrowseInterval = 3 * time.Second
	}
	if c.PeerTTL == 0 {
		c.PeerTTL = 15 * time.Second
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Service runs both halves of discovery: an mDNS responder that answers
// queries for _meshci._tcp, and a poller that discovers everyone else.
type Service struct {
	cfg      Config
	Registry *Registry
	server   *mdns.Server
}

func New(cfg Config) (*Service, error) {
	cfg.withDefaults()

	ips, err := privateIPv4s()
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("discovery: no usable LAN interface found; are you on WiFi?")
	}

	// The TXT record is our out-of-band handshake. Advertising os/arch here is
	// what lets a scheduler decide, before any connection is made, whether a
	// peer can run a task natively or needs qemu emulation.
	txt := []string{
		"id=" + cfg.ID,
		"name=" + cfg.Name,
		"grpc=" + strconv.Itoa(cfg.GRPCPort),
		"gossip=" + strconv.Itoa(cfg.GossipPort),
		"os=" + runtime.GOOS,
		"arch=" + runtime.GOARCH,
	}

	// The instance name must be unique per host, otherwise two nodes on the
	// same machine collide in the mDNS namespace. The node ID guarantees that.
	instance := fmt.Sprintf("%s-%s", cfg.Name, shortID(cfg.ID))
	host := fmt.Sprintf("%s.local.", instance)

	svc, err := mdns.NewMDNSService(instance, ServiceName, "local.", host, cfg.GRPCPort, ips, txt)
	if err != nil {
		return nil, fmt.Errorf("discovery: build mdns service: %w", err)
	}

	server, err := mdns.NewServer(&mdns.Config{Zone: svc, Logger: quietLogger()})
	if err != nil {
		return nil, fmt.Errorf("discovery: start mdns responder: %w", err)
	}

	return &Service{
		cfg:      cfg,
		Registry: NewRegistry(cfg.ID, cfg.PeerTTL),
		server:   server,
	}, nil
}

// Run blocks until ctx is cancelled, polling the network for peers.
func (s *Service) Run(ctx context.Context) error {
	defer s.server.Shutdown()

	entries := make(chan *mdns.ServiceEntry, 32)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case e := <-entries:
				peer, ok := parseEntry(e)
				if !ok {
					continue
				}
				if s.Registry.Upsert(peer) {
					s.cfg.Logger.Info("peer joined", "peer", peer.String())
				}
			}
		}
	}()

	ticker := time.NewTicker(s.cfg.BrowseInterval)
	defer ticker.Stop()

	for {
		s.browse(ctx, entries)

		for _, gone := range s.Registry.Reap() {
			s.cfg.Logger.Warn("peer lost", "peer", gone.String())
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (s *Service) browse(ctx context.Context, entries chan *mdns.ServiceEntry) {
	// Timeout must stay below BrowseInterval so queries never overlap.
	timeout := s.cfg.BrowseInterval - 500*time.Millisecond
	if timeout < 500*time.Millisecond {
		timeout = 500 * time.Millisecond
	}

	err := mdns.QueryContext(ctx, &mdns.QueryParam{
		Service: ServiceName,
		Domain:  "local",
		Timeout: timeout,
		Entries: entries,
		// IPv6 multicast on macOS often lands on a link-local address that
		// Linux/Windows peers cannot route back to. IPv4 only keeps the
		// mixed-hardware swarm honest.
		DisableIPv6: true,
		Logger:      quietLogger(),
	})
	if err != nil && ctx.Err() == nil {
		s.cfg.Logger.Debug("mdns query failed", "err", err)
	}
}

// parseEntry converts an mDNS answer into a Peer, rejecting anything that is
// not a well-formed MeshCI advertisement.
func parseEntry(e *mdns.ServiceEntry) (Peer, bool) {
	if e == nil || e.AddrV4 == nil {
		return Peer{}, false
	}

	fields := e.InfoFields
	if len(fields) == 0 && e.Info != "" {
		fields = strings.Split(e.Info, "|")
	}

	kv := make(map[string]string, len(fields))
	for _, f := range fields {
		k, v, found := strings.Cut(f, "=")
		if found {
			kv[k] = v
		}
	}
	if kv["id"] == "" {
		return Peer{}, false
	}

	grpcPort, _ := strconv.Atoi(kv["grpc"])
	if grpcPort == 0 {
		grpcPort = e.Port
	}
	gossipPort, _ := strconv.Atoi(kv["gossip"])

	return Peer{
		ID:         kv["id"],
		Name:       kv["name"],
		Addr:       e.AddrV4,
		GRPCPort:   grpcPort,
		GossipPort: gossipPort,
		OS:         kv["os"],
		Arch:       kv["arch"],
	}, true
}

// PrimaryIPv4 returns the LAN address this node should advertise to peers.
// The gossip layer needs the same answer discovery uses, otherwise a node
// broadcasts one address over mDNS and a different one over memberlist.
func PrimaryIPv4() (net.IP, error) {
	ips, err := privateIPv4s()
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("discovery: no usable LAN interface found; are you on WiFi?")
	}
	return ips[0], nil
}

// privateIPv4s returns the LAN addresses we are reachable on, skipping
// loopback, down interfaces, and VPN/utun tunnels that would advertise an
// address no one on the WiFi can reach.
func privateIPv4s() ([]net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("discovery: list interfaces: %w", err)
	}

	var out []net.IP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 ||
			iface.Flags&net.FlagLoopback != 0 ||
			iface.Flags&net.FlagMulticast == 0 ||
			strings.HasPrefix(iface.Name, "utun") ||
			strings.HasPrefix(iface.Name, "awdl") {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() {
				continue
			}
			out = append(out, ip4)
		}
	}
	return out, nil
}
