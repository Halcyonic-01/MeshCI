package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"syscall"
	"time"

	"github.com/kushagrasingh/meshci/internal/cluster"
	"github.com/kushagrasingh/meshci/internal/discovery"
	"github.com/kushagrasingh/meshci/internal/ledger"
	"github.com/kushagrasingh/meshci/internal/node"
	"github.com/kushagrasingh/meshci/internal/sandbox"
	"github.com/kushagrasingh/meshci/internal/scheduler"
	"github.com/kushagrasingh/meshci/internal/swarmkey"
	"github.com/kushagrasingh/meshci/internal/transport"
)

// defaultKeyPath is where a node looks for the shared swarm passphrase when
// MESHCI_SWARM_KEY is not set.
func defaultKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".meshci", "swarm.key")
}

func main() {
	var (
		name       = flag.String("name", node.DefaultName(), "friendly node name shown in the swarm")
		grpcPort   = flag.Int("grpc-port", 7801, "port this node serves task payloads and log streams on")
		gossipPort = flag.Int("gossip-port", 7946, "memberlist gossip port")
		slots      = flag.Int("slots", 1, "how many tasks this node runs concurrently")
		interval   = flag.Duration("browse-interval", 3*time.Second, "how often to re-query the network")
		ttl        = flag.Duration("peer-ttl", 15*time.Second, "drop an mDNS sighting after this long")
		submit     = flag.Int("submit", 0, "submit N tasks into the swarm on startup")
		workspace  = flag.String("workspace", ".", "directory shipped to whichever peer steals our tasks")
		command    = flag.String("cmd", "echo hello from $(uname -m)", "command submitted tasks run")
		platform   = flag.String("submit-platform", "", "pin submitted tasks to an OCI platform, e.g. linux/amd64")
		timeout    = flag.Duration("task-timeout", 10*time.Minute, "hard limit on a single attempt")
		taskImage  = flag.String("image", "alpine:3.20", "container image tasks run in")
		taskNet    = flag.String("task-network", "bridge", "container network mode; 'none' isolates tasks from the network")
		taskMem    = flag.Int64("task-memory-mb", 2048, "container memory cap in MiB, 0 for unlimited")
		taskPids   = flag.Int64("task-pids", 512, "container process limit, 0 for unlimited")
		unsafeExec = flag.Bool("unsafe-local-exec", false,
			"run tasks as host processes instead of containers (no isolation; see README)")
		keyFile = flag.String("swarm-key-file", defaultKeyPath(),
			"file holding the shared swarm passphrase; MESHCI_SWARM_KEY overrides it")
		genKey  = flag.Bool("gen-key", false, "print a fresh swarm passphrase and exit")
		verbose = flag.Bool("v", false, "debug logging")
	)
	flag.Parse()

	if *genKey {
		key, err := swarmkey.Generate()
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not generate a key:", err)
			os.Exit(1)
		}
		fmt.Println(key)
		return
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	// The swarm key is the membership credential. Without it a node cannot
	// join gossip or open a stream, so there is nothing useful to do.
	passphrase, err := swarmkey.Load(*keyFile)
	if err != nil {
		logger.Error("no swarm key", "err", err,
			"fix", "generate one with './meshci -gen-key', share it with your other machines, "+
				"then set MESHCI_SWARM_KEY or write it to "+*keyFile+" (chmod 600)")
		os.Exit(1)
	}
	keys, err := swarmkey.Derive(passphrase)
	if err != nil {
		logger.Error("bad swarm key", "err", err)
		os.Exit(1)
	}

	id := node.NewID()
	advertise, err := discovery.PrimaryIPv4()
	if err != nil {
		logger.Error("no LAN address available", "err", err)
		os.Exit(1)
	}

	logger.Info("starting meshci node",
		"name", *name, "id", id,
		"platform", runtime.GOOS+"/"+runtime.GOARCH,
		"addr", advertise, "grpc_port", *grpcPort, "gossip_port", *gossipPort, "slots", *slots,
	)

	store := ledger.NewStore(id)

	cl, err := cluster.New(cluster.Config{
		ID:        id,
		Name:      *name,
		BindPort:  *gossipPort,
		Advertise: advertise,
		GRPCPort:  *grpcPort,
		Slots:     *slots,
		GossipKey: keys.Gossip,
		Ledger:    store,
		Logger:    logger,
	})
	if err != nil {
		logger.Error("gossip failed to start", "err", err)
		os.Exit(1)
	}
	defer cl.Shutdown()

	disco, err := discovery.New(discovery.Config{
		ID:             id,
		Name:           *name,
		GRPCPort:       *grpcPort,
		GossipPort:     *gossipPort,
		BrowseInterval: *interval,
		PeerTTL:        *ttl,
		Logger:         logger,
	})
	if err != nil {
		logger.Error("discovery failed to start", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runner, err := buildSandbox(ctx, logger, sandboxOptions{
		nodeID:    id,
		store:     store,
		image:     *taskImage,
		network:   *taskNet,
		memoryMiB: *taskMem,
		pids:      *taskPids,
		timeout:   *timeout,
		unsafe:    *unsafeExec,
	})
	if err != nil {
		logger.Error("no usable sandbox", "err", err)
		os.Exit(1)
	}

	serverTLS, err := keys.ServerTLS(id)
	if err != nil {
		logger.Error("could not build server credentials", "err", err)
		os.Exit(1)
	}
	clientTLS, err := keys.ClientTLS(id)
	if err != nil {
		logger.Error("could not build client credentials", "err", err)
		os.Exit(1)
	}

	// Origin side: serve our workspaces to peers that steal our tasks, and
	// print the logs they stream back.
	workspaces := transport.NewWorkspaceMap()
	server := &transport.Server{
		NodeID:     id,
		Ledger:     store,
		Workspaces: workspaces,
		Sink:       &transport.ConsoleSink{Out: os.Stdout},
		Logger:     logger,
		TLS:        serverTLS,
	}
	go func() {
		if err := server.Serve(ctx, *grpcPort); err != nil {
			logger.Error("runner server stopped", "err", err)
		}
	}()

	// mDNS finds addresses; gossip decides who is actually alive.
	disco.Registry.OnJoin = func(p discovery.Peer) {
		seed := fmt.Sprintf("%s:%d", p.Addr, p.GossipPort)
		if n, err := cl.Join([]string{seed}); err != nil && n == 0 {
			logger.Debug("join attempt failed", "seed", seed, "err", err)
		}
	}
	go func() {
		if err := disco.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			logger.Error("discovery stopped", "err", err)
		}
	}()

	// Worker side: steal tasks from anyone, fetch their workspace, run it.
	worker := &scheduler.Worker{
		ID:      id,
		Store:   store,
		Cluster: cl,
		Sandbox: runner,
		Slots:   *slots,
		Logger:  logger,
		TLS:     clientTLS,
	}
	go worker.Run(ctx)

	// Partition healing: mDNS keeps seeing peers that gossip has written off.
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				cl.Reconcile(disco.Registry.GossipSeeds())
			}
		}
	}()

	if *submit > 0 {
		dir, err := filepath.Abs(*workspace)
		if err != nil {
			logger.Error("bad workspace path", "path", *workspace, "err", err)
			os.Exit(1)
		}
		go submitTasks(ctx, logger, store, workspaces, dir, *name, *command, *platform, *taskImage, *submit)
	}

	go reportLoop(ctx, logger, cl, store)

	<-ctx.Done()
	logger.Info("draining")
	time.Sleep(500 * time.Millisecond)
	logger.Info("shutdown complete")
}

type sandboxOptions struct {
	nodeID    string
	store     *ledger.Store
	image     string
	network   string
	memoryMiB int64
	pids      int64
	timeout   time.Duration
	unsafe    bool
}

// buildSandbox picks how tasks execute. Docker is the only real option; the
// local runner stays available for hosts without a daemon, but it is not a
// sandbox and has to be asked for by name.
func buildSandbox(ctx context.Context, logger *slog.Logger, o sandboxOptions) (transport.Sandbox, error) {
	if o.unsafe {
		logger.Warn("running WITHOUT isolation: tasks from other machines execute as host processes with your privileges")
		return sandbox.Local{Timeout: o.timeout}, nil
	}

	docker, err := sandbox.NewDocker(ctx, sandbox.Config{
		NodeID:       o.nodeID,
		DefaultImage: o.image,
		Network:      o.network,
		Memory:       o.memoryMiB << 20,
		PidsLimit:    o.pids,
		Timeout:      o.timeout,
		Logger:       logger,
	})
	if err != nil {
		return nil, fmt.Errorf("%w (pass -unsafe-local-exec to run tasks unsandboxed instead)", err)
	}

	logger.Info("docker sandbox ready",
		"native_platform", docker.NativePlatform(ctx), "image", o.image, "network", o.network)
	if o.network != "none" {
		logger.Warn("tasks have network access", "mode", o.network, "hint", "use -task-network none to isolate them")
	}

	reaper := &sandbox.Reaper{Docker: docker, Store: o.store, NodeID: o.nodeID, Logger: logger}

	// Collect leftovers from a previous node that died before it could clean
	// up. This runs before any work is accepted.
	if n, err := reaper.Sweep(ctx); err != nil {
		logger.Warn("startup container sweep failed", "err", err)
	} else if n > 0 {
		logger.Info("reaped orphaned containers from a previous run", "count", n)
	}
	go reaper.Watch(ctx, 5*time.Second)

	return docker, nil
}

func submitTasks(
	ctx context.Context,
	logger *slog.Logger,
	store *ledger.Store,
	workspaces *transport.WorkspaceMap,
	dir, name, cmd, platform, image string,
	count int,
) {
	// Let the swarm form first, so submitted work has somewhere to go.
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Second):
	}

	for i := 1; i <= count; i++ {
		taskID := fmt.Sprintf("%s-task-%02d", name, i)
		// Register the workspace before the task exists in the ledger — a peer
		// can claim it the instant it gossips out, and would otherwise dial us
		// for a workspace we have not recorded yet.
		workspaces.Register(taskID, dir)
		store.Submit(taskID, ledger.Spec{Repo: dir, Cmd: cmd, Platform: platform, Image: image})
		logger.Info("submitted task", "task", taskID, "workspace", dir, "platform", platform)
	}
}

func reportLoop(ctx context.Context, logger *slog.Logger, cl *cluster.Cluster, store *ledger.Store) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}

		members := cl.Members()
		stats := store.Stats()
		logger.Info("swarm",
			"alive", len(members),
			"pending", stats[ledger.StatePending],
			"claimed", stats[ledger.StateClaimed],
			"running", stats[ledger.StateRunning],
			"succeeded", stats[ledger.StateSucceeded],
			"failed", stats[ledger.StateFailed],
		)
		for _, m := range members {
			logger.Info("  member", "node", m.String())
		}

		tasks := store.Snapshot()
		sort.Slice(tasks, func(i, j int) bool { return tasks[i].ID < tasks[j].ID })
		for _, task := range tasks {
			logger.Info("  task", "task", task.String())
		}
	}
}
