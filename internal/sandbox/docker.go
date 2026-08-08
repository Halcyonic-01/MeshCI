package sandbox

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/kushagrasingh/meshci/internal/ledger"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// Container labels. Everything MeshCI starts is tagged so an orphan can be
// identified and destroyed later, by a process that has no memory of creating
// it. See reaper.go.
const (
	LabelManaged  = "meshci.managed"
	LabelTaskID   = "meshci.task.id"
	LabelNodeID   = "meshci.node.id"
	LabelOwnerPID = "meshci.owner.pid"
	LabelEpoch    = "meshci.task.epoch"
)

// WorkDir is where the workspace is copied inside the container.
const WorkDir = "/workspace"

// Config describes how this node runs containers.
type Config struct {
	NodeID string
	// DefaultImage is used when a task does not name one.
	DefaultImage string
	// Network is the container network mode. "none" is the safest choice but
	// breaks any suite that fetches dependencies.
	Network string
	// Memory caps container memory in bytes; 0 leaves it unlimited.
	Memory int64
	// PidsLimit caps process count, containing fork bombs.
	PidsLimit int64
	Timeout   time.Duration
	Logger    *slog.Logger
}

// Docker executes a task inside a throwaway container.
type Docker struct {
	Config
	Client *client.Client

	// native is the platform this host runs without emulation, read from the
	// daemon rather than assumed from the Go runtime — the daemon may well be
	// a Linux VM with a different view than the client binary.
	nativeOnce sync.Once
	native     string
}

// NewDocker connects to the local daemon and verifies it is actually reachable,
// so a misconfigured host fails at startup rather than on the first stolen task.
func NewDocker(ctx context.Context, cfg Config) (*Docker, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, fmt.Errorf("sandbox: docker client: %w", err)
	}
	if _, err := cli.Ping(ctx); err != nil {
		return nil, fmt.Errorf("sandbox: docker daemon unreachable (is Docker Desktop running?): %w", err)
	}

	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.DefaultImage == "" {
		cfg.DefaultImage = "alpine:3.20"
	}
	if cfg.Network == "" {
		cfg.Network = "bridge"
	}
	return &Docker{Config: cfg, Client: cli}, nil
}

func (d *Docker) Close() error { return d.Client.Close() }

// NativePlatform is the OCI platform this daemon runs without emulation.
func (d *Docker) NativePlatform(ctx context.Context) string {
	d.nativeOnce.Do(func() {
		d.native = "linux/" + runtime.GOARCH
		info, err := d.Client.Info(ctx)
		if err != nil {
			return
		}
		// The daemon reports uname-style names; OCI platforms use Go-style.
		switch info.Architecture {
		case "aarch64", "arm64":
			d.native = info.OSType + "/arm64"
		case "x86_64", "amd64":
			d.native = info.OSType + "/amd64"
		default:
			d.native = info.OSType + "/" + info.Architecture
		}
	})
	return d.native
}

// resolvePlatform decides what platform a task actually runs as, and whether
// that requires CPU emulation.
//
// An unpinned task runs native — a test suite almost never cares about the
// instruction set, and emulation is several times slower. Only a task that
// explicitly pins a platform (a release build, a cgo target) gets emulated,
// and only then because the alternative is not running it at all.
func (d *Docker) resolvePlatform(ctx context.Context, t ledger.Task) (plat string, emulated bool) {
	native := d.NativePlatform(ctx)
	if t.Spec.Platform == "" || t.Spec.Platform == native {
		return native, false
	}
	return t.Spec.Platform, true
}

func (d *Docker) Run(ctx context.Context, t ledger.Task, workdir string, stdout, stderr io.Writer) (int, error) {
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}

	img := t.Spec.Image
	if img == "" {
		img = d.DefaultImage
	}
	plat, emulated := d.resolvePlatform(ctx, t)
	log := d.Logger.With("task", t.ID, "image", img, "platform", plat)
	if emulated {
		log.Warn("task pins a foreign platform; running under emulation", "native", d.NativePlatform(ctx))
	}

	if err := d.ensureImage(ctx, img, plat, log); err != nil {
		return -1, err
	}

	id, err := d.create(ctx, t, img, plat)
	if err != nil {
		return -1, err
	}

	// Removal is the first thing registered, so every path out of this
	// function — success, failure, panic, cancellation — destroys the
	// container. The reaper exists for the one case this cannot cover: the
	// process being killed outright.
	defer d.remove(id, log)

	if err := d.Client.CopyToContainer(ctx, id, "/", tarPipe(workdir, WorkDir),
		container.CopyToContainerOptions{}); err != nil {
		return -1, fmt.Errorf("sandbox: copy workspace into container: %w", err)
	}

	if err := d.Client.ContainerStart(ctx, id, container.StartOptions{}); err != nil {
		return -1, d.startError(err, plat, emulated)
	}

	// Follow the log stream after starting. Nothing printed in the first
	// milliseconds is lost: the logging driver retains output from the
	// beginning, and Tail defaults to everything. (Attaching *before* start
	// does not work here — the logs endpoint on a created-but-unstarted
	// container returns an empty stream and closes.)
	logs, err := d.Client.ContainerLogs(ctx, id, container.LogsOptions{
		ShowStdout: true, ShowStderr: true, Follow: true,
	})
	if err != nil {
		return -1, fmt.Errorf("sandbox: attach to container logs: %w", err)
	}
	defer logs.Close()

	copied := make(chan error, 1)
	go func() {
		// Docker multiplexes both streams over one connection with an 8-byte
		// frame header; StdCopy splits them back apart.
		_, err := stdcopy.StdCopy(stdout, stderr, logs)
		copied <- err
	}()

	statusCh, errCh := d.Client.ContainerWait(ctx, id, container.WaitConditionNotRunning)
	select {
	case err := <-errCh:
		if ctx.Err() != nil {
			d.kill(id, log)
			return -1, fmt.Errorf("sandbox: attempt cancelled: %w", ctx.Err())
		}
		return -1, fmt.Errorf("sandbox: wait for container: %w", err)

	case status := <-statusCh:
		// Give the log pump a moment to drain what the container wrote just
		// before exiting, but never block the slot on it.
		select {
		case <-copied:
		case <-time.After(2 * time.Second):
			log.Debug("log stream did not drain before timeout")
		}
		if status.Error != nil {
			return -1, fmt.Errorf("sandbox: container error: %s", status.Error.Message)
		}
		return int(status.StatusCode), nil

	case <-ctx.Done():
		// Cancellation is the ownership watchdog or a revocation from the
		// origin. Kill the container rather than letting it run on detached.
		log.Warn("attempt cancelled, killing container")
		d.kill(id, log)
		return -1, fmt.Errorf("sandbox: attempt cancelled: %w", ctx.Err())
	}
}

func (d *Docker) create(ctx context.Context, t ledger.Task, img, plat string) (string, error) {
	cfg := &container.Config{
		Image:      img,
		Cmd:        []string{"/bin/sh", "-c", t.Spec.Cmd},
		WorkingDir: WorkDir,
		Env: []string{
			"MESHCI_TASK_ID=" + t.ID,
			"MESHCI_PLATFORM=" + plat,
			"CI=true",
		},
		Labels: map[string]string{
			LabelManaged:  "true",
			LabelTaskID:   t.ID,
			LabelNodeID:   d.NodeID,
			LabelOwnerPID: ownerPID(),
			LabelEpoch:    fmt.Sprint(t.Version.Epoch),
		},
		AttachStdout: true,
		AttachStderr: true,
	}

	host := &container.HostConfig{
		NetworkMode: container.NetworkMode(d.Network),
		// The command came from another machine on the network. Deny privilege
		// escalation outright, and cap the blast radius of a runaway suite.
		SecurityOpt: []string{"no-new-privileges"},
		Resources: container.Resources{
			Memory:    d.Memory,
			PidsLimit: &d.PidsLimit,
		},
		// AutoRemove is deliberately NOT set: it races the daemon into
		// deleting the container before ContainerWait can read the exit code,
		// which would turn every result into a lookup error. Cleanup is
		// explicit instead, with the reaper as the backstop.
		AutoRemove: false,
	}
	if d.PidsLimit == 0 {
		host.Resources.PidsLimit = nil
	}

	// A stale container with the same name blocks creation; the reaper usually
	// gets there first, but a rerun of the same task ID should not wedge.
	name := containerName(t.ID)
	d.removeByName(ctx, name)

	resp, err := d.Client.ContainerCreate(ctx, cfg, host, nil, ociPlatform(plat), name)
	if err != nil {
		return "", fmt.Errorf("sandbox: create container: %w", err)
	}
	return resp.ID, nil
}

// ensureImage pulls the image for the requested platform if it is not already
// present. Pulling per-platform matters: the same tag resolves to different
// digests on arm64 and amd64, and a cached native image does not satisfy an
// emulated run.
func (d *Docker) ensureImage(ctx context.Context, ref, plat string, log *slog.Logger) error {
	if inspect, err := d.Client.ImageInspect(ctx, ref); err == nil {
		if inspect.Os+"/"+inspect.Architecture == plat {
			return nil
		}
		log.Info("cached image is the wrong platform, pulling", "cached", inspect.Os+"/"+inspect.Architecture)
	}

	log.Info("pulling image")
	rc, err := d.Client.ImagePull(ctx, ref, image.PullOptions{Platform: plat})
	if err != nil {
		return fmt.Errorf("sandbox: pull %s for %s: %w", ref, plat, err)
	}
	defer rc.Close()

	// The pull is only complete once the response body is fully consumed.
	if _, err := io.Copy(io.Discard, rc); err != nil {
		return fmt.Errorf("sandbox: pull %s: %w", ref, err)
	}
	return nil
}

// startError turns the daemon's opaque failure into something that names the
// actual problem. A foreign-platform container on a host without binfmt/qemu
// fails with "exec format error", which tells you nothing about emulation.
func (d *Docker) startError(err error, plat string, emulated bool) error {
	if emulated && strings.Contains(err.Error(), "exec format error") {
		return fmt.Errorf(
			"sandbox: this host cannot emulate %s — install binfmt support "+
				"(docker run --privileged --rm tonistiigi/binfmt --install all) or route this task to a native peer: %w",
			plat, err)
	}
	return fmt.Errorf("sandbox: start container: %w", err)
}

func (d *Docker) kill(id string, log *slog.Logger) {
	// The parent context is already cancelled, so this needs its own.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(context.Background()), 10*time.Second)
	defer cancel()
	if err := d.Client.ContainerKill(ctx, id, "SIGKILL"); err != nil && !client.IsErrNotFound(err) {
		log.Debug("kill container", "id", id[:12], "err", err)
	}
}

func (d *Docker) remove(id string, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err := d.Client.ContainerRemove(ctx, id, container.RemoveOptions{
		Force:         true, // kills it first if it is somehow still running
		RemoveVolumes: true,
	})
	if err != nil && !client.IsErrNotFound(err) {
		// Not fatal for the task, but it does mean an orphan is now on this
		// host. Say so loudly; the reaper will collect it on next startup.
		log.Error("failed to remove container, it is now an orphan", "id", id[:12], "err", err)
		return
	}
	log.Debug("container removed", "id", id[:12])
}

func (d *Docker) removeByName(ctx context.Context, name string) {
	_ = d.Client.ContainerRemove(ctx, name, container.RemoveOptions{Force: true, RemoveVolumes: true})
}

// ociPlatform parses "linux/arm64" into the struct ContainerCreate wants.
func ociPlatform(plat string) *ocispec.Platform {
	os, arch, found := strings.Cut(plat, "/")
	if !found {
		return nil
	}
	p := &ocispec.Platform{OS: os, Architecture: arch}
	// "linux/arm/v7" style variants.
	if i := strings.Index(arch, "/"); i >= 0 {
		p.Architecture, p.Variant = arch[:i], arch[i+1:]
	}
	return p
}
