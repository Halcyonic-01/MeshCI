package sandbox

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/kushagrasingh/meshci/internal/ledger"
)

// dockerFor skips the test when no daemon is reachable, so the suite still runs
// on a machine without Docker.
func dockerFor(t *testing.T, nodeID string) *Docker {
	t.Helper()
	d, err := NewDocker(context.Background(), Config{
		NodeID:       nodeID,
		DefaultImage: "alpine:3.20",
		Network:      "none",
		PidsLimit:    256,
		Timeout:      2 * time.Minute,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Skipf("docker unavailable: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func tempWorkspace(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestDockerRunsWorkspaceAndCleansUp(t *testing.T) {
	d := dockerFor(t, "node-test")
	ctx := context.Background()

	ws := tempWorkspace(t, map[string]string{
		"run.sh":           "echo from-container; cat data/payload.txt; echo to-stderr >&2\n",
		"data/payload.txt": "nested-file-arrived",
	})

	task := ledger.Task{ID: "docker-happy", Spec: ledger.Spec{Cmd: "sh run.sh"}}
	var stdout, stderr bytes.Buffer

	code, err := d.Run(ctx, task, ws, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "from-container") {
		t.Fatalf("stdout not captured: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "nested-file-arrived") {
		t.Fatalf("nested workspace file did not reach the container: %q", stdout.String())
	}
	// StdCopy must actually demultiplex the two streams, not merge them.
	if !strings.Contains(stderr.String(), "to-stderr") {
		t.Fatalf("stderr not separated: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	assertNoContainer(t, d, "docker-happy")
}

// The point of the milestone: a task pinned to a foreign architecture runs
// under emulation, and an unpinned one runs native. Both on the same host.
func TestDockerCrossArchitecture(t *testing.T) {
	d := dockerFor(t, "node-test")
	ctx := context.Background()
	native := d.NativePlatform(ctx)

	foreign := "linux/amd64"
	wantUname := "x86_64"
	if strings.HasSuffix(native, "/amd64") {
		foreign, wantUname = "linux/arm64", "aarch64"
	}

	t.Run("native", func(t *testing.T) {
		var out bytes.Buffer
		task := ledger.Task{ID: "arch-native", Spec: ledger.Spec{Cmd: "uname -m"}}
		code, err := d.Run(ctx, task, tempWorkspace(t, map[string]string{"x": ""}), &out, io.Discard)
		if err != nil || code != 0 {
			t.Fatalf("native run: code=%d err=%v", code, err)
		}
		// An unpinned task must never be emulated — it is the common case and
		// emulation is several times slower.
		if plat, emulated := d.resolvePlatform(ctx, task); emulated || plat != native {
			t.Fatalf("unpinned task resolved to %s (emulated=%v), want native %s", plat, emulated, native)
		}
		t.Logf("native uname: %s", strings.TrimSpace(out.String()))
	})

	t.Run("emulated", func(t *testing.T) {
		var out bytes.Buffer
		task := ledger.Task{ID: "arch-foreign", Spec: ledger.Spec{Cmd: "uname -m", Platform: foreign}}

		plat, emulated := d.resolvePlatform(ctx, task)
		if !emulated || plat != foreign {
			t.Fatalf("pinned task resolved to %s (emulated=%v), want %s emulated", plat, emulated, foreign)
		}

		code, err := d.Run(ctx, task, tempWorkspace(t, map[string]string{"x": ""}), &out, io.Discard)
		if err != nil {
			t.Skipf("this host cannot emulate %s: %v", foreign, err)
		}
		if code != 0 {
			t.Fatalf("emulated run exited %d", code)
		}
		if got := strings.TrimSpace(out.String()); got != wantUname {
			t.Fatalf("container reported arch %q, want %q — emulation did not take effect", got, wantUname)
		}
		t.Logf("emulated %s uname: %s", foreign, strings.TrimSpace(out.String()))
	})

	assertNoContainer(t, d, "arch-native")
	assertNoContainer(t, d, "arch-foreign")
}

// A failing suite is a result, not an infrastructure error.
func TestDockerReportsExitCode(t *testing.T) {
	d := dockerFor(t, "node-test")

	task := ledger.Task{ID: "docker-exit", Spec: ledger.Spec{Cmd: "exit 12"}}
	code, err := d.Run(context.Background(), task, tempWorkspace(t, map[string]string{"x": ""}), io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("a non-zero exit should not be an error: %v", err)
	}
	if code != 12 {
		t.Fatalf("exit code %d, want 12", code)
	}
	assertNoContainer(t, d, "docker-exit")
}

// Cancellation is how a revoked or reassigned task is stopped. The container
// must not survive it.
func TestDockerKillsContainerOnCancel(t *testing.T) {
	d := dockerFor(t, "node-test")

	ctx, cancel := context.WithCancel(context.Background())
	task := ledger.Task{ID: "docker-cancel", Spec: ledger.Spec{Cmd: "sleep 120"}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := d.Run(ctx, task, tempWorkspace(t, map[string]string{"x": ""}), io.Discard, io.Discard); err == nil {
			t.Error("expected a cancellation error")
		}
	}()

	time.Sleep(6 * time.Second) // let the image resolve and the container start
	cancel()

	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	assertNoContainer(t, d, "docker-cancel")
}

// The reaper must destroy containers whose owning process is gone, and leave
// alone those belonging to a live node.
func TestReaperSweepsOrphansOnly(t *testing.T) {
	d := dockerFor(t, "node-alive")
	ctx := context.Background()

	orphan := startBareContainer(t, d, "meshci-test-orphan", map[string]string{
		LabelManaged:  "true",
		LabelTaskID:   "orphan-task",
		LabelNodeID:   "node-that-crashed",
		LabelOwnerPID: "999999", // a PID that is not running
	})
	mine := startBareContainer(t, d, "meshci-test-mine", map[string]string{
		LabelManaged:  "true",
		LabelTaskID:   "my-task",
		LabelNodeID:   "node-alive",
		LabelOwnerPID: ownerPID(),
	})
	t.Cleanup(func() {
		d.Client.ContainerRemove(ctx, mine, container.RemoveOptions{Force: true})
		d.Client.ContainerRemove(ctx, orphan, container.RemoveOptions{Force: true})
	})

	r := &Reaper{Docker: d, Store: ledger.NewStore("node-alive"), NodeID: "node-alive",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}

	if _, err := r.Sweep(ctx); err != nil {
		t.Fatalf("sweep: %v", err)
	}

	if exists(t, d, orphan) {
		t.Fatal("orphaned container from a dead process survived the sweep")
	}
	if !exists(t, d, mine) {
		t.Fatal("sweep destroyed a container belonging to this live node")
	}
}

func startBareContainer(t *testing.T, d *Docker, name string, labels map[string]string) string {
	t.Helper()
	ctx := context.Background()
	d.removeByName(ctx, name)

	if err := d.ensureImage(ctx, "alpine:3.20", d.NativePlatform(ctx),
		slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Skipf("cannot pull test image: %v", err)
	}

	resp, err := d.Client.ContainerCreate(ctx,
		&container.Config{Image: "alpine:3.20", Cmd: []string{"sleep", "300"}, Labels: labels},
		&container.HostConfig{NetworkMode: "none"}, nil, nil, name)
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	if err := d.Client.ContainerStart(ctx, resp.ID, container.StartOptions{}); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	return resp.ID
}

func exists(t *testing.T, d *Docker, id string) bool {
	t.Helper()
	_, err := d.Client.ContainerInspect(context.Background(), id)
	return err == nil
}

// assertNoContainer verifies the normal-path cleanup actually ran: no container
// for this task is left behind in any state.
func assertNoContainer(t *testing.T, d *Docker, taskID string) {
	t.Helper()
	_, err := d.Client.ContainerInspect(context.Background(), containerName(taskID))
	if err == nil {
		t.Fatalf("container for task %s was left behind", taskID)
	}
}
