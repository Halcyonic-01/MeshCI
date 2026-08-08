package transport_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kushagrasingh/meshci/internal/ledger"
	"github.com/kushagrasingh/meshci/internal/sandbox"
	"github.com/kushagrasingh/meshci/internal/transport"
)

type capture struct {
	mu    sync.Mutex
	lines []string
	code  int32
	err   string
	done  chan struct{}
}

func newCapture() *capture { return &capture{done: make(chan struct{})} }

func (c *capture) Line(taskID string, stderr bool, seq uint64, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, string(data))
}

func (c *capture) Done(taskID string, exitCode int32, execErr string) {
	c.mu.Lock()
	c.code, c.err = exitCode, execErr
	c.mu.Unlock()
	close(c.done)
}

func (c *capture) output() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.lines, "")
}

// harness stands up an origin server on a real loopback listener and returns
// its address.
func harness(t *testing.T, store *ledger.Store, ws *transport.WorkspaceMap, sink transport.LogSink) string {
	t.Helper()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &transport.Server{
		NodeID:     "origin",
		Ledger:     store,
		Workspaces: ws,
		Sink:       sink,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	ctx, cancel := context.WithCancel(context.Background())
	go srv.ServeListener(ctx, lis)
	t.Cleanup(cancel)

	return lis.Addr().String()
}

func workspace(t *testing.T, files map[string]string) (*transport.WorkspaceMap, string) {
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
	ws := transport.NewWorkspaceMap()
	return ws, dir
}

// The full loop: worker claims, pulls the workspace over the stream, runs the
// command against the unpacked files, and streams output back to the origin.
func TestRunStreamsWorkspaceAndLogs(t *testing.T) {
	store := ledger.NewStore("origin")
	ws, dir := workspace(t, map[string]string{
		"greet.sh":     "echo streamed-from-workspace\n",
		"pkg/data.txt": "payload",
	})

	store.Submit("t1", ledger.Spec{Cmd: "sh greet.sh && cat pkg/data.txt", Origin: "origin"})
	ws.Register("t1", dir)

	// Move the task into the state a real claim would leave it in.
	worker := ledger.NewStore("worker")
	worker.Merge(store.Snapshot())
	claimed, ok := worker.Claim(nil)
	if !ok {
		t.Fatal("claim failed")
	}
	store.Merge([]ledger.Task{claimed})

	sink := newCapture()
	addr := harness(t, store, ws, sink)

	attempt := &transport.Attempt{
		WorkerID: "worker",
		Task:     claimed,
		Platform: "linux/arm64",
		Sandbox:  sandbox.Local{Timeout: 30 * time.Second},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	code, err := attempt.Execute(context.Background(), addr)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code %d, want 0", code)
	}

	select {
	case <-sink.done:
	case <-time.After(10 * time.Second):
		t.Fatal("origin never received a result")
	}

	out := sink.output()
	if !strings.Contains(out, "streamed-from-workspace") {
		t.Fatalf("command output did not reach the origin: %q", out)
	}
	if !strings.Contains(out, "payload") {
		t.Fatalf("nested workspace file was not delivered: %q", out)
	}
	if sink.code != 0 {
		t.Fatalf("origin recorded exit code %d", sink.code)
	}
}

// A worker that was declared dead and superseded must not be handed the source
// tree, even if it manages to reconnect.
func TestOriginRejectsStaleEpoch(t *testing.T) {
	store := ledger.NewStore("origin")
	ws, dir := workspace(t, map[string]string{"x.txt": "secret"})
	store.Submit("t1", ledger.Spec{Cmd: "cat x.txt", Origin: "origin"})
	ws.Register("t1", dir)

	worker := ledger.NewStore("worker")
	worker.Merge(store.Snapshot())
	claimed, _ := worker.Claim(nil)
	store.Merge([]ledger.Task{claimed})

	// The swarm decides the worker is dead and releases its task.
	store.ReleaseOwnedBy([]string{"worker"}, "declared dead")

	sink := newCapture()
	addr := harness(t, store, ws, sink)

	attempt := &transport.Attempt{
		WorkerID: "worker",
		Task:     claimed, // still holding the stale epoch
		Platform: "linux/arm64",
		Sandbox:  sandbox.Local{Timeout: 5 * time.Second},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	_, err := attempt.Execute(context.Background(), addr)
	if err == nil {
		t.Fatal("origin served a workspace to a superseded worker")
	}
	if !strings.Contains(err.Error(), "stale claim") && !strings.Contains(err.Error(), "owned by") {
		t.Fatalf("unexpected rejection reason: %v", err)
	}
}

// A non-zero exit is a test failure, not a transport failure: it must be
// reported as a result rather than an error.
func TestFailingCommandReportsExitCode(t *testing.T) {
	store := ledger.NewStore("origin")
	ws, dir := workspace(t, map[string]string{"noop": ""})
	store.Submit("t1", ledger.Spec{Cmd: "echo to-stderr >&2; exit 7", Origin: "origin"})
	ws.Register("t1", dir)

	worker := ledger.NewStore("worker")
	worker.Merge(store.Snapshot())
	claimed, _ := worker.Claim(nil)
	store.Merge([]ledger.Task{claimed})

	sink := newCapture()
	addr := harness(t, store, ws, sink)

	attempt := &transport.Attempt{
		WorkerID: "worker",
		Task:     claimed,
		Sandbox:  sandbox.Local{Timeout: 30 * time.Second},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	code, err := attempt.Execute(context.Background(), addr)
	if err != nil {
		t.Fatalf("a failing command should not be a transport error: %v", err)
	}
	if code != 7 {
		t.Fatalf("exit code %d, want 7", code)
	}

	select {
	case <-sink.done:
	case <-time.After(10 * time.Second):
		t.Fatal("origin never received a result")
	}
	if sink.code != 7 {
		t.Fatalf("origin recorded exit code %d, want 7", sink.code)
	}
	if !strings.Contains(sink.output(), "to-stderr") {
		t.Fatalf("stderr did not reach the origin: %q", sink.output())
	}
}
