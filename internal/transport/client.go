package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/kushagrasingh/meshci/api/gen/meshciv1"
	"github.com/kushagrasingh/meshci/internal/bundle"
	"github.com/kushagrasingh/meshci/internal/ledger"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// Sandbox runs the task's command against an unpacked workspace, writing
// output to stdout/stderr as it is produced. Milestone 3 runs it as a local
// process; Milestone 4 swaps in Docker behind this same interface.
type Sandbox interface {
	Run(ctx context.Context, t ledger.Task, workdir string, stdout, stderr io.Writer) (exitCode int, err error)
}

// ErrRevoked means the origin pulled the task out from under us mid-run.
var ErrRevoked = errors.New("attempt revoked by origin")

// Attempt is one worker-side execution: dial the origin, pull the workspace,
// run it, stream logs back.
type Attempt struct {
	WorkerID string
	Task     ledger.Task
	Platform string
	Sandbox  Sandbox
	Logger   *slog.Logger

	// TLS proves our swarm membership to the origin and verifies the origin's
	// in return. Mutual on purpose: we will not hand build logs, or run code,
	// for a machine that cannot prove it belongs to this swarm either.
	TLS *tls.Config
}

var keepaliveClient = keepalive.ClientParameters{
	Time:                20 * time.Second,
	Timeout:             10 * time.Second,
	PermitWithoutStream: true,
}

// Execute runs the attempt against the origin at addr. It returns the command's
// exit code, or an error if the attempt could not be completed.
func (a *Attempt) Execute(ctx context.Context, addr string) (int, error) {
	log := a.Logger.With("task", a.Task.ID, "origin", addr)

	if a.TLS == nil {
		return -1, errors.New("transport: refusing to dial without TLS; a swarm key is required")
	}
	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(credentials.NewTLS(a.TLS)),
		grpc.WithKeepaliveParams(keepaliveClient),
	)
	if err != nil {
		return -1, fmt.Errorf("transport: dial %s: %w", addr, err)
	}
	defer conn.Close()

	stream, err := pb.NewRunnerClient(conn).Run(ctx)
	if err != nil {
		return -1, fmt.Errorf("transport: open stream: %w", err)
	}

	if err := stream.Send(&pb.WorkerMsg{Body: &pb.WorkerMsg_Claim{Claim: &pb.Claim{
		TaskId:   a.Task.ID,
		WorkerId: a.WorkerID,
		Epoch:    a.Task.Version.Epoch,
		Seq:      a.Task.Version.Seq,
		Platform: a.Platform,
	}}}); err != nil {
		return -1, fmt.Errorf("transport: send claim: %w", err)
	}

	workdir, err := os.MkdirTemp("", "meshci-work-*")
	if err != nil {
		return -1, err
	}
	defer os.RemoveAll(workdir)

	// A revocation can arrive at any point, including while the sandbox is
	// mid-run, so it cancels a context the sandbox is already watching.
	runCtx, revoke := context.WithCancelCause(ctx)
	defer revoke(nil)

	header, err := a.receiveWorkspace(runCtx, stream, workdir, revoke, log)
	if err != nil {
		return -1, err
	}

	// Keep draining the origin's side while we execute. Without this, a Cancel
	// sent during a long run would sit unread in the receive buffer until the
	// task finished — which is exactly when it stops being useful.
	go a.watchCancel(stream, revoke)

	log.Info("workspace unpacked", "bytes", header.Size, "cmd", header.Cmd, "platform", a.Platform)

	snd := &sender{stream: stream}
	stdout := &streamWriter{s: snd, kind: pb.Stream_STREAM_STDOUT}
	stderr := &streamWriter{s: snd, kind: pb.Stream_STREAM_STDERR}

	exitCode, runErr := a.Sandbox.Run(runCtx, a.Task, workdir, stdout, stderr)

	if cause := context.Cause(runCtx); cause != nil && !errors.Is(cause, context.Canceled) {
		log.Warn("attempt revoked mid-run", "reason", cause)
		return -1, ErrRevoked
	}

	msg := ""
	if runErr != nil {
		msg = runErr.Error()
	}
	if err := snd.send(&pb.WorkerMsg{Body: &pb.WorkerMsg_Result{Result: &pb.Result{
		ExitCode: int32(exitCode),
		Error:    msg,
		LogLines: snd.seq.Load(),
	}}}); err != nil {
		return exitCode, fmt.Errorf("transport: send result: %w", err)
	}
	_ = stream.CloseSend()

	return exitCode, runErr
}

func (a *Attempt) receiveWorkspace(
	ctx context.Context,
	stream pb.Runner_RunClient,
	workdir string,
	revoke context.CancelCauseFunc,
	log *slog.Logger,
) (*pb.Header, error) {
	archive, err := os.CreateTemp("", "meshci-recv-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()

	digest := sha256.New()
	var header *pb.Header
	var received uint64

	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil, errors.New("transport: origin closed before sending the full workspace")
		}
		if err != nil {
			return nil, fmt.Errorf("transport: receive workspace: %w", err)
		}

		switch b := msg.Body.(type) {
		case *pb.OriginMsg_Header:
			header = b.Header
			if header.Size > bundle.MaxWorkspaceBytes {
				return nil, fmt.Errorf("transport: origin offered %d bytes, over the limit", header.Size)
			}

		case *pb.OriginMsg_Chunk:
			if b.Chunk.Eof {
				if header == nil {
					return nil, errors.New("transport: workspace ended without a header")
				}
				// Verify before unpacking. A truncated or corrupted archive
				// would otherwise surface as a baffling test failure rather
				// than as the transfer problem it actually is.
				got := hex.EncodeToString(digest.Sum(nil))
				if received != header.Size || got != header.Sha256 {
					return nil, fmt.Errorf("transport: workspace mismatch: got %d bytes/%s, want %d/%s",
						received, got[:8], header.Size, header.Sha256[:8])
				}
				if err := bundle.Unpack(archive, int64(received), workdir, bundle.MaxWorkspaceBytes); err != nil {
					return nil, err
				}
				return header, nil
			}

			received += uint64(len(b.Chunk.Data))
			if received > bundle.MaxWorkspaceBytes {
				return nil, errors.New("transport: origin exceeded the workspace size limit mid-stream")
			}
			if _, err := archive.Write(b.Chunk.Data); err != nil {
				return nil, err
			}
			digest.Write(b.Chunk.Data)

		case *pb.OriginMsg_Cancel:
			log.Warn("revoked during transfer", "reason", b.Cancel.Reason)
			revoke(errors.New(b.Cancel.Reason))
			return nil, ErrRevoked
		}

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
}

// watchCancel drains the origin's stream during execution, looking for a
// revocation.
func (a *Attempt) watchCancel(stream pb.Runner_RunClient, revoke context.CancelCauseFunc) {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return
		}
		if c := msg.GetCancel(); c != nil {
			revoke(errors.New(c.Reason))
			return
		}
	}
}

// sender serializes writes to one stream.
//
// A gRPC stream does not allow concurrent Send, and os/exec pumps stdout and
// stderr from two separate goroutines — so both log writers and the final
// Result share this lock. It is per-attempt, not global: two tasks running on
// the same node must not block each other's output.
type sender struct {
	mu     sync.Mutex
	stream pb.Runner_RunClient
	seq    atomic.Uint64
}

func (s *sender) send(m *pb.WorkerMsg) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stream.Send(m)
}

// streamWriter turns a sandbox's output into log messages. It forwards whatever
// it is handed without buffering across calls, so output reaches the origin as
// the command produces it rather than all at once at exit.
type streamWriter struct {
	s    *sender
	kind pb.Stream
}

func (w *streamWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// The buffer belongs to the caller and is reused across reads; the
	// marshaller may not have touched it by the time Write returns.
	data := make([]byte, len(p))
	copy(data, p)

	err := w.s.send(&pb.WorkerMsg{Body: &pb.WorkerMsg_Log{Log: &pb.LogLine{
		Stream:     w.kind,
		Data:       data,
		Seq:        w.s.seq.Add(1),
		TsUnixNano: time.Now().UnixNano(),
	}}})
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
