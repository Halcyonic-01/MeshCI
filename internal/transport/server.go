// Package transport carries task payloads and execution logs between nodes.
package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	pb "github.com/kushagrasingh/meshci/api/gen/meshciv1"
	"github.com/kushagrasingh/meshci/internal/bundle"
	"github.com/kushagrasingh/meshci/internal/ledger"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

// ChunkSize is the payload size of one workspace chunk. gRPC defaults to a 4MB
// per-message limit; staying well under it keeps memory flat on both ends and
// lets a Cancel interleave promptly instead of queueing behind a huge frame.
const ChunkSize = 64 << 10

// Workspaces resolves a task to the directory on this node holding its source.
// Only the origin of a task can answer.
type Workspaces interface {
	Dir(taskID string) (string, bool)
}

// LogSink receives streamed output from whichever node is running our task.
type LogSink interface {
	Line(taskID string, stderr bool, seq uint64, data []byte)
	Done(taskID string, exitCode int32, execErr string)
}

// Server is the origin half: it serves workspaces to workers that have stolen
// our tasks and consumes the logs they stream back.
type Server struct {
	pb.UnimplementedRunnerServer

	NodeID     string
	Ledger     *ledger.Store
	Workspaces Workspaces
	Sink       LogSink
	Logger     *slog.Logger

	// TLS requires callers to present a certificate signed by the swarm CA.
	// Required: this port hands out source code and accepts execution results,
	// so an unauthenticated caller must never reach the handler.
	TLS *tls.Config

	grpc *grpc.Server
	mu   sync.Mutex
	// cancels lets the ledger revoke an in-flight attempt: when we learn a
	// worker no longer owns the task, we interrupt its stream rather than
	// letting it run to completion and waste the machine.
	cancels map[string]context.CancelCauseFunc
}

func (s *Server) Serve(ctx context.Context, port int) error {
	lis, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return fmt.Errorf("transport: listen on %d: %w", port, err)
	}
	return s.ServeListener(ctx, lis)
}

// ServeListener runs the gRPC server on an existing listener.
func (s *Server) ServeListener(ctx context.Context, lis net.Listener) error {
	if s.Logger == nil {
		s.Logger = slog.Default()
	}
	if s.TLS == nil {
		return errors.New("transport: refusing to serve without TLS; a swarm key is required")
	}
	s.cancels = make(map[string]context.CancelCauseFunc)

	s.grpc = grpc.NewServer(
		grpc.Creds(credentials.NewTLS(s.TLS)),
		// Keep an idle stream alive across a long test run that prints
		// nothing, but notice a wedged peer well before TCP would.
		grpc.KeepaliveParams(keepaliveServer),
		grpc.KeepaliveEnforcementPolicy(keepalivePolicy),
	)
	pb.RegisterRunnerServer(s.grpc, s)

	go func() {
		<-ctx.Done()
		s.grpc.GracefulStop()
	}()

	go s.watchRevocations(ctx)

	s.Logger.Info("runner listening", "addr", lis.Addr().String())
	if err := s.grpc.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

// watchRevocations compares in-flight attempts against our ledger replica and
// interrupts any whose ownership has moved on.
//
// This is what closes the loop with Milestone 2. Gossip decides a worker is
// dead and releases its task at a new epoch; without this, the origin would
// happily keep streaming the workspace to a node the swarm has already written
// off, and accept its logs afterwards.
func (s *Server) watchRevocations(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}

		s.mu.Lock()
		inflight := make([]string, 0, len(s.cancels))
		for id := range s.cancels {
			inflight = append(inflight, id)
		}
		s.mu.Unlock()

		for _, id := range inflight {
			task, ok := s.Ledger.Get(id)
			if !ok {
				continue
			}
			if task.State == ledger.StatePending || task.Owner == "" {
				s.Revoke(id, "task was released back to the pool")
			}
		}
	}
}

// Revoke interrupts an in-flight attempt for a task we no longer believe the
// running worker owns.
func (s *Server) Revoke(taskID, reason string) {
	s.mu.Lock()
	cancel, ok := s.cancels[taskID]
	s.mu.Unlock()
	if ok {
		cancel(errors.New(reason))
	}
}

// Run is the bidirectional stream. This node is the origin; the peer dialing us
// is the worker that stole the task.
func (s *Server) Run(stream pb.Runner_RunServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	claim := first.GetClaim()
	if claim == nil {
		return status.Error(codes.InvalidArgument, "first message must be a claim")
	}

	log := s.Logger.With("task", claim.TaskId, "worker", short(claim.WorkerId))

	// Authorize against our own ledger replica before shipping any source. A
	// worker that was declared dead and superseded arrives here with a stale
	// epoch, and we refuse rather than let two nodes run the same attempt.
	if err := s.authorize(claim); err != nil {
		log.Warn("rejected claim", "err", err)
		return err
	}

	dir, ok := s.Workspaces.Dir(claim.TaskId)
	if !ok {
		return status.Errorf(codes.NotFound, "no workspace for task %s", claim.TaskId)
	}

	ctx, cancel := context.WithCancelCause(stream.Context())
	defer cancel(nil)

	s.mu.Lock()
	s.cancels[claim.TaskId] = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.cancels, claim.TaskId)
		s.mu.Unlock()
	}()

	log.Info("serving workspace", "dir", dir, "platform", claim.Platform)

	// Push the workspace while concurrently draining logs. Both halves of the
	// stream are live at once for the whole call.
	sendErr := make(chan error, 1)
	go func() { sendErr <- s.sendWorkspace(ctx, stream, claim.TaskId, dir) }()

	// Watch for revocation and tell the worker to stop.
	go func() {
		<-ctx.Done()
		if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
			_ = stream.Send(&pb.OriginMsg{
				Body: &pb.OriginMsg_Cancel{Cancel: &pb.Cancel{Reason: cause.Error()}},
			})
		}
	}()

	recvErr := s.receiveLogs(stream, claim.TaskId, log)

	if err := <-sendErr; err != nil && recvErr == nil {
		return err
	}
	return recvErr
}

func (s *Server) authorize(c *pb.Claim) error {
	t, ok := s.Ledger.Get(c.TaskId)
	if !ok {
		return status.Errorf(codes.NotFound, "unknown task %s", c.TaskId)
	}
	if t.Owner != c.WorkerId {
		return status.Errorf(codes.FailedPrecondition,
			"task %s is owned by %s, not %s", c.TaskId, short(t.Owner), short(c.WorkerId))
	}
	if t.Version.Epoch != c.Epoch {
		return status.Errorf(codes.Aborted,
			"stale claim on %s: worker has epoch %d, ledger is at %d", c.TaskId, c.Epoch, t.Version.Epoch)
	}
	return nil
}

func (s *Server) sendWorkspace(ctx context.Context, stream pb.Runner_RunServer, taskID, dir string) error {
	t, _ := s.Ledger.Get(taskID)

	// Zip to a temp file rather than into memory: the digest has to go in the
	// header, which means the whole archive must exist before the first chunk
	// leaves. Buffering a large repo in RAM on the origin would defeat the
	// point of streaming it.
	tmp, err := os.CreateTemp("", "meshci-pack-*.zip")
	if err != nil {
		return status.Errorf(codes.Internal, "create temp archive: %v", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	size, digest, err := bundle.Pack(dir, tmp, bundle.Options{})
	if err != nil {
		return status.Errorf(codes.Internal, "pack workspace: %v", err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return status.Errorf(codes.Internal, "rewind archive: %v", err)
	}

	if err := stream.Send(&pb.OriginMsg{Body: &pb.OriginMsg_Header{Header: &pb.Header{
		TaskId:   taskID,
		Cmd:      t.Spec.Cmd,
		Platform: t.Spec.Platform,
		Size:     uint64(size),
		Sha256:   digest,
	}}}); err != nil {
		return err
	}

	buf := make([]byte, ChunkSize)
	for {
		if ctx.Err() != nil {
			return nil // revoked; the cancel watcher already told the worker
		}
		n, readErr := tmp.Read(buf)
		if n > 0 {
			if err := stream.Send(&pb.OriginMsg{
				Body: &pb.OriginMsg_Chunk{Chunk: &pb.Chunk{Data: buf[:n]}},
			}); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return status.Errorf(codes.Internal, "read archive: %v", readErr)
		}
	}

	return stream.Send(&pb.OriginMsg{Body: &pb.OriginMsg_Chunk{Chunk: &pb.Chunk{Eof: true}}})
}

func (s *Server) receiveLogs(stream pb.Runner_RunServer, taskID string, log *slog.Logger) error {
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		switch b := msg.Body.(type) {
		case *pb.WorkerMsg_Log:
			s.Sink.Line(taskID, b.Log.Stream == pb.Stream_STREAM_STDERR, b.Log.Seq, b.Log.Data)
		case *pb.WorkerMsg_Result:
			log.Info("attempt finished", "exit_code", b.Result.ExitCode, "log_lines", b.Result.LogLines, "err", b.Result.Error)
			s.Sink.Done(taskID, b.Result.ExitCode, b.Result.Error)
			return nil
		}
	}
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// A test suite can print nothing for minutes; keepalives distinguish "quiet"
// from "the peer's WiFi died" far sooner than TCP's own timeouts would.
var (
	keepaliveServer = keepalive.ServerParameters{
		Time:    20 * time.Second,
		Timeout: 10 * time.Second,
	}
	keepalivePolicy = keepalive.EnforcementPolicy{
		MinTime:             10 * time.Second,
		PermitWithoutStream: true,
	}
)
