// Package sandbox executes a task's command against an unpacked workspace.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"syscall"
	"time"

	"github.com/kushagrasingh/meshci/internal/ledger"
)

// Local runs the command as a plain child process on the host.
//
// This is a Milestone 3 stepping stone that exists to prove the streaming
// path, and it is NOT a sandbox: the command arrives from another machine over
// the network and runs with this user's full privileges. Milestone 4 replaces
// it with the Docker runner. Until then it stays behind an explicit opt-in
// flag rather than being the silent default.
type Local struct {
	// Shell is the interpreter used to run the task command.
	Shell string
	// Timeout bounds a single attempt. A hung test suite otherwise occupies a
	// slot forever, and the swarm has no way to tell it apart from slow work.
	Timeout time.Duration
}

func (l Local) Run(ctx context.Context, t ledger.Task, workdir string, stdout, stderr io.Writer) (int, error) {
	shell := l.Shell
	if shell == "" {
		shell = "/bin/sh"
	}
	if l.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, l.Timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, shell, "-c", t.Spec.Cmd)
	cmd.Dir = workdir
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + workdir,
		"MESHCI_TASK_ID=" + t.ID,
		"MESHCI_PLATFORM=linux/" + runtime.GOARCH,
	}

	// Put the child in its own process group and kill the group, not just the
	// direct child. A test command is usually a shell that spawns compilers and
	// servers; killing only the shell leaves those orphaned and holding the
	// slot's CPU. This is the same orphan problem Milestone 4 solves with
	// container labels.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}

	err := cmd.Run()

	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exitErr):
		// A non-zero exit is a failing test suite, not a broken runner. It is
		// a result to report, not an infrastructure error.
		return exitErr.ExitCode(), nil
	case ctx.Err() != nil:
		return -1, fmt.Errorf("sandbox: attempt cancelled: %w", ctx.Err())
	default:
		return -1, fmt.Errorf("sandbox: launch failed: %w", err)
	}
}
