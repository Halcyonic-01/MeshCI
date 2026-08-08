package transport

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sync"
)

// WorkspaceMap records where each task this node submitted keeps its source.
// Only the origin holds an entry, which is what makes Server.Run refuse to
// serve a task it did not submit.
type WorkspaceMap struct {
	mu   sync.RWMutex
	dirs map[string]string
}

func NewWorkspaceMap() *WorkspaceMap {
	return &WorkspaceMap{dirs: make(map[string]string)}
}

func (m *WorkspaceMap) Register(taskID, dir string) {
	m.mu.Lock()
	m.dirs[taskID] = dir
	m.mu.Unlock()
}

func (m *WorkspaceMap) Dir(taskID string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.dirs[taskID]
	return d, ok
}

// ConsoleSink prints logs streamed back from workers, tagged with the task they
// came from so several concurrent runs stay readable.
//
// Chunks arrive as the sandbox produced them, which means a single write can
// hold a partial line. Buffering per task and flushing on newline keeps two
// interleaved tasks from splicing into each other mid-line.
type ConsoleSink struct {
	Out io.Writer

	mu   sync.Mutex
	bufs map[string]*lineBuffer
}

type lineBuffer struct {
	stdout []byte
	stderr []byte
}

func (c *ConsoleSink) Line(taskID string, stderr bool, seq uint64, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.bufs == nil {
		c.bufs = make(map[string]*lineBuffer)
	}
	lb, ok := c.bufs[taskID]
	if !ok {
		lb = &lineBuffer{}
		c.bufs[taskID] = lb
	}

	target := &lb.stdout
	tag := "out"
	if stderr {
		target = &lb.stderr
		tag = "err"
	}
	*target = append(*target, data...)

	for {
		i := bytes.IndexByte(*target, '\n')
		if i < 0 {
			break
		}
		c.emit(taskID, tag, (*target)[:i])
		*target = (*target)[i+1:]
	}
}

func (c *ConsoleSink) Done(taskID string, exitCode int32, execErr string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Flush whatever the command left without a trailing newline.
	if lb, ok := c.bufs[taskID]; ok {
		if len(lb.stdout) > 0 {
			c.emit(taskID, "out", lb.stdout)
		}
		if len(lb.stderr) > 0 {
			c.emit(taskID, "err", lb.stderr)
		}
		delete(c.bufs, taskID)
	}

	if execErr != "" {
		c.emit(taskID, "sys", []byte("attempt error: "+execErr))
		return
	}
	c.emit(taskID, "sys", []byte(fmt.Sprintf("exit code %d", exitCode)))
}

func (c *ConsoleSink) emit(taskID, tag string, line []byte) {
	out := c.Out
	if out == nil {
		out = os.Stdout
	}
	fmt.Fprintf(out, "[%s %s] %s\n", taskID, tag, line)
}
