package discovery

import (
	"io"
	"log"
	"sync"
)

// hashicorp/mdns logs directly to the standard logger, and on macOS it is
// extremely noisy about failing to bind udp6 and about non-MeshCI services
// answering on the multicast group. None of that is actionable, so we hand it
// a sink and keep our own slog output clean.
var (
	quietOnce sync.Once
	quiet     *log.Logger
)

func quietLogger() *log.Logger {
	quietOnce.Do(func() {
		quiet = log.New(io.Discard, "", 0)
	})
	return quiet
}
