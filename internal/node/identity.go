package node

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
)

// NewID returns a random, process-unique node identity. It is deliberately not
// derived from hostname or MAC: two nodes must be able to run on the same
// laptop during development, and a node that changes networks must keep its
// identity.
func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("node: no entropy available: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// DefaultName is a friendly label for logs, derived from the machine hostname.
func DefaultName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "node"
	}
	h = strings.TrimSuffix(h, ".local")
	// DNS-SD instance labels must not contain dots or spaces.
	h = strings.NewReplacer(".", "-", " ", "-", "_", "-").Replace(h)
	return strings.ToLower(h)
}
