package swarmkey

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPass = "correct-horse-battery-staple"

// Two machines that only share a passphrase must arrive at identical
// credentials, with nothing exchanged between them.
func TestDeriveIsDeterministic(t *testing.T) {
	a, err := Derive(testPass)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Derive(testPass)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(a.Gossip, b.Gossip) {
		t.Fatal("gossip keys differ between derivations")
	}
	if len(a.Gossip) != 32 {
		t.Fatalf("gossip key is %d bytes, memberlist needs 32", len(a.Gossip))
	}
	if !bytes.Equal(a.caCert.Raw, b.caCert.Raw) {
		t.Fatal("swarm CA certificates differ; peers would not trust each other")
	}
}

func TestDifferentPassphrasesAreUnrelated(t *testing.T) {
	a, _ := Derive(testPass)
	b, err := Derive(testPass + "!")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Gossip, b.Gossip) {
		t.Fatal("different passphrases produced the same gossip key")
	}
	if bytes.Equal(a.caCert.Raw, b.caCert.Raw) {
		t.Fatal("different passphrases produced the same CA")
	}
}

func TestShortPassphraseRejected(t *testing.T) {
	if _, err := Derive("hunter2"); err == nil {
		t.Fatal("accepted a trivially guessable passphrase")
	}
}

// The actual security claim: a TLS handshake succeeds between two nodes that
// share a passphrase, and fails for one that does not.
func TestHandshakeRequiresMatchingKey(t *testing.T) {
	insider, err := Derive(testPass)
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := Derive("a-completely-different-passphrase")
	if err != nil {
		t.Fatal(err)
	}

	serverCfg, err := insider.ServerTLS("origin-node")
	if err != nil {
		t.Fatal(err)
	}

	lis, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()

	accepted := make(chan error, 4)
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			// The handshake is lazy; force it so rejection surfaces here.
			err = c.(*tls.Conn).Handshake()
			accepted <- err
			c.Close()
		}
	}()

	dial := func(k *Keys) error {
		cfg, err := k.ClientTLS("worker-node")
		if err != nil {
			return err
		}
		c, err := tls.Dial("tcp", lis.Addr().String(), cfg)
		if err != nil {
			return err
		}
		defer c.Close()
		// Exercise the connection so a deferred handshake error surfaces.
		c.Write([]byte("ping"))
		c.Read(make([]byte, 1))
		return nil
	}

	if err := dial(insider); err != nil {
		t.Fatalf("a node with the swarm key was rejected: %v", err)
	}
	if err := <-accepted; err != nil {
		t.Fatalf("server rejected a legitimate member: %v", err)
	}

	if err := dial(outsider); err == nil {
		t.Fatal("a node WITHOUT the swarm key completed the handshake")
	}
	if err := <-accepted; err == nil {
		t.Fatal("server accepted a client certificate it should not trust")
	}
}

// Authentication is mutual: a worker must also refuse an origin that cannot
// prove membership, or a stranger could impersonate one and harvest source.
func TestClientRejectsUntrustedServer(t *testing.T) {
	insider, _ := Derive(testPass)
	impostor, _ := Derive("some-other-swarm-passphrase")

	impostorCfg, err := impostor.ServerTLS("evil-node")
	if err != nil {
		t.Fatal(err)
	}
	lis, err := tls.Listen("tcp", "127.0.0.1:0", impostorCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			io.Copy(io.Discard, c)
			c.Close()
		}
	}()

	cfg, _ := insider.ClientTLS("worker-node")
	conn, err := tls.Dial("tcp", lis.Addr().String(), cfg)
	if err == nil {
		conn.Close()
		t.Fatal("worker trusted an origin from a different swarm")
	}
	var unknown *tls.CertificateVerificationError
	if !errors.As(err, &unknown) && !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("unexpected failure reason: %v", err)
	}
}

// Certificates commit to a fixed name because nodes are dialled by IP, and
// those IPs change as laptops move between networks.
func TestCertificateIsAddressIndependent(t *testing.T) {
	k, _ := Derive(testPass)
	cert, err := k.leaf("some-node")
	if err != nil {
		t.Fatal(err)
	}
	if cert.Leaf == nil {
		t.Fatal("leaf certificate did not parse")
	}
	if err := cert.Leaf.VerifyHostname(ServerName); err != nil {
		t.Fatalf("certificate does not cover %s: %v", ServerName, err)
	}
	if err := cert.Leaf.VerifyHostname("192.168.1.50"); err == nil {
		t.Fatal("certificate unexpectedly covers an arbitrary address")
	}
}

func TestLoadPrefersEnvAndRejectsLoosePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "swarm.key")
	if err := os.WriteFile(path, []byte("from-the-file-passphrase\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// World-readable on a shared machine is not a secret.
	if _, err := Load(path); err == nil {
		t.Fatal("accepted a key file readable by other users")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "from-the-file-passphrase" {
		t.Fatalf("read %q from the key file", got)
	}

	t.Setenv("MESHCI_SWARM_KEY", "from-the-environment")
	if got, _ := Load(path); got != "from-the-environment" {
		t.Fatalf("environment should win over the file, got %q", got)
	}
}

func TestLoadWithoutAnySourceFails(t *testing.T) {
	t.Setenv("MESHCI_SWARM_KEY", "")
	if _, err := Load(""); !errors.Is(err, ErrNoKey) {
		t.Fatalf("expected ErrNoKey, got %v", err)
	}
}

func TestGenerateProducesUsableKeys(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		k, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		if len(k) < MinPassphraseLen {
			t.Fatalf("generated key %q is too short", k)
		}
		if seen[k] {
			t.Fatal("Generate returned a duplicate")
		}
		seen[k] = true
		if _, err := Derive(k); err != nil {
			t.Fatalf("generated key was rejected by Derive: %v", err)
		}
	}
}
