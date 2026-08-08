// Package swarmkey turns one shared passphrase into every credential a node
// needs to prove it belongs to the swarm.
//
// The threat model is a laptop on the same WiFi that does not know the
// passphrase. Without this package such a machine can join the gossip ring and
// submit a task, which means arbitrary code execution on every node in the
// swarm — the container sandbox limits what a task does to its own host, but it
// does nothing to stop a stranger from getting a container there in the first
// place.
//
// Membership is symmetric: anyone holding the passphrase is a full member and
// can mint credentials. That is the intended model for a swarm of laptops
// owned by one person or one team, and it is NOT a defence against a malicious
// insider. Revoking a single node means rotating the passphrase everywhere.
package swarmkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

func sha256New() hash.Hash { return sha256.New() }

// ServerName is the identity every node presents. Nodes are dialled by IP,
// which changes as laptops move between networks, so the certificates commit to
// a fixed name instead and the swarm CA is what actually establishes trust.
const ServerName = "node.meshci.local"

// MinPassphraseLen is enforced because the derived keys are only ever as strong
// as what they came from.
const MinPassphraseLen = 12

// Domain separation. Each derived secret uses a distinct label so that
// recovering one could never be used to reconstruct another.
const (
	infoGossip = "meshci gossip key v1"
	infoCA     = "meshci swarm ca v1"
)

// argon2Salt is fixed, because two nodes must derive identical keys with
// nothing to coordinate on beyond the passphrase itself. A per-swarm salt would
// need distributing, which is the problem this package exists to avoid.
//
// The consequence is that precomputation is shared across all MeshCI swarms, so
// the Argon2id cost parameters below are what stand between a weak passphrase
// and someone who has captured gossip traffic. Use a long random passphrase.
var argon2Salt = []byte("meshci/argon2id/v1")

const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
)

// Keys holds the derived swarm credentials.
type Keys struct {
	// Gossip is the AES-256 key memberlist uses to encrypt and authenticate
	// every gossip packet. A node without it cannot join, and cannot read the
	// task ledger off the wire.
	Gossip []byte

	caCert *x509.Certificate
	caKey  ed25519.PrivateKey
	caPool *x509.CertPool
}

// Derive expands a passphrase into the swarm's gossip key and certificate
// authority. Every node running Derive with the same passphrase produces byte
// identical results, which is what lets mutual TLS work with no PKI to set up.
func Derive(passphrase string) (*Keys, error) {
	passphrase = strings.TrimSpace(passphrase)
	if len(passphrase) < MinPassphraseLen {
		return nil, fmt.Errorf("swarmkey: passphrase must be at least %d characters", MinPassphraseLen)
	}

	// Stretch first. The passphrase is low entropy by nature; HKDF alone would
	// expand it without making it any more expensive to guess.
	master := argon2.IDKey([]byte(passphrase), argon2Salt, argonTime, argonMemory, argonThreads, 32)

	gossip, err := expand(master, infoGossip, 32)
	if err != nil {
		return nil, err
	}
	caSeed, err := expand(master, infoCA, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}

	caKey := ed25519.NewKeyFromSeed(caSeed)
	caCert, err := deriveCA(caKey)
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	return &Keys{Gossip: gossip, caCert: caCert, caKey: caKey, caPool: pool}, nil
}

func expand(master []byte, info string, n int) ([]byte, error) {
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.New(sha256New, master, nil, []byte(info)), out); err != nil {
		return nil, fmt.Errorf("swarmkey: derive %q: %w", info, err)
	}
	return out, nil
}

// deriveCA builds the swarm's root certificate.
//
// Every field is fixed so the result is reproducible: Ed25519 signing is
// deterministic, so given the same key and template each node independently
// computes the same CA certificate, byte for byte. Nothing has to be exchanged.
func deriveCA(caKey ed25519.PrivateKey) (*x509.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "MeshCI Swarm CA"},
		NotBefore:             time.Unix(0, 0).UTC(),
		NotAfter:              time.Unix(0, 0).AddDate(100, 0, 0).UTC(),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caKey.Public(), caKey)
	if err != nil {
		return nil, fmt.Errorf("swarmkey: build swarm CA: %w", err)
	}
	return x509.ParseCertificate(der)
}

// leaf mints a short-lived certificate for this process, signed by the swarm
// CA. The key is generated fresh each start and never touches disk.
func (k *Keys) leaf(nodeID string) (tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: nodeID},
		NotBefore:    time.Now().Add(-5 * time.Minute), // tolerate laptop clock skew
		NotAfter:     time.Now().AddDate(0, 0, 30),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{ServerName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, k.caCert, pub, k.caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("swarmkey: sign node certificate: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der, k.caCert.Raw},
		PrivateKey:  priv,
		Leaf:        mustParse(der),
	}, nil
}

func mustParse(der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	return c
}

// ServerTLS returns a config that requires the caller to present a certificate
// signed by the swarm CA. This is the gate: a stranger reaching the gRPC port
// is rejected during the handshake, before any application code runs.
func (k *Keys) ServerTLS(nodeID string) (*tls.Config, error) {
	cert, err := k.leaf(nodeID)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    k.caPool,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// ClientTLS returns a config that both proves our membership and verifies the
// peer's. Mutual: a worker will not hand its logs to an impostor origin either.
func (k *Keys) ClientTLS(nodeID string) (*tls.Config, error) {
	cert, err := k.leaf(nodeID)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      k.caPool,
		ServerName:   ServerName,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// ErrNoKey means no passphrase was supplied anywhere.
var ErrNoKey = errors.New("no swarm key configured")

// Load finds the swarm passphrase, preferring sources that do not leak it.
//
// A passphrase passed as a command-line flag is visible to every user on the
// machine through the process list, so it is not accepted here at all: the
// environment variable and the key file are the only two ways in.
func Load(path string) (string, error) {
	if v := strings.TrimSpace(os.Getenv("MESHCI_SWARM_KEY")); v != "" {
		return v, nil
	}
	if path == "" {
		return "", ErrNoKey
	}

	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("swarmkey: read %s: %w", path, err)
	}
	// A key readable by other accounts on a shared machine is not a key.
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("swarmkey: %s is readable by other users (mode %04o); run: chmod 600 %s",
			path, info.Mode().Perm(), path)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("swarmkey: read %s: %w", path, err)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("swarmkey: %s is empty", path)
	}
	return v, nil
}

// Generate returns a fresh high-entropy passphrase for a new swarm.
func Generate() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	const alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(out), nil
}
