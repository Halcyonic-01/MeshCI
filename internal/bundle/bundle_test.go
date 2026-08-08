package bundle

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackUnpackRoundTrip(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "main.go"), "package main")
	write(t, filepath.Join(src, "pkg", "util.go"), "package pkg")
	write(t, filepath.Join(src, ".git", "HEAD"), "ref: refs/heads/main")
	write(t, filepath.Join(src, "node_modules", "left-pad", "index.js"), "module.exports = 1")

	var buf bytes.Buffer
	size, digest, err := Pack(src, &buf, Options{})
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	if size != int64(buf.Len()) {
		t.Fatalf("reported size %d, wrote %d", size, buf.Len())
	}
	if len(digest) != 64 {
		t.Fatalf("expected a sha256 hex digest, got %q", digest)
	}

	dst := t.TempDir()
	if err := Unpack(bytes.NewReader(buf.Bytes()), size, dst, 0); err != nil {
		t.Fatalf("unpack: %v", err)
	}

	if got := read(t, filepath.Join(dst, "main.go")); got != "package main" {
		t.Fatalf("main.go round-tripped as %q", got)
	}
	if got := read(t, filepath.Join(dst, "pkg", "util.go")); got != "package pkg" {
		t.Fatalf("nested file round-tripped as %q", got)
	}
	for _, skipped := range []string{".git", "node_modules"} {
		if _, err := os.Stat(filepath.Join(dst, skipped)); !os.IsNotExist(err) {
			t.Fatalf("%s should have been excluded from the archive", skipped)
		}
	}
}

// Pack must be deterministic enough that the digest actually verifies the
// transfer rather than flagging every re-pack as corruption.
func TestPackDigestIsStable(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "hello")

	var first, second bytes.Buffer
	_, d1, err := Pack(src, &first, Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, d2, err := Pack(src, &second, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("digest changed between identical packs: %s vs %s", d1[:8], d2[:8])
	}
}

// The archive arrives over the network from another machine. An entry named
// "../../etc/whatever" must not escape the extraction directory.
func TestUnpackRejectsZipSlip(t *testing.T) {
	for _, name := range []string{
		"../escaped.txt",
		"pkg/../../escaped.txt",
		"/etc/passwd",
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			w.Write([]byte("owned"))
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}

			dst := t.TempDir()
			err = Unpack(bytes.NewReader(buf.Bytes()), int64(buf.Len()), dst, 0)
			if err == nil {
				t.Fatalf("unpack accepted a traversal path %q", name)
			}
			if !strings.Contains(err.Error(), "traversal") && !strings.Contains(err.Error(), "unsafe") {
				t.Fatalf("unexpected error for %q: %v", name, err)
			}

			parent := filepath.Join(filepath.Dir(dst), "escaped.txt")
			if _, err := os.Stat(parent); !os.IsNotExist(err) {
				t.Fatal("a file was written outside the extraction directory")
			}
		})
	}
}

// A zip bomb declares a small compressed size and expands enormously. Unpack
// caps the bytes it actually writes rather than trusting the header.
func TestUnpackEnforcesSizeLimit(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("big.bin")
	w.Write(bytes.Repeat([]byte("A"), 1<<20)) // 1 MiB of highly compressible data
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	err := Unpack(bytes.NewReader(buf.Bytes()), int64(buf.Len()), t.TempDir(), 4096)
	if err == nil {
		t.Fatal("unpack ignored the size limit")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// A symlink pointing outside the workspace would leak host files into the
// archive, so Pack skips links entirely.
func TestPackSkipsSymlinks(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "real.txt"), "fine")
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "leak")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	var buf bytes.Buffer
	size, _, err := Pack(src, &buf, Options{})
	if err != nil {
		t.Fatal(err)
	}

	dst := t.TempDir()
	if err := Unpack(bytes.NewReader(buf.Bytes()), size, dst, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "leak")); !os.IsNotExist(err) {
		t.Fatal("symlink made it into the archive")
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
