// Package bundle packs and unpacks the workspace that travels between an
// origin node and whichever peer stole its task.
package bundle

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// DefaultExcludes are directories never worth shipping across the WiFi. .git in
// particular is usually larger than the source tree itself, and the worker only
// needs a checkout, not the history.
var DefaultExcludes = []string{
	".git", "node_modules", "vendor", "target", "dist", "build",
	".venv", "__pycache__", ".idea", ".vscode", "bin",
}

// MaxWorkspaceBytes caps an archive so one oversized repo cannot exhaust a
// worker's disk or saturate the network for everyone else.
const MaxWorkspaceBytes = 512 << 20 // 512 MiB

type Options struct {
	Excludes []string
	MaxBytes int64
}

func (o *Options) withDefaults() {
	if len(o.Excludes) == 0 {
		o.Excludes = DefaultExcludes
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = MaxWorkspaceBytes
	}
}

// Pack writes a zip of dir to w and returns the byte count and SHA-256 of what
// it wrote, so the receiver can prove it got the whole archive.
func Pack(dir string, w io.Writer, opts Options) (int64, string, error) {
	opts.withDefaults()

	root, err := filepath.Abs(dir)
	if err != nil {
		return 0, "", fmt.Errorf("bundle: resolve %s: %w", dir, err)
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		return 0, "", fmt.Errorf("bundle: %s is not a directory", dir)
	}

	counter := &countingWriter{w: w, h: sha256.New()}
	zw := zip.NewWriter(counter)

	excluded := make(map[string]struct{}, len(opts.Excludes))
	for _, e := range opts.Excludes {
		excluded[e] = struct{}{}
	}

	var packed int64
	walkErr := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if _, skip := excluded[info.Name()]; skip {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		// Symlinks are not followed. A link pointing outside the workspace
		// would either leak host files into the archive or, on unpack, become
		// a write primitive aimed anywhere on the worker's disk.
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			_, err := zw.Create(filepath.ToSlash(rel) + "/")
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		packed += info.Size()
		if packed > opts.MaxBytes {
			return fmt.Errorf("bundle: workspace exceeds %d bytes", opts.MaxBytes)
		}

		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		hdr.Method = zip.Deflate

		dst, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(dst, src)
		return err
	})
	if walkErr != nil {
		zw.Close()
		return 0, "", walkErr
	}
	if err := zw.Close(); err != nil {
		return 0, "", fmt.Errorf("bundle: finalize archive: %w", err)
	}
	return counter.n, hex.EncodeToString(counter.h.Sum(nil)), nil
}

// Unpack extracts a zip into dir. The archive arrived over the network from
// another machine, so every entry is treated as hostile input.
func Unpack(r io.ReaderAt, size int64, dir string, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = MaxWorkspaceBytes
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("bundle: open archive: %w", err)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}

	var written int64
	for _, f := range zr.File {
		target, err := safeJoin(root, f.Name)
		if err != nil {
			return err
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if !f.Mode().IsRegular() {
			// Skip symlinks and devices; a symlink entry is the other half of
			// the zip-slip trick that safeJoin blocks for plain paths.
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}

		if err := extractFile(f, target, maxBytes, &written); err != nil {
			return err
		}
	}
	return nil
}

func extractFile(f *zip.File, target string, maxBytes int64, written *int64) error {
	src, err := f.Open()
	if err != nil {
		return err
	}
	defer src.Close()

	// Never trust the declared uncompressed size: a zip bomb lies about it.
	// Cap the actual bytes copied across the whole archive instead.
	remaining := maxBytes - *written
	if remaining <= 0 {
		return fmt.Errorf("bundle: archive exceeds %d bytes when unpacked", maxBytes)
	}

	dst, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, f.Mode().Perm()|0o200)
	if err != nil {
		return err
	}
	defer dst.Close()

	n, err := io.Copy(dst, io.LimitReader(src, remaining+1))
	*written += n
	if err != nil {
		return err
	}
	if n > remaining {
		return fmt.Errorf("bundle: archive exceeds %d bytes when unpacked", maxBytes)
	}
	return nil
}

// safeJoin resolves an archive entry name inside root, rejecting absolute
// paths and any "../" sequence that would escape the extraction directory —
// the zip-slip vulnerability.
func safeJoin(root, name string) (string, error) {
	if name == "" || filepath.IsAbs(name) || strings.Contains(name, `\`) {
		return "", fmt.Errorf("bundle: refusing unsafe archive path %q", name)
	}
	target := filepath.Join(root, filepath.FromSlash(name))

	// filepath.Join already cleans "..", so compare the result against root
	// rather than string-matching the input.
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("bundle: refusing path traversal in archive: %q", name)
	}
	return target, nil
}

type countingWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	if n > 0 {
		c.h.Write(p[:n])
	}
	return n, err
}
