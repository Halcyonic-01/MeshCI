package sandbox

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// tarDir streams dir as an uncompressed tar, which is the format
// CopyToContainer expects.
//
// The workspace goes in over the Docker API rather than as a bind mount on
// purpose. A bind mount ties execution to host path semantics: Docker Desktop
// on macOS only shares a fixed set of directories (our unpacked workspace lives
// under /var/folders, which is not reliably one of them), and a Windows peer
// would need drive-letter translation on top. Copying the bytes in works
// identically on every host in the swarm, which is the whole point of the
// milestone. The cost is one extra pass over the tree; the benefit is that
// "OS-agnostic" stops depending on each laptop's Docker file-sharing config.
// Entries are written under prefix so that copying to "/" materialises the
// working directory itself. CopyToContainer will not create a destination that
// does not already exist in the image, and no base image ships /workspace.
func tarDir(dir, prefix string, w io.Writer) error {
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	prefix = strings.Trim(prefix, "/")

	tw := tar.NewWriter(w)
	if prefix != "" {
		if err := tw.WriteHeader(&tar.Header{
			Name:     prefix + "/",
			Typeflag: tar.TypeDir,
			Mode:     0o777,
		}); err != nil {
			return err
		}
	}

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
		// The bundle layer already dropped symlinks on the way out of the
		// origin; drop them again here so a locally-crafted workspace cannot
		// smuggle one into the container either.
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}

		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if prefix != "" {
			hdr.Name = prefix + "/" + hdr.Name
		}
		if info.IsDir() {
			hdr.Name += "/"
		}
		// Containers run as a different uid than the host user; carrying host
		// ownership across would leave files the in-container user cannot read.
		hdr.Uid, hdr.Gid = 0, 0
		hdr.Uname, hdr.Gname = "", ""

		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	if walkErr != nil {
		tw.Close()
		return walkErr
	}
	return tw.Close()
}

// tarPipe runs tarDir in the background so the archive streams into the Docker
// API instead of being buffered whole in memory.
func tarPipe(dir, prefix string) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(tarDir(dir, prefix, pw))
	}()
	return pr
}

// containerName derives a Docker-legal name from a task ID.
func containerName(taskID string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, taskID)
	if len(safe) > 48 {
		safe = safe[:48]
	}
	return "meshci-" + safe
}
