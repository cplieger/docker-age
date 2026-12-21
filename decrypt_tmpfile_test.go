package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/slogx/capture"
)

// assertNoTempDebris fails when dir holds a temp a write left behind.
func assertNoTempDebris(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if filesafe.IsPackageTemp(e.Name()) {
			t.Errorf("write left plaintext temp debris: %q", e.Name())
		}
	}
}

// A directory at the output name cannot be replaced: the write fails once,
// with one warning, and leaves no plaintext temp behind.
func TestWriteDecryptedSibling_directory_at_output_fails_without_debris(t *testing.T) {
	// Not parallel: capture.Default swaps the global slog default.
	rec := capture.Default(t)
	tmpDir := t.TempDir()
	out := "target"
	if err := os.Mkdir(filepath.Join(tmpDir, out), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	rootDir, err := os.OpenRoot(tmpDir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = rootDir.Close() }()

	got := writeDecryptedSibling(t.Context(), rootDir, out+encSuffix, out, []byte("SECRET=plaintext\n"))
	if got != fileFailed {
		t.Errorf("writeDecryptedSibling(directory at output) = %d, want %d (fileFailed)", got, fileFailed)
	}
	assertNoTempDebris(t, tmpDir)
	if got := rec.CountExact("write error"); got != 1 {
		t.Errorf("write-error records = %d, want 1 (messages=%v)", got, rec.Messages())
	}
}

// A context canceled by publish time skips the file, publishes no sibling,
// leaves no plaintext temp behind and logs nothing at any level: runPass logs
// the stop. Not parallel: capture.Default swaps the global slog default.
func TestWriteDecryptedSibling_canceled_before_rename_skips_and_leaves_no_output(t *testing.T) {
	tmpDir := t.TempDir()
	rootDir, err := os.OpenRoot(tmpDir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = rootDir.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := capture.Default(t)

	got := writeDecryptedSibling(ctx, rootDir, "app.env"+encSuffix, "app.env", []byte("SECRET=plaintext\n"))
	if got != fileSkipped {
		t.Errorf("writeDecryptedSibling(canceled) = %d, want %d (fileSkipped)", got, fileSkipped)
	}
	if rec.Len() != 0 {
		t.Errorf("a stopped write logged %v, want nothing", rec.Messages())
	}
	if _, statErr := os.Stat(filepath.Join(tmpDir, "app.env")); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("canceled publish left output app.env (err=%v), want it absent", statErr)
	}
	assertNoTempDebris(t, tmpDir)
}

// writeDecryptedSibling asks for mode 0600, and the test's temp folder stores
// it, so the published sibling reads back at 0600.
func TestWriteDecryptedSibling_success_writes_0600_output(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows: unix permission bits unreliable")
	}
	tmpDir := t.TempDir()
	rootDir, err := os.OpenRoot(tmpDir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = rootDir.Close() }()

	got := writeDecryptedSibling(t.Context(), rootDir, "app.env"+encSuffix, "app.env", []byte("SECRET=plaintext\n"))
	if got != fileDecrypted {
		t.Fatalf("writeDecryptedSibling = %d, want %d (fileDecrypted)", got, fileDecrypted)
	}
	info, err := os.Stat(filepath.Join(tmpDir, "app.env"))
	if err != nil {
		t.Fatalf("stat output: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("output mode = %o, want 600", perm)
	}
}

// The rename that publishes a plaintext is only crash-safe once its
// directory is fsynced, and fsync needs the directory open. A folder the
// process can write and enter but not read lets the rename land while that
// open fails, so the attempt shows as the not-durable warning; a write that
// never syncs the directory logs nothing.
func TestWriteDecryptedSibling_syncs_the_output_directory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows: directory permission bits unreliable")
	}
	if os.Geteuid() == 0 {
		t.Skip("skipping as root: root opens an unreadable directory")
	}
	rec := capture.Default(t)
	tmpDir := t.TempDir()
	rootDir, err := os.OpenRoot(tmpDir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = rootDir.Close() }()
	if err := os.Chmod(tmpDir, 0o333); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(tmpDir, 0o755) })

	got := writeDecryptedSibling(t.Context(), rootDir, "app.env"+encSuffix, "app.env", []byte("SECRET=plaintext\n"))
	if got != fileDecrypted {
		t.Fatalf("writeDecryptedSibling = %d, want %d (fileDecrypted)", got, fileDecrypted)
	}
	if got := rec.CountExact("filesafe: parent-directory fsync failed; write is not durable"); got != 1 {
		t.Errorf("not-durable records = %d, want 1: the output directory was never opened to be fsynced (messages=%v)", got, rec.Messages())
	}
}
