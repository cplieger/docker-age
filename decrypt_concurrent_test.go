package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/cplieger/go/filesafe"
)

// TestDecryptAll_concurrent_safe reproduces the production race the tmp-name
// scheme guards: when an orchestrator fans out pre_deploy across N stacks in
// parallel, N processes invoke the decrypt pass simultaneously. Every pass
// re-decrypts each source to its sibling, so concurrent passes all write the
// same outputs — atomically, last writer wins with identical content.
func TestDecryptAll_concurrent_safe(t *testing.T) {
	identity := newIdentity(t)
	tmpDir := t.TempDir()

	const numFiles = 15
	type envFile struct {
		src     string
		out     string
		content []byte
	}
	files := make([]envFile, numFiles)
	for i := range numFiles {
		content := fmt.Appendf(nil, "KEY_%d=value_%d\n", i, i)
		src, out := writeEncSource(t, tmpDir, fmt.Sprintf("app%d.env", i), content, identity.Recipient())
		files[i] = envFile{src: src, out: out, content: content}
	}

	const concurrency = 8
	var wg sync.WaitGroup
	errCh := make(chan error, concurrency)
	wg.Add(concurrency)
	for range concurrency {
		go func() {
			defer wg.Done()
			res, err := decryptAll(t.Context(), tmpDir, repoRootName, []age.Identity{identity}, []string{".env"})
			if err != nil {
				errCh <- fmt.Errorf("decryptAll returned error: %w", err)
				return
			}
			if res.Failed != 0 {
				errCh <- fmt.Errorf("decryptAll reported %d failures (expected 0)", res.Failed)
			}
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}

	// Every output holds its plaintext; every source is still ciphertext.
	for _, f := range files {
		got, err := os.ReadFile(f.out)
		if err != nil {
			t.Errorf("read %s: %v", f.out, err)
			continue
		}
		if !bytes.Equal(got, f.content) {
			t.Errorf("output %s: got %q, want %q", filepath.Base(f.out), got, f.content)
		}
		srcData, err := os.ReadFile(f.src)
		if err != nil {
			t.Errorf("read source %s: %v", f.src, err)
			continue
		}
		if !bytes.HasPrefix(srcData, []byte(armoredHeader)) {
			t.Errorf("source %s lost its ciphertext", filepath.Base(f.src))
		}
	}

	// No leftover decrypt-temp debris.
	_ = filepath.WalkDir(tmpDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if filesafe.IsPackageTemp(d.Name()) {
			t.Errorf("unexpected tmp debris: %s", path)
		}
		return nil
	})
}

// TestDecryptAll_sweep_preserves_young_peer_tmps guards the age-bound sweep:
// a fresh temp in the recognized namespace, simulating another process's
// in-flight write, must not be removed.
func TestDecryptAll_sweep_preserves_young_peer_tmps(t *testing.T) {
	identity := newIdentity(t)
	tmpDir := t.TempDir()

	peerTmp := filepath.Join(tmpDir, filesafe.TempName())
	if err := os.WriteFile(peerTmp, []byte("mid-flight"), 0o600); err != nil {
		t.Fatalf("write peer tmp: %v", err)
	}

	if _, err := decryptAll(t.Context(), tmpDir, repoRootName, []age.Identity{identity}, nil); err != nil {
		t.Fatalf("decryptAll: %v", err)
	}

	if _, err := os.Stat(peerTmp); err != nil {
		t.Fatalf("young peer tmp should be preserved, got stat err = %v", err)
	}
}

// TestDecryptAll_sweep_removes_stale_tmps pins that a temp an interrupted
// pass left, older than the sweep's age bound, is cleaned up.
func TestDecryptAll_sweep_removes_stale_tmps(t *testing.T) {
	identity := newIdentity(t)
	tmpDir := t.TempDir()

	staleTmp := filepath.Join(tmpDir, filesafe.TempName())
	if err := os.WriteFile(staleTmp, []byte("from a SIGKILLed run"), 0o600); err != nil {
		t.Fatalf("write stale tmp: %v", err)
	}
	old := time.Now().Add(-30 * time.Minute)
	if err := os.Chtimes(staleTmp, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	if _, err := decryptAll(t.Context(), tmpDir, repoRootName, []age.Identity{identity}, nil); err != nil {
		t.Fatalf("decryptAll: %v", err)
	}

	if _, err := os.Stat(staleTmp); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("stale tmp should have been removed, stat err = %v", err)
	}
}

// TestDecryptFile_random_tmp_is_reclaimed pins that a successful decrypt
// leaves no temp behind.
func TestDecryptFile_random_tmp_is_reclaimed(t *testing.T) {
	identity := newIdentity(t)
	tmpDir := t.TempDir()

	original := []byte("KEY=value\n")
	src, out := writeEncSource(t, tmpDir, "pinned.env", original, identity.Recipient())

	rootDir, err := os.OpenRoot(tmpDir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = rootDir.Close() }()

	if got := decryptFile(t.Context(), rootDir, "pinned.env"+encSuffix, []age.Identity{identity}); got != fileDecrypted {
		t.Fatalf("decryptFile = %d, want %d (fileDecrypted)", got, fileDecrypted)
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if filesafe.IsPackageTemp(e.Name()) {
			t.Errorf("decrypt temp %q should have been renamed away", e.Name())
		}
	}

	// The output holds the plaintext and the source survives as ciphertext.
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("output content = %q, want %q", got, original)
	}
	srcData, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	if !bytes.HasPrefix(srcData, []byte(armoredHeader)) {
		t.Error("source lost its ciphertext")
	}
}
