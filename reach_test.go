package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/slogx/capture"
)

// assertNoPath fails when any captured attribute holds path, which a warning
// about who can reach a file or folder must never log.
func assertNoPath(t *testing.T, rec *capture.Recorder, path string) {
	t.Helper()
	for _, r := range rec.Records() {
		r.Attrs(func(a slog.Attr) bool {
			if strings.Contains(a.Value.String(), path) {
				t.Errorf("record %q logs the path in %s=%q", r.Message, a.Key, a.Value.String())
			}
			return true
		})
	}
}

// TestLoadIdentity_link_at_the_name_is_refused pins the no-follow read: a link at
// IDENTITY_PATH, as a Kubernetes secret file is, refuses the key even when it
// points at a valid key file, while a link in a folder above the name, as the
// secret's ..data link is, is followed.
func TestLoadIdentity_link_at_the_name_is_refused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows: symlinks require elevated privileges")
	}
	identity := newX25519Identity(t)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "..2026_12_20"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "..2026_12_20", "keys.txt"), []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_12_20", filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "keys.txt"), filepath.Join(dir, "keys.txt")); err != nil {
		t.Fatal(err)
	}

	if _, err := loadIdentities(t.Context(), filepath.Join(dir, "keys.txt")); !errors.Is(err, filesafe.ErrSymlinkTarget) {
		t.Errorf("loadIdentities(link to a key file) error = %v, want the symlink refusal", err)
	}
	loaded, err := loadIdentities(t.Context(), filepath.Join(dir, "..data", "keys.txt"))
	if err != nil || len(loaded) != 1 {
		t.Errorf("loadIdentities(the file under ..data) = %d identities, %v; want 1 and no error", len(loaded), err)
	}
}

// TestLoadIdentity_warns_on_a_key_others_can_read pins the key's reach warning: a
// key file other users can read logs one identity.reach_wide naming the setting
// and the reach, never the path, and the identities still load.
// Not parallel: capture.Default swaps the global slog default.
func TestLoadIdentity_warns_on_a_key_others_can_read(t *testing.T) {
	identity := newX25519Identity(t)
	keyPath := filepath.Join(t.TempDir(), "keys.txt")
	if err := os.WriteFile(keyPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	rec := capture.Default(t)

	loaded, err := loadIdentities(t.Context(), keyPath)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("loadIdentities(a key others can read) = %d identities, %v; want 1 and no error: a reach warns, never refuses", len(loaded), err)
	}
	if n := rec.CountLevel(slog.LevelWarn, identityReachMsg); n != 1 {
		t.Fatalf("logged %d %s warnings, want 1 (logs %v)", n, identityReachMsg, rec.Messages())
	}
	if !rec.HasAttr(identityReachMsg, "setting", "IDENTITY_PATH") {
		t.Errorf("the %s warning does not name IDENTITY_PATH (logs %v)", identityReachMsg, rec.Messages())
	}
	if reach, ok := rec.AttrValue(identityReachMsg, "reach"); !ok || reach == "" {
		t.Errorf("the %s warning does not say who can reach the key (logs %v)", identityReachMsg, rec.Messages())
	}
	assertNoPath(t, rec, keyPath)
}

// TestDecrypt_warns_once_on_a_target_folder_others_can_reach pins the write
// root's reach warning for a searched folder and for a named file's folder: one
// target.folder.reach_wide naming the target, never its path, and the pass still
// decrypts. Not parallel: capture.Default swaps the global slog default.
func TestDecrypt_warns_once_on_a_target_folder_others_can_reach(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target targetName
		file   bool
	}{
		{"a searched folder", repoRootName, false},
		{"a named file's folder", targetPosition(0), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity := newX25519Identity(t)
			root := t.TempDir()
			if err := os.Chmod(root, 0o755); err != nil {
				t.Fatal(err)
			}
			source := writeReachSource(t, root, identity)
			rec := capture.Default(t)

			target := root
			if tc.file {
				target = source
			}
			result, err := decryptRoot(t.Context(), target, tc.target, []age.Identity{identity}, nil)
			if err != nil || result.Decrypted != 1 {
				t.Fatalf("decryptRoot = %+v, %v; want 1 decrypted: a reach warns, never refuses", result, err)
			}
			if n := rec.CountLevel(slog.LevelWarn, targetReachMsg); n != 1 {
				t.Fatalf("logged %d %s warnings, want 1 (logs %v)", n, targetReachMsg, rec.Messages())
			}
			if !rec.HasAttr(targetReachMsg, "target", string(tc.target)) {
				t.Errorf("the %s warning does not name %s (logs %v)", targetReachMsg, tc.target, rec.Messages())
			}
			assertNoPath(t, rec, root)
		})
	}
}

// TestDecrypt_warns_on_an_output_others_can_reach pins the decrypted file's reach
// warning: a write that reports a reach beyond the owner, as a folder's
// inheritable access-control list can give the file, logs one output.reach_wide
// naming the file and its output, and the file still counts as decrypted.
// Not parallel: it swaps writeOutput and the global slog default.
func TestDecrypt_warns_on_an_output_others_can_reach(t *testing.T) {
	prev := writeOutput
	writeOutput = func(ctx context.Context, root *os.Root, name string, data []byte, opts ...filesafe.WriteOption) (filesafe.Result, error) {
		res, err := prev(ctx, root, name, data, opts...)
		res.Reach = &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalNamedUser}
		return res, err
	}
	t.Cleanup(func() { writeOutput = prev })
	identity := newX25519Identity(t)
	root := t.TempDir()
	writeReachSource(t, root, identity)
	rec := capture.Default(t)

	result, err := decryptAll(t.Context(), root, repoRootName, []age.Identity{identity}, nil)
	if err != nil || result.Decrypted != 1 {
		t.Fatalf("decryptAll = %+v, %v; want 1 decrypted: a reach warns, never refuses", result, err)
	}
	if n := rec.CountLevel(slog.LevelWarn, outputReachMsg); n != 1 {
		t.Fatalf("logged %d %s warnings, want 1 (logs %v)", n, outputReachMsg, rec.Messages())
	}
	if !rec.HasAttr(outputReachMsg, "output", "app.env") || !rec.AttrContains(outputReachMsg, "reach", "named user") {
		t.Errorf("the %s warning does not name the output and who can reach it (logs %v)", outputReachMsg, rec.Messages())
	}
}

// writeReachSource writes app.env.enc, encrypted to identity, into dir and
// returns its path.
func writeReachSource(t *testing.T, dir string, identity *age.X25519Identity) string {
	t.Helper()
	ciphertext, err := encryptArmored([]byte("KEY=value\n"), identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "app.env.enc")
	if err := os.WriteFile(path, ciphertext, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
