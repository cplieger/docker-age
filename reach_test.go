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

// assertNoPath fails when any captured record holds path in its message, an
// attribute's key or an attribute's value, which a warning about who can reach
// a file or folder must never log.
func assertNoPath(t *testing.T, rec *capture.Recorder, path string) {
	t.Helper()
	for _, r := range rec.Records() {
		if strings.Contains(r.Message, path) {
			t.Errorf("record %q logs the path in its message", r.Message)
		}
		r.Attrs(func(a slog.Attr) bool {
			if strings.Contains(a.Key, path) || strings.Contains(a.Value.String(), path) {
				t.Errorf("record %q logs the path in %s=%q", r.Message, a.Key, a.Value.String())
			}
			return true
		})
	}
}

// requireOwnerOnly skips the test unless filesafe reads path as reachable by its
// owner alone: a filesystem whose inherited access-control list widens a fresh
// temp file or folder cannot hold a quiet case.
func requireOwnerOnly(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if reach, err := filesafe.ReachOf(f); err != nil || reach != nil {
		t.Skipf("this filesystem does not keep %s owner-only (reach %v, %v)", path, reach, err)
	}
}

// writeKey writes identity's key line to dir/keys.txt at mode and returns its path.
func writeKey(t *testing.T, dir string, identity *age.X25519Identity, mode os.FileMode) string {
	t.Helper()
	keyPath := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(keyPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, mode); err != nil {
		t.Fatal(err)
	}
	return keyPath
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
	writeKey(t, filepath.Join(dir, "..2026_12_20"), identity, 0o600)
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

// assertReach fails unless msg's record carries a reach attribute that names who
// can reach an object of kind ("file" or "directory").
func assertReach(t *testing.T, rec *capture.Recorder, msg capture.Message, kind string) {
	t.Helper()
	got, ok := rec.AttrValue(msg, "reach")
	if !ok || !strings.HasPrefix(got, kind+" reachable by ") {
		t.Errorf("the %s warning's reach = %q (found=%v), want who can reach the %s", msg, got, ok, kind)
	}
}

// TestLoadIdentity_warns_on_a_key_others_can_read pins the key's reach warning: a
// key file other users can read logs one identity.reach_wide naming the setting
// and the reach, never the path, and the identities still load; an owner-only key
// logs none. Not parallel: capture.Default swaps the global slog default.
func TestLoadIdentity_warns_on_a_key_others_can_read(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  os.FileMode
		warns bool
	}{
		{"a key others can read", 0o644, true},
		{"an owner-only key", 0o600, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity := newX25519Identity(t)
			keyPath := writeKey(t, t.TempDir(), identity, tc.mode)
			if !tc.warns {
				requireOwnerOnly(t, keyPath)
			}
			rec := capture.Default(t)

			loaded, err := loadIdentities(t.Context(), keyPath)
			if err != nil || len(loaded) != 1 {
				t.Fatalf("loadIdentities = %d identities, %v; want 1 and no error: a reach warns, never refuses", len(loaded), err)
			}
			want := 0
			if tc.warns {
				want = 1
			}
			if n := rec.CountLevel(slog.LevelWarn, "identity.reach_wide"); n != want {
				t.Fatalf("logged %d identity.reach_wide warnings, want %d (logs %v)", n, want, rec.Messages())
			}
			if tc.warns {
				if !rec.HasAttr("identity.reach_wide", "setting", "IDENTITY_PATH") {
					t.Errorf("the identity.reach_wide warning does not name IDENTITY_PATH (logs %v)", rec.Messages())
				}
				assertReach(t, rec, "identity.reach_wide", "file")
			}
			assertNoPath(t, rec, keyPath)
		})
	}
}

// TestLoadIdentity_a_stop_wins_over_the_key_read pins that a load whose context
// has ended returns the stop's error and logs nothing, even where the read would
// fail on its own: the name is a link, which the open refuses. Not parallel:
// capture.Default swaps the global slog default.
func TestLoadIdentity_a_stop_wins_over_the_key_read(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows: symlinks require elevated privileges")
	}
	dir := t.TempDir()
	writeKey(t, dir, newX25519Identity(t), 0o644)
	keyPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink("keys.txt", keyPath); err != nil {
		t.Fatal(err)
	}
	rec := capture.Default(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := loadIdentities(ctx, keyPath); !errors.Is(err, context.Canceled) {
		t.Errorf("loadIdentities(stopped) error = %v, want context.Canceled", err)
	}
	if rec.Len() != 0 {
		t.Errorf("a stopped load logged %v, want nothing", rec.Messages())
	}
}

// TestDecrypt_warns_once_on_a_target_folder_others_can_reach pins the write
// root's reach warning for a searched folder and for a named file's folder: one
// target.folder.reach_wide per target, naming it and the reach, never its path,
// however many files it decrypts; an owner-only folder logs none.
// Not parallel: capture.Default swaps the global slog default.
func TestDecrypt_warns_once_on_a_target_folder_others_can_reach(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target targetName
		file   bool
		mode   os.FileMode
		warns  bool
	}{
		{"a searched folder", repoRootName, false, 0o755, true},
		{"a named file's folder", targetPosition(0), true, 0o755, true},
		{"an owner-only searched folder", repoRootName, false, 0o700, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity := newX25519Identity(t)
			root := t.TempDir()
			if err := os.Chmod(root, tc.mode); err != nil {
				t.Fatal(err)
			}
			if !tc.warns {
				requireOwnerOnly(t, root)
			}
			source := writeReachSource(t, root, "app.env.enc", identity)
			writeReachSource(t, root, "db.env.enc", identity)
			rec := capture.Default(t)

			target, wantDecrypted := root, 2
			if tc.file {
				target, wantDecrypted = source, 1
			}
			result, err := decryptRoot(t.Context(), target, tc.target, []age.Identity{identity}, nil)
			if err != nil || result.Decrypted != wantDecrypted {
				t.Fatalf("decryptRoot = %+v, %v; want %d decrypted: a reach warns, never refuses", result, err, wantDecrypted)
			}
			want := 0
			if tc.warns {
				want = 1
			}
			if n := rec.CountLevel(slog.LevelWarn, "target.folder.reach_wide"); n != want {
				t.Fatalf("logged %d target.folder.reach_wide warnings, want %d (logs %v)", n, want, rec.Messages())
			}
			if tc.warns {
				if !rec.HasAttr("target.folder.reach_wide", "target", string(tc.target)) {
					t.Errorf("the target.folder.reach_wide warning does not name %s (logs %v)", tc.target, rec.Messages())
				}
				assertReach(t, rec, "target.folder.reach_wide", "directory")
			}
			assertNoPath(t, rec, root)
		})
	}
}

// TestRunDecrypt_two_named_files_in_one_folder_warn_once_each pins the wording
// "once for each target": two named files in one folder others can reach log
// one target.folder.reach_wide each, by their positions.
// Not parallel: capture.Default swaps the global slog default.
func TestRunDecrypt_two_named_files_in_one_folder_warn_once_each(t *testing.T) {
	identity := newX25519Identity(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config{Mode: modeDecrypt, Targets: []string{
		writeReachSource(t, dir, "app.env.enc", identity),
		writeReachSource(t, dir, "db.env.enc", identity),
	}}
	rec := capture.Default(t)

	if code := runDecrypt(t.Context(), cfg, []age.Identity{identity}); code != 0 {
		t.Fatalf("runDecrypt = %d, want 0 (logs %v)", code, rec.Messages())
	}
	if n := rec.CountLevel(slog.LevelWarn, "target.folder.reach_wide"); n != 2 {
		t.Fatalf("logged %d target.folder.reach_wide warnings, want 2 (logs %v)", n, rec.Messages())
	}
	for _, name := range []string{"target 1", "target 2"} {
		if !rec.HasAttr("target.folder.reach_wide", "target", name) {
			t.Errorf("no target.folder.reach_wide warning names %s (logs %v)", name, rec.Messages())
		}
	}
	assertNoPath(t, rec, dir)
}

// TestRunDecrypt_empty_pass_names_no_path drives the empty-pass warning through
// a pass whose configuration parseConfig reads from the command line and the
// environment: it names REPO_ROOT, or counts the named targets as a number, and
// no record logs a searched folder's path, the REPO_ROOT value included.
// Not parallel: it sets os.Args, and capture.Default swaps the global slog
// default.
func TestRunDecrypt_empty_pass_names_no_path(t *testing.T) {
	empty := func() string {
		dir := filepath.Join(t.TempDir(), leakCanary)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	for _, tc := range []struct {
		name string
		args []string
		attr capture.AttrName
		want slog.Value
	}{
		{"REPO_ROOT", []string{"--ext", ".env"}, "target", slog.AnyValue(repoRootName)},
		{"two named targets", []string{empty(), empty()}, "targets", slog.IntValue(2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("IDENTITY_PATH", "keys.txt")
			t.Setenv("REPO_ROOT", empty())
			os.Args = append([]string{"age", modeDecrypt}, tc.args...)
			cfg, err := parseConfig()
			if err != nil {
				t.Fatalf("parseConfig: %v", err)
			}
			rec := capture.Default(t)
			if code := runDecrypt(t.Context(), &cfg, []age.Identity{newIdentity(t)}); code != 0 {
				t.Fatalf("runDecrypt(empty pass) = %d, want 0 (logs %v)", code, rec.Messages())
			}
			if got, ok := rec.Attr("no matching files found", tc.attr); !ok || !got.Equal(tc.want) {
				t.Errorf("the empty-pass warning's %s = %v (%v, found=%v), want %v (%v) (logs %v)", tc.attr, got, got.Kind(), ok, tc.want, tc.want.Kind(), rec.Messages())
			}
			assertNoPath(t, rec, leakCanary)
		})
	}
}

// TestReach_a_closed_handle_is_unproven pins both fallbacks for a reach that
// cannot be read, on any filesystem: a closed file reads as unproven, and a
// closed root logs its target's warning as unproven, naming the target and
// never the path.
// Not parallel: capture.Default swaps the global slog default.
func TestReach_a_closed_handle_is_unproven(t *testing.T) {
	dir := filepath.Join(t.TempDir(), leakCanary)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if reach := reachOrUnproven(f); reach == nil || reach.Kind != filesafe.ReachUnproven {
		t.Errorf("reachOrUnproven(a closed file) = %v, want an unproven reach", reach)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	rec := capture.Default(t)
	warnTargetReach(root, targetPosition(0))
	if n := rec.CountLevel(slog.LevelWarn, targetReachMsg); n != 1 {
		t.Fatalf("logged %d %s warnings for a closed root, want 1 (logs %v)", n, targetReachMsg, rec.Messages())
	}
	if !rec.HasAttr(targetReachMsg, "target", "target 1") {
		t.Errorf("the warning does not name target 1 (logs %v)", rec.Messages())
	}
	if got, _ := rec.AttrValue(targetReachMsg, "reach"); got != (&filesafe.Reach{Kind: filesafe.ReachUnproven}).String() {
		t.Errorf("the warning's reach = %q, want the unproven reach", got)
	}
	assertNoPath(t, rec, leakCanary)
}

// writeReachSource writes name, encrypted to identity, into dir and returns its
// path.
func writeReachSource(t *testing.T, dir, name string, identity *age.X25519Identity) string {
	t.Helper()
	ciphertext, err := encryptArmored([]byte("KEY=value\n"), identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, ciphertext, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
