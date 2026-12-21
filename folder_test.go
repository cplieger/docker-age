package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/cplieger/go/slogx/capture"
)

// TestDecryptRoot_checks_and_opens_the_tree_one_spelling_names pins one
// spelling for the check and the open: base/link points into another tree, so
// the kernel resolves base/link/.. to that tree's parent while Clean reads it
// as base, and each tree holds its own app.env.enc. The searched-folder case is
// the regression (the old code checked the cleaned spelling and opened the raw
// one); the named-file case covers the same path rule, which filepath.Dir
// already cleaned.
func TestDecryptRoot_checks_and_opens_the_tree_one_spelling_names(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		target targetName
		file   bool
	}{
		{"a searched folder", repoRootName, false},
		{"a named file", targetPosition(0), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			identity := newX25519Identity(t)
			base, other := t.TempDir(), t.TempDir()
			if err := os.Mkdir(filepath.Join(other, "sub"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(other, "sub"), filepath.Join(base, "link")); err != nil {
				t.Fatal(err)
			}
			writeEncryptedEnv(t, base, "app.env.enc", []byte("TREE=checked\n"), identity.Recipient())
			writeEncryptedEnv(t, other, "app.env.enc", []byte("TREE=other\n"), identity.Recipient())

			target := filepath.Join(base, "link") + string(filepath.Separator) + ".."
			if tc.file {
				target += string(filepath.Separator) + "app.env.enc"
			}
			result, err := decryptRoot(t.Context(), target, tc.target, []age.Identity{identity}, nil)
			if err != nil || result.Decrypted != 1 {
				t.Fatalf("decryptRoot(%s) = %+v, %v; want 1 decrypted", target, result, err)
			}
			if got, err := os.ReadFile(filepath.Join(base, "app.env")); err != nil || string(got) != "TREE=checked\n" {
				t.Errorf("the checked tree's app.env = %q, %v; want its own plaintext", got, err)
			}
			if _, err := os.Lstat(filepath.Join(other, "app.env")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the other tree's app.env: Lstat error %v, want not exist: the pass opened a tree it did not check", err)
			}
		})
	}
}

// Not parallel: capture.Default swaps the global slog default.
func TestDecryptRoot_refuses_a_named_file_whose_folder_is_a_link(t *testing.T) {
	identity := newX25519Identity(t)
	dir := t.TempDir()
	realDir := filepath.Join(dir, "realDir")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeEncryptedEnv(t, realDir, "app.env.enc", []byte("KEY=value\n"), identity.Recipient())
	if err := os.Symlink(realDir, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	rec := capture.Default(t)

	result, err := decryptRoot(t.Context(), filepath.Join(dir, "link", "app.env.enc"), targetPosition(0), []age.Identity{identity}, nil)
	if err != nil || result.Failed != 1 || result.Decrypted != 0 {
		t.Fatalf("decryptRoot(through a linked folder) = %+v, %v; want 1 failed", result, err)
	}
	if !rec.HasAttr("cannot open parent dir", "error", errFolderLinked.Error()) {
		t.Errorf("no cannot open parent dir ERROR names the linked folder (logs %v)", rec.Messages())
	}
	if _, err := os.Lstat(filepath.Join(realDir, "app.env")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("app.env behind the link: Lstat error %v, want not exist", err)
	}
	assertNoPath(t, rec, dir)
}

// TestDecryptRoot_refuses_a_folder_replaced_after_its_check moves the folder
// away and puts another at its name between the Lstat and the open.
// Not parallel: it swaps openRoot and the global slog default.
func TestDecryptRoot_refuses_a_folder_replaced_after_its_check(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target targetName
		file   bool
		msg    capture.Message
	}{
		{"a searched folder", repoRootName, false, "cannot open repo root"},
		{"a named file's folder", targetPosition(0), true, "cannot open parent dir"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity := newX25519Identity(t)
			parent := t.TempDir()
			dir, moved := filepath.Join(parent, "repo"), filepath.Join(parent, "moved")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			writeEncryptedEnv(t, dir, "app.env.enc", []byte("KEY=value\n"), identity.Recipient())
			swapped := false
			t.Cleanup(func() { openRoot = os.OpenRoot })
			openRoot = func(name string) (*os.Root, error) {
				if !swapped {
					swapped = true
					if err := os.Rename(dir, moved); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					writeEncryptedEnv(t, dir, "app.env.enc", []byte("KEY=swapped\n"), identity.Recipient())
				}
				return os.OpenRoot(name)
			}
			rec := capture.Default(t)

			target := dir
			if tc.file {
				target = filepath.Join(dir, "app.env.enc")
			}
			result, err := decryptRoot(t.Context(), target, tc.target, []age.Identity{identity}, nil)
			if !swapped {
				t.Fatal("the open never ran")
			}
			if tc.file {
				if err != nil || result.Failed != 1 || result.Decrypted != 0 {
					t.Fatalf("decryptRoot = %+v, %v; want 1 failed", result, err)
				}
			} else if !errors.Is(err, errFolderChanged) || result.Decrypted != 0 {
				t.Fatalf("decryptRoot = %+v, %v; want errFolderChanged", result, err)
			}
			if !rec.HasAttr(tc.msg, "error", errFolderChanged.Error()) {
				t.Errorf("no %s ERROR names the changed folder (logs %v)", tc.msg, rec.Messages())
			}
			for _, d := range []string{dir, moved} {
				if _, err := os.Lstat(filepath.Join(d, "app.env")); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s/app.env: Lstat error %v, want not exist", filepath.Base(d), err)
				}
			}
			assertNoPath(t, rec, parent)
		})
	}
}

// TestDecryptRoot_a_file_named_with_a_trailing_separator_is_refused pins that
// the .enc rule reads the spelling as given: `app.env.enc/` names a folder, so
// Clean cannot turn it into a file to decrypt.
func TestDecryptRoot_a_file_named_with_a_trailing_separator_is_refused(t *testing.T) {
	t.Parallel()
	identity := newX25519Identity(t)
	dir := t.TempDir()
	source := writeEncryptedEnv(t, dir, "app.env.enc", []byte("KEY=value\n"), identity.Recipient())

	result, err := decryptRoot(t.Context(), source+string(filepath.Separator), targetPosition(0), []age.Identity{identity}, nil)
	if err == nil || result.Decrypted != 0 {
		t.Fatalf("decryptRoot(app.env.enc/) = %+v, %v; want a refusal", result, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "app.env")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("app.env: Lstat error %v, want not exist", err)
	}
}

// TestOpenFolder_a_folder_it_cannot_search_is_no_swap pins that a failed stat
// of the opened folder keeps its own cause: a folder readable without search
// permission opens, then fails root.Stat with permission denied.
func TestOpenFolder_a_folder_it_cannot_search_is_no_swap(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root searches any folder")
	}
	dir := filepath.Join(t.TempDir(), "repo")
	if err := os.Mkdir(dir, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	root, err := openFolder(dir)
	if err == nil {
		_ = root.Close()
		t.Fatal("openFolder(a folder without search permission) succeeded")
	}
	if !errors.Is(err, fs.ErrPermission) || errors.Is(err, errFolderChanged) {
		t.Errorf("openFolder error = %v, want permission denied, not errFolderChanged", err)
	}
}
