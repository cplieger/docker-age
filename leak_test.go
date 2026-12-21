package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"filippo.io/age"
	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/slogx/capture"
)

// leakCanary stands in for a credential an operator pasted into the wrong
// setting. A rejected setting is named by its name and position, never its
// value, so the canary must not reach an error or a log line.
const leakCanary = "pasted-credential-canary"

// captureLogText swaps in a text logger at debug level and returns the buffer
// that holds every rendered record, attributes included.
func captureLogText(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	capture.SwapDefault(t, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return &buf
}

func assertNamesSettingNotCanary(t *testing.T, where, got string, wantParts ...string) {
	t.Helper()
	if strings.Contains(got, leakCanary) {
		t.Errorf("%s holds the rejected value %q:\n%s", where, leakCanary, got)
	}
	for _, want := range wantParts {
		if !strings.Contains(got, want) {
			t.Errorf("%s does not name %q:\n%s", where, want, got)
		}
	}
}

func TestSetupLogging_invalid_level_names_setting_not_value(t *testing.T) {
	t.Setenv("LOG_LEVEL", leakCanary)
	capture.SwapDefault(t, slog.Default())

	var buf bytes.Buffer
	setupLogging(&buf)

	assertNamesSettingNotCanary(t, "log", buf.String(), "LOG_LEVEL")
}

func TestRun_unloadable_identity_path_names_setting_not_value(t *testing.T) {
	dir := t.TempDir()
	keyDir := filepath.Join(dir, leakCanary+"-dir")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	for name, keyFile := range map[string]string{
		"missing":   filepath.Join(dir, leakCanary),
		"directory": keyDir,
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLogText(t)
			if code := runPass(t.Context(), &config{Mode: modeDecrypt, KeyFile: keyFile}); code != 1 {
				t.Errorf("runPass(IDENTITY_PATH %s) = %d, want 1", name, code)
			}
			assertNamesSettingNotCanary(t, "log", logs.String(), "IDENTITY_PATH")
		})
	}
}

func TestRunDecrypt_rejected_target_names_position_not_value(t *testing.T) {
	identity := newIdentity(t)
	dir := t.TempDir()
	emptyDir := filepath.Join(dir, "empty")
	treeDir := filepath.Join(dir, leakCanary+"-tree")
	plainFile := filepath.Join(dir, leakCanary+".txt")
	link := filepath.Join(dir, leakCanary+"-link")
	for _, d := range []string{emptyDir, treeDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	if err := os.WriteFile(plainFile, []byte("K=v\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Symlink(emptyDir, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	missing := filepath.Join(dir, leakCanary)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	tests := []struct {
		name string
		ctx  context.Context
		cfg  config
		want string
	}{
		{"missing target", t.Context(), config{Targets: []string{missing}}, "target 1"},
		{"missing second target", t.Context(), config{Targets: []string{emptyDir, missing}, Extensions: []string{".env"}}, "target 2"},
		{"missing REPO_ROOT", t.Context(), config{RepoRoot: missing, Extensions: []string{".env"}}, "REPO_ROOT"},
		{"symlink target", t.Context(), config{Targets: []string{link}}, "target 1"},
		{"non-.enc file target", t.Context(), config{Targets: []string{plainFile}}, "target 1"},
		{"canceled tree walk", canceled, config{Targets: []string{treeDir}}, ""}, // runPass logs the stop, with no target
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogText(t)
			if code := runDecrypt(tc.ctx, &tc.cfg, []age.Identity{identity}); code != 1 {
				t.Errorf("runDecrypt = %d, want 1", code)
			}
			assertNamesSettingNotCanary(t, "log", logs.String(), tc.want)
		})
	}
}

func TestDecryptAll_unopenable_root_names_setting_not_value(t *testing.T) {
	identity := newIdentity(t)
	logs := captureLogText(t)

	_, err := decryptAll(t.Context(), filepath.Join(t.TempDir(), leakCanary), repoRootName, []age.Identity{identity}, nil)
	if err == nil {
		t.Fatal("decryptAll(missing root) = nil error, want an open failure")
	}
	assertNamesSettingNotCanary(t, "error", err.Error())
	assertNamesSettingNotCanary(t, "log", logs.String(), "cannot open repo root", "REPO_ROOT")
}

// Removing the root after it is opened makes the walk's read of "." fail
// for any user, root included.
func TestVisit_unreadable_root_names_setting_not_value(t *testing.T) {
	root := filepath.Join(t.TempDir(), leakCanary)
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	rootDir, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = rootDir.Close() }()
	if err := os.Remove(root); err != nil {
		t.Fatalf("remove root: %v", err)
	}
	logs := captureLogText(t)
	w := &treeWalk{ctx: t.Context(), name: repoRootName, rootDir: rootDir}

	if err := filesafe.WalkDirInRoot(t.Context(), rootDir, w.visit); err != nil {
		t.Fatalf("WalkDirInRoot = %v, want nil after visit's SkipAll", err)
	}
	if w.rootWalkErr == nil {
		t.Fatal("visit(unreadable root) left rootWalkErr nil")
	}
	assertNamesSettingNotCanary(t, "error", w.rootWalkErr.Error(), "no such file or directory")
	assertNamesSettingNotCanary(t, "log", logs.String(), "repo root unreadable", "REPO_ROOT")
}

func TestDecryptSingleFile_unopenable_parent_names_target_not_value(t *testing.T) {
	identity := newIdentity(t)
	parent := filepath.Join(t.TempDir(), leakCanary)
	if err := os.WriteFile(parent, []byte("not a dir"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	logs := captureLogText(t)

	if got := decryptSingleFile(t.Context(), filepath.Join(parent, "a.env.enc"), targetPosition(0), []age.Identity{identity}); got != fileFailed {
		t.Errorf("decryptSingleFile(parent not a directory) = %d, want %d (fileFailed)", got, fileFailed)
	}
	assertNamesSettingNotCanary(t, "log", logs.String(), "target 1")
}

// A folder the process can write and enter but not read lets the rename land
// while the folder fsync fails, which logs the not-durable line.
func TestWriteDecryptedSibling_not_durable_line_names_output_not_root(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows: directory permission bits unreliable")
	}
	if os.Geteuid() == 0 {
		t.Skip("skipping as root: root opens an unreadable directory")
	}
	dir := filepath.Join(t.TempDir(), leakCanary)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	rootDir, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = rootDir.Close() }()
	if err := os.Chmod(dir, 0o333); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	rec := capture.Default(t)

	if got := writeDecryptedSibling(t.Context(), rootDir, "app.env"+encSuffix, "app.env", []byte("SECRET=plaintext\n")); got != fileDecrypted {
		t.Fatalf("writeDecryptedSibling = %d, want %d (fileDecrypted)", got, fileDecrypted)
	}
	// filesafe logs this line through the logger the write passes, which names
	// the source and the output.
	if n := rec.CountLevel(slog.LevelWarn, "write is not durable"); n != 1 {
		t.Fatalf("logged %d not-durable warnings, want 1 (logs %v)", n, rec.Messages())
	}
	for _, attr := range [][2]string{{"file", "app.env" + encSuffix}, {"output", "app.env"}} {
		if !rec.HasAttr("write is not durable", capture.AttrName(attr[0]), attr[1]) {
			got, _ := rec.AttrValue("write is not durable", capture.AttrName(attr[0]))
			t.Errorf("the not-durable warning's %s = %q, want %q", attr[0], got, attr[1])
		}
	}
	assertNoPath(t, rec, leakCanary)
}

// pathFailingReaderAt fails each read as a file read through a root does: with
// a path error naming the file's whole path.
type pathFailingReaderAt struct{ path string }

func (r pathFailingReaderAt) ReadAt([]byte, int64) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: r.path, Err: syscall.EIO}
}

func TestReadHeader_failure_returns_the_cause_not_the_path(t *testing.T) {
	_, err := readHeader(pathFailingReaderAt{path: filepath.Join("/srv", leakCanary, "app.env.enc")})
	if !errors.Is(err, syscall.EIO) {
		t.Fatalf("readHeader(failing read) error = %v, want EIO", err)
	}
	assertNamesSettingNotCanary(t, "error", err.Error(), syscall.EIO.Error())
}

func TestParseConfig_rejected_argument_names_position_not_value(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"unknown subcommand", []string{"age", leakCanary}, []string{"subcommand", "argument 1"}},
		{"unknown flag", []string{"age", "decrypt", "--" + leakCanary}, []string{"unknown flag", "argument 2"}},
		{"path-like --ext", []string{"age", "decrypt", "/repo", "--ext", "pasted/" + leakCanary}, []string{"--ext", "argument 4", "not a path"}},
		{"whitespace --ext=", []string{"age", "decrypt", "--ext=" + leakCanary + " "}, []string{"--ext", "argument 2", "whitespace"}},
		{"--ext naming the .enc source", []string{"age", "decrypt", "--ext", leakCanary + ".enc"}, []string{"--ext", "argument 3", "output name"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			os.Args = tc.args
			_, err := parseConfig()
			if err == nil {
				t.Fatalf("parseConfig(%v) = nil error, want a rejection", tc.args)
			}
			assertNamesSettingNotCanary(t, "error", err.Error(), tc.want...)
		})
	}
}
