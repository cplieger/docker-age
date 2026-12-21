package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"filippo.io/age"
	"github.com/cplieger/go/envx/v3"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/slogx"
)

var markerPath = health.MarkerPath("docker-age")

func main() {
	// CLI health probe for Docker healthcheck (distroless has no curl/wget).
	if len(os.Args) > 1 && os.Args[1] == modeHealth {
		health.RunProbe(markerPath) // always exits the process
		return
	}

	os.Exit(run())
}

// setupLogging installs the default logger on out at LOG_LEVEL.
func setupLogging(out io.Writer) {
	rawLevel := envx.String(envx.K("LOG_LEVEL"))
	lvl, ok := slogx.ParseLevel(rawLevel, slog.LevelInfo)
	slogx.Setup(slogx.Options{Level: lvl, Output: out})
	if !ok {
		slog.Warn("invalid LOG_LEVEL, using default", "default", "info")
	}
}

// run catches the stop signal before the logger and the configuration, so the
// process never ends by the signal's default action: an invalid configuration
// still exits 2, and a stop after it reaches the mode's own stop handling. It
// is extracted from main so `defer stop()` runs: os.Exit would skip a deferred
// call in main.
func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	setupLogging(os.Stderr)

	cfg, err := parseConfig()
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		return 2
	}

	slog.SetDefault(slog.Default().With("mode", cfg.Mode))
	if cfg.Mode == modeDecrypt {
		return runPass(ctx, &cfg)
	}

	// Server mode never loads the key: loading (and exiting on) it here would
	// crash-loop the container under restart:unless-stopped and remove the
	// exec target precisely when an operator needs it.
	return runServer(ctx, markerPath)
}

// decryptStoppedMsg is the line of a decrypt pass that a stop ended.
const decryptStoppedMsg = "decryption canceled before completing"

// runPass loads the identities and runs one decrypt pass. A pass that a stop
// ended, at any step, is judged here once: one WARN naming the stop's cause and
// exit 1, so the deploy stops, and no failure line for the step the stop cut
// short. A fault in the same instant as the stop is reported by the next pass,
// if it is still there.
func runPass(ctx context.Context, cfg *config) int {
	identities, err := loadIdentities(ctx, cfg.KeyFile)
	code := 1
	if err == nil {
		code = runDecrypt(ctx, cfg, identities)
	}
	if code != 0 && ctx.Err() != nil {
		slog.Warn(decryptStoppedMsg, "cause", context.Cause(ctx))
		return 1
	}
	if err != nil {
		slog.Error("failed to load identities", "error", err)
	}
	return code
}

// runServer idles as PID 1 with a healthy marker at marker, waiting for
// SIGINT/SIGTERM, and removes the marker before it returns. All decrypt work
// happens via `docker exec` into this container.
func runServer(ctx context.Context, marker string) int {
	st := health.NewStatus(health.WithMarker(marker))
	st.Set(true)

	slog.Info("ready, waiting for signals (decrypt via docker exec)")
	<-ctx.Done()

	st.BeginDrain()
	slog.Info("shutting down", "cause", context.Cause(ctx))
	return 0
}

// runDecrypt handles all decrypt invocations:
//   - no targets AND no --ext: error (you must say what to decrypt)
//   - target "-": stdin/stdout pipe (single file, no disk I/O)
//   - target is a file: decrypt that one .enc source to its plaintext sibling
//   - target is a dir: walk that subtree (filtered by --ext if set)
//   - --ext with no targets: walk RepoRoot filtered by the given extensions
func runDecrypt(ctx context.Context, cfg *config, identities []age.Identity) int {
	if len(cfg.Targets) == 1 && cfg.Targets[0] == "-" {
		return runDecryptStdin(ctx, identities)
	}

	if len(cfg.Extensions) == 0 && len(cfg.Targets) == 0 {
		slog.Error("decrypt requires at least one of: --ext, a target path, or '-' for stdin")
		return 1
	}

	roots := cfg.Targets
	if len(roots) == 0 {
		roots = []string{cfg.RepoRoot}
	}

	var totalResult decryptResult
	for i, root := range roots {
		// A stop leaves the targets after it untouched.
		if ctx.Err() != nil {
			break
		}
		name := repoRootName
		if len(cfg.Targets) != 0 {
			name = targetPosition(i)
		}
		result, err := decryptRoot(ctx, root, name, identities, cfg.Extensions)
		if err != nil {
			return 1
		}
		totalResult.Decrypted += result.Decrypted
		totalResult.Failed += result.Failed
		totalResult.Skipped += result.Skipped
		totalResult.WalkErrors += result.WalkErrors
	}

	// A SIGINT/SIGTERM during the pass must block the deploy: the walk path
	// surfaces cancellation as a decryptAll error (handled above); this catches
	// cancellation on the single-file path, where decryptFile reports the
	// interrupted file as skipped rather than erroring. runPass logs the stop.
	if ctx.Err() != nil {
		return 1
	}

	// A failed source or an unreadable subtree both leave ciphertext where
	// plaintext was expected, so both block the deploy. The pass gets exactly
	// one summary line, and its level and message carry the verdict.
	if totalResult.Failed > 0 || totalResult.WalkErrors > 0 {
		logDecryptResult(ctx, slog.LevelError, "decryption failed", totalResult)
		return 1
	}
	logDecryptResult(ctx, slog.LevelInfo, "decryption complete", totalResult)
	warnIfNoFilesSeen(totalResult, cfg.Targets)
	return 0
}

// targetName names a decrypt target in logs and errors by its setting or
// argument position. A target's path is never logged before it is accepted:
// an operator who pastes a credential there would see it in the log.
type targetName string

const repoRootName targetName = "REPO_ROOT"

// targetPosition names the i-th (0-based) positional target as "target i+1".
func targetPosition(i int) targetName {
	return targetName(fmt.Sprintf("target %d", i+1))
}

// pathCause returns the fixed cause of an *fs.PathError, dropping the path it
// carries; any other error becomes errIOFailure, since its text is unknown.
func pathCause(err error) error {
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		return pathErr.Err
	}
	return errIOFailure
}

var errIOFailure = errors.New("I/O failure")

// errRepoRootNotFolder refuses a REPO_ROOT that is not a folder.
var errRepoRootNotFolder = errors.New("REPO_ROOT must name a folder; name a file to decrypt as a path argument")

// decryptRoot processes one decrypt target: a directory is walked by
// decryptAll, a file must be a regular .enc ciphertext source (a malformed or
// nonregular target is fatal), and --ext applies the same post-strip
// output-name filter a tree walk uses.
func decryptRoot(ctx context.Context, root string, name targetName, identities []age.Identity, extensions []string) (decryptResult, error) {
	// Every check and open below uses this one spelling. Clean removes `link/..`
	// lexically, where the kernel resolves it through the link, and a trailing
	// separator, which makes Lstat follow a link at the name. The .enc rule reads
	// the spelling as given, so `app.env.enc/` names no file.
	given := root
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil {
		cause := pathCause(err)
		slog.Error("target not accessible", "target", name, "error", cause)
		return decryptResult{}, fmt.Errorf("%s: %w", name, cause)
	}
	if info.IsDir() {
		return decryptAll(ctx, root, name, identities, extensions)
	}
	// REPO_ROOT names the folder a pass searches: a file is decrypted by naming
	// it as a path.
	if name == repoRootName {
		slog.Error("invalid target", "target", name, "error", errRepoRootNotFolder)
		return decryptResult{}, errRepoRootNotFolder
	}
	if !info.Mode().IsRegular() {
		targetErr := fmt.Errorf("target must be a directory or a regular %s ciphertext source (mode %s)", encSuffix, info.Mode())
		slog.Error("invalid target", "target", name, "mode", info.Mode(), "error", targetErr)
		return decryptResult{}, targetErr
	}
	out, err := outputRelFor(given)
	if err != nil {
		slog.Error("invalid file target", "target", name, "error", err)
		return decryptResult{}, err
	}
	if !matchesAnyExt(filepath.Base(out), extensions) {
		return decryptResult{}, nil
	}

	var result decryptResult
	switch decryptSingleFile(ctx, root, name, identities) {
	case fileDecrypted:
		result.Decrypted++
	case fileFailed:
		result.Failed++
	case fileSkipped:
		// Only reachable when a stop ended the file's read or write; the
		// caller's post-loop cancellation check turns this into a non-zero exit.
		result.Skipped++
	}
	return result, nil
}

// decryptSingleFile decrypts one explicitly-named .enc source to its sibling.
func decryptSingleFile(ctx context.Context, path string, name targetName, identities []age.Identity) fileStatus {
	rootDir, err := openFolder(filepath.Dir(path))
	if err != nil {
		slog.Error("cannot open parent dir", "target", name, "error", err)
		return fileFailed
	}
	defer func() { _ = rootDir.Close() }()
	return decryptFile(ctx, rootDir, filepath.Base(path), identities)
}

func logDecryptResult(ctx context.Context, level slog.Level, msg string, result decryptResult) {
	slog.Log(ctx, level, msg,
		"decrypted", result.Decrypted, "failed", result.Failed,
		"skipped", result.Skipped, "walk_errors", result.WalkErrors)
}

// warnIfNoFilesSeen warns about a pass that found nothing to do, naming what
// it searched by its setting or by the number of named targets, never by a
// path.
func warnIfNoFilesSeen(result decryptResult, targets []string) {
	// Walk errors already explain the empty pass and fail it independently, so
	// the mount/path hint would only mislead there.
	if result.Decrypted != 0 || result.Failed != 0 || result.Skipped != 0 || result.WalkErrors != 0 {
		return
	}
	if len(targets) == 0 {
		slog.Warn("no matching files found under repo root; check REPO_ROOT and the mount",
			"target", repoRootName)
		return
	}
	slog.Warn("no matching files found under the named target(s); check the path and --ext",
		"targets", len(targets))
}
