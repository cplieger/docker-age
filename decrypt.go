package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/cplieger/go/filesafe"
)

const (
	ageHeader     = "age-encryption.org/v1"
	armoredHeader = "-----BEGIN AGE ENCRYPTED FILE-----"

	// encSuffix separates tracked ciphertext from generated plaintext.
	encSuffix = ".enc"

	// staleTempAge must outlast any concurrent pass's write, since the sweep
	// cannot tell an orphan from a temp another pass is still writing.
	staleTempAge = 10 * time.Minute
)

// Encrypted input and plaintext output remain bounded on every decrypt path.
const (
	maxEncryptedSize = 10 << 20 // 10 MB cap on age ciphertext input
	maxDecryptedSize = 1 << 20  // 1 MB cap on decrypted plaintext output
)

// ageFormat classifies a file (or stdin payload) by its leading bytes:
// armored age, binary age, or not age-formatted at all.
type ageFormat int

const (
	notAgeFormat ageFormat = iota
	armoredAgeFormat
	binaryAgeFormat
)

// detectAgeFormat reports the age format of b by header prefix. Keeping the
// recognized headers in this single place stops the file-walk path
// (decryptFile), the stray-ciphertext sniff (sniffAgeFormat), and the stdin
// pipe path (decryptStream) from drifting apart when a new age format is
// added.
func detectAgeFormat(b []byte) ageFormat {
	switch {
	case bytes.HasPrefix(b, []byte(armoredHeader)):
		return armoredAgeFormat
	case bytes.HasPrefix(b, []byte(ageHeader)):
		return binaryAgeFormat
	default:
		return notAgeFormat
	}
}

// readHeader reads up to the longest recognized age header from the start of
// r, without moving a file's read offset. A short file is no error: it returns
// the bytes there are, and detectAgeFormat classifies them. A failed read
// returns pathCause's reduction: a path error's cause without its path, since a
// file's read error names the file's whole path, and the fixed I/O failure for
// any other error.
func readHeader(r io.ReaderAt) ([]byte, error) {
	header := make([]byte, len(armoredHeader))
	n, err := io.ReadFull(io.NewSectionReader(r, 0, int64(len(header))), header)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, pathCause(err)
	}
	return header[:n], nil
}

// ageReader wraps already-buffered ciphertext in the reader age.Decrypt expects
// for the detected format: armor-decoded for armored, raw for binary.
func ageReader(format ageFormat, data []byte) io.Reader {
	var r io.Reader = bytes.NewReader(data)
	if format == armoredAgeFormat {
		r = armor.NewReader(r)
	}
	return r
}

// outputRelFor rejects names that could overwrite or reclassify ciphertext.
func outputRelFor(rel string) (string, error) {
	if !strings.HasSuffix(rel, encSuffix) {
		return "", fmt.Errorf("source does not end in %s", encSuffix)
	}
	if filepath.Base(rel) == encSuffix {
		return "", fmt.Errorf("source has no output name (bare %s)", encSuffix)
	}
	out := strings.TrimSuffix(rel, encSuffix)
	if strings.HasSuffix(out, encSuffix) {
		return "", fmt.Errorf("source name still ends in %s after %s is stripped (rename the source)", encSuffix, encSuffix)
	}
	return out, nil
}

// decryptResult summarizes a pass over the repo tree.
type decryptResult struct {
	Decrypted  int // .enc sources whose plaintext sibling was successfully written
	Failed     int // .enc sources that failed (non-age content, decrypt/write error) plus stray ciphertext found by the --ext guard
	Skipped    int // non-.enc files matching --ext that are already plaintext (the generated outputs on a re-run)
	WalkErrors int // errors reported by the tree walk itself
}

// fileStatus reports the outcome of a single decryptFile call.
type fileStatus int

const (
	fileSkipped   fileStatus = iota // not published: a stop ended its read or write
	fileDecrypted                   // plaintext sibling successfully written
	fileFailed                      // source could not be decrypted to its sibling
)

// openTreeFile opens a file in the tree to read it, refusing a final symlink
// and a second link: os.Root confines names, not inodes, so a hard link could
// import a file from outside the tree.
func openTreeFile(rootDir *os.Root, rel string) (*os.File, error) {
	f, info, err := filesafe.OpenRegularInRootNoFollow(rootDir, rel)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		err = errors.New("link count unavailable")
	case stat.Nlink != 1:
		err = fmt.Errorf("link count is %d, want 1", stat.Nlink)
	default:
		return f, nil
	}
	_ = f.Close()
	return nil, err
}

// decryptFile decrypts one ciphertext source to its sibling plaintext path.
func decryptFile(ctx context.Context, rootDir *os.Root, rel string, identities []age.Identity) fileStatus {
	outRel, err := outputRelFor(rel)
	if err != nil {
		slog.Warn("invalid source name", "file", rel, "error", err)
		return fileFailed
	}
	f, err := openTreeFile(rootDir, rel)
	if err != nil {
		slog.Warn("open error", "file", rel, "error", err)
		return fileFailed
	}
	defer func() { _ = f.Close() }()

	// Reject non-age .enc sources before reading the full file. The header read
	// leaves the offset at 0, so the bounded read below starts at the first byte.
	header, err := readHeader(f)
	if err != nil {
		slog.Warn("read error", "file", rel, "error", err)
		return fileFailed
	}
	format := detectAgeFormat(header)
	if format == notAgeFormat {
		slog.Warn("source is not age ciphertext (a .enc file must hold an age-encrypted payload)", "file", rel)
		return fileFailed
	}

	data, err := filesafe.ReadBoundedFile(ctx, f, maxEncryptedSize)
	if stoppedBy(ctx, err) {
		return fileSkipped
	}
	if tooLarge, ok := errors.AsType[*filesafe.FileTooLargeError](err); ok {
		slog.Warn("file exceeds max encrypted-input size, treating as failure", "file", rel, "size", tooLarge.Size, "limit", maxEncryptedSize)
		return fileFailed
	}
	if err != nil {
		slog.Warn("read error", "file", rel, "error", err)
		return fileFailed
	}

	reader := ageReader(format, data)

	r, err := age.Decrypt(reader, identities...)
	if err != nil {
		slog.Warn("decrypt error", "file", rel, "error", err)
		return fileFailed
	}

	// Guard against decompression bombs via the shared maxDecryptedSize cap:
	// secret files should never exceed 1 MB.
	cleartext, err := io.ReadAll(io.LimitReader(r, maxDecryptedSize+1))
	defer clear(cleartext)
	if err != nil {
		slog.Warn("decrypt read error", "file", rel, "error", err)
		return fileFailed
	}
	if len(cleartext) > maxDecryptedSize {
		slog.Warn("decrypted file exceeds 1 MB limit, treating as failure", "file", rel)
		return fileFailed
	}

	return writeDecryptedSibling(ctx, rootDir, rel, outRel, cleartext)
}

// sniffAgeFormat opens rel just long enough to classify its leading bytes.
// It backs the stray-ciphertext guard: under --ext, a non-.enc file matching
// the filter is expected to be plaintext (a generated output or a committed
// plaintext config); age ciphertext there means an un-migrated or misnamed
// secret the pass cannot make available at its expected path.
func sniffAgeFormat(rootDir *os.Root, rel string) (ageFormat, error) {
	f, err := openTreeFile(rootDir, rel)
	if err != nil {
		return notAgeFormat, err
	}
	defer func() { _ = f.Close() }()
	header, err := readHeader(f)
	if err != nil {
		return notAgeFormat, err
	}
	return detectAgeFormat(header), nil
}

// writeDecryptedSibling publishes cleartext at outRel (the source path minus
// .enc) atomically, asking for mode 0600. When the published file is not shown
// owner-only, filesafe logs one warning, which the logger here gives the file
// and output fields. The ciphertext source is never opened for write.
func writeDecryptedSibling(ctx context.Context, rootDir *os.Root, rel, outRel string, cleartext []byte) fileStatus {
	_, err := filesafe.WriteFileInRoot(ctx, rootDir, outRel, cleartext, filesafe.WithMode(0o600),
		filesafe.WithLogger(slog.Default().With("file", rel, "output", outRel)))
	if stoppedBy(ctx, err) {
		// filesafe refuses a done ctx only before the rename, so nothing was
		// published; runDecrypt's post-loop ctx guard fails the pass.
		return fileSkipped
	}
	if err != nil {
		slog.Warn("write error", "file", rel, "output", outRel, "error", err)
		return fileFailed
	}
	slog.Info("decrypted", "file", rel, "output", outRel)
	return fileDecrypted
}

// stoppedBy reports whether err is ctx's stop ending a step early. runPass
// logs the stop once, so the step logs no failure of its own.
func stoppedBy(ctx context.Context, err error) bool {
	ctxErr := ctx.Err()
	return ctxErr != nil && errors.Is(err, ctxErr)
}

// matchesAnyExt reports whether name ends in one of the given extensions. An
// empty extensions list matches every name (no --ext filter). For ciphertext
// candidates the caller passes the OUTPUT name (the source minus .enc), so
// `--ext .env` selects `app.env.enc` sources — the filter names the plaintext
// the deploy consumes, exactly as it did under the v2 in-place model.
func matchesAnyExt(name string, extensions []string) bool {
	if len(extensions) == 0 {
		return true
	}
	for _, ext := range extensions {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// treeWalk holds accounting for one decryptAll pass.
type treeWalk struct {
	ctx         context.Context
	rootWalkErr error
	rootDir     *os.Root
	name        targetName
	identities  []age.Identity
	extensions  []string
	result      decryptResult
	canceled    bool
}

func (w *treeWalk) visitCiphertext(rel string, d fs.DirEntry) {
	// Validate every .enc-shaped name BEFORE extension filtering. Otherwise
	// bare .enc and double .enc.enc sources can disappear behind --ext and
	// produce a clean zero-work exit.
	outRel, err := outputRelFor(rel)
	if err != nil {
		slog.Warn("invalid source name", "file", rel, "error", err)
		w.result.Failed++
		return
	}
	if !matchesAnyExt(filepath.Base(outRel), w.extensions) {
		return
	}
	if !d.Type().IsRegular() {
		slog.Warn("ciphertext source is not a regular file", "file", rel, "mode", d.Type())
		w.result.Failed++
		return
	}
	recordDecryptOutcome(&w.result, decryptFile(w.ctx, w.rootDir, rel, w.identities))
}

func (w *treeWalk) visitPlaintext(rel string, d fs.DirEntry) {
	// Non-.enc entries are out of scope without --ext. With a filter, every
	// matching path must be a regular plaintext file; symlinks, FIFOs, devices,
	// and directories fail closed rather than being silently skipped.
	if len(w.extensions) == 0 || !matchesAnyExt(d.Name(), w.extensions) {
		return
	}
	if !d.Type().IsRegular() {
		slog.Warn("plaintext path is not a regular file", "file", rel, "mode", d.Type())
		w.result.Failed++
		return
	}
	w.checkStray(rel)
}

// visit is the filesafe.WalkDirInRoot callback for one tree entry: it honors
// context cancellation, records walk errors, decrypts matching .enc
// candidates, and applies the stray-ciphertext guard to matching non-.enc
// files, folding every outcome into w.
func (w *treeWalk) visit(rel string, d fs.DirEntry, walkErr error) error {
	if w.ctx.Err() != nil {
		w.canceled = true
		return fs.SkipAll
	}
	if walkErr != nil {
		if recordWalkError(&w.result, rel, w.name, walkErr) {
			w.rootWalkErr = fmt.Errorf("walk %s: %w", w.name, walkErr)
			return fs.SkipAll
		}
		return nil
	}
	// The walk root itself is a container, not an entry selected by its name.
	if rel == "." {
		return nil
	}
	// A concurrent pass's in-flight temp is neither a source nor an output.
	if filesafe.IsPackageTemp(d.Name()) {
		return nil
	}

	if strings.HasSuffix(d.Name(), encSuffix) {
		w.visitCiphertext(rel, d)
		return nil
	}
	w.visitPlaintext(rel, d)
	return nil
}

// checkStray fails when an output path holds ciphertext instead of plaintext.
func (w *treeWalk) checkStray(rel string) {
	// The sibling Lstat, not the walk's visit order, decides this case: when a
	// regular "x.env.enc" exists, that source's own decrypt result gates the
	// pass instead of the stale ciphertext the same pass replaces. Lstat reads
	// a symlink sibling's own metadata, so IsRegular excludes it: visit fails
	// non-regular candidates, so they must not suppress this guard.
	if info, err := w.rootDir.Lstat(rel + encSuffix); err == nil && info.Mode().IsRegular() {
		slog.Debug("plaintext path has a ciphertext sibling; source outcome will gate the pass", "file", rel)
		return
	}

	format, err := sniffAgeFormat(w.rootDir, rel)
	if err != nil {
		slog.Warn("cannot inspect file for stray ciphertext", "file", rel, "error", err)
		w.result.Failed++
		return
	}
	if format != notAgeFormat {
		slog.Error("stray age ciphertext at a plaintext path (rename to <name>"+encSuffix+" so it is decrypted)",
			"file", rel)
		w.result.Failed++
		return
	}
	slog.Debug("already plaintext, skipping", "file", rel)
	w.result.Skipped++
}

var (
	errFolderLinked  = errors.New("the folder is a symbolic link or not a folder: name the real folder")
	errFolderChanged = errors.New("the folder changed while it was checked")
)

// openRoot is os.OpenRoot, indirected so a test can replace the folder between
// the Lstat and the open.
var openRoot = os.OpenRoot

// openFolder opens dir as a confined root. Its Lstat refuses a link or anything
// but a folder at dir's own name (ancestors resolve as usual) before any open,
// since os.OpenRoot would block on a named pipe. os.OpenRoot resolves dir again,
// so the opened folder's identity is compared with the Lstat's: a different
// folder put at the name in between is refused, though a link to the same
// folder passes and a pipe put there can block the open.
func openFolder(dir string) (*os.Root, error) {
	info, err := os.Lstat(dir)
	switch {
	case err != nil:
		return nil, pathCause(err)
	case !info.IsDir():
		return nil, errFolderLinked
	}
	root, err := openRoot(dir)
	if err != nil {
		return nil, pathCause(err)
	}
	opened, err := root.Stat(".")
	switch {
	case err != nil:
		err = pathCause(err)
	case !os.SameFile(opened, info):
		err = errFolderChanged
	}
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

func decryptAll(ctx context.Context, root string, name targetName, identities []age.Identity, extensions []string) (decryptResult, error) {
	rootDir, err := openFolder(root)
	if err != nil {
		slog.Error("cannot open repo root", "target", name, "error", err)
		return decryptResult{}, fmt.Errorf("open %s: %w", name, err)
	}
	defer func() { _ = rootDir.Close() }()

	w := &treeWalk{
		ctx:        ctx,
		name:       name,
		rootDir:    rootDir,
		identities: identities,
		extensions: extensions,
	}
	walkErr := filesafe.WalkDirInRoot(ctx, rootDir, w.visit)

	if w.rootWalkErr != nil {
		return w.result, w.rootWalkErr
	}
	// The walk ends early only on a stop: visit returns no error of its own.
	// runPass logs the stop.
	if w.canceled || walkErr != nil {
		return w.result, fmt.Errorf("decryption canceled: %w", ctx.Err())
	}
	sweepStaleTemps(ctx, rootDir)
	return w.result, nil
}

// sweepStaleTemps removes the temps an interrupted pass left anywhere in the
// tree. A sweep failure is logged and never changes the pass's verdict; a stop
// that ends the sweep is runPass's to log.
func sweepStaleTemps(ctx context.Context, rootDir *os.Root) {
	swept, err := filesafe.CleanupStaleTempsInRoot(ctx, rootDir, staleTempAge, filesafe.WithRecursive(true))
	if err != nil && !stoppedBy(ctx, err) {
		slog.Warn("orphan tmp sweep failed", "error", err)
	}
	if swept.Failed > 0 {
		slog.Warn("orphan tmp files could not be removed", "failed", swept.Failed)
	}
	if err == nil {
		slog.Debug("orphan tmp sweep complete", "removed", swept.Removed)
	}
}

// recordWalkError logs and accounts for an error reported by the tree walk.
// An error reading the root itself is fatal — the whole tree is unreadable
// (e.g. a stale mount), so it returns true to abort the pass. Any deeper
// per-entry error is logged, counted in WalkErrors, and tolerated (returns
// false) so a single unreadable subdir does not abort the rest of the walk.
func recordWalkError(result *decryptResult, rel string, name targetName, walkErr error) bool {
	if rel == "." {
		slog.Error("repo root unreadable", "target", name, "error", walkErr)
		return true
	}
	slog.Warn("walk error", "path", rel, "error", walkErr)
	result.WalkErrors++
	return false
}

// recordDecryptOutcome folds a single decryptFile result into the running totals.
func recordDecryptOutcome(result *decryptResult, status fileStatus) {
	switch status {
	case fileDecrypted:
		result.Decrypted++
	case fileFailed:
		result.Failed++
	case fileSkipped:
		result.Skipped++
	}
}
