package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"filippo.io/age"
	"github.com/cplieger/go/filesafe"
)

// maxKeyFileSize bounds the identity file read.
const maxKeyFileSize = 1 << 20

// loadIdentities returns every identity in path for key rotation. The key file
// is opened without following a link at its name (a link in a folder above it,
// such as a Kubernetes secret's ..data, is followed), and its reach and contents
// are read through that one handle; a key everybody can reach is warned of,
// never refused.
func loadIdentities(ctx context.Context, path string) ([]age.Identity, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve IDENTITY_PATH key file: %w", pathCause(err))
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("read IDENTITY_PATH key file: %w", ctxErr)
	}
	f, _, err := filesafe.OpenRegularNoFollow(absPath)
	if err != nil {
		return nil, fmt.Errorf("read IDENTITY_PATH key file: %w", err)
	}
	defer func() { _ = f.Close() }()
	if reach := reachOrUnproven(f); reach != nil &&
		(reach.Kind == filesafe.ReachUnproven || reach.Principals&(filesafe.PrincipalEveryone|filesafe.PrincipalOtherBits) != 0) {
		slog.Warn(identityReachMsg, "setting", "IDENTITY_PATH", "reach", reach.String(),
			"fix", "run chown "+strconv.Itoa(os.Geteuid())+" and chmod 600 on the key file, or move it to a disk that keeps file modes")
	}
	data, err := filesafe.ReadBoundedFile(ctx, f, maxKeyFileSize)
	if err != nil {
		return nil, fmt.Errorf("read IDENTITY_PATH key file: %w", err)
	}
	if !hasContentLine(data) {
		return nil, errors.New("key file holds no age identity " +
			"(IDENTITY_PATH must hold one AGE-SECRET-KEY line)")
	}
	identities, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil {
		// age parse errors can expose a key line.
		return nil, errors.New("parse key file: malformed identity " +
			"(contents omitted; the IDENTITY_PATH file must hold one age identity per line)")
	}
	return identities, nil
}

// hasContentLine reports whether data holds a line that is neither blank nor an
// age comment, so an empty key file is told apart from a malformed one.
func hasContentLine(data []byte) bool {
	for line := range bytes.Lines(data) {
		if len(bytes.TrimSpace(line)) > 0 && !bytes.HasPrefix(line, []byte("#")) {
			return true
		}
	}
	return false
}
