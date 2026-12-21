// Package main implements age-decrypt, which walks a mounted directory tree
// and decrypts age-encrypted .enc sources (binary or armored age format) to
// their plaintext siblings (the source path minus .enc). Ciphertext is never
// modified; the plaintext plane is generated next to it.
package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cplieger/go/envx/v3"
)

type config struct {
	KeyFile  string
	RepoRoot string
	Mode     string

	// Decrypt-specific options (populated only when Mode == modeDecrypt).
	Extensions []string // --ext filters on the OUTPUT name (empty = all .enc sources)
	Targets    []string // positional args; empty = walk RepoRoot; "-" = stdin/stdout pipe
}

const (
	modeHealth  = "health"
	modeServer  = "server"
	modeDecrypt = "decrypt"
)

func parseConfig() (config, error) {
	mode := modeServer
	var extensions []string
	var targets []string

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case modeDecrypt:
			mode = modeDecrypt
			var err error
			extensions, targets, err = parseDecryptArgs(os.Args[2:])
			if err != nil {
				return config{}, err
			}
			if selectionErr := validateDecryptSelection(extensions, targets); selectionErr != nil {
				return config{}, selectionErr
			}
		case modeHealth:
			// Dispatched in main before parseConfig runs (the probe must work
			// without IDENTITY_PATH), so this case is normally unreachable; it
			// stays so parseConfig names the full CLI surface (pinned by
			// config_test.go) instead of mislabeling `health` as unknown.
			mode = modeHealth
		default:
			return config{}, errors.New("unknown subcommand at argument 1 (expected: health, decrypt)")
		}
	}

	keyFile, err := envx.Require(envx.K("IDENTITY_PATH"))
	if err != nil {
		return config{}, err
	}

	repoRoot := cmp.Or(envx.String(envx.K("REPO_ROOT")), "/repo")

	return config{
		KeyFile:    keyFile,
		RepoRoot:   repoRoot,
		Mode:       mode,
		Extensions: extensions,
		Targets:    targets,
	}, nil
}

func validateDecryptSelection(extensions, targets []string) error {
	for i, target := range targets {
		if target == "" {
			return fmt.Errorf("%s is an empty path", targetPosition(i))
		}
		if target != "-" {
			continue
		}
		if len(targets) != 1 {
			return errors.New("stdin target '-' cannot be combined with file or directory targets")
		}
		if len(extensions) != 0 {
			return errors.New("--ext cannot be used with stdin target '-' (the pipe has no output filename to filter)")
		}
	}
	return nil
}

// parseDecryptArgs parses the arguments to the `decrypt` subcommand
// (os.Args[2:]): any number of --ext/--ext= suffix filters and positional
// targets, with a literal "--" ending flag parsing so the remaining args are
// treated as targets even if they start with "-". A bare "-" is a positional
// target (the stdin pipe sentinel), not a flag. It returns the collected
// extensions and targets, or an error for a malformed flag.
func parseDecryptArgs(args []string) (extensions, targets []string, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--ext":
			if i+1 >= len(args) {
				return nil, nil, errors.New("--ext requires a value (e.g. --ext .env)")
			}
			i++
			if extensions, err = appendNormalizedExt(extensions, args[i], i+2); err != nil {
				return nil, nil, err
			}
		case strings.HasPrefix(arg, "--ext="):
			_, raw, _ := strings.Cut(arg, "=")
			if extensions, err = appendNormalizedExt(extensions, raw, i+2); err != nil {
				return nil, nil, err
			}
		case arg == "--":
			// Everything after "--" is a literal target.
			targets = append(targets, args[i+1:]...)
			return extensions, targets, nil
		case strings.HasPrefix(arg, "-") && arg != "-":
			return nil, nil, fmt.Errorf("unknown flag at argument %d", i+2)
		default:
			targets = append(targets, arg)
		}
	}
	return extensions, targets, nil
}

// appendNormalizedExt validates raw via normalizeExt and appends the result to
// extensions, returning the extended slice. It collapses the validate-then-
// append step shared by the "--ext value" and "--ext=value" flag forms. A
// rejection names raw's argument position (pos, as in os.Args), never raw.
func appendNormalizedExt(extensions []string, raw string, pos int) ([]string, error) {
	ext, err := normalizeExt(raw)
	if err != nil {
		return nil, fmt.Errorf("argument %d: %w", pos, err)
	}
	return append(extensions, ext), nil
}

// normalizeExt rejects values that could silently select no output files.
func normalizeExt(raw string) (string, error) {
	if raw == "" || raw == "." {
		return "", errors.New("--ext requires a non-empty value (e.g. --ext .env)")
	}
	if strings.ContainsAny(raw, `/\\`) {
		return "", errors.New("--ext must be a filename suffix, not a path")
	}
	if strings.TrimSpace(raw) != raw {
		return "", errors.New("--ext must not contain leading or trailing whitespace")
	}
	if !strings.HasPrefix(raw, ".") {
		raw = "." + raw
	}
	if trimmed, found := strings.CutSuffix(raw, encSuffix); found {
		if trimmed != "" {
			return "", fmt.Errorf("--ext filters the decrypted output name, not the %s source (drop %s from the value)",
				encSuffix, encSuffix)
		}
		return "", fmt.Errorf("--ext %s is redundant: every source already carries the %s suffix (omit --ext to decrypt all sources)",
			encSuffix, encSuffix)
	}
	return raw, nil
}
