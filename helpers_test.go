package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// encryptArmored encrypts data with age armor format (ASCII-safe).
func encryptArmored(data []byte, recipient age.Recipient) ([]byte, error) {
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, recipient)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encryptBinary encrypts data with age binary format.
func encryptBinary(data []byte, recipient age.Recipient) ([]byte, error) {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// newIdentity generates a fresh hybrid (post-quantum) identity, the kind
// age recommends for new keys.
func newIdentity(t testing.TB) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return id
}

// newX25519Identity generates a classic X25519 identity, for the tests that
// prove keys made before post-quantum identities keep working.
func newX25519Identity(t testing.TB) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: existing X25519 keys must keep decrypting
	if err != nil {
		t.Fatalf("generate X25519 identity: %v", err)
	}
	return id
}

// writeEncryptedEnv writes armored ciphertext at exactly <dir>/<name> and
// returns that path. Most v3 tests want a .enc source; use writeEncSource for
// the source+output pair, or this directly when the test needs ciphertext at
// a non-.enc path (e.g. the stray-ciphertext guard).
func writeEncryptedEnv(t *testing.T, dir, name string, content []byte, recipient age.Recipient) string {
	t.Helper()
	encrypted, err := encryptArmored(content, recipient)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, encrypted, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	return p
}

// writeEncSource writes an armored-encrypted ciphertext source at
// <dir>/<name>.enc and returns (src, out): the source path and the sibling
// plaintext path a decrypt pass must produce.
func writeEncSource(t *testing.T, dir, name string, content []byte, recipient age.Recipient) (src, out string) {
	t.Helper()
	out = filepath.Join(dir, name)
	src = writeEncryptedEnv(t, dir, name+encSuffix, content, recipient)
	return src, out
}

// assertSourcePreserved fails the test when the ciphertext source at src no
// longer matches want — the v3 invariant that no decrypt path ever modifies
// its source.
func assertSourcePreserved(t *testing.T, src string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read source %s: %v", src, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("ciphertext source %s was modified (got %d bytes, want %d)", src, len(got), len(want))
	}
}

// assertNoOutput fails the test when a plaintext sibling exists at out — used
// after failed or skipped decrypts, which must never create partial output.
func assertNoOutput(t *testing.T, out string) {
	t.Helper()
	if _, err := os.Stat(out); err == nil {
		t.Errorf("unexpected plaintext output %s (failed/skipped decrypt must not create it)", out)
	} else if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stat output %s: %v", out, err)
	}
}

// decryptAllCount adapts decryptAll to a (count, err) return for tests that
// only care about the successful-decrypt count.
func decryptAllCount(root string, identity age.Identity) (int, error) {
	res, err := decryptAll(context.Background(), root, repoRootName, []age.Identity{identity}, nil)
	return res.Decrypted, err
}

// decryptFileBool adapts decryptFile to a bool return for tests that only
// care whether the decrypt succeeded.
func decryptFileBool(rootDir *os.Root, rel string, identity age.Identity) bool {
	return decryptFile(context.Background(), rootDir, rel, []age.Identity{identity}) == fileDecrypted
}

// Fixed test identities. A fuzz worker re-runs its target's setup, so a key
// generated there would differ from the coordinator's and every valid seed
// would take the wrong-key path; a fixed key decrypts the seeds in any process.
// fixtureX25519Key, made with age v1.3.2, also opens testdata/legacy-x25519.env.age.
const (
	fixtureX25519Key = "AGE-SECRET-KEY-1UXADVKG7P5GTR9U5CXCD7EYG6W5Y86DYGNR52U4DWPGH26GRJWESZK9LVX"    // gitleaks:allow
	fixtureHybridKey = "AGE-SECRET-KEY-PQ-1ECJSX9SY8UWEKSP24FQVS9GDM96AFSZ6CAXWCG45E9FC66065VTQ2RGD5U" // gitleaks:allow
)

// fixtureIdentities parses the fixed test keys.
func fixtureIdentities(t testing.TB) (*age.X25519Identity, *age.HybridIdentity) {
	t.Helper()
	x, err := age.ParseX25519Identity(fixtureX25519Key)
	if err != nil {
		t.Fatalf("parse fixture X25519 key: %v", err)
	}
	h, err := age.ParseHybridIdentity(fixtureHybridKey)
	if err != nil {
		t.Fatalf("parse fixture hybrid key: %v", err)
	}
	return x, h
}

// isValidSeed reports whether data is one of a fuzz target's valid seeds,
// which must always decrypt. In a fuzz worker the seeds arrive from the
// coordinator and differ from the worker's own, so the check runs on the seed
// pass; the fixed keys still let a worker decrypt the coordinator's seeds.
func isValidSeed(data []byte, seeds ...[]byte) bool {
	for _, s := range seeds {
		if bytes.Equal(data, s) {
			return true
		}
	}
	return false
}
