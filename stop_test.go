package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cplieger/go/slogx/capture"
)

// errTestStop is the cause a test's stop carries, so the stop record can be
// told from any other line.
var errTestStop = errors.New("test stop")

// assertStopRecord fails unless rec holds one decryption-canceled warning
// naming errTestStop as its cause, and no error record.
func assertStopRecord(t *testing.T, rec *capture.Recorder) {
	t.Helper()
	if n := rec.CountLevel(slog.LevelWarn, decryptStoppedMsg); n != 1 {
		t.Errorf("logged %d %q warnings, want 1 (logs %v)", n, decryptStoppedMsg, rec.Messages())
	}
	if !rec.HasAttr(decryptStoppedMsg, "cause", errTestStop.Error()) {
		got, _ := rec.AttrValue(decryptStoppedMsg, "cause")
		t.Errorf("the stop record's cause = %q, want %q", got, errTestStop)
	}
	if n := rec.CountLevel(slog.LevelError, ""); n != 0 {
		t.Errorf("a stopped pass logged %d errors, want none (logs %v)", n, rec.Messages())
	}
}

// TestRunPass_a_stop_before_the_key_load_wins_over_its_failure pins the stop
// rule at the first step: a stop that landed before the identities load is the
// pass's one record and exit 1, even where the load would fail on its own (the
// key file is missing).
// Not parallel: capture.Default swaps the global slog default.
func TestRunPass_a_stop_before_the_key_load_wins_over_its_failure(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errTestStop)
	rec := capture.Default(t)

	cfg := &config{Mode: modeDecrypt, KeyFile: filepath.Join(t.TempDir(), "missing.key"), RepoRoot: t.TempDir(), Extensions: []string{".env"}}
	if code := runPass(ctx, cfg); code != 1 {
		t.Errorf("runPass(stopped) = %d, want 1: a stopped pass must block the deploy", code)
	}
	assertStopRecord(t, rec)
}

// TestRunPass_a_stop_during_the_pass_is_judged_after_it pins where the stop is
// judged: after the pass, so a stop that lands while a step runs is caught as
// well as one that landed first. The pass reads a standard input that never
// ends. A write larger than any pipe buffer returns only once the pass has read
// most of it, and the stop lands then.
// Not parallel: it swaps the process's standard streams and the global slog
// default.
func TestRunPass_a_stop_during_the_pass_is_judged_after_it(t *testing.T) {
	in, feed, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	out, err := os.CreateTemp(t.TempDir(), "stdout-*")
	if err != nil {
		t.Fatalf("create output: %v", err)
	}
	keyPath := writeKey(t, t.TempDir(), newX25519Identity(t), 0o600)
	rec := capture.Default(t)
	ctx, cancel := context.WithCancelCause(t.Context())
	stdin, stdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = in, out

	result := make(chan int, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		result <- runPass(ctx, &config{Mode: modeDecrypt, KeyFile: keyPath, Targets: []string{"-"}})
	}()
	// The test owns every handle: the cleanup ends the pass, closes them and
	// waits for the pass before it restores the streams, and runs before the
	// logger's own cleanup.
	t.Cleanup(func() {
		cancel(errTestStop)
		_ = feed.Close()
		_ = in.Close()
		_ = out.Close()
		<-ended
		os.Stdin, os.Stdout = stdin, stdout
	})
	fed := make(chan error, 1)
	go func() {
		_, err := feed.Write(make([]byte, 4<<20))
		fed <- err
	}()
	select {
	case err := <-fed:
		if err != nil {
			t.Fatalf("feed standard input: %v", err)
		}
	case code := <-result:
		t.Fatalf("runPass = %d before it read standard input (logs %v)", code, rec.Messages())
	case <-time.After(10 * time.Second):
		t.Fatal("the pass did not read standard input")
	}
	cancel(errTestStop)

	select {
	case code := <-result:
		if code != 1 {
			t.Errorf("runPass(stopped while reading) = %d, want 1", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runPass did not end after the stop")
	}
	assertStopRecord(t, rec)
}
