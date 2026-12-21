package main

import (
	"os"
	"strings"
	"testing"
)

// TestParseConfig exercises mode selection and the two env-var reads
// (IDENTITY_PATH required, REPO_ROOT default /repo).
func TestParseConfig(t *testing.T) {
	tests := []struct {
		name         string
		keyFile      string
		repoRoot     string
		wantMode     string
		wantKeyFile  string
		wantRepoRoot string
		args         []string
		wantErr      bool
	}{
		{
			name:         "decrypt subcommand with default repo root",
			args:         []string{"age-decrypt", "decrypt"},
			keyFile:      "/age/keys.txt",
			repoRoot:     "",
			wantMode:     "decrypt",
			wantKeyFile:  "/age/keys.txt",
			wantRepoRoot: "/repo",
		},
		{
			name:         "health subcommand",
			args:         []string{"age-decrypt", "health"},
			keyFile:      "/age/keys.txt",
			repoRoot:     "",
			wantMode:     modeHealth,
			wantKeyFile:  "/age/keys.txt",
			wantRepoRoot: "/repo",
		},
		{
			name:         "no subcommand defaults to server mode",
			args:         []string{"age-decrypt"},
			keyFile:      "/age/keys.txt",
			repoRoot:     "",
			wantMode:     "server",
			wantKeyFile:  "/age/keys.txt",
			wantRepoRoot: "/repo",
		},
		{
			name:         "explicit repo root honored",
			args:         []string{"age-decrypt", "decrypt"},
			keyFile:      "/age/keys.txt",
			repoRoot:     "/repo/app",
			wantMode:     "decrypt",
			wantKeyFile:  "/age/keys.txt",
			wantRepoRoot: "/repo/app",
		},
		{
			name:    "unknown subcommand returns error",
			args:    []string{"age-decrypt", "bogus"},
			keyFile: "/age/keys.txt",
			wantErr: true,
		},
		{
			name:    "missing key file returns error",
			args:    []string{"age-decrypt", "decrypt"},
			keyFile: "",
			wantErr: true,
		},
	}

	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			os.Args = tt.args
			t.Setenv("IDENTITY_PATH", tt.keyFile)
			t.Setenv("REPO_ROOT", tt.repoRoot)

			cfg, err := parseConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseConfig() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("parseConfig() unexpected error: %v", err)
			}
			if cfg.Mode != tt.wantMode {
				t.Errorf("Mode = %q, want %q", cfg.Mode, tt.wantMode)
			}
			if cfg.KeyFile != tt.wantKeyFile {
				t.Errorf("KeyFile = %q, want %q", cfg.KeyFile, tt.wantKeyFile)
			}
			if cfg.RepoRoot != tt.wantRepoRoot {
				t.Errorf("RepoRoot = %q, want %q", cfg.RepoRoot, tt.wantRepoRoot)
			}
		})
	}
}

// --- config parsing: --ext flags and positional args ---

func TestParseConfig_extFlags(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	tests := []struct {
		name        string
		args        []string
		wantExts    []string
		wantTargets []string
	}{
		{"no ext", []string{"age", "decrypt"}, nil, nil},
		{"single ext", []string{"age", "decrypt", "--ext", ".yaml"}, []string{".yaml"}, nil},
		{"multiple ext", []string{"age", "decrypt", "--ext", ".env", "--ext", ".yaml"}, []string{".env", ".yaml"}, []string(nil)},
		{"ext=value form", []string{"age", "decrypt", "--ext=conf"}, []string{".conf"}, nil},
		{"ext with path", []string{"age", "decrypt", "--ext", ".env", "/foo"}, []string{".env"}, []string{"/foo"}},
		{"pipe target", []string{"age", "decrypt", "-"}, nil, []string{"-"}},
		{"double dash", []string{"age", "decrypt", "--", "-weird"}, nil, []string{"-weird"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			os.Args = tc.args
			cfg, err := parseConfig()
			if err != nil {
				t.Fatalf("parseConfig() error: %v", err)
			}
			if len(cfg.Extensions) != len(tc.wantExts) {
				t.Errorf("Extensions = %v, want %v", cfg.Extensions, tc.wantExts)
			} else {
				for i := range cfg.Extensions {
					if cfg.Extensions[i] != tc.wantExts[i] {
						t.Errorf("Extensions[%d] = %q, want %q", i, cfg.Extensions[i], tc.wantExts[i])
					}
				}
			}
			if len(cfg.Targets) != len(tc.wantTargets) {
				t.Errorf("Targets = %v, want %v", cfg.Targets, tc.wantTargets)
			}
		})
	}
}

func TestParseConfig_extDotPrefix(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	os.Args = []string{"age", "decrypt", "--ext", "yaml"}
	cfg, err := parseConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Extensions[0] != ".yaml" {
		t.Errorf("Extensions[0] = %q, want %q (should auto-prefix dot)", cfg.Extensions[0], ".yaml")
	}
}

// A trailing "--ext" with no following value must error rather than index
// past args.
func TestParseConfig_extRequiresValue(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	os.Args = []string{"age", "decrypt", "--ext"}
	if _, err := parseConfig(); err == nil || !strings.Contains(err.Error(), "requires a value") {
		t.Errorf("parseConfig([--ext]) = err %v, want one containing 'requires a value'", err)
	}
}

func TestParseConfig_rejectsUnknownFlags(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })

	tests := []struct {
		name string
		args []string
	}{
		{"long unknown flag", []string{"age", "decrypt", "--bogus"}},
		{"short unknown flag", []string{"age", "decrypt", "-x"}},
		{"unknown flag before path", []string{"age", "decrypt", "--nope", "/repo"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			os.Args = tc.args
			_, err := parseConfig()
			if err == nil {
				t.Fatalf("parseConfig(%v) = nil error, want unknown-flag error", tc.args)
			}
			if !strings.Contains(err.Error(), "unknown flag") {
				t.Errorf("error = %q, want containing 'unknown flag'", err.Error())
			}
		})
	}
}

// An empty --ext value is rejected rather than coerced to the bare "."
// suffix, which would match almost no files and let the pass no-op with exit
// 0 — defeating the deploy gate.
func TestParseConfig_extRejectsEmptyValue(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	tests := []struct {
		name string
		args []string
	}{
		{"equals form", []string{"age", "decrypt", "--ext="}},
		{"space form", []string{"age", "decrypt", "--ext", ""}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			os.Args = tc.args
			_, err := parseConfig()
			if err == nil || !strings.Contains(err.Error(), "requires") {
				t.Errorf("parseConfig(%v) = err %v, want one containing 'requires'", tc.args, err)
			}
		})
	}
}

// --ext names the decrypted OUTPUT suffix, so a value ending in .enc (which
// would select .enc.enc sources and match nothing) is rejected.
func TestParseConfig_extRejectsEncSuffix(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })

	tests := []struct {
		name     string
		args     []string
		wantPart string
	}{
		{"env.enc space form", []string{"age", "decrypt", "--ext", ".env.enc"}, "output name"},
		{"env.enc equals form", []string{"age", "decrypt", "--ext=.env.enc"}, "output name"},
		{"missing dot still normalized then rejected", []string{"age", "decrypt", "--ext", "env.enc"}, "output name"},
		{"bare .enc rejected as redundant", []string{"age", "decrypt", "--ext", ".enc"}, "redundant"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			os.Args = tc.args
			_, err := parseConfig()
			if err == nil || !strings.Contains(err.Error(), tc.wantPart) {
				t.Errorf("parseConfig(%v) = err %v, want one containing %q", tc.args, err, tc.wantPart)
			}
		})
	}
}

func TestParseConfig_rejects_pathlike_or_ambiguous_ext(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	tests := map[string]string{
		"env/path":  "filename suffix",
		`env\\path`: "filename suffix",
		".env ":     "whitespace",
	}
	for ext, wantPart := range tests {
		t.Run(ext, func(t *testing.T) {
			os.Args = []string{"age", "decrypt", "--ext", ext}
			_, err := parseConfig()
			if err == nil || !strings.Contains(err.Error(), wantPart) {
				t.Errorf("parseConfig(--ext %q) = %v, want error containing %q", ext, err, wantPart)
			}
		})
	}
}

func TestParseConfig_rejects_stdin_combinations(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	tests := map[string][]string{
		"stdin with extension": {"age", "decrypt", "--ext", ".env", "-"},
		"stdin with file":      {"age", "decrypt", "-", "/tmp/file.env.enc"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			os.Args = args
			if _, err := parseConfig(); err == nil {
				t.Errorf("parseConfig(%v) = nil error, want incompatible-stdin error", args)
			}
		})
	}
}

// TestParseConfig_refuses_an_empty_path: an unset variable in a deploy script
// is an empty argument, which filepath.Clean would read as the working
// directory. Not parallel: it sets os.Args and the environment.
func TestParseConfig_refuses_an_empty_path(t *testing.T) {
	t.Setenv("IDENTITY_PATH", "/tmp/fake.key")
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	for _, args := range [][]string{
		{"age", "decrypt", "app.env.enc", ""},
		{"age", "decrypt", "--", "app.env.enc", ""},
	} {
		os.Args = args
		if _, err := parseConfig(); err == nil || err.Error() != "target 2 is an empty path" {
			t.Errorf("parseConfig(%q) = err %v, want target 2 is an empty path", args, err)
		}
	}
}
