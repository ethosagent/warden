package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/controlplane"
	"github.com/ethosagent/warden/internal/cpstate"
	"github.com/ethosagent/warden/test/fakes"
)

// minimalConfig is a valid default-deny worker/control-plane config with every
// optional block off — enough to load and serve.
const minimalConfig = `
policy:
  allowlist:
    - domain: api.openai.com
logging:
  level: error
  format: json
`

func writeTempConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return p
}

// executeRoot runs the root command with args under a context cancelled after a
// short delay, so subcommands that bind sockets (run, control-plane) start, serve,
// and shut down cleanly. It returns Execute's error.
func executeRoot(t *testing.T, args ...string) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	defer cancel()
	root := newRootCmd()
	root.SetArgs(args)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetContext(ctx)
	return root.Execute()
}

// TestParseDuration covers the human-friendly "Nd" day form, its error branch, and
// the fallback to time.ParseDuration.
func TestParseDuration(t *testing.T) {
	if d, err := parseDuration("7d"); err != nil || d != 7*24*time.Hour {
		t.Errorf("7d = %v, %v; want 168h", d, err)
	}
	if d, err := parseDuration("24h"); err != nil || d != 24*time.Hour {
		t.Errorf("24h = %v, %v", d, err)
	}
	if _, err := parseDuration("xd"); err == nil {
		t.Error("expected error for a non-numeric day duration")
	}
	if _, err := parseDuration("bogus"); err == nil {
		t.Error("expected error for an unparseable duration")
	}
}

// TestRunSubcommand exercises the `run` command's flag wiring end-to-end: it parses
// the flags into worker.Params and starts the worker, which binds ephemeral ports
// and shuts down on ctx cancel.
func TestRunSubcommand(t *testing.T) {
	cfg := writeTempConfig(t, minimalConfig)
	db := filepath.Join(t.TempDir(), "warden.db")
	err := executeRoot(t, "run",
		"--config", cfg,
		"--listen", "127.0.0.1:0",
		"--admin-listen", "127.0.0.1:0",
		"--db", db,
		"--local-only",
	)
	if err != nil {
		t.Fatalf("run subcommand returned error on clean shutdown: %v", err)
	}
}

// TestControlPlaneSubcommand_InPlace covers the control-plane command serving the
// config in place (no --state-dir): config validation, analytics store build,
// HTTP server bind on an ephemeral port, and a clean ctx-driven shutdown.
func TestControlPlaneSubcommand_InPlace(t *testing.T) {
	dir := t.TempDir()
	cfg := writeTempConfig(t, minimalConfig)
	err := executeRoot(t, "control-plane",
		"--config", cfg,
		"--listen", "127.0.0.1:0",
		"--analytics-db", filepath.Join(dir, "fleet.db"),
		"--alerts-db", filepath.Join(dir, "alerts.db"),
	)
	if err != nil {
		t.Fatalf("control-plane (in place) returned error on clean shutdown: %v", err)
	}
}

// TestControlPlaneSubcommand_StateDir covers the writable-copy path: --state-dir
// seeds a served config from --config, defaults the fleet + alert DB paths under
// the state dir, and serves an ephemeral listener until ctx cancel.
func TestControlPlaneSubcommand_StateDir(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	cfg := writeTempConfig(t, minimalConfig)
	err := executeRoot(t, "control-plane",
		"--config", cfg,
		"--listen", "127.0.0.1:0",
		"--state-dir", stateDir,
		"--token-env", "WARDEN_CP_TOKEN_UNSET",
	)
	if err != nil {
		t.Fatalf("control-plane (state-dir) returned error on clean shutdown: %v", err)
	}
	// The served config was seeded into the state dir.
	if _, err := os.Stat(filepath.Join(stateDir, "config.yaml")); err != nil {
		t.Errorf("served config not seeded into state dir: %v", err)
	}
}

// TestControlPlaneCorruptStateDB covers the fail-closed exit path: a warden-cp.db
// that is not a database makes the command return an error naming the file
// (main turns any command error into a non-zero exit).
func TestControlPlaneCorruptStateDB(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbFile := filepath.Join(stateDir, "warden-cp.db")
	if err := os.WriteFile(dbFile, bytes.Repeat([]byte("\x01garbage"), 600), 0o600); err != nil {
		t.Fatal(err)
	}
	err := executeRoot(t, "control-plane",
		"--config", writeTempConfig(t, minimalConfig),
		"--listen", "127.0.0.1:0",
		"--state-dir", stateDir,
	)
	if err == nil {
		t.Fatal("control-plane with a corrupt state db returned nil, want an error")
	}
	if !strings.Contains(err.Error(), dbFile) {
		t.Errorf("error %q does not name %s", err, dbFile)
	}
}

// TestControlPlaneRequireConsoleAuth: --require-console-auth makes the
// control-plane command exit with an error when console.auth is none (main
// turns a command error into a non-zero exit).
func TestControlPlaneRequireConsoleAuth(t *testing.T) {
	err := executeRoot(t, "control-plane",
		"--config", writeTempConfig(t, minimalConfig),
		"--listen", "127.0.0.1:0",
		"--state-dir", filepath.Join(t.TempDir(), "state"),
		"--analytics-provider", "memory",
		"--require-console-auth",
	)
	if err == nil || !strings.Contains(err.Error(), "console.auth") {
		t.Fatalf("control-plane --require-console-auth in none mode = %v, want an error naming console.auth", err)
	}
}

// TestPolicyStoreFlag: --policy-store=versioned without --state-dir and an
// unknown value exit non-zero before listening; versioned with a state dir
// starts.
func TestPolicyStoreFlag(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"versioned without state dir": {[]string{"--policy-store", "versioned"}, "--state-dir"},
		"unknown value":               {[]string{"--policy-store", "git", "--state-dir", filepath.Join(t.TempDir(), "state")}, "--policy-store"},
	} {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"control-plane",
				"--config", writeTempConfig(t, minimalConfig),
				"--listen", "127.0.0.1:0",
				"--analytics-provider", "memory",
			}, tc.args...)
			if err := executeRoot(t, args...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("control-plane %v = %v, want an error naming %s", tc.args, err, tc.want)
			}
		})
	}
	err := executeRoot(t, "control-plane",
		"--config", writeTempConfig(t, minimalConfig),
		"--listen", "127.0.0.1:0",
		"--analytics-provider", "memory",
		"--state-dir", filepath.Join(t.TempDir(), "state"),
		"--policy-store", "versioned",
	)
	if err != nil {
		t.Fatalf("control-plane --policy-store=versioned --state-dir = %v, want a clean start and shutdown", err)
	}
}

// TestControlPlaneAdminAuditFlags: --admin-audit-key-file and
// --admin-audit-new-segment reach controlplane.Params: the key is created at
// the given path, and a new-segment value that is not that key's key_id stops
// the command.
func TestControlPlaneAdminAuditFlags(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	keyFile := filepath.Join(t.TempDir(), "audit.pem")
	cfg := writeTempConfig(t, minimalConfig+"console:\n  adminAudit:\n    enabled: true\n")
	args := []string{"control-plane", "--config", cfg, "--listen", "127.0.0.1:0",
		"--state-dir", stateDir, "--analytics-provider", "memory", "--admin-audit-key-file", keyFile}
	if err := executeRoot(t, args...); err != nil {
		t.Fatalf("control-plane with admin audit = %v", err)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("--admin-audit-key-file not used: %v", err)
	}
	err := executeRoot(t, append(args, "--admin-audit-new-segment", "0000000000000000")...)
	if err == nil || !strings.Contains(err.Error(), "--admin-audit-new-segment") {
		t.Fatalf("control-plane with a wrong --admin-audit-new-segment = %v, want an error naming the flag", err)
	}
}

// TestControlPlaneSubcommand_CAFlagMismatch covers the guard that both --ca-cert and
// --ca-key must be provided together.
func TestControlPlaneSubcommand_CAFlagMismatch(t *testing.T) {
	cfg := writeTempConfig(t, minimalConfig)
	err := executeRoot(t, "control-plane",
		"--config", cfg,
		"--listen", "127.0.0.1:0",
		"--state-dir", t.TempDir(),
		"--ca-cert", "only-cert.pem",
	)
	if err == nil {
		t.Fatal("expected an error when only --ca-cert is set")
	}
}

// TestControlPlaneSubcommand_BadConfig verifies a missing config surfaces a load
// error before the server binds.
func TestControlPlaneSubcommand_BadConfig(t *testing.T) {
	err := executeRoot(t, "control-plane",
		"--config", filepath.Join(t.TempDir(), "missing.yaml"),
		"--listen", "127.0.0.1:0",
		"--state-dir", t.TempDir(),
	)
	if err == nil {
		t.Fatal("expected an error for a missing config file")
	}
}

// TestSuggestSubcommand runs `policy suggest` against an empty analytics DB: no
// events yields empty suggestions, exercising the RunE flag parse + store open +
// build + format path without any network.
func TestSuggestSubcommand(t *testing.T) {
	db := filepath.Join(t.TempDir(), "warden.db")
	var out bytes.Buffer
	root := newRootCmd()
	root.SetArgs([]string{"policy", "suggest", "--db", db, "--since", "1d"})
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.Execute(); err != nil {
		t.Fatalf("suggest: %v", err)
	}
}

// TestSuggestSubcommand_BadSince covers the invalid-duration error branch.
func TestSuggestSubcommand_BadSince(t *testing.T) {
	root := newRootCmd()
	root.SetArgs([]string{"policy", "suggest", "--since", "notaduration"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); err == nil {
		t.Fatal("expected an error for a bad --since value")
	}
}

// TestEvalSubcommand runs `policy eval` with a candidate policy against an empty DB,
// exercising the RunE: candidate load, store open, evaluate, and report print.
func TestEvalSubcommand(t *testing.T) {
	candidate := writeTempConfig(t, minimalConfig)
	db := filepath.Join(t.TempDir(), "warden.db")
	var out bytes.Buffer
	root := newRootCmd()
	root.SetArgs([]string{"policy", "eval", "--candidate", candidate, "--db", db, "--since", "30d"})
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.Execute(); err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !bytes.Contains(out.Bytes(), []byte("Policy Evaluation Report")) {
		t.Errorf("eval report missing header, got: %q", out.String())
	}
}

// TestEvalSubcommand_BadCandidate covers the candidate-load error branch.
func TestEvalSubcommand_BadCandidate(t *testing.T) {
	root := newRootCmd()
	root.SetArgs([]string{"policy", "eval", "--candidate", filepath.Join(t.TempDir(), "missing.yaml"), "--since", "1d"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); err == nil {
		t.Fatal("expected an error for a missing candidate policy")
	}
}

// TestAdviseSubcommand_Errors covers the advise RunE error branches that need no
// LLM: an invalid --since, and a config whose judge block is not configured for the
// advisor.
func TestAdviseSubcommand_Errors(t *testing.T) {
	cfg := writeTempConfig(t, minimalConfig)

	t.Run("bad since", func(t *testing.T) {
		root := newRootCmd()
		root.SetArgs([]string{"advise", "--config", cfg, "--since", "notaduration"})
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		if err := root.Execute(); err == nil {
			t.Fatal("expected an error for a bad --since value")
		}
	})

	t.Run("advisor not configured", func(t *testing.T) {
		root := newRootCmd()
		root.SetArgs([]string{"advise", "--config", cfg, "--since", "1d"})
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		if err := root.Execute(); err == nil {
			t.Fatal("expected an error when judge/advisor is not configured")
		}
	})
}

// TestEvalCmd_AffectedUsers replays recorded identities against a candidate
// that scopes api.github.com to sales: the affected users and the anonymous
// count print, --user filters, and no token or group list reaches the output.
func TestEvalCmd_AffectedUsers(t *testing.T) {
	candidate := writeTempConfig(t, `
policy:
  allowlist:
    - domain: api.github.com
      groups: [sales]
logging:
  level: error
  format: json
`)
	db := filepath.Join(t.TempDir(), "warden.db")
	store, err := analytics.NewSQLiteStore(db, 0)
	if err != nil {
		t.Fatal(err)
	}
	ev := func(sub, email, status string, groups ...string) analytics.Event {
		return analytics.Event{
			Domain: "api.github.com", Port: 443, Protocol: "https", Method: "GET",
			URL: "https://api.github.com/x", Decision: "allow",
			UserSub: sub, UserEmail: email, UserGroups: groups, IdentityStatus: status,
		}
	}
	for _, e := range []analytics.Event{
		ev("u-alice", "alice@corp.example", "valid", "eng"),
		ev("u-bob", "bob@corp.example", "valid", "eng"),
		ev("", "", "none"),
	} {
		if err := store.StoreEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	run := func(extra ...string) string {
		var out bytes.Buffer
		root := newRootCmd()
		root.SetArgs(append([]string{"policy", "eval", "--candidate", candidate, "--db", db}, extra...))
		root.SetOut(&out)
		root.SetErr(&out)
		if err := root.Execute(); err != nil {
			t.Fatalf("eval: %v", err)
		}
		return out.String()
	}

	out := run()
	for _, want := range []string{"Affected users: alice@corp.example, bob@corp.example", "Anonymous events: 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "eng") || fakes.ContainsJWS(out) {
		t.Errorf("output leaks groups or a token:\n%s", out)
	}

	out = run("--user", "ALICE@corp.example")
	if !strings.Contains(out, "alice@corp.example") || strings.Contains(out, "bob@corp.example") {
		t.Errorf("--user did not filter to alice:\n%s", out)
	}
}

// TestControlPlaneSubcommand_KeysDisabled: with no keys block the control
// plane creates neither a key directory nor a signing_keys table; with
// keys.enabled and no --state-dir it refuses to start naming the field.
func TestControlPlaneSubcommand_KeysDisabled(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	cfg := writeTempConfig(t, minimalConfig)
	if err := executeRoot(t, "control-plane",
		"--config", cfg, "--listen", "127.0.0.1:0", "--state-dir", stateDir,
		"--token-env", "WARDEN_CP_TOKEN_UNSET",
	); err != nil {
		t.Fatalf("control-plane (keys disabled) = %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "keys")); !os.IsNotExist(err) {
		t.Errorf("keys directory exists with keys disabled: %v", err)
	}
	db, err := cpstate.OpenReadOnly(context.Background(), filepath.Join(stateDir, "warden-cp.db"), controlplane.StateMigrations())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var n int
	if err := db.SQL().QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'signing_keys'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("signing_keys tables = %d, %v; want none", n, err)
	}

	err = executeRoot(t, "control-plane",
		"--config", writeTempConfig(t, minimalConfig+"keys:\n  enabled: true\n"),
		"--listen", "127.0.0.1:0", "--token-env", "WARDEN_CP_TOKEN_UNSET",
	)
	if err == nil || !strings.Contains(err.Error(), "keys.enabled") || !strings.Contains(err.Error(), "--state-dir") {
		t.Errorf("keys.enabled without --state-dir = %v, want an error naming both", err)
	}
}
