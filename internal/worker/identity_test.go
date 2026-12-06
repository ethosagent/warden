package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/identity"
	"github.com/ethosagent/warden/internal/identity/adapters/oidc"
	"github.com/ethosagent/warden/internal/proxy"
	"github.com/ethosagent/warden/test/fakes"
)

// stubVerifier is a distinct verifier instance, so a test can tell "kept" from
// "rebuilt" by identity.
type stubVerifier struct{ n int }

func (stubVerifier) Verify(context.Context, string, ...identity.VerifyOption) (identity.Claims, identity.Status, identity.Reason) {
	return identity.Claims{}, identity.StatusUnverified, ""
}

// identityApplier is newTestApplier with an identity wiring whose builder counts
// builds and can be told to fail. Warnings land in the returned buffer.
func identityApplier(t *testing.T) (*SettingsApplier, *fakeControlPlaneClient, *int, *error, *bytes.Buffer) {
	t.Helper()
	a, fake, _ := newTestApplier(t)
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	builds := 0
	var buildErr error
	w := newIdentityWiring(a.p, "default", logger)
	w.build = func(oidc.Config) (identity.Verifier, error) {
		if buildErr != nil {
			return nil, buildErr
		}
		builds++
		return stubVerifier{n: builds}, nil
	}
	a.identity = w
	return a, fake, &builds, &buildErr, &buf
}

func identityWire(issuer string) *config.SettingsWire {
	return &config.SettingsWire{
		Identity: &config.IdentitySettings{
			DefaultMode: "off", Issuer: issuer, Audience: "warden",
			InternalIssuerURL: issuer,
		},
		Agents: []config.AgentSettings{{ID: "default", Identity: "attribute"}},
	}
}

func TestSettingsApplierIdentity(t *testing.T) {
	a, fake, builds, _, _ := identityApplier(t)

	// The agent's own entry says attribute while DefaultMode is off: Apply turns
	// verification on without a restart.
	fake.settings = identityWire("http://idp.test")
	a.Apply()
	w := a.identity
	if w.live.mode != proxy.IdentityModeAttribute || w.live.v == nil || *builds != 1 {
		t.Fatalf("live = mode %q verifier %v builds %d, want attribute with one build", w.live.mode, w.live.v, *builds)
	}
	first := w.live.v

	// An unrelated setting changes nothing about the verifier.
	fake.settings.CacheTTLSeconds = intPtr(120)
	a.Apply()
	if w.live.v != first || *builds != 1 {
		t.Errorf("unrelated change rebuilt the verifier (builds %d)", *builds)
	}

	// A mode-only change swaps the mode and keeps the instance, including on the
	// way back from off.
	fake.settings.Agents[0].Identity = "off"
	a.Apply()
	if w.live.mode != proxy.IdentityModeOff || w.live.v != first {
		t.Errorf("off: mode %q, verifier kept %v", w.live.mode, w.live.v == first)
	}
	fake.settings.Agents[0].Identity = "attribute"
	a.Apply()
	if w.live.mode != proxy.IdentityModeAttribute || w.live.v != first || *builds != 1 {
		t.Errorf("back to attribute: mode %q, verifier kept %v, builds %d", w.live.mode, w.live.v == first, *builds)
	}

	// Each verifier input replaces it.
	for name, mut := range map[string]func(*config.IdentitySettings){
		"issuer": func(s *config.IdentitySettings) {
			s.Issuer = "http://other.test"
			s.InternalIssuerURL = "http://other.test"
		},
		"internalIssuerURL": func(s *config.IdentitySettings) { s.InternalIssuerURL = "http://dex:5556" },
		"audience":          func(s *config.IdentitySettings) { s.Audience = "other" },
		"jwksURL":           func(s *config.IdentitySettings) { s.JWKSURL = "http://dex:5556/keys" },
		"allowedAZP":        func(s *config.IdentitySettings) { s.AllowedAZP = []string{"agent-harness"} },
		"skew":              func(s *config.IdentitySettings) { s.ClockSkewSeconds = 30 },
		"ttl":               func(s *config.IdentitySettings) { s.MaxTokenTTLSeconds = 600 },
	} {
		before, n := w.live.v, *builds
		mut(fake.settings.Identity)
		a.Apply()
		if w.live.v == before || *builds != n+1 {
			t.Errorf("%s change did not replace the verifier", name)
		}
	}
}

func TestSettingsApplierIdentityUnknownMode(t *testing.T) {
	a, fake, builds, _, buf := identityApplier(t)
	fake.settings = identityWire("http://idp.test")
	a.Apply()
	prev := a.identity.live
	buf.Reset()

	// A newer control plane serves a mode this build does not know, per agent
	// and as the default.
	for name, mut := range map[string]func(*config.SettingsWire){
		"agent":   func(s *config.SettingsWire) { s.Agents[0].Identity = "enforce" },
		"default": func(s *config.SettingsWire) { s.Agents[0].Identity = ""; s.Identity.DefaultMode = "enforce" },
	} {
		w := identityWire("http://idp.test")
		mut(w)
		fake.settings = w
		buf.Reset()
		a.Apply()
		if a.identity.live != prev || *builds != 1 {
			t.Errorf("%s: unknown mode changed the live config", name)
		}
		if n := strings.Count(buf.String(), "level=WARN"); n != 1 {
			t.Errorf("%s: %d warnings, want 1:\n%s", name, n, buf.String())
		}
	}
}

func TestSettingsApplierIdentityRebuildFailureKeepsPrevious(t *testing.T) {
	a, fake, _, buildErr, buf := identityApplier(t)
	fake.settings = identityWire("http://idp.test")
	a.Apply()
	prev := a.identity.live

	*buildErr = errors.New("oidc verifier: audience is required")
	fake.settings.Identity.Audience = "changed"
	buf.Reset()
	a.Apply()
	if a.identity.live != prev {
		t.Error("failed rebuild replaced the live config")
	}
	if n := strings.Count(buf.String(), "level=WARN"); n != 1 {
		t.Errorf("%d warnings, want 1:\n%s", n, buf.String())
	}
}

func TestSettingsApplierIdentityMissingBlockTurnsOff(t *testing.T) {
	a, fake, _, _, _ := identityApplier(t)
	fake.settings = identityWire("http://idp.test")
	a.Apply()
	fake.settings = &config.SettingsWire{}
	a.Apply()
	if a.identity.live.mode != proxy.IdentityModeOff {
		t.Errorf("mode = %q, want off once the CP drops the block", a.identity.live.mode)
	}
}

func TestResolveIdentityMode(t *testing.T) {
	agents := []config.AgentPolicy{{ID: "a", Identity: "attribute"}, {ID: "b"}}
	tests := []struct {
		name, def, id, want string
	}{
		{"agent entry wins over default", "off", "a", "attribute"},
		{"entry without override falls to default", "attribute", "b", "attribute"},
		{"no entry uses default", "attribute", "agent:3128", "attribute"},
		{"nothing configured is off", "", "b", "off"},
	}
	for _, tt := range tests {
		got, _ := config.EffectiveIdentityMode(tt.id, agents, config.IdentitySettings{DefaultMode: tt.def})
		if got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

// startIdentityWorker boots Run on port-0 listeners from a Go-built policy and
// returns the proxy address plus a metrics reader.
func startIdentityWorker(t *testing.T, pol config.Policy) (string, *sdkmetric.ManualReader) {
	t.Helper()
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adminLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reader := sdkmetric.NewManualReader()
	pol.Observability = config.ObservabilityConfig{Enabled: true}
	ready := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, io.Discard, Params{
			Config:        &fakes.FakeConfigProvider{Policy: pol},
			DBPath:        t.TempDir() + "/warden.db",
			Version:       "test",
			ProxyListener: proxyLn,
			AdminListener: adminLn,
			OnReady:       func(proxyAddr, _ string) { ready <- proxyAddr },
			Overrides:     &Overrides{MetricsReader: reader},
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Run did not stop")
		}
	})
	select {
	case addr := <-ready:
		return addr, reader
	case err := <-errCh:
		t.Fatalf("worker did not start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not become ready")
	}
	return "", nil
}

// connectWithToken sends CONNECT api.openai.com:443 with the token as the Basic
// password and returns the status line.
func connectWithToken(t *testing.T, addr, token string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	cred := base64.StdEncoding.EncodeToString([]byte(proxy.ProxyAuthUsername + ":" + token))
	_, _ = fmt.Fprintf(c, "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", cred)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	return resp.Status
}

// verifyCount sums warden.identity.verify.total for one result label.
func verifyCount(t *testing.T, r *sdkmetric.ManualReader, result string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "warden.identity.verify.total" {
				continue
			}
			sum, _ := m.Data.(metricdata.Sum[int64])
			for _, dp := range sum.DataPoints {
				if v, ok := dp.Attributes.Value("result"); ok && v.AsString() == result {
					n += dp.Value
				}
			}
		}
	}
	return n
}

func identityPolicy(iss *fakes.OIDCIssuer, issuerURL string) config.Policy {
	pol := goPolicy()
	pol.Identity = config.IdentitySettings{
		DefaultMode: "off", Issuer: issuerURL, InternalIssuerURL: issuerURL,
		Audience: fakes.OIDCAudience, AllowedAZP: []string{fakes.OIDCAZP},
	}
	pol.Agents = []config.AgentPolicy{{ID: "default", Identity: "attribute"}}
	return pol
}

// TestWorkerLocalIdentity boots a worker from a local identity block (no
// control plane): the Agents entry turns attribute on although DefaultMode is
// off, and a token on CONNECT is verified against the issuer.
func TestWorkerLocalIdentity(t *testing.T) {
	iss := fakes.NewOIDCIssuer(t)
	addr, reader := startIdentityWorker(t, identityPolicy(iss, iss.Issuer()))

	connectWithToken(t, addr, iss.Mint(fakes.Valid("alice", "alice@example.com", "eng")))
	if got := verifyCount(t, reader, "valid"); got != 1 {
		t.Errorf("valid verifications = %d, want 1", got)
	}
}

// TestWorkerLocalIdentityOff proves the default: no identity block, no
// verification, and a token is never read.
func TestWorkerLocalIdentityOff(t *testing.T) {
	iss := fakes.NewOIDCIssuer(t)
	pol := goPolicy()
	addr, reader := startIdentityWorker(t, pol)
	connectWithToken(t, addr, iss.Mint(fakes.Valid("alice", "alice@example.com")))
	if got := verifyCount(t, reader, "valid"); got != 0 {
		t.Errorf("valid verifications = %d with identity off, want 0", got)
	}
}

// TestWorkerIdentityUnreachableIssuer proves boot never contacts the issuer: a
// worker pointed at a dead issuer starts, serves a CONNECT (allowed, attributed
// unverified) and never blocks on it.
func TestWorkerIdentityUnreachableIssuer(t *testing.T) {
	iss := fakes.NewOIDCIssuer(t)
	token := iss.Mint(fakes.Valid("alice", "alice@example.com"))
	dead := iss.Issuer()
	iss.Stop()

	addr, reader := startIdentityWorker(t, identityPolicy(iss, dead))
	status := connectWithToken(t, addr, token)
	if !strings.Contains(status, "200") {
		t.Errorf("CONNECT status = %q, want 200: attribution never blocks", status)
	}
	if got := verifyCount(t, reader, "unverified"); got != 1 {
		t.Errorf("unverified verifications = %d, want 1", got)
	}
}

// TestScopedEntriesIdentityOffWarns: with identity-scoped allow entries and the
// agent's mode off the worker logs exactly one WARN (no group names), again
// only when the scoped count changes, and none once identity is on.
func TestScopedEntriesIdentityOffWarns(t *testing.T) {
	a, fake, _, _, buf := identityApplier(t)
	scoped := 1
	a.identity.scoped = func() int { return scoped }
	warns := func() int { return strings.Count(buf.String(), "level=WARN msg=\"identity-scoped allow entries") }

	off := &config.SettingsWire{Identity: &config.IdentitySettings{DefaultMode: "off"}}
	fake.settings = off
	a.Apply()
	a.Apply()
	if got := warns(); got != 1 {
		t.Fatalf("WARNs after two applies with identity off = %d, want 1\n%s", got, buf.String())
	}
	if !strings.Contains(buf.String(), "scopedEntries=1") || !strings.Contains(buf.String(), "agent=default") {
		t.Errorf("WARN lacks the count and agent: %s", buf.String())
	}
	if strings.Contains(buf.String(), "eng") {
		t.Errorf("WARN names a group: %s", buf.String())
	}

	scoped = 2
	a.Apply()
	if got := warns(); got != 2 {
		t.Errorf("WARNs after the count changed = %d, want 2", got)
	}

	fake.settings = identityWire("http://idp.test")
	a.Apply()
	scoped = 0
	fake.settings = off
	a.Apply()
	if got := warns(); got != 2 {
		t.Errorf("WARNs with identity on or no scoped entries = %d, want still 2", got)
	}
}

func TestCountScoped(t *testing.T) {
	p := config.Policy{Allowlist: []config.AllowlistEntry{
		{Domain: "a"}, {Domain: "b", Groups: []string{"g"}}, {Domain: "c", Users: []string{"u"}},
	}}
	if got := countScoped(p); got != 2 {
		t.Errorf("countScoped = %d, want 2", got)
	}
}

type stubStarter struct{ n int }

func (*stubStarter) Start(context.Context, string) (proxy.SignInOffer, proxy.SignInOutcome) {
	return proxy.SignInOffer{}, proxy.SignInIssuerUnreachable
}
func (*stubStarter) Forget(string) {}

// TestSettingsApplierChallenge: challenge mode applies live, reuses the
// verifier and the sign-in starter until their inputs change, and a
// transparent-only worker (no CONNECT to answer a 407 on) keeps its previous
// identity config and logs one warning.
func TestSettingsApplierChallenge(t *testing.T) {
	a, fake, builds, _, buf := identityApplier(t)
	starters := 0
	a.identity.buildSignIn = func(config.IdentitySettings) (proxy.SignInStarter, error) {
		starters++
		return &stubStarter{n: starters}, nil
	}

	fake.settings = identityWire("http://idp.test")
	fake.settings.Agents[0].Identity = "challenge"
	a.Apply()
	w := a.identity
	if w.live.mode != proxy.IdentityModeChallenge || w.live.v == nil || w.live.starter == nil || *builds != 1 || starters != 1 {
		t.Fatalf("live = mode %q verifier %v starter %v builds %d starters %d", w.live.mode, w.live.v, w.live.starter, *builds, starters)
	}
	first := w.live.starter

	// Unrelated settings and a repeat Apply rebuild nothing.
	fake.settings.CacheTTLSeconds = intPtr(120)
	a.Apply()
	if w.live.starter != first || starters != 1 || *builds != 1 {
		t.Errorf("unrelated change rebuilt something (starters %d, builds %d)", starters, *builds)
	}

	// A signIn change replaces the starter and keeps the verifier.
	fake.settings.Identity.SignIn = &config.SignInSettings{MaxPending: 4}
	a.Apply()
	if w.live.starter == first || starters != 2 || *builds != 1 {
		t.Errorf("signIn change: starters %d builds %d", starters, *builds)
	}

	// Back to attribute drops the starter; challenge again builds a new one.
	fake.settings.Agents[0].Identity = "attribute"
	a.Apply()
	if w.live.mode != proxy.IdentityModeAttribute || w.live.starter != nil {
		t.Errorf("attribute: mode %q starter %v", w.live.mode, w.live.starter)
	}
	fake.settings.Agents[0].Identity = "challenge"
	a.Apply()
	if w.live.mode != proxy.IdentityModeChallenge || starters != 3 {
		t.Errorf("challenge again: mode %q starters %d", w.live.mode, starters)
	}

	// A transparent-only worker keeps the previous config (here: attribute).
	fake.settings.Agents[0].Identity = "attribute"
	a.Apply()
	before := w.live
	w.canChallenge = func() bool { return false }
	buf.Reset()
	fake.settings.Agents[0].Identity = "challenge"
	a.Apply()
	a.Apply()
	if w.live.mode != before.mode || w.live.v != before.v || w.live.starter != nil {
		t.Errorf("transparent-only worker changed identity: mode %q", w.live.mode)
	}
	if n := strings.Count(buf.String(), "challenge mode needs a CONNECT listener"); n != 2 {
		t.Errorf("want the warning on each rejected apply, got %d:\n%s", n, buf.String())
	}
	if strings.Contains(buf.String(), "token") {
		t.Errorf("warning mentions a token:\n%s", buf.String())
	}
}

// TestSettingsApplierKeepsLocalIdentity pins the rule for a control plane that
// distributes no identity block: a changed long-poll keeps the worker's local
// identity block and agents instead of turning identity off (issue #617), and a
// control plane that stops distributing identity returns the worker to its
// local config rather than leaving the last distributed one in place.
func TestSettingsApplierKeepsLocalIdentity(t *testing.T) {
	local := config.IdentitySettings{DefaultMode: "attribute", Issuer: "http://local.test", Audience: "warden", InternalIssuerURL: "http://local.test"}

	t.Run("changed poll without identity keeps the local identity", func(t *testing.T) {
		a, fake, _, _, _ := identityApplier(t)
		a.pol.Identity = local
		a.identity.apply(a.pol.Identity, a.pol.Agents)
		for _, boot := range []bool{false, true} {
			fake.settings = &config.SettingsWire{DLP: &config.DLPSettings{Mode: config.DLPModeMonitor}}
			a.apply(boot)
			if a.identity.live.mode != proxy.IdentityModeAttribute {
				t.Fatalf("boot=%v: identity mode = %q, want the local attribute", boot, a.identity.live.mode)
			}
		}
	})

	t.Run("CP per-agent require with no identity block is applied", func(t *testing.T) {
		for _, boot := range []bool{false, true} {
			a, fake, _, _, _ := identityApplier(t)
			fake.settings = &config.SettingsWire{Agents: []config.AgentSettings{{ID: "default", Identity: "require"}}}
			a.apply(boot)
			if a.identity.live.mode != proxy.IdentityModeRequire {
				t.Fatalf("boot=%v: identity mode = %q, want the CP's require", boot, a.identity.live.mode)
			}
		}
	})

	t.Run("CP mode on another agent keeps the local identity", func(t *testing.T) {
		for _, boot := range []bool{false, true} {
			a, fake, _, _, _ := identityApplier(t)
			a.pol.Identity = local
			a.identity.apply(a.pol.Identity, a.pol.Agents)
			fake.settings = &config.SettingsWire{Agents: []config.AgentSettings{{ID: "payments", Identity: "require"}}}
			a.apply(boot)
			if a.identity.live.mode != proxy.IdentityModeAttribute {
				t.Fatalf("boot=%v: identity mode = %q, want the local attribute", boot, a.identity.live.mode)
			}
		}
	})

	t.Run("CP per-agent off for this agent beats a local require", func(t *testing.T) {
		a, fake, _, _, _ := identityApplier(t)
		a.pol.Identity = local
		a.pol.Agents = []config.AgentPolicy{{ID: "default", Identity: "require"}}
		a.identity.apply(a.pol.Identity, a.pol.Agents)
		fake.settings = &config.SettingsWire{Agents: []config.AgentSettings{{ID: "default", Identity: "off"}}}
		a.Apply()
		if a.identity.live.mode != proxy.IdentityModeOff {
			t.Fatalf("identity mode = %q, want the CP's off", a.identity.live.mode)
		}
	})

	t.Run("local per-agent mode survives a policy save", func(t *testing.T) {
		a, fake, _, _, _ := identityApplier(t)
		a.pol.Identity = local
		a.pol.Agents = []config.AgentPolicy{{ID: "default", Identity: "require"}}
		a.identity.apply(a.pol.Identity, a.pol.Agents)
		// The CP sends no identity block and no per-agent identity mode (its agents
		// entry only carries other fields): the local per-agent mode stands.
		fake.settings = &config.SettingsWire{Agents: []config.AgentSettings{{ID: "default"}}}
		a.Apply()
		if a.identity.live.mode != proxy.IdentityModeRequire {
			t.Fatalf("identity mode = %q, want the local per-agent require", a.identity.live.mode)
		}
	})

	t.Run("CP stops distributing identity: back to local", func(t *testing.T) {
		a, fake, _, _, _ := identityApplier(t)
		a.pol.Identity = local
		a.identity.apply(a.pol.Identity, a.pol.Agents)
		fake.settings = identityWire("http://cp.test") // CP: attribute via the agent entry
		a.Apply()
		if a.identity.live.mode != proxy.IdentityModeAttribute || a.identity.live.key.issuer != "http://cp.test" {
			t.Fatalf("live = %q issuer %q, want the CP's attribute", a.identity.live.mode, a.identity.live.key.issuer)
		}
		fake.settings = &config.SettingsWire{}
		a.Apply()
		if a.identity.live.mode != proxy.IdentityModeAttribute || a.identity.live.key.issuer != "http://local.test" {
			t.Fatalf("live = %q issuer %q, want the local config back", a.identity.live.mode, a.identity.live.key.issuer)
		}
	})

	t.Run("no local identity and no CP identity stays off", func(t *testing.T) {
		a, fake, _, _, _ := identityApplier(t)
		fake.settings = identityWire("http://cp.test")
		a.Apply()
		fake.settings = &config.SettingsWire{}
		a.Apply()
		if a.identity.live.mode != proxy.IdentityModeOff {
			t.Fatalf("identity mode = %q, want off", a.identity.live.mode)
		}
	})
}

func zonesWire(mappings ...config.SourceMapping) *config.SettingsWire {
	return &config.SettingsWire{
		Identity: &config.IdentitySettings{SourceMappings: mappings},
		Agents:   []config.AgentSettings{{ID: "default"}},
	}
}

// TestSettingsApplierSourceZones: a settings change installs, replaces and
// removes the proxy's source-IP zone map; an invalid block keeps the previous
// map; the log names counts and the unmapped policy, never an address.
func TestSettingsApplierSourceZones(t *testing.T) {
	a, fake, _, _, buf := identityApplier(t)
	if a.p.SourceZonesOn() {
		t.Fatal("zones on before any settings")
	}

	fake.settings = zonesWire(config.SourceMapping{CIDR: "10.0.4.0/24", Agent: "ci-runners"})
	a.Apply()
	if !a.p.SourceZonesOn() {
		t.Fatal("zone map not installed")
	}
	if !strings.Contains(buf.String(), "source-IP zones applied") {
		t.Errorf("no apply log:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "10.0.4.0") {
		t.Errorf("the log carries a CIDR:\n%s", buf.String())
	}

	// An invalid block (a /0) keeps the previous map and warns.
	buf.Reset()
	fake.settings = zonesWire(config.SourceMapping{CIDR: "0.0.0.0/0", Agent: "ci-runners"})
	a.Apply()
	if !a.p.SourceZonesOn() {
		t.Fatal("an invalid block dropped the previous zone map")
	}
	if !strings.Contains(buf.String(), "keeping previous zone map") {
		t.Errorf("no rejection warning:\n%s", buf.String())
	}

	// No block turns zones off.
	buf.Reset()
	fake.settings = &config.SettingsWire{Agents: []config.AgentSettings{{ID: "default"}}}
	a.Apply()
	if a.p.SourceZonesOn() {
		t.Fatal("zones still on after the block was removed")
	}
	if !strings.Contains(buf.String(), "source-IP zones disabled") {
		t.Errorf("no disable log:\n%s", buf.String())
	}
}
