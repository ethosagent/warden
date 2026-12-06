package identityclient_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/identityclient"
)

// netSwitch fails every request while down is set, like a dropped network.
type netSwitch struct {
	next http.RoundTripper
	down atomic.Bool
}

func (n *netSwitch) RoundTrip(r *http.Request) (*http.Response, error) {
	if n.down.Load() {
		return nil, errors.New("dial tcp 10.0.0.1:443: connection refused (CP-URL-MARKER)")
	}
	return n.next.RoundTrip(r)
}

// headlessRig is a headless source over the fake control plane on a fake clock
// with no jitter.
type headlessRig struct {
	*agentRig
	net  *netSwitch
	src  *identityclient.WardenTokenSource
	logs *bytes.Buffer
}

func newHeadlessRig(t *testing.T) *headlessRig {
	t.Helper()
	a := newAgentRig(t)
	sw := &netSwitch{next: a.cp.srv.Client().Transport}
	logs := &bytes.Buffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	keyFile := filepath.Join(t.TempDir(), "agents", "agent-1.key")
	if err := identityclient.SaveAgentKey(keyFile, a.key, false); err != nil {
		t.Fatal(err)
	}
	cfg, err := identityclient.LoadAgentConfig(identityclient.AgentFlags{
		AgentID: "agent-1", KeyFile: keyFile, TokenEndpoint: a.cp.endpoint(), Headless: true,
	}, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	src, err := cfg.NewTokenSource(nil, identityclient.AgentDeps{
		HTTP: &http.Client{Transport: sw}, Now: a.clock.Now, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	src.Jitter, src.Attempts = func() float64 { return 0 }, 1
	return &headlessRig{agentRig: a, net: sw, src: src, logs: logs}
}

// step advances the clock one second and asks for a token, as the forwarder's
// maintain loop does, until cond holds; it fails after limit.
func (r *headlessRig) step(t *testing.T, limit time.Duration, desc string, cond func() bool) {
	t.Helper()
	for waited := time.Duration(0); !cond(); waited += time.Second {
		if waited > limit {
			t.Fatalf("%s: not reached within %v", desc, limit)
		}
		r.clock.Advance(time.Second)
		_, _ = r.src.Token(context.Background())
	}
}

func TestHeadlessUsesClientCredentialsWithoutSubject(t *testing.T) {
	r := newHeadlessRig(t)
	tok, err := r.src.Token(context.Background())
	if err != nil || tok.AccessToken == "" {
		t.Fatalf("Token = %v", err)
	}
	f := r.cp.lastForm()
	if f.Get("grant_type") != "client_credentials" || f.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || f.Get("client_assertion") == "" {
		t.Errorf("form = %v, want client_credentials with a private_key_jwt assertion", f)
	}
	for _, k := range []string{"subject_token", "subject_token_type", "client_secret"} {
		if f.Has(k) {
			t.Errorf("form has %s: a headless request carries no subject and no secret", k)
		}
	}
	if h := r.cp.hdrs[0]; h.Get("Authorization") != "" {
		t.Error("a headless request carries no Authorization header")
	}
}

func TestHeadlessRenewsAtHalfTheLifetime(t *testing.T) {
	r := newHeadlessRig(t)
	first, _ := r.src.Token(context.Background())
	r.clock.Advance(449 * time.Second)
	if got, _ := r.src.Token(context.Background()); got.AccessToken != first.AccessToken || r.cp.calls() != 1 {
		t.Fatalf("before 50%%: calls=%d, want the held token", r.cp.calls())
	}
	r.clock.Advance(time.Second)
	got, err := r.src.Token(context.Background())
	if err != nil || got.AccessToken == first.AccessToken || r.cp.calls() != 2 {
		t.Fatalf("at 50%%: %v calls=%d, want a renewal", err, r.cp.calls())
	}
}

func TestHeadlessRenewalJitterStaysBelowHalf(t *testing.T) {
	r := newHeadlessRig(t)
	r.src.Jitter = func() float64 { return 0.99 }
	first, _ := r.src.Token(context.Background())
	r.clock.Advance(406 * time.Second) // 450s less 10% is 405s
	if got, _ := r.src.Token(context.Background()); got.AccessToken == first.AccessToken {
		t.Fatal("a fully jittered renewal must still come before 50%")
	}
}

func TestHeadlessCPDownBacksOffAndRecovers(t *testing.T) {
	r := newHeadlessRig(t)
	first, _ := r.src.Token(context.Background())
	r.clock.Advance(450 * time.Second)

	// The network drops at the renewal point: the held token keeps serving and
	// the retries back off (1s, 2s, 4s, ... not one per tick).
	r.net.down.Store(true)
	for range 3 {
		got, err := r.src.Token(context.Background())
		if err != nil || got.AccessToken != first.AccessToken {
			t.Fatalf("during the outage: %v, want the held token", err)
		}
		r.clock.Advance(500 * time.Millisecond)
	}
	if st := r.src.State(); st.LastError != "cp_unreachable" || st.Reason != identityclient.ReasonExpiring {
		t.Errorf("state = %+v, want expiring with last error cp_unreachable", st)
	}
	r.cp.mu.Lock()
	reached := len(r.cp.forms)
	r.cp.mu.Unlock()
	if reached != 1 {
		t.Errorf("the control plane saw %d requests while down", reached)
	}
	// A blip of 5xx answers behaves the same, then the control plane returns.
	r.net.down.Store(false)
	r.cp.reply(oauthErr(503, "temporarily_unavailable"), oauthErr(503, "temporarily_unavailable"))
	r.step(t, 5*time.Minute, "recovery", func() bool {
		cur, ok := r.src.Current()
		return ok && cur.AccessToken != first.AccessToken
	})
	if st := r.src.State(); st.Reason != identityclient.ReasonValid || st.LastError != "" {
		t.Errorf("state after recovery = %+v, want valid", st)
	}
}

func TestHeadlessFailsClosedAtExpiryWithoutRenewal(t *testing.T) {
	r := newHeadlessRig(t)
	first, _ := r.src.Token(context.Background())
	r.net.down.Store(true)
	r.step(t, 20*time.Minute, "expiry", func() bool { _, ok := r.src.Current(); return !ok })
	if r.clock.Now().Before(first.Expiry) {
		t.Fatalf("no token before exp: the source dropped it early")
	}
	tok, err := r.src.Token(context.Background())
	if !errors.Is(err, identityclient.ErrCPUnreachable) || tok.AccessToken != "" {
		t.Fatalf("Token after exp = %q, %v, want no token and ErrCPUnreachable", tok.AccessToken, err)
	}
	if st := r.src.State(); st.Reason != identityclient.ReasonCPUnreachable {
		t.Errorf("state = %v, want cp_unreachable", st.Reason)
	}
}

func TestHeadlessDenialIsNotRetriedInline(t *testing.T) {
	r := newHeadlessRig(t)
	r.src.Attempts = 3
	r.cp.reply(oauthErr(401, "invalid_client"))
	var denied identityclient.ErrExchangeDenied
	if _, err := r.src.Token(context.Background()); !errors.As(err, &denied) || denied.Code != "invalid_client" || r.cp.calls() != 1 {
		t.Fatalf("Token = %v after %d calls, want one invalid_client", err, r.cp.calls())
	}
	if st := r.src.State(); st.Reason != identityclient.ReasonExchangeDenied {
		t.Errorf("state = %v, want exchange_denied", st.Reason)
	}
}

func TestHeadlessRestartPicksUpAgain(t *testing.T) {
	r := newHeadlessRig(t)
	if _, err := r.src.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A new process has no state: it exchanges at once, with no login and no
	// file the old process left behind.
	again := newHeadlessRig(t)
	got, err := again.src.Token(context.Background())
	if err != nil || got.AccessToken == "" {
		t.Fatalf("restarted source: %v", err)
	}
	// And a restart during an outage waits, then recovers on its own.
	down := newHeadlessRig(t)
	down.net.down.Store(true)
	if _, err := down.src.Token(context.Background()); !errors.Is(err, identityclient.ErrCPUnreachable) {
		t.Fatalf("start during an outage = %v, want ErrCPUnreachable", err)
	}
	down.net.down.Store(false)
	down.step(t, 2*time.Minute, "recovery after a restart", func() bool { _, ok := down.src.Current(); return ok })
}

func TestHeadlessNeverLogsTokenOrAssertion(t *testing.T) {
	r := newHeadlessRig(t)
	tok, _ := r.src.Token(context.Background())
	assertion := r.cp.lastForm().Get("client_assertion")
	r.net.down.Store(true)
	r.step(t, 20*time.Minute, "expiry", func() bool { _, ok := r.src.Current(); return !ok })
	out := r.logs.String()
	for name, secret := range map[string]string{"token": tok.AccessToken, "assertion": assertion, "url": "CP-URL-MARKER"} {
		if secret != "" && strings.Contains(out, secret) {
			t.Errorf("the log holds the %s", name)
		}
	}
	if strings.Contains(r.src.String(), tok.AccessToken) {
		t.Error("String() holds the token")
	}
}

func TestHeadlessConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	base := identityclient.AgentFlags{AgentID: "agent-1", TokenEndpoint: "https://cp.example.com/oauth2/token", KeyFile: "/k"}
	cfg, err := identityclient.LoadAgentConfig(base, env(map[string]string{identityclient.EnvHeadless: "1"}))
	if err != nil || !cfg.Headless {
		t.Fatalf("env headless = %v, %v", cfg.Headless, err)
	}
	if cfg, err = identityclient.LoadAgentConfig(base, env(nil)); err != nil || cfg.Headless {
		t.Fatalf("default = headless %v, %v, want off", cfg.Headless, err)
	}
	withFile := base
	withFile.Headless, withFile.SubjectTokenFile = true, "/subject"
	if _, err := identityclient.LoadAgentConfig(withFile, env(nil)); err == nil {
		t.Error("--headless with --subject-token-file must be refused: there is no user")
	}
}
