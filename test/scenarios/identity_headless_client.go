package scenarios

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/identityclient"
	"github.com/ethosagent/warden/test/harness"
)

// The unattended client of headless issuance (#377): the real
// `identity forward --headless` engine (identityclient.RunForwarder over a
// WardenTokenSource whose Exchanger uses the client_credentials grant) in
// front of the harness's real worker in require mode, with the real control
// plane issuing the tokens. There is no login, no subject token and no bearer
// secret: only the agent key the registry holds.
//
// What is proved: the first token is had with no human; the worker admits it
// in require mode and sees the service owner as sub; the token is renewed at
// about 50% of its lifetime (not 2/3); a signing key that is not published yet
// is a backoff, not an exit; and once the agent is disabled the held token
// serves until its exp and then CONNECTs get a 503 and never reach the worker
// unauthenticated. No token or assertion is logged.

const headlessClientOwner = "svc:team-payments"

func identityHeadlessClient(t *testing.T, h *harness.H) {
	h.Upstream(identityHost)
	key, err := identityclient.GenerateAgentKey()
	if err != nil {
		t.Fatal(err)
	}
	h.RegisterHeadlessTokenAgentKey(forwarderAgent, headlessClientOwner, key.PublicJWK(), []string{"batch"}, []string{"read", "write"})

	keyFile := filepath.Join(t.TempDir(), "agents", "agent.key")
	if err := identityclient.SaveAgentKey(keyFile, key, false); err != nil {
		t.Fatal(err)
	}
	// The configuration `warden identity forward --headless` resolves.
	cfg, err := identityclient.LoadAgentConfig(identityclient.AgentFlags{
		AgentID: forwarderAgent, KeyFile: keyFile, TokenEndpoint: h.CP().TokenEndpointURL(), Scope: "read", Headless: true,
	}, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	src, err := cfg.NewTokenSource(nil, identityclient.AgentDeps{
		HTTP: h.CP().HTTPClient(), Now: h.Clock().Now, Audience: harness.TokenAudience(),
	})
	if err != nil {
		t.Fatal(err)
	}
	src.Attempts = 1

	relay := newRecordingRelay(t, h.ProxyAddr())
	logs := &syncedBuffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fwd := &identityclient.Forwarder{
		WorkerAddr: relay.ln.Addr().String(), Source: src, AllowAnonymousClients: true, Log: log, Clock: h.Clock(),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	// inflight counts the token pokes the run loop is inside of (a poke blocks
	// until any exchange it started is stored), so step 3 can hold the clock
	// still while a renewal is being made.
	var inflight atomic.Int32
	go func() {
		defer close(done)
		_ = identityclient.RunForwarder(ctx, identityclient.ForwardRun{
			Forwarder: fwd, Listener: ln, Health: hl, State: src.State, Log: log, Clock: h.Clock(),
			Poke: func(ctx context.Context) {
				inflight.Add(1)
				defer inflight.Add(-1)
				_, _ = src.Token(ctx)
			},
			Grace: time.Second,
		})
	}()
	t.Cleanup(func() {
		cancel()
		h.Eventually("the forwarder to stop", func() bool {
			h.Clock().Advance(2 * time.Second)
			select {
			case <-done:
				return true
			default:
				return false
			}
		})
	})
	client := forwarderClient{t: t, addr: ln.Addr().String()}
	healthz := func() (int, string) {
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + hl.Addr().String() + "/healthz")
		if err != nil {
			t.Fatalf("healthz: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		var body struct{ State string }
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("healthz body %q: %v", raw, err)
		}
		return resp.StatusCode, body.State
	}
	advanceUntil := func(desc string, step time.Duration, cond func() bool) {
		h.Eventually(desc, func() bool {
			if cond() {
				return true
			}
			h.Clock().Advance(step)
			return false
		})
	}

	// 1. The control plane has not published its first signing key: the client
	// backs off (cp_unreachable), answers CONNECT 503 and dials nothing.
	advanceUntil("healthz to report the unpublished signing key", 0, func() bool { _, s := healthz(); return s == "cp_unreachable" })
	if _, _, head := client.connect(forwarderTarget); headStatus(head) != http.StatusServiceUnavailable || headReason(head) != "cp_unreachable" {
		t.Fatalf("CONNECT before the key is published: %q, want 503 cp_unreachable", head)
	}
	if n := len(relay.records()); n != 0 {
		t.Fatalf("the worker saw %d connections with no token", n)
	}

	// 2. The window passes: the client recovers with no human. The worker is
	// then put in require mode and admits the service token.
	waitTokenKeyPublished(h)
	advanceUntil("healthz to report a valid token", 3*time.Second, func() bool { _, s := healthz(); return s == "valid" })
	editSettings(t, h, func(s *config.SettingsWire) {
		s.Agents = append(s.Agents, config.AgentSettings{ID: forwarderAgent, Identity: config.IdentityModeRequire})
	})
	h.Eventually("the worker to apply require mode", func() bool {
		return requireConnect(t, h, "").status == http.StatusProxyAuthRequired
	})
	h.Eventually("the worker to admit the headless token", func() bool {
		conn, _, head := client.connect(forwarderTarget)
		_ = conn.Close()
		return headStatus(head) == http.StatusOK
	})
	settled := len(relay.records())
	tun, head := openTunnel(t, h, client)
	if tun == nil {
		t.Fatalf("CONNECT: %q, want 200", head)
	}
	recs := relay.records()[settled:]
	if len(recs) != 1 || recs[0].status != http.StatusOK || recs[0].token == "" {
		t.Fatalf("relay records = %+v, want one CONNECT with a token answered 200", recs)
	}
	first := recs[0].token
	_, c := verifyWardenToken(t, h, first)
	switch {
	case c.Sub != headlessClientOwner || c.Act.Sub != forwarderAgent || c.Email != "":
		t.Errorf("claims = sub %q act %q email %q, want the service owner acting as the agent", c.Sub, c.Act.Sub, c.Email)
	case c.Cnf.JKT != key.PublicJWK().Kid:
		t.Errorf("cnf.jkt = %q, want the enrolled thumbprint", c.Cnf.JKT)
	}
	if st := tun.get(t, "/first"); st != http.StatusOK {
		t.Fatalf("GET through the tunnel = %d, want 200", st)
	}

	// 3. Renewal at about 50% of the lifetime (900s): between 405s and 450s
	// after receipt, well before the 2/3 point of an attended agent.
	//
	// The renewal is measured by the clock at which the exchange was stored, so
	// the clock must not move while the run loop is acting on a tick: a bigger
	// Advance returns before the loop's goroutine has run, and under load the
	// clock would have gone on well past the instant the renewal was due. The
	// clock therefore advances one run-loop tick at a time, and only when the
	// loop is idle with its tick timer armed (PendingTimers back at its idle
	// level, no poke in flight).
	held, _ := src.Current()
	var idle int
	stable := 0
	h.Eventually("the run loop to be idle", func() bool {
		n := h.Clock().PendingTimers()
		if n == idle && inflight.Load() == 0 {
			stable++
		} else {
			idle, stable = n, 0
		}
		return stable >= 5
	})
	var second identityclient.WardenToken
	h.Eventually("the headless token to be renewed", func() bool {
		if cur, ok := src.Current(); ok && cur.AccessToken != held.AccessToken {
			second = cur
			return true
		}
		if inflight.Load() == 0 && h.Clock().PendingTimers() == idle {
			h.Clock().Advance(time.Second)
		}
		return false
	})
	if age := second.ReceivedAt.Sub(held.ReceivedAt); age < 400*time.Second || age > 460*time.Second {
		t.Errorf("renewed %v after the first token, want about 50%% of 15 minutes (405s to 450s)", age)
	}

	// 4. The agent is disabled. The held token serves until its exp; after that
	// the client reports exchange_denied and CONNECTs are 503s that never reach
	// the worker: it fails closed, never to no-auth.
	h.DisableTokenAgent(forwarderAgent)
	advanceUntil("healthz to report exchange_denied", 30*time.Second, func() bool { _, s := healthz(); return s == "exchange_denied" })
	if _, ok := src.Current(); ok {
		t.Error("a token is held after exchange_denied was reported")
	}
	dials := len(relay.records())
	if _, _, head := client.connect(forwarderTarget); headStatus(head) != http.StatusServiceUnavailable || headReason(head) != "exchange_denied" {
		t.Fatalf("CONNECT for a disabled agent: %q, want 503 exchange_denied", head)
	}
	if n := len(relay.records()); n != dials {
		t.Errorf("the worker saw %d more connections for a disabled agent", n-dials)
	}

	// 5. No token or assertion in any log.
	out := logs.String()
	secrets := []string{base64.StdEncoding.EncodeToString([]byte("session:" + first)), second.AccessToken}
	for _, r := range relay.records() {
		secrets = append(secrets, r.token)
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(out, s) {
			t.Errorf("the forwarder log holds a credential (%d bytes of it)", len(s))
		}
	}
	requireNoCredentialsInLogs(t, h, secrets...)
}
