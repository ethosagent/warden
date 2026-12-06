package tokensvc_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/agentreg"
	"github.com/ethosagent/warden/internal/keys"
	"github.com/ethosagent/warden/internal/keys/adapters/signer"
	"github.com/ethosagent/warden/internal/ratelimit"
	"github.com/ethosagent/warden/internal/tokensvc"
)

// ownedAgent registers id as a headless agent of owner, with its own key.
func (e *svcEnv) ownedAgent(id, owner string, mod func(*agentreg.Agent)) *signer.LocalSigner {
	e.t.Helper()
	s := e.register(id, keys.AlgEdDSA, agentreg.StatusActive)
	a := e.agents.agents[id]
	a.HeadlessEnabled, a.ServiceOwner = true, owner
	if mod != nil {
		mod(&a)
	}
	e.agents.agents[id] = a
	return s
}

func (e *svcEnv) headlessFor(id string, s *signer.LocalSigner) tokensvc.HeadlessRequest {
	return tokensvc.HeadlessRequest{ClientAssertion: e.sign(s, e.claimsFor(id))}
}

type failingOwnerLimiter struct{}

func (failingOwnerLimiter) Allow(string, time.Time) (bool, time.Duration, error) {
	return true, 0, errors.New("budget store down")
}

// Several agents of one service owner share the owner's budget; the per-agent
// budget alone would let each of them mint.
func TestHeadlessOwnerBudgetSharedAcrossAgents(t *testing.T) {
	rec := &memRecorder{}
	e := newSvcEnvWith(t, func(c *tokensvc.Config) {
		c.AgentLimiter = ratelimit.NewLimiter(100, time.Minute)
		c.OwnerLimiter = tokensvc.OwnerLimiterFrom(ratelimit.NewLimiter(5, time.Minute))
		c.Recorder = rec
	})
	ctx := context.Background()
	ids := []string{"m1", "m2", "m3"}
	signers := map[string]*signer.LocalSigner{}
	for _, id := range ids {
		signers[id] = e.ownedAgent(id, "svc:fleet", nil)
	}
	// Five tokens across three agents spend the owner's whole budget.
	for i := 0; i < 5; i++ {
		id := ids[i%3]
		if _, err := e.svc.IssueHeadless(ctx, e.headlessFor(id, signers[id])); err != nil {
			t.Fatalf("issuance %d for %s: %v", i+1, id, err)
		}
	}
	// A sixth, from an agent that has issued nothing itself, is refused.
	got, err := e.svc.IssueHeadless(ctx, e.headlessFor("m3", signers["m3"]))
	te := wantErr(t, err, tokensvc.CodeRateLimited, tokensvc.ReasonRateLimited)
	if got != nil || te.RetryAfter < time.Second || te.AgentID != "m3" || !te.Verified {
		t.Fatalf("over budget = %+v, %+v; want a verified rate_limited for m3 with Retry-After", got, te)
	}
	// Another owner is unaffected.
	other := e.ownedAgent("o1", "svc:other", nil)
	if _, err := e.svc.IssueHeadless(ctx, e.headlessFor("o1", other)); err != nil {
		t.Fatalf("an agent of another owner: %v", err)
	}
	// The budget refills.
	e.now = e.now.Add(15 * time.Second)
	if _, err := e.svc.IssueHeadless(ctx, e.headlessFor("m1", signers["m1"])); err != nil {
		t.Fatalf("after the refill: %v", err)
	}
	var denied int
	for _, ev := range rec.all() {
		if ev.Outcome == tokensvc.OutcomeDenied && ev.Reason == tokensvc.ReasonRateLimited {
			denied++
		}
	}
	if denied != 1 {
		t.Errorf("%d rate_limited rows, want 1", denied)
	}
}

// The request must pass the per-agent budget too: the owner budget is no
// substitute for it.
func TestHeadlessMustPassAgentAndOwnerBudgets(t *testing.T) {
	e := newSvcEnvWith(t, func(c *tokensvc.Config) {
		c.AgentLimiter = ratelimit.NewLimiter(1, time.Hour)
		c.OwnerLimiter = tokensvc.OwnerLimiterFrom(ratelimit.NewLimiter(100, time.Hour))
	})
	ctx := context.Background()
	s := e.ownedAgent("m1", "svc:fleet", nil)
	if _, err := e.svc.IssueHeadless(ctx, e.headlessFor("m1", s)); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.IssueHeadless(ctx, e.headlessFor("m1", s))
	wantErr(t, err, tokensvc.CodeRateLimited, tokensvc.ReasonRateLimited)
}

// An unreadable owner budget denies; it never means unlimited.
func TestHeadlessOwnerLimiterErrorFailsClosed(t *testing.T) {
	e := newSvcEnvWith(t, func(c *tokensvc.Config) { c.OwnerLimiter = failingOwnerLimiter{} })
	s := e.ownedAgent("m1", "svc:fleet", nil)
	got, err := e.svc.IssueHeadless(context.Background(), e.headlessFor("m1", s))
	wantErr(t, err, tokensvc.CodeRateLimited, tokensvc.ReasonRateLimited)
	if got != nil {
		t.Fatal("a token was released although the owner limiter failed")
	}
}

// The owner budget is spent only by an agent that is enabled for headless
// issuance: a refused request leaves it untouched.
func TestHeadlessOwnerBudgetNotSpentByRefusals(t *testing.T) {
	e := newSvcEnvWith(t, func(c *tokensvc.Config) {
		c.OwnerLimiter = tokensvc.OwnerLimiterFrom(ratelimit.NewLimiter(1, time.Hour))
	})
	ctx := context.Background()
	off := e.ownedAgent("off", "svc:fleet", func(a *agentreg.Agent) { a.HeadlessEnabled = false })
	for i := 0; i < 3; i++ {
		_, err := e.svc.IssueHeadless(ctx, e.headlessFor("off", off))
		wantErr(t, err, tokensvc.CodeUnauthorizedClient, tokensvc.ReasonHeadlessNotEnabled)
	}
	on := e.ownedAgent("on", "svc:fleet", nil)
	if _, err := e.svc.IssueHeadless(ctx, e.headlessFor("on", on)); err != nil {
		t.Fatalf("the owner budget was spent by refusals: %v", err)
	}
}

func TestHeadlessServiceGroups(t *testing.T) {
	groupsOf := func(t *testing.T, e *svcEnv, id string, s *signer.LocalSigner) []any {
		t.Helper()
		got, err := e.svc.IssueHeadless(context.Background(), e.headlessFor(id, s))
		if err != nil {
			t.Fatal(err)
		}
		_, c := parseIssued(t, got.AccessToken, e.mint)
		g, _ := c["groups"].([]any)
		return g
	}
	t.Run("set: the token carries only serviceGroups", func(t *testing.T) {
		e := newSvcEnv(t)
		s := e.ownedAgent("m1", "svc:fleet", func(a *agentreg.Agent) {
			a.AllowedGroups, a.ServiceGroups = []string{"eng", "ops", "admins"}, []string{"ops"}
		})
		if g := groupsOf(t, e, "m1", s); len(g) != 1 || g[0] != "ops" {
			t.Fatalf("groups = %v, want only [ops]", g)
		}
	})
	t.Run("unset: the token carries all allowedGroups", func(t *testing.T) {
		e := newSvcEnv(t)
		s := e.ownedAgent("m1", "svc:fleet", func(a *agentreg.Agent) { a.AllowedGroups = []string{"eng", "ops"} })
		if g := groupsOf(t, e, "m1", s); len(g) != 2 || g[0] != "eng" || g[1] != "ops" {
			t.Fatalf("groups = %v, want [eng ops]", g)
		}
	})
	t.Run("a stored superset fails closed", func(t *testing.T) {
		e := newSvcEnv(t)
		s := e.ownedAgent("m1", "svc:fleet", func(a *agentreg.Agent) {
			a.AllowedGroups, a.ServiceGroups = []string{"eng"}, []string{"eng", "root"}
		})
		got, err := e.svc.IssueHeadless(context.Background(), e.headlessFor("m1", s))
		wantErr(t, err, tokensvc.CodeUnauthorizedClient, tokensvc.ReasonHeadlessNotEnabled)
		if got != nil {
			t.Fatal("a token was released for a serviceGroups superset")
		}
	})
	t.Run("a delegated exchange is not narrowed", func(t *testing.T) {
		e := newSvcEnv(t)
		e.setAgent(func(a *agentreg.Agent) { a.AllowedGroups, a.ServiceGroups = []string{"eng", "ops"}, []string{"ops"} })
		got, err := e.svc.Exchange(context.Background(), e.req())
		if err != nil {
			t.Fatal(err)
		}
		_, c := parseIssued(t, got.AccessToken, e.mint)
		if g, _ := c["groups"].([]any); len(g) != 2 || g[0] != "eng" || g[1] != "ops" {
			t.Fatalf("exchange groups = %v, want the user's groups [eng ops] (serviceGroups apply to headless only)", c["groups"])
		}
	})
}

// With two registered keys, the recorded thumbprint says which one signed.
func TestHeadlessRecordsPresentingKeyThumbprint(t *testing.T) {
	rec := &memRecorder{}
	e := newSvcEnvWith(t, func(c *tokensvc.Config) { c.Recorder = rec })
	ctx := context.Background()
	first, second := e.agent, fixedSigner(t, "agent-second-key")
	jktOf := func(s *signer.LocalSigner) string {
		j, err := keys.PublicJWK(s.Public(), s.Alg())
		if err != nil {
			t.Fatal(err)
		}
		tp, err := keys.Thumbprint(j)
		if err != nil {
			t.Fatal(err)
		}
		return tp
	}
	e.enableHeadless()
	e.setAgent(func(a *agentreg.Agent) {
		a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
		j, _ := keys.PublicJWK(second.Public(), second.Alg())
		doc, _ := json.Marshal(j)
		a.Keys = append(a.Keys, agentreg.Key{KID: jktOf(second), JKT: jktOf(second), Alg: second.Alg(), JWK: doc})
	})
	for _, s := range []*signer.LocalSigner{first, second, second} {
		if _, err := e.svc.IssueHeadless(ctx, tokensvc.HeadlessRequest{ClientAssertion: e.sign(s, e.claimsFor("agent-1"))}); err != nil {
			t.Fatal(err)
		}
	}
	evs := rec.all()
	if len(evs) != 3 {
		t.Fatalf("%d events, want 3", len(evs))
	}
	want := []string{jktOf(first), jktOf(second), jktOf(second)}
	for i, ev := range evs {
		if ev.KeyJKT != want[i] || ev.KeyJKT == "" {
			t.Errorf("event %d key_jkt = %q, want %q", i, ev.KeyJKT, want[i])
		}
	}
	if want[0] == want[1] {
		t.Fatal("test keys share a thumbprint")
	}
	// A denial after the assertion verified carries it too.
	e.setAgent(func(a *agentreg.Agent) { a.ServiceOwner = svcOwner })
	_, err := e.svc.IssueHeadless(ctx, tokensvc.HeadlessRequest{ClientAssertion: e.sign(first, e.claimsFor("agent-1"))})
	wantErr(t, err, tokensvc.CodeUnauthorizedClient, tokensvc.ReasonHeadlessNotEnabled)
	if last := rec.all()[3]; last.Outcome != tokensvc.OutcomeDenied || last.KeyJKT != want[0] {
		t.Errorf("denied event = %+v, want key_jkt %s", last, want[0])
	}
}

// A delegated exchange records no key thumbprint (headless issuance only).
func TestExchangeRecordsNoKeyThumbprint(t *testing.T) {
	rec := &memRecorder{}
	e := newSvcEnvWith(t, func(c *tokensvc.Config) { c.Recorder = rec })
	if _, err := e.svc.Exchange(context.Background(), e.req()); err != nil {
		t.Fatal(err)
	}
	if evs := rec.all(); len(evs) != 1 || evs[0].KeyJKT != "" {
		t.Fatalf("events = %+v, want one with no key_jkt", evs)
	}
}

// A forged or wrong-key assertion never verifies, so it records no row and in
// particular no key thumbprint.
func TestHeadlessUnverifiedAssertionRecordsNoKeyThumbprint(t *testing.T) {
	rec := &memRecorder{}
	e := newSvcEnvWith(t, func(c *tokensvc.Config) { c.Recorder = rec })
	e.enableHeadless()
	forged := tokensvc.HeadlessRequest{ClientAssertion: e.sign(fixedSigner(t, "forger"), e.claimsFor("agent-1"))}
	_, err := e.svc.IssueHeadless(context.Background(), forged)
	wantErr(t, err, tokensvc.CodeInvalidClient, tokensvc.ReasonUnknownKID)
	for _, ev := range rec.all() {
		if ev.KeyJKT != "" {
			t.Errorf("an unverified assertion recorded key_jkt %q", ev.KeyJKT)
		}
	}
}
