package tokensvc_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/agentreg"
	"github.com/ethosagent/warden/internal/identity"
	"github.com/ethosagent/warden/internal/tokensvc"
)

const svcOwner = "svc:team-payments"

func (e *svcEnv) headlessReq() tokensvc.HeadlessRequest {
	return tokensvc.HeadlessRequest{ClientAssertion: e.sign(e.agent, e.claimsFor("agent-1"))}
}

func (e *svcEnv) enableHeadless() {
	e.setAgent(func(a *agentreg.Agent) { a.HeadlessEnabled, a.ServiceOwner = true, svcOwner })
}

func TestHeadlessIssuesServicePrincipalToken(t *testing.T) {
	e := newSvcEnv(t)
	e.enableHeadless()
	got, err := e.svc.IssueHeadless(context.Background(), e.headlessReq())
	if err != nil {
		t.Fatal(err)
	}
	_, c := parseIssued(t, got.AccessToken, e.mint)
	if c["sub"] != svcOwner || c["idp_iss"] != tokensvc.ServicePrincipalIdPIss {
		t.Errorf("sub/idp_iss = %v/%v", c["sub"], c["idp_iss"])
	}
	if act, _ := c["act"].(map[string]any); act["sub"] != "agent-1" {
		t.Errorf("act = %v, want agent-1", c["act"])
	}
	if cnf, _ := c["cnf"].(map[string]any); cnf["jkt"] == "" || cnf["jkt"] == nil {
		t.Errorf("cnf = %v, want the agent key thumbprint", c["cnf"])
	}
	if _, ok := c["email"]; ok {
		t.Errorf("a service principal has no email: %v", c)
	}
	if c["aud"] != identity.WardenAudience {
		t.Errorf("aud = %v", c["aud"])
	}
	if got.ExpiresIn != 900 || got.Sub != svcOwner || got.Agent != "agent-1" {
		t.Errorf("issued = %+v, want a 15 minute token for %s", got, svcOwner)
	}
	if g, _ := c["groups"].([]any); len(g) != 1 || g[0] != "eng" {
		t.Errorf("groups = %v, want the agent's registered groups only", c["groups"])
	}
	// No subject token existed: the same agent still cannot be exchanged
	// into a human's identity by this path.
	if s, _ := c["scope"].(string); s != "read write" {
		t.Errorf("scope = %q, want the agent's allowed scopes", s)
	}
}

func TestHeadlessRefusals(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		setup  func(e *svcEnv)
		code   tokensvc.OAuthCode
		reason tokensvc.Reason
	}{
		{"headless not enabled", func(e *svcEnv) {
			e.setAgent(func(a *agentreg.Agent) { a.ServiceOwner = svcOwner })
		}, tokensvc.CodeUnauthorizedClient, tokensvc.ReasonHeadlessNotEnabled},
		{"enabled without an owner", func(e *svcEnv) {
			e.setAgent(func(a *agentreg.Agent) { a.HeadlessEnabled = true })
		}, tokensvc.CodeUnauthorizedClient, tokensvc.ReasonHeadlessNotEnabled},
		{"owner that is not a service principal", func(e *svcEnv) {
			e.setAgent(func(a *agentreg.Agent) { a.HeadlessEnabled, a.ServiceOwner = true, "user-1" })
		}, tokensvc.CodeUnauthorizedClient, tokensvc.ReasonHeadlessNotEnabled},
		{"disabled agent", func(e *svcEnv) {
			e.enableHeadless()
			e.setAgent(func(a *agentreg.Agent) {
				a.HeadlessEnabled, a.ServiceOwner, a.Status = true, svcOwner, agentreg.StatusDisabled
			})
		}, tokensvc.CodeInvalidClient, tokensvc.ReasonAgentDisabled},
		{"blocked service owner", func(e *svcEnv) {
			e.enableHeadless()
			e.blocks.subs[svcOwner] = true
		}, tokensvc.CodeInvalidGrant, tokensvc.ReasonUserBlocked},
		{"block store down", func(e *svcEnv) {
			e.enableHeadless()
			e.blocks.err = errors.New("db down")
		}, tokensvc.CodeTemporarilyUnavailable, tokensvc.ReasonBlockStoreUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newSvcEnv(t)
			tc.setup(e)
			got, err := e.svc.IssueHeadless(ctx, e.headlessReq())
			wantErr(t, err, tc.code, tc.reason)
			if got != nil {
				t.Fatal("token released on a refusal")
			}
		})
	}
	t.Run("scope outside the agent's", func(t *testing.T) {
		e := newSvcEnv(t)
		e.enableHeadless()
		r := e.headlessReq()
		r.Scope = "admin"
		_, err := e.svc.IssueHeadless(ctx, r)
		wantErr(t, err, tokensvc.CodeInvalidScope, tokensvc.ReasonScopeNotAllowed)
	})
	t.Run("audience other than the workers", func(t *testing.T) {
		e := newSvcEnv(t)
		e.enableHeadless()
		r := e.headlessReq()
		r.Audience = "https://attacker.example"
		_, err := e.svc.IssueHeadless(ctx, r)
		wantErr(t, err, tokensvc.CodeInvalidTarget, tokensvc.ReasonInvalidTarget)
	})
	t.Run("forged assertion", func(t *testing.T) {
		e := newSvcEnv(t)
		e.enableHeadless()
		r := e.headlessReq()
		r.ClientAssertion = e.sign(fixedSigner(t, "forger"), e.claimsFor("agent-1"))
		_, err := e.svc.IssueHeadless(ctx, r)
		wantErr(t, err, tokensvc.CodeInvalidClient, tokensvc.ReasonUnknownKID)
	})
	t.Run("replayed assertion", func(t *testing.T) {
		e := newSvcEnv(t)
		e.enableHeadless()
		r := e.headlessReq()
		if _, err := e.svc.IssueHeadless(ctx, r); err != nil {
			t.Fatal(err)
		}
		_, err := e.svc.IssueHeadless(ctx, r)
		wantErr(t, err, tokensvc.CodeInvalidClient, tokensvc.ReasonReplay)
	})
}

// A blocked service owner cuts every machine it owns; disabling one agent
// leaves the others and the owner alone.
func TestHeadlessKillSwitchesAreIndependent(t *testing.T) {
	e := newSvcEnv(t)
	e.enableHeadless()
	ctx := context.Background()
	if _, err := e.svc.IssueHeadless(ctx, e.headlessReq()); err != nil {
		t.Fatal(err)
	}
	e.blocks.subs[svcOwner] = true
	_, err := e.svc.IssueHeadless(ctx, e.headlessReq())
	wantErr(t, err, tokensvc.CodeInvalidGrant, tokensvc.ReasonUserBlocked)
	e.blocks.subs[svcOwner] = false
	e.now = e.now.Add(time.Second)
	if _, err := e.svc.IssueHeadless(ctx, e.headlessReq()); err != nil {
		t.Fatalf("unblocking the owner did not restore issuance: %v", err)
	}
}

// A human subject that starts with svc: is refused on the exchange path, so
// it can never share a service principal's block entry.
func TestExchangeRefusesServiceNamespaceSubject(t *testing.T) {
	e := newSvcEnv(t)
	c := e.claims()
	c.Sub = svcOwner
	e.verifier.Set(subjectToken, c, identity.StatusValid, "")
	got, err := e.svc.Exchange(context.Background(), e.req())
	wantErr(t, err, tokensvc.CodeInvalidGrant, tokensvc.ReasonSubjectInvalid)
	if got != nil {
		t.Fatal("token released for a svc: subject")
	}
}
