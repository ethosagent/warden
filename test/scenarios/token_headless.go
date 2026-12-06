package scenarios

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/tokensvc"
	"github.com/ethosagent/warden/test/harness"
)

// Headless token issuance (#377): an unattended registered agent gets a Warden
// token with its registry key alone (client_credentials + private_key_jwt), no
// human login and no bearer secret. sub is the service owner the admin bound
// to the agent, act.sub the agent, and the token is an ordinary 15-minute
// wt+jwt bound to the agent key. Default off; blocking the owner cuts every
// machine it owns; disabling one agent cuts only that machine.

const headlessOwner = "svc:team-payments"

func tokenHeadlessIssuance(t *testing.T, h *harness.H) {
	waitTokenKeyPublished(h)
	a := h.RegisterHeadlessTokenAgent("batch-1", headlessOwner, []string{"batch"}, []string{"read", "write"})
	b := h.RegisterHeadlessTokenAgent("batch-2", headlessOwner, []string{"batch"}, []string{"read"})
	plain := h.RegisterTokenAgent("attended-1", []string{"eng"}, []string{"read"})

	// Issuance with no human interaction at all.
	form := a.HeadlessForm(url.Values{"scope": {"read"}})
	assertion := form.Get("client_assertion")
	tr := decodeToken(t, exchangeForm(h, form))
	if tr.TokenType != "Bearer" || tr.ExpiresIn != 900 || tr.Scope != "read" {
		t.Fatalf("response = %+v, want a 900s Bearer token with scope read", tr)
	}
	hdr, c := verifyWardenToken(t, h, tr.AccessToken)
	switch {
	case hdr["typ"] != "wt+jwt" || hdr["alg"] != "EdDSA":
		t.Errorf("header = %v", hdr)
	case c.Iss != harness.TokenServiceIssuer || c.Aud != "warden-worker":
		t.Errorf("iss/aud = %s %s", c.Iss, c.Aud)
	case c.Sub != headlessOwner || c.IdPIss != tokensvc.ServicePrincipalIdPIss || c.Email != "" || c.EmailVerified:
		t.Errorf("service principal claims = sub %q idp_iss %q email %q verified %v", c.Sub, c.IdPIss, c.Email, c.EmailVerified)
	case c.Act.Sub != "batch-1" || c.Cnf.JKT == "":
		t.Errorf("binding = act %+v cnf %+v", c.Act, c.Cnf)
	case strings.Join(c.Groups, ",") != "batch":
		t.Errorf("groups = %v, want only the agent's registered groups", c.Groups)
	case c.Exp-c.Iat != 900 || c.Nbf != c.Iat:
		t.Errorf("times = iat %d nbf %d exp %d", c.Iat, c.Nbf, c.Exp)
	}
	// Renewal: the next issuance continues the machine's session.
	again := decodeToken(t, exchangeForm(h, a.HeadlessForm(nil)))
	if _, c2 := verifyWardenToken(t, h, again.AccessToken); c2.SID != c.SID || c2.JTI == c.JTI {
		t.Errorf("renewal sid %s jti %s, want sid %s and a fresh jti", c2.SID, c2.JTI, c.SID)
	}
	if res := exchangeForm(h, form); res.Status != http.StatusUnauthorized {
		t.Errorf("replayed assertion = %d, want 401", res.Status)
	}

	// Default off: an agent the admin never enabled cannot use the grant.
	requireRefusal(t, "headless not enabled", exchangeForm(h, plain.HeadlessForm(nil)), 400, "unauthorized_client", "headless_not_enabled")
	// Request shape: no bearer credential, no subject token.
	requireRefusal(t, "bearer instead of an assertion", h.CP().Exchange(a.HeadlessForm(nil).Encode(), http.Header{"Authorization": {"Bearer " + h.CP().Token()}}), 400, "invalid_request", "authorization_header_not_allowed")
	requireRefusal(t, "a subject token", exchangeForm(h, a.HeadlessForm(url.Values{"subject_token": {tokenUser(h, "user-1", "batch")}})), 400, "invalid_request", "unsupported_parameter")
	requireRefusal(t, "forged assertion", exchangeForm(h, a.HeadlessForm(nil, harness.AssertionHeader("alg", "none"))), 401, "invalid_client", "client_authentication_failed")
	requireRefusal(t, "scope not allowed", exchangeForm(h, b.HeadlessForm(url.Values{"scope": {"write"}})), 400, "invalid_scope", "scope_not_allowed")

	// Disabling one agent cuts only that machine.
	h.DisableTokenAgent("batch-2")
	h.Eventually("the registry watch sees the disabled agent", func() bool {
		h.Clock().Advance(3 * time.Second)
		return exchangeForm(h, b.HeadlessForm(nil)).Status == http.StatusUnauthorized
	})
	decodeToken(t, exchangeForm(h, a.HeadlessForm(nil)))

	// Blocking the service owner cuts every machine it owns.
	h.BlockUser(headlessOwner, "")
	h.Eventually("the block list refuses the service owner", func() bool {
		h.Clock().Advance(time.Second)
		return exchangeForm(h, a.HeadlessForm(nil)).Status == http.StatusBadRequest
	})
	requireRefusal(t, "blocked service owner", exchangeForm(h, a.HeadlessForm(nil)), 400, "invalid_grant", "user_blocked")
	requireNoCredentialsInLogs(t, h, assertion, tr.AccessToken, again.AccessToken)
}

const headlessWorkerAgent = "hl-worker"

func tokenHeadlessWorkerOpts() []harness.Option {
	return append(wardenTokenVerifyOpts(), harness.WithWorkerAgent(headlessWorkerAgent), harness.Allow(identityHost))
}

// tokenHeadlessWorker: a headless token is used through a require-mode worker
// bound to the agent. The CONNECT is allowed and attributed to the service
// principal (sub svc:..., act.sub the agent); anonymous traffic is still refused.
// Blocking the service owner makes the worker refuse new use (user_blocked) and
// unblocking restores it; disabling the agent then refuses it (agent_disabled).
func tokenHeadlessWorker(t *testing.T, h *harness.H) {
	h.Upstream(identityHost)
	const owner = "svc:team-w"
	agent := h.RegisterHeadlessTokenAgent(headlessWorkerAgent, owner, []string{"eng"}, []string{"read"})
	waitTokenKeyPublished(h)
	// A token lives 15 minutes of fake time, and each polled phase below
	// advances the clock. Every phase therefore starts on a fresh token (minted
	// while the owner is unblocked and the agent enabled), advances in one
	// second steps, and fails loudly if it would outlive the token.
	var minted []string
	mint := func() string {
		tok := decodeToken(t, exchangeForm(h, agent.HeadlessForm(nil))).AccessToken
		minted = append(minted, tok)
		return tok
	}
	tok := mint()
	auth := basicAuth("session", tok)
	var advanced time.Duration
	tick := func() {
		advanced += time.Second
		if advanced > 10*time.Minute {
			t.Fatalf("a polled phase advanced the fake clock %s: the 15-minute token would expire, not the behaviour under test", advanced)
		}
		h.Clock().Advance(time.Second)
	}

	editSettings(t, h, func(s *config.SettingsWire) {
		s.Agents = append(s.Agents, config.AgentSettings{ID: headlessWorkerAgent, Identity: config.IdentityModeRequire})
	})
	connect := func(a string) (int, string) { return h.ConnectReplyAt(0, identityHost+":443", a) }
	h.Eventually("the worker applies require mode", func() bool {
		status, _ := connect("")
		return status == http.StatusProxyAuthRequired
	})
	h.Eventually("the worker accepts the headless token", func() bool {
		status, _ := connect(auth)
		return status == http.StatusOK
	})

	// Attribution: the request is the service principal acting through the agent.
	p := &wardenProber{t: t, h: h}
	e := p.probe(tok)
	if e.IdentityStatus != "valid" || e.UserSub != owner || e.UserAct != headlessWorkerAgent || e.IdentityTokenType != "warden" {
		t.Errorf("headless request identity %s sub %q act %q type %q, want valid / %s / %s / warden",
			e.IdentityStatus, e.UserSub, e.UserAct, e.IdentityTokenType, owner, headlessWorkerAgent)
	}
	if status, _ := connect(""); status != http.StatusProxyAuthRequired {
		t.Errorf("anonymous CONNECT = %d, want 407 in require mode", status)
	}

	// Block the service owner: new use is refused until it is unblocked.
	tok, advanced = mint(), 0
	auth = basicAuth("session", tok)
	id := h.BlockUser(owner, "")
	h.Eventually("the worker refuses the blocked service owner", func() bool {
		tick()
		status, _ := connect(auth)
		return status == http.StatusForbidden
	})
	if status, body := connect(auth); status != http.StatusForbidden || !strings.Contains(body, "user_blocked") {
		t.Errorf("CONNECT for the blocked owner = %d %q, want 403 user_blocked", status, body)
	}
	if code, body, err := h.CP().Do(http.MethodDelete, "/dashboard/api/blocked-users/"+id, h.ControlPlaneAdminToken(), nil); err != nil || code >= 300 {
		t.Fatalf("unblock = %d %s %v", code, body, err)
	}
	tok, advanced = mint(), 0
	auth = basicAuth("session", tok)
	h.Eventually("the worker serves the unblocked owner again", func() bool {
		tick()
		status, _ := connect(auth)
		return status == http.StatusOK
	})

	// Disable the agent: this machine is refused.
	tok, advanced = mint(), 0
	auth = basicAuth("session", tok)
	h.DisableTokenAgent(headlessWorkerAgent)
	h.Eventually("the worker refuses the disabled agent", func() bool {
		tick()
		status, _ := connect(auth)
		return status == http.StatusForbidden
	})
	if status, body := connect(auth); status != http.StatusForbidden || !strings.Contains(body, "agent_disabled") {
		t.Errorf("CONNECT for the disabled agent = %d %q, want 403 agent_disabled", status, body)
	}
	requireNoCredentialsInLogs(t, h, minted...)
}
