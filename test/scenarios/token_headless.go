package scenarios

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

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
