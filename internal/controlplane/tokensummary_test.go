package controlplane

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/tokensvc"
	"github.com/ethosagent/warden/test/fakes"
)

func decodeTokenSummary(t *testing.T, rec *httptest.ResponseRecorder) tokenSummaryResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s, want 200", tokenSummaryPath, rec.Code, rec.Body.String())
	}
	var out tokenSummaryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v: %s", err, rec.Body.String())
	}
	return out
}

func (r tokenSummaryResponse) denied(reason string) int64 {
	for _, c := range r.DeniedByReason {
		if c.Name == reason {
			return c.Count
		}
	}
	return -1
}

// TestTokenSummaryMatchesTokenEvents: after a scripted run the console totals
// equal what token_events holds. Issued and every post-verification denial are
// rows; a denial before the client assertion verified has no row, so the
// denied total is the rows plus exactly those. The Server accessor reads the
// same counters, and the body carries counts only.
func TestTokenSummaryMatchesTokenEvents(t *testing.T) {
	e := newLimitsEnv(t, nil)
	const remote = "198.51.100.9:4000"
	if e.srv.TokenMetrics() != e.ts.Edge.Metrics {
		t.Fatal("Server.TokenMetrics is not the token service's Metrics")
	}
	if _, err := e.srv.blocks.Add(t.Context(), BlockEntry{Sub: "blocked-user", Reason: "test"}, "admin"); err != nil {
		t.Fatal(err)
	}

	// Script: 3 issued, then 2 user_blocked, 1 group_not_allowed, 1
	// subject_expired (rows), and 2 unverified refusals (no row): an unknown
	// signing key and a replayed assertion.
	for i := 0; i < 3; i++ {
		e.tokenAccess(t, e.exchange(t, e.subject("user-1", limitsGroup)))
	}
	for i := 0; i < 2; i++ {
		requireOAuthError(t, "blocked", e.exchange(t, e.subject("blocked-user", limitsGroup)), 400, "invalid_grant", "user_blocked")
	}
	requireOAuthError(t, "group", e.exchange(t, e.subject("user-2", "grp-other")), 400, "unauthorized_client", "group_not_allowed")
	expired := e.iss.Mint(fakes.WithAud("warden"), fakes.WithAZP(limitsAZP), fakes.Valid("user-3", "u3@example.com", limitsGroup),
		fakes.WithIAT(e.clk.Now().Add(-2*time.Hour)), fakes.WithExp(e.clk.Now().Add(-time.Hour)))
	requireOAuthError(t, "expired", e.exchange(t, expired), 400, "invalid_grant", "subject_expired")
	requireOAuthError(t, "unknown kid", e.post(e.form(e.subject("user-1", limitsGroup), e.assertion(t, e.agentID, "no-such-key")), remote, nil),
		401, "invalid_client", "client_authentication_failed")
	replayed := e.assertion(t, e.agentID, e.kid)
	e.tokenAccess(t, e.post(e.form(e.subject("user-1", limitsGroup), replayed), remote, nil))
	requireOAuthError(t, "replay", e.post(e.form(e.subject("user-1", limitsGroup), replayed), remote, nil),
		401, "invalid_client", "client_authentication_failed")

	rows := e.events(t)
	issuedRows, deniedRows := 0, map[string]int64{}
	for _, r := range rows {
		switch r["outcome"] {
		case "issued":
			issuedRows++
		case "denied":
			deniedRows[r["reason"]]++
		}
	}
	const unverified = 2

	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tokenSummaryPath, nil))
	got := decodeTokenSummary(t, rec)

	if got.IssuedTotal != int64(issuedRows) || issuedRows != 4 {
		t.Errorf("issued_total = %d, token_events issued rows = %d, want both 4", got.IssuedTotal, issuedRows)
	}
	if len(got.IssuedByAgent) != 1 || got.IssuedByAgent[0].Name != e.agentID || got.IssuedByAgent[0].Count != int64(issuedRows) {
		t.Errorf("issued_by_agent = %+v, want %s: %d", got.IssuedByAgent, e.agentID, issuedRows)
	}
	var rowDenials int64
	for reason, n := range deniedRows {
		rowDenials += n
		if g := got.denied(reason); g != n {
			t.Errorf("denied %s = %d, token_events has %d", reason, g, n)
		}
	}
	if g := got.denied("unknown_kid"); g != 1 {
		t.Errorf("denied unknown_kid = %d, want 1", g)
	}
	if g := got.denied("replay"); g != 1 {
		t.Errorf("denied replay = %d, want 1", g)
	}
	if rowDenials != 4 {
		t.Errorf("token_events denied rows = %d (%v), want 4", rowDenials, deniedRows)
	}
	if got.DeniedTotal != rowDenials+unverified {
		t.Errorf("denied_total = %d, want %d rows + %d unverified", got.DeniedTotal, rowDenials, unverified)
	}
	if len(got.DeniedByReason) != len(tokensvc.AllReasons()) {
		t.Errorf("denied_by_reason lists %d reasons, want the closed enum of %d", len(got.DeniedByReason), len(tokensvc.AllReasons()))
	}
	if got.Scope != "replica" || got.Since == "" {
		t.Errorf("scope %q since %q, want replica and a start time", got.Scope, got.Since)
	}

	// Counts only: no pseudonym, session, jti, subject or token in the body.
	body := rec.Body.String()
	for _, r := range rows {
		for _, k := range []string{"sub", "sid", "jti"} {
			if r[k] != "" && strings.Contains(body, r[k]) {
				t.Errorf("the summary carries a token_events %s value", k)
			}
		}
	}
	for _, s := range []string{"user-1", "blocked-user", "example.com", "eyJ", "198.51.100"} {
		if strings.Contains(body, s) {
			t.Errorf("the summary contains %q", s)
		}
	}
}

// TestTokenSummaryRoute: viewers and up read it, no session is 401, the verb
// is GET only, and without the token service it is 404 for everyone.
func TestTokenSummaryRoute(t *testing.T) {
	e := newOIDCAuditEnv(t)
	e.srv.cfg.TokenEdge.Metrics = tokensvc.NewMetrics()
	e.srv.TokenMetrics().Issued("agent-a")
	e.srv.TokenMetrics().Denied(tokensvc.ReasonUserBlocked)
	viewer, editor, admin := e.session(t, groupViewer), e.session(t, groupEditor), e.session(t, groupAdmin)

	for name, raw := range map[string]string{"viewer": viewer, "editor": editor, "admin": admin} {
		got := decodeTokenSummary(t, e.send(raw, "", http.MethodGet, tokenSummaryPath, ""))
		if got.IssuedTotal != 1 || got.DeniedTotal != 1 || got.denied("user_blocked") != 1 {
			t.Errorf("%s: summary = %+v", name, got)
		}
	}
	if rec := e.send("", "", http.MethodGet, tokenSummaryPath, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session = %d, want 401", rec.Code)
	}
	if rec := e.send("", dashTestToken, http.MethodGet, tokenSummaryPath, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("a worker bearer = %d, want 401", rec.Code)
	}
	// ScopeNone: a valid API key, whatever its scopes, is refused.
	k := newKeyEnv(t, keyEnvOpts{})
	k.srv.cfg.TokenEdge.Metrics = tokensvc.NewMetrics()
	tok, _ := k.mint("key-owner", groupAdmin, k.allScopes()...)
	if rec := k.do(tok, http.MethodGet, tokenSummaryPath, ""); rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Errorf("an API key = %d, want 401 or 403", rec.Code)
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if rec := e.send(admin, "", m, tokenSummaryPath, ""); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s = %d, want 405", m, rec.Code)
		}
	}

	e.srv.cfg.Tokens, e.srv.cfg.TokenEdge = nil, TokenEdge{}
	e.h = e.srv.Handler()
	for name, raw := range map[string]string{"viewer": viewer, "admin": admin, "anonymous": ""} {
		if rec := e.send(raw, "", http.MethodGet, tokenSummaryPath, ""); rec.Code != http.StatusNotFound {
			t.Errorf("disabled, %s = %d, want 404", name, rec.Code)
		}
	}
	if (&Server{}).TokenMetrics() != nil {
		t.Error("TokenMetrics on a server without the token service must be nil")
	}
}
