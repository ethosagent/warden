package controlplane

import (
	"net/url"
	"testing"

	"github.com/ethosagent/warden/internal/tokensvc"
)

// headlessForm is a well-formed client_credentials body: the machine's
// assertion and nothing else.
func headlessForm() url.Values {
	return url.Values{
		"grant_type":            {grantTypeClientCredentials},
		"client_assertion_type": {clientAssertionJWT},
		"client_assertion":      {"the.client.assertion"},
		"scope":                 {"read"},
	}
}

// TestTokenEndpointHeadlessRoutes: client_credentials reaches IssueHeadless
// (never Exchange), carries only the assertion, scope and audience, and
// answers the same token response as an exchange.
func TestTokenEndpointHeadlessRoutes(t *testing.T) {
	fake := &fakeExchanger{issued: okIssued()}
	e := newTokenEnv(t, fake)
	rec := e.postForm(headlessForm())
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body)
	}
	requireTokenHeaders(t, rec)
	if fake.count() != 0 || len(fake.heads) != 1 {
		t.Fatalf("exchange calls = %d, headless calls = %d, want 0 and 1", fake.count(), len(fake.heads))
	}
	got := fake.heads[0]
	if got.ClientAssertion != "the.client.assertion" || got.Scope != "read" {
		t.Errorf("headless request = %+v", got)
	}
}

// TestTokenEndpointHeadlessRefusals: the request-shape rules of the endpoint
// hold for the headless grant, and a subject token beside it is refused.
func TestTokenEndpointHeadlessRefusals(t *testing.T) {
	with := func(k, v string) string {
		f := headlessForm()
		f.Set(k, v)
		return f.Encode()
	}
	without := func(k string) string {
		f := headlessForm()
		f.Del(k)
		return f.Encode()
	}
	cases := []struct {
		name       string
		body       string
		hdr        map[string]string
		status     int
		code, desc string
	}{
		{"subject_token", with("subject_token", "x"), nil, 400, "invalid_request", reqUnsupportedParam},
		{"subject_token_type", with("subject_token_type", tokensvc.TokenTypeIDToken), nil, 400, "invalid_request", reqUnsupportedParam},
		{"actor_token", with("actor_token", "x"), nil, 400, "invalid_request", reqUnsupportedParam},
		{"bearer instead of an assertion", without("client_assertion"), map[string]string{"Authorization": "Bearer wak_abc"}, 400, "invalid_request", reqAuthorization},
		{"no assertion", without("client_assertion"), nil, 401, "invalid_client", reqClientAuthFailed},
		{"wrong assertion type", with("client_assertion_type", "urn:other"), nil, 401, "invalid_client", reqClientAuthFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeExchanger{issued: okIssued()}
			e := newTokenEnv(t, fake)
			rec := e.post(tokenPath, tc.body, tc.hdr)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.status, rec.Body)
			}
			if got := decodeErr(t, rec); got.Error != tc.code || got.Desc != tc.desc {
				t.Fatalf("error = %+v, want %s/%s", got, tc.code, tc.desc)
			}
			if fake.count() != 0 || len(fake.heads) != 0 {
				t.Fatalf("the service was called %d+%d times for a refused request", fake.count(), len(fake.heads))
			}
		})
	}
}

// TestTokenEndpointHeadlessErrorMapping: a headless refusal maps like an
// exchange refusal, and headless_not_enabled is a 400 unauthorized_client.
func TestTokenEndpointHeadlessErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		err        *tokensvc.Error
		status     int
		code, desc string
	}{
		{"not enabled", &tokensvc.Error{Code: tokensvc.CodeUnauthorizedClient, Reason: tokensvc.ReasonHeadlessNotEnabled, AgentID: "a", Verified: true}, 400, "unauthorized_client", "headless_not_enabled"},
		{"owner blocked", &tokensvc.Error{Code: tokensvc.CodeInvalidGrant, Reason: tokensvc.ReasonUserBlocked, AgentID: "a", Verified: true}, 400, "invalid_grant", "user_blocked"},
		{"disabled agent", &tokensvc.Error{Code: tokensvc.CodeInvalidClient, Reason: tokensvc.ReasonAgentDisabled, AgentID: "a", Verified: true}, 401, "invalid_client", reqClientAuthFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTokenEnv(t, &fakeExchanger{err: tc.err})
			rec := e.postForm(headlessForm())
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if got := decodeErr(t, rec); got.Error != tc.code || got.Desc != tc.desc {
				t.Fatalf("error = %+v, want %s/%s", got, tc.code, tc.desc)
			}
		})
	}
}
