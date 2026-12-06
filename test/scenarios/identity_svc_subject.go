package scenarios

import (
	"net/http"
	"testing"

	"github.com/ethosagent/warden/test/fakes"
	"github.com/ethosagent/warden/test/harness"
)

// The service-principal namespace (#792): subjects starting with svc: belong
// to the token service's headless tokens. A worker that accepts raw IdP tokens
// (identity.acceptDexTokens, outside require mode) must refuse an IdP token
// whose sub starts with svc: as invalid/reserved_subject, whatever the
// transport, and record no user from it. The one verification point is the
// worker's dispatcher, so the same refusal covers CONNECT and header
// presentation over HTTP/1.1 and HTTP/2.

// identitySvcSubjectAttribute: in attribute mode (which never blocks) each of
// the four transports records invalid/reserved_subject with no user fields,
// while an ordinary subject on the same worker still verifies.
func identitySvcSubjectAttribute(t *testing.T, h *harness.H) {
	up := h.Upstream(identityHost)
	svc := idToken{name: "svc", tok: h.MintUserToken(fakes.Valid("svc:team-payments", "svc@example.com", "eng")),
		status: "invalid", reason: "reserved_subject"}
	plain := idToken{name: "plain", tok: h.MintUserToken(fakes.Valid("alice", "alice@example.com", "eng")),
		status: "valid", sub: "alice", email: "alice@example.com", groups: []string{"eng"}}

	var cases []idToken
	for _, tr := range idTransports {
		for _, c := range []idToken{svc, plain} {
			c.name = tr.name + "_" + c.name
			if got := tr.get(t, h, c, "/"+c.name); got != http.StatusOK {
				t.Fatalf("%s: status %d, want the upstream's 200 (attribute mode never blocks)", c.name, got)
			}
			cases = append(cases, c)
		}
	}
	evs := h.Events()
	for _, c := range cases {
		url := "https://" + identityHost + "/" + c.name
		assertIdentityEvent(t, c.name, only(t, evs, url), c, "allow")
		assertIdentityEvent(t, c.name+" receipt", only(t, h.Receipts(), url), c, "allow")
	}
	n := float64(len(idTransports))
	assertVerifyCounts(t, h, map[[2]string]float64{
		{"invalid", "reserved_subject"}: n,
		{"valid", "none"}:               n,
	})
	assertUpstreamClean(t, up, len(cases))
	assertNoTokenLeak(t, h, cases, up)
}

// identitySvcSubjectChallenge: in challenge mode a svc: IdP token is refused
// like any invalid identity (407 invalid, the event records reserved_subject) and nothing is
// dialed; an ordinary subject is admitted.
func identitySvcSubjectChallenge(t *testing.T, h *harness.H) {
	up := h.Upstream(identityHost)
	svcTok := h.MintUserToken(fakes.Valid("svc:team-payments", "svc@example.com", "eng"))
	r := connectChallenge(t, h, basicAuth("session", svcTok))
	assertChallenge(t, "svc: IdP token", r, "invalid")
	if n := len(up.Requests()); n != 0 {
		t.Errorf("upstream saw %d requests after a refused svc: token, want 0", n)
	}
	h.Eventually("the refused svc: token is recorded as one identity_required deny", func() bool {
		return len(identityRequiredEvents(h)) == 1
	})
	for _, e := range identityRequiredEvents(h) {
		if e.IdentityReason != "reserved_subject" || e.UserSub != "" {
			t.Errorf("deny event identity_reason %q user_sub %q, want reserved_subject and no user", e.IdentityReason, e.UserSub)
		}
	}
	ok := connectChallenge(t, h, basicAuth("session", h.MintUserToken(fakes.Valid("alice", "alice@example.com", "eng"))))
	if ok.status != http.StatusOK {
		t.Errorf("ordinary subject: status %d, want 200", ok.status)
	}
}
