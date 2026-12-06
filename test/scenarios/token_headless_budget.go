package scenarios

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/tokensvc"
	"github.com/ethosagent/warden/test/harness"
)

// Headless issuance follow-ups (#818): a budget per service owner across all
// its machines, serviceGroups narrowing the machine's token, and the thumbprint
// of the key that signed the assertion in token_events.

// tokenHeadlessOwnerBudget: three machines of one service owner share a
// 5/minute owner budget (each machine's own budget is far larger), so the sixth
// request is a 429 whichever machine sends it; another owner is unaffected; the
// budget refills; the refusal is recorded.
func tokenHeadlessOwnerBudget(t *testing.T, h *harness.H) {
	waitTokenKeyPublished(h)
	var fleet []*harness.TokenAgent
	for i := 1; i <= 3; i++ {
		fleet = append(fleet, h.RegisterHeadlessTokenAgent(fmt.Sprintf("fleet-%d", i), "svc:fleet", []string{"batch"}, []string{"read"}))
	}
	other := h.RegisterHeadlessTokenAgent("solo-1", "svc:solo", []string{"batch"}, []string{"read"})
	for i := 0; i < 5; i++ {
		decodeToken(t, exchangeForm(h, fleet[i%3].HeadlessForm(nil)))
	}
	limited := exchangeForm(h, fleet[2].HeadlessForm(nil))
	requireRefusal(t, "sixth issuance for the owner", limited, 429, "rate_limited", "rate_limited")
	if got := retryAfterSeconds(t, "owner limit", limited); got != 12 {
		t.Errorf("Retry-After = %d, want 12 (5/minute refills one every 12s)", got)
	}
	requireRefusal(t, "another machine of the same owner", exchangeForm(h, fleet[0].HeadlessForm(nil)), 429, "rate_limited", "rate_limited")
	decodeToken(t, exchangeForm(h, other.HeadlessForm(nil)))

	h.Clock().Advance(13 * time.Second)
	decodeToken(t, exchangeForm(h, fleet[1].HeadlessForm(nil)))

	var denied int
	for _, e := range h.TokenEvents() {
		if e.Outcome == tokensvc.OutcomeDenied && e.Reason == "rate_limited" {
			denied++
		}
	}
	if denied != 2 {
		t.Errorf("%d rate_limited rows, want 2 (both refusals followed a verified assertion)", denied)
	}
}

// tokenHeadlessServiceGroups: a machine with serviceGroups carries only those
// groups (a subset of its allowed groups); a machine without carries all of
// them; the same agent's delegated exchange is not narrowed.
func tokenHeadlessServiceGroups(t *testing.T, h *harness.H) {
	waitTokenKeyPublished(h)
	narrow := h.RegisterHeadlessTokenAgentServiceGroups("narrow-1", "svc:n", []string{"eng", "ops", "admins"}, []string{"ops"}, []string{"read"})
	wide := h.RegisterHeadlessTokenAgent("wide-1", "svc:w", []string{"eng", "ops"}, []string{"read"})

	_, c := verifyWardenToken(t, h, decodeToken(t, exchangeForm(h, narrow.HeadlessForm(nil))).AccessToken)
	if !slices.Equal(c.Groups, []string{"ops"}) {
		t.Errorf("narrowed machine groups = %v, want only [ops]", c.Groups)
	}
	_, c = verifyWardenToken(t, h, decodeToken(t, exchangeForm(h, wide.HeadlessForm(nil))).AccessToken)
	if !slices.Equal(c.Groups, []string{"eng", "ops"}) {
		t.Errorf("machine without serviceGroups carries %v, want all of [eng ops]", c.Groups)
	}
	// serviceGroups is for the unattended machine only.
	_, c = verifyWardenToken(t, h, decodeToken(t, exchangeForm(h, narrow.Form(tokenUser(h, "alice", "eng", "admins"), url.Values{}))).AccessToken)
	if !slices.Equal(c.Groups, []string{"eng", "admins"}) && !slices.Equal(c.Groups, []string{"admins", "eng"}) {
		t.Errorf("delegated exchange groups = %v, want the user's eng and admins", c.Groups)
	}
}

// tokenHeadlessKeyThumbprint: with two keys registered, each headless row of
// token_events records the thumbprint of the key that signed that request.
func tokenHeadlessKeyThumbprint(t *testing.T, h *harness.H) {
	waitTokenKeyPublished(h)
	first := h.RegisterHeadlessTokenAgent("rot-1", "svc:rot", []string{"batch"}, []string{"read"})
	second := first.AddKey()
	h.Eventually("the control plane accepts the second key", func() bool {
		h.Clock().Advance(3 * time.Second)
		return exchangeForm(h, second.HeadlessForm(nil)).Status == http.StatusOK
	})
	decodeToken(t, exchangeForm(h, first.HeadlessForm(nil)))
	decodeToken(t, exchangeForm(h, second.HeadlessForm(nil)))
	if first.JKT() == second.JKT() {
		t.Fatal("the two keys share a thumbprint")
	}
	var got []string
	for _, e := range h.TokenEvents() {
		if e.Outcome == tokensvc.OutcomeIssued {
			got = append(got, e.KeyJKT)
		}
	}
	// The polling issuance with the second key, then one per key.
	if len(got) < 3 || got[len(got)-2] != first.JKT() || got[len(got)-1] != second.JKT() {
		t.Errorf("recorded key thumbprints = %v, want the last two to be %s then %s", got, first.JKT(), second.JKT())
	}
	for _, k := range got {
		if k != first.JKT() && k != second.JKT() {
			t.Errorf("a row records thumbprint %q of neither registered key", k)
		}
	}
}
