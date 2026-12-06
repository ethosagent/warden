package controlplane

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/adminaudit"
	"github.com/ethosagent/warden/internal/agentreg/agentregtest"
	"github.com/ethosagent/warden/internal/approvals"
)

// TestAgentsHeadlessAudit: enabling and disabling headless issuance on an
// agent is its own audit detail (headless=enabled|disabled) and named in
// changed; the service owner's name is never in a detail value; an edit that
// leaves the fields out switches headless off.
func TestAgentsHeadlessAudit(t *testing.T) {
	e := newOIDCAuditEnv(t)
	admin := e.session(t, groupAdmin)
	jwk := string(agentregtest.Ed25519JWK(t, "k1"))
	rows := 0

	rec := e.send(admin, "", http.MethodPost, agentsAPIPath, agentJSON(t, "ci-runner", "k1", "ci"))
	rows++
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if v := decodeAgent(t, rec); v.HeadlessEnabled || v.ServiceOwner != "" {
		t.Fatalf("a new agent is headless: %+v", v)
	}
	if r := lastRow(t, e, rows); r.Details[adminaudit.DetailHeadless] != "" {
		t.Errorf("create row names headless: %+v", r.Details)
	}

	on := `{"displayName":"Agent ci-runner","keys":[` + jwk + `],"allowedGroups":["ci"],"headlessEnabled":true,"serviceOwner":"svc:team-ci"}`
	rec = e.send(admin, "", http.MethodPut, agentsAPIPath+"/ci-runner", on, "If-Match", `"r1"`)
	rows++
	if rec.Code != http.StatusOK {
		t.Fatalf("enable headless = %d %s", rec.Code, rec.Body)
	}
	if v := decodeAgent(t, rec); !v.HeadlessEnabled || v.ServiceOwner != "svc:team-ci" {
		t.Fatalf("view = %+v", v)
	}
	r := lastRow(t, e, rows)
	if r.Action != "agent.update" || r.Details[adminaudit.DetailHeadless] != "enabled" || r.Details[adminaudit.DetailChanged] != "headlessEnabled,serviceOwner" {
		t.Fatalf("enable row = %+v", r)
	}
	if b := strings.Join(mapValues(r.Details), " "); strings.Contains(b, "team-ci") {
		t.Errorf("the service owner is in the audit details: %v", r.Details)
	}

	// An edit that omits the fields is an off switch: fail closed.
	off := `{"displayName":"Agent ci-runner","keys":[` + jwk + `],"allowedGroups":["ci"]}`
	rec = e.send(admin, "", http.MethodPut, agentsAPIPath+"/ci-runner", off, "If-Match", `"r2"`)
	rows++
	if rec.Code != http.StatusOK {
		t.Fatalf("edit = %d %s", rec.Code, rec.Body)
	}
	if v := decodeAgent(t, rec); v.HeadlessEnabled || v.ServiceOwner != "" {
		t.Fatalf("view after an edit without the fields = %+v", v)
	}
	if r := lastRow(t, e, rows); r.Details[adminaudit.DetailHeadless] != "disabled" {
		t.Fatalf("disable row = %+v", r.Details)
	}

	// Validation: headless without a service principal, and a human-looking owner.
	for _, body := range []string{
		`{"displayName":"Agent ci-runner","keys":[` + jwk + `],"allowedGroups":["ci"],"headlessEnabled":true}`,
		`{"displayName":"Agent ci-runner","keys":[` + jwk + `],"allowedGroups":["ci"],"headlessEnabled":true,"serviceOwner":"alice@example.com"}`,
	} {
		rec = e.send(admin, "", http.MethodPut, agentsAPIPath+"/ci-runner", body, "If-Match", `"r3"`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "serviceOwner") {
			t.Errorf("bad headless edit = %d %s, want 400 naming serviceOwner", rec.Code, rec.Body)
		}
	}
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// TestApprovalsAgentsHeadless: with approvals on, enabling headless issuance
// or changing its service owner is held (it lets a machine mint tokens with no
// human present); switching it off applies directly.
func TestApprovalsAgentsHeadless(t *testing.T) {
	e := newDraftEnv(t, nil)
	jwk := string(agentregtest.Ed25519JWK(t, "hk1"))
	d := e.heldBy(t, e.do("admin", http.MethodPost, agentPathBase, agentJSON(t, "bot", "hk1", "devs")), "agents", approvals.CodeAgentCreated)
	if rec := e.approveTarget(t, "admin2", d.ID); rec.Code != http.StatusOK {
		t.Fatalf("approve registration = %d %s", rec.Code, rec.Body.String())
	}
	rev := e.agent(t, "bot").Revision
	on := `{"displayName":"Agent ci-runner","keys":[` + jwk + `],"allowedGroups":["devs"],"headlessEnabled":true,"serviceOwner":"svc:team-a"}`
	h := e.heldBy(t, e.do("admin", http.MethodPut, agentPathBase+"/bot", on, agentRev(rev)...), "agents", approvals.CodeAgentHeadlessEnabled)
	if e.agent(t, "bot").HeadlessEnabled {
		t.Fatal("a held headless enable switched it on")
	}
	if rec := e.approveTarget(t, "admin2", h.ID); rec.Code != http.StatusOK {
		t.Fatalf("approve headless = %d %s", rec.Code, rec.Body.String())
	}
	got := e.agent(t, "bot")
	if !got.HeadlessEnabled || got.ServiceOwner != "svc:team-a" {
		t.Fatalf("agent after the approved enable = %+v", got)
	}
	// A new owner is a widening too.
	swap := strings.Replace(on, "svc:team-a", "svc:team-b", 1)
	e.heldBy(t, e.do("admin", http.MethodPut, agentPathBase+"/bot", swap, agentRev(got.Revision)...), "agents", approvals.CodeAgentHeadlessEnabled)
	// Switching it off is a narrowing and needs no second person.
	off := `{"displayName":"Agent bot","keys":[` + jwk + `],"allowedGroups":["devs"]}`
	if rec := e.do("admin", http.MethodPut, agentPathBase+"/bot", off, agentRev(got.Revision)...); rec.Code != http.StatusOK {
		t.Fatalf("disable headless = %d %s", rec.Code, rec.Body.String())
	}
	if e.agent(t, "bot").HeadlessEnabled {
		t.Fatal("headless is still on after an edit without it")
	}
}
