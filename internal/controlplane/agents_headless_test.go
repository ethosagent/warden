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

// TestAgentsServiceGroupsAPI: serviceGroups round-trips through the admin API,
// must be a subset of allowedGroups (the 400 names serviceGroups[i]), is
// replaced by every edit, and is named in the audit row's changed list.
func TestAgentsServiceGroupsAPI(t *testing.T) {
	e := newOIDCAuditEnv(t)
	admin := e.session(t, groupAdmin)
	jwk := string(agentregtest.Ed25519JWK(t, "sg1"))
	body := func(sg string) string {
		return `{"displayName":"A","keys":[` + jwk + `],"allowedGroups":["eng","ops"],"headlessEnabled":true,"serviceOwner":"svc:t"` + sg + `}`
	}
	rec := e.send(admin, "", http.MethodPost, agentsAPIPath, strings.Replace(body(`,"serviceGroups":["ops"]`), `"displayName":"A"`, `"id":"sg-bot","displayName":"A"`, 1))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if v := decodeAgent(t, rec); len(v.ServiceGroups) != 1 || v.ServiceGroups[0] != "ops" {
		t.Fatalf("view = %+v", v)
	}
	rec = e.send(admin, "", http.MethodPut, agentsAPIPath+"/sg-bot", body(`,"serviceGroups":["ops","root"]`), "If-Match", `"r1"`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "serviceGroups[1]") {
		t.Fatalf("superset = %d %s, want 400 naming serviceGroups[1]", rec.Code, rec.Body)
	}
	// An edit that leaves it out clears it: every field is replaced.
	rec = e.send(admin, "", http.MethodPut, agentsAPIPath+"/sg-bot", body(""), "If-Match", `"r1"`)
	if rec.Code != http.StatusOK {
		t.Fatalf("edit = %d %s", rec.Code, rec.Body)
	}
	if v := decodeAgent(t, rec); len(v.ServiceGroups) != 0 {
		t.Fatalf("view after an edit without it = %+v", v)
	}
	if r := lastRow(t, e, 3); r.Details[adminaudit.DetailChanged] != "serviceGroups" {
		t.Fatalf("edit row = %+v, want changed=serviceGroups", r.Details)
	}
}

// TestApprovalsAgentsServiceGroups: with approvals on, widening a headless
// machine's effective groups is held; narrowing applies directly.
func TestApprovalsAgentsServiceGroups(t *testing.T) {
	e := newDraftEnv(t, nil)
	jwk := string(agentregtest.Ed25519JWK(t, "sg2"))
	d := e.heldBy(t, e.do("admin", http.MethodPost, agentPathBase, agentJSON(t, "bot", "sg2", "devs")), "agents", approvals.CodeAgentCreated)
	if rec := e.approveTarget(t, "admin2", d.ID); rec.Code != http.StatusOK {
		t.Fatalf("approve registration = %d %s", rec.Code, rec.Body.String())
	}
	edit := func(groups, sg string) string {
		return `{"displayName":"Agent bot","keys":[` + jwk + `],"allowedGroups":[` + groups + `],"headlessEnabled":true,"serviceOwner":"svc:team-a"` + sg + `}`
	}
	h := e.heldBy(t, e.do("admin", http.MethodPut, agentPathBase+"/bot", edit(`"devs","ops"`, `,"serviceGroups":["devs"]`), agentRev(e.agent(t, "bot").Revision)...), "agents", approvals.CodeAgentHeadlessEnabled)
	if rec := e.approveTarget(t, "admin2", h.ID); rec.Code != http.StatusOK {
		t.Fatalf("approve headless = %d %s", rec.Code, rec.Body.String())
	}
	if got := e.agent(t, "bot"); len(got.ServiceGroups) != 1 || got.ServiceGroups[0] != "devs" {
		t.Fatalf("the approved draft lost serviceGroups: %+v", got)
	}
	// Widening the machine's groups from [devs] to [devs ops] is held.
	w := e.heldBy(t, e.do("admin", http.MethodPut, agentPathBase+"/bot", edit(`"devs","ops"`, `,"serviceGroups":["devs","ops"]`), agentRev(e.agent(t, "bot").Revision)...), "agents", approvals.CodeAgentGroupAdded)
	if got := e.agent(t, "bot"); len(got.ServiceGroups) != 1 {
		t.Fatalf("a held widening was applied: %+v", got)
	}
	if rec := e.approveTarget(t, "admin2", w.ID); rec.Code != http.StatusOK {
		t.Fatalf("approve widening = %d %s", rec.Code, rec.Body.String())
	}
	if got := e.agent(t, "bot"); len(got.ServiceGroups) != 2 {
		t.Fatalf("the approved widening was not applied: %+v", got)
	}
	// Narrowing the machine's groups from [devs ops] to [devs] needs no second person: 200, no draft.
	if rec := e.do("admin", http.MethodPut, agentPathBase+"/bot", edit(`"devs","ops"`, `,"serviceGroups":["devs"]`), agentRev(e.agent(t, "bot").Revision)...); rec.Code != http.StatusOK {
		t.Fatalf("narrowing serviceGroups = %d %s, want 200 applied directly", rec.Code, rec.Body.String())
	}
	if got := e.agent(t, "bot"); len(got.ServiceGroups) != 1 || got.ServiceGroups[0] != "devs" {
		t.Fatalf("narrowed agent = %+v", got)
	}
	// Dropping serviceGroups would widen to all allowed groups: held. Narrowing is not.
	e.heldBy(t, e.do("admin", http.MethodPut, agentPathBase+"/bot", edit(`"devs","ops"`, ``), agentRev(e.agent(t, "bot").Revision)...), "agents", approvals.CodeAgentGroupAdded)
}
