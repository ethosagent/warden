package controlplane

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/agentreg"
	"github.com/ethosagent/warden/internal/agentreg/agentregtest"
	"github.com/ethosagent/warden/internal/approvals"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/dashboard"
)

// Machine client certificates in the registry (#378): the admin API, approvals,
// audit, the served wire and the worker flag.

func certFP(n int) string {
	s := sha256.Sum256([]byte(fmt.Sprintf("machine-cert-%d", n)))
	return hex.EncodeToString(s[:])
}

// config cannot import agentreg, so its certificate caps are copies.
func TestRegisteredAgentCertCapsMatchRegistry(t *testing.T) {
	if agentreg.MaxCerts != config.MaxRegisteredAgentCerts || agentreg.MaxRevokedCerts != config.MaxRegisteredAgentRevokedCerts {
		t.Fatalf("agentreg caps %d/%d, config caps %d/%d", agentreg.MaxCerts, agentreg.MaxRevokedCerts,
			config.MaxRegisteredAgentCerts, config.MaxRegisteredAgentRevokedCerts)
	}
}

func agentBody(t *testing.T, id, name string, extra string) string {
	t.Helper()
	jwk := agentregtest.Ed25519JWK(t, id+"-k1")
	return `{"displayName":"` + name + `","keys":[` + string(jwk) + `],"allowedGroups":["devs"]` + extra + `}`
}

func TestAgentsAPI_MachineCerts(t *testing.T) {
	e := newDraftEnv(t, nil)
	seedAgent(t, e, "bot", "devs")
	other := seedAgent(t, e, "other", "devs")
	a, b, c := certFP(1), certFP(2), certFP(3)
	rev := e.agent(t, "bot").Revision

	// Trusting a certificate widens access: it is held, nothing is served until approved.
	add := agentBody(t, "bot", "Agent bot", `,"certThumbprints":["`+strings.ToUpper(a)+`","`+b+`"]`)
	d := e.heldBy(t, e.do("admin", http.MethodPut, agentPathBase+"/bot", add, agentRev(rev)...), "agents", approvals.CodeAgentCertAdded)
	if got, _ := servedAgent(e, "bot"); len(got.Certs) != 0 {
		t.Fatalf("a held certificate is served: %v", got.Certs)
	}
	if rec := e.approveTarget(t, "admin2", d.ID); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	got, _ := servedAgent(e, "bot")
	if !slices.Equal(got.Certs, []string{a, b}) || len(got.RevokedCerts) != 0 {
		t.Fatalf("served certs/revoked = %v/%v, want [%s %s]/none", got.Certs, got.RevokedCerts, a, b)
	}
	if err := config.ValidateRegisteredAgents(servedWire(e.srv).RegisteredAgents); err != nil {
		t.Fatalf("the served list does not validate: %v", err)
	}
	rev = e.agent(t, "bot").Revision

	// No field loss: an edit that does not mention the lists (a dashboard that
	// predates them, or a rename) leaves them as they are.
	rec := e.do("admin", http.MethodPut, agentPathBase+"/bot", agentBody(t, "bot", "Renamed", ""), agentRev(rev)...)
	if rec.Code != http.StatusOK {
		t.Fatalf("rename = %d %s", rec.Code, rec.Body)
	}
	if cur := e.agent(t, "bot"); cur.DisplayName != "Renamed" || !slices.Equal(cur.CertThumbprints, []string{a, b}) {
		t.Fatalf("after a rename: name %q certs %v, want the certificates kept", cur.DisplayName, cur.CertThumbprints)
	}
	rev = e.agent(t, "bot").Revision

	// Revoking narrows and applies at once: it leaves the trusted list and is served revoked.
	rec = e.do("admin", http.MethodPut, agentPathBase+"/bot", agentBody(t, "bot", "Renamed", `,"revokedCertThumbprints":["`+a+`"]`), agentRev(rev)...)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	var view dashboard.AgentView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(view.CertThumbprints, []string{b}) || !slices.Equal(view.RevokedCertThumbprints, []string{a}) {
		t.Fatalf("view certs/revoked = %v/%v", view.CertThumbprints, view.RevokedCertThumbprints)
	}
	got, _ = servedAgent(e, "bot")
	if !slices.Equal(got.Certs, []string{b}) || !slices.Equal(got.RevokedCerts, []string{a}) {
		t.Fatalf("served certs/revoked = %v/%v, want [b]/[a]", got.Certs, got.RevokedCerts)
	}
	rows := e.auditRows("agent.update")
	last := rows[len(rows)-1]
	if last.Details["certsRevoked"] != a[:12] || last.Details["certsAdded"] != "" || !strings.Contains(last.Details["changed"], "machineCerts") {
		t.Errorf("revoke audit row details = %v, want certsRevoked %s (a prefix, not the thumbprint)", last.Details, a[:12])
	}
	for _, v := range last.Details {
		if strings.Contains(v, a) {
			t.Errorf("an audit detail carries a whole thumbprint: %q", v)
		}
	}
	rev = e.agent(t, "bot").Revision

	// Revocation is sticky: a client that sends neither list cannot un-revoke it,
	// and one that sends the old trusted list back while revoking nothing new
	// cannot either.
	if rec := e.do("admin", http.MethodPut, agentPathBase+"/bot", agentBody(t, "bot", "Again", ""), agentRev(rev)...); rec.Code != http.StatusOK {
		t.Fatalf("edit = %d %s", rec.Code, rec.Body)
	}
	if cur := e.agent(t, "bot"); !slices.Equal(cur.RevokedCertThumbprints, []string{a}) {
		t.Fatalf("revoked after an edit that omitted the lists = %v", cur.RevokedCertThumbprints)
	}
	rev = e.agent(t, "bot").Revision

	// Listing it as trusted again is an explicit re-trust: widening, so held.
	retrust := agentBody(t, "bot", "Again", `,"certThumbprints":["`+a+`","`+b+`"],"revokedCertThumbprints":[]`)
	d = e.heldBy(t, e.do("admin", http.MethodPut, agentPathBase+"/bot", retrust, agentRev(rev)...), "agents", approvals.CodeAgentCertAdded)
	if rec := e.approveTarget(t, "admin2", d.ID); rec.Code != http.StatusOK {
		t.Fatalf("approve re-trust = %d %s", rec.Code, rec.Body)
	}
	if cur := e.agent(t, "bot"); len(cur.RevokedCertThumbprints) != 0 || !slices.Equal(cur.CertThumbprints, []string{a, b}) {
		t.Fatalf("after the re-trust: trusted %v revoked %v", cur.CertThumbprints, cur.RevokedCertThumbprints)
	}

	// A certificate belongs to one agent: another agent cannot claim it.
	orev := other.Revision
	rec = e.do("admin", http.MethodPut, agentPathBase+"/other", agentBody(t, "other", "Agent other", `,"revokedCertThumbprints":["`+c+`"],"certThumbprints":["`+b+`"]`), agentRev(orev)...)
	if rec.Code == http.StatusAccepted {
		held := e.heldBy(t, rec, "agents", approvals.CodeAgentCertAdded)
		if rec := e.approveTarget(t, "admin2", held.ID); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "cert_in_use") {
			t.Fatalf("approving a certificate another agent holds = %d %s, want 409 cert_in_use", rec.Code, rec.Body)
		}
	} else if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "cert_in_use") {
		t.Fatalf("a certificate another agent holds = %d %s, want 409 cert_in_use", rec.Code, rec.Body)
	}

	// A malformed thumbprint names its field, not its value.
	rec = e.do("admin", http.MethodPut, agentPathBase+"/bot", agentBody(t, "bot", "x", `,"certThumbprints":["nothex"]`), agentRev(e.agent(t, "bot").Revision)...)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "certThumbprints[0]") || strings.Contains(rec.Body.String(), "nothex") {
		t.Fatalf("malformed thumbprint = %d %s", rec.Code, rec.Body)
	}
}

func TestFlagNoClientCertRegistry(t *testing.T) {
	views := []dashboard.WorkerView{
		{Online: true, Caps: []string{config.CapClientCertsV1}},                                 // serves certs, cannot apply the registry
		{Online: true, Caps: []string{config.CapClientCertsV1, config.CapClientCertRegistryV1}}, // current
		{Online: true, Caps: []string{config.CapAgentRegV1}},                                    // older: would treat a bound token as a bearer token
		{Online: false, Caps: []string{config.CapClientCertsV1}},                                // offline
	}
	FlagNoClientCertRegistry(views, true)
	got := []bool{views[0].NoClientCertRegistry, views[1].NoClientCertRegistry, views[2].NoClientCertRegistry, views[3].NoClientCertRegistry}
	if !slices.Equal(got, []bool{true, false, true, false}) {
		t.Errorf("flags = %v, want [true false true false]", got)
	}
	FlagNoClientCertRegistry(views, false)
	if views[0].NoClientCertRegistry {
		t.Error("flagged while the registry holds no certificate")
	}
}

func TestCertRegistryServed(t *testing.T) {
	if certRegistryServed(policyWire{}) {
		t.Error("an empty wire reports certificates")
	}
	w := policyWire{RegisteredAgents: []config.RegisteredAgent{{ID: "a"}, {ID: "b", RevokedCerts: []string{certFP(1)}}}}
	if !certRegistryServed(w) {
		t.Error("a revoked certificate is not reported")
	}
}

// Forgetting a revoked thumbprint un-revokes it: it is held for approval,
// applies on approval and is audited by prefix; a revocation otherwise stays.
func TestAgentsAPI_ForgetRevokedCert(t *testing.T) {
	e := newDraftEnv(t, nil)
	seedAgent(t, e, "bot", "devs")
	a := certFP(10)
	rev := e.agent(t, "bot").Revision
	rec := e.do("admin", http.MethodPut, agentPathBase+"/bot", agentBody(t, "bot", "Agent bot", `,"revokedCertThumbprints":["`+a+`"]`), agentRev(rev)...)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	rev = e.agent(t, "bot").Revision

	forget := agentBody(t, "bot", "Agent bot", `,"forgetRevokedCertThumbprints":["`+a+`"]`)
	d := e.heldBy(t, e.do("admin", http.MethodPut, agentPathBase+"/bot", forget, agentRev(rev)...), "agents", approvals.CodeAgentCertForgotten)
	if cur := e.agent(t, "bot"); !slices.Equal(cur.RevokedCertThumbprints, []string{a}) {
		t.Fatalf("a held forget changed the revoked list: %v", cur.RevokedCertThumbprints)
	}
	if rec := e.approveTarget(t, "admin2", d.ID); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	if cur := e.agent(t, "bot"); len(cur.RevokedCertThumbprints) != 0 {
		t.Fatalf("revoked after the approved forget = %v", cur.RevokedCertThumbprints)
	}
	if got, _ := servedAgent(e, "bot"); len(got.RevokedCerts) != 0 {
		t.Errorf("served revoked = %v, want none", got.RevokedCerts)
	}
	rows := e.auditRows("agent.update")
	last := rows[len(rows)-1]
	if last.Details["certsForgotten"] != a[:12] || !strings.Contains(last.Details["changed"], "machineCerts") {
		t.Errorf("forget audit details = %v, want certsForgotten %s", last.Details, a[:12])
	}
}
