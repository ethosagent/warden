package controlplane

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/config"
)

func scopedEntry(domain string, groups ...string) config.AllowlistEntry {
	return config.AllowlistEntry{Domain: domain, Groups: groups}
}

func scopedMCPWire(aw *config.MCPToolCondition) policyWire {
	return policyWire{
		Allowlist: []config.AllowlistEntry{{Domain: "a.example.com"}},
		Settings: &config.SettingsWire{MCP: &config.MCPSettings{Enabled: true, Tools: &config.MCPToolsSettings{
			Allow:       []string{"deploy", "read"},
			Constraints: map[string]config.MCPToolConstraints{"deploy": {AllowWhen: aw}, "read": {AllowWhen: &config.MCPToolCondition{AgentID: "ci"}}},
		}}},
	}
}

// TestPolicyWire_UnscopedUnchanged: an unscoped policy is served byte-for-byte
// as before the projection existed (golden body and ETag captured on main).
func TestPolicyWire_UnscopedUnchanged(t *testing.T) {
	wantBody, err := os.ReadFile(filepath.Join("testdata", "policy_overlay_none.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	wantETag, err := os.ReadFile(filepath.Join("testdata", "policy_overlay_none.golden.etag"))
	if err != nil {
		t.Fatal(err)
	}
	ps := newPolicyServer(filepath.Join("testdata", "policy_overlay_none.yaml"), "", slog.New(slog.DiscardHandler), NewWorkerRegistry())
	ps.Refresh()
	body, etag := servePolicyOnce(t, ps)
	if string(body) != string(wantBody) {
		t.Errorf("body differs from golden\n got: %s\nwant: %s", body, wantBody)
	}
	if strings.Trim(etag, `"`) != strings.Trim(strings.TrimSpace(string(wantETag)), `"`) {
		t.Errorf("ETag = %s, want golden %s", etag, wantETag)
	}
	// An unscoped condition adds no wire field either.
	w := scopedMCPWire(&config.MCPToolCondition{AgentID: "ci"})
	before, _ := json.Marshal(w)
	after, _ := json.Marshal(projectScoped(w))
	if string(before) != string(after) || strings.Contains(string(after), "Scoped") {
		t.Errorf("unscoped wire changed:\n%s\n%s", before, after)
	}
}

func TestProjectScoped_Allow(t *testing.T) {
	in := policyWire{Allowlist: []config.AllowlistEntry{
		{Domain: "a.example.com"}, scopedEntry("b.example.com", "eng"), {Domain: "c.example.com"},
		{Domain: "d.example.com", Users: []string{"bob@example.com"}},
	}}
	out := projectScoped(in)
	if len(out.Allowlist) != 2 || out.Allowlist[0].Domain != "a.example.com" || out.Allowlist[1].Domain != "c.example.com" {
		t.Fatalf("allowlist = %+v", out.Allowlist)
	}
	if len(out.ScopedAllowlist) != 2 || out.ScopedAllowlist[0].Domain != "b.example.com" || out.ScopedAllowlist[1].Domain != "d.example.com" {
		t.Fatalf("scopedAllowlist = %+v", out.ScopedAllowlist)
	}
	if !reflect.DeepEqual(out.ScopedAllowPos, []int{1, 3}) {
		t.Fatalf("pos = %v", out.ScopedAllowPos)
	}
	if len(in.Allowlist) != 4 {
		t.Fatal("projectScoped modified its input")
	}
	// Idempotent: the ETag of a doc equals the ETag of its served projection.
	if !reflect.DeepEqual(projectScoped(out), out) || etagFor(in) != etagFor(out) {
		t.Fatal("projection is not idempotent")
	}
	if etagFor(in) == etagFor(policyWire{Allowlist: []config.AllowlistEntry{{Domain: "a.example.com"}, {Domain: "c.example.com"}}}) {
		t.Fatal("the ETag must cover scoped rules")
	}
}

func TestProjectScoped_MCP(t *testing.T) {
	real := &config.MCPToolCondition{TimeWindow: "09-17", Groups: []string{"eng"}}
	in := scopedMCPWire(real)
	out := projectScoped(in)
	got := out.Settings.MCP.Tools.Constraints["deploy"]
	if got.AllowWhen == nil || got.AllowWhen.AgentID != config.ReservedScopedAgentID || len(got.AllowWhen.Groups) != 0 || got.AllowWhen.TimeWindow != "" {
		t.Fatalf("AllowWhen = %+v, want the bare sentinel", got.AllowWhen)
	}
	if !reflect.DeepEqual(got.AllowWhenScoped, real) {
		t.Fatalf("AllowWhenScoped = %+v", got.AllowWhenScoped)
	}
	if c := out.Settings.MCP.Tools.Constraints["read"]; c.AllowWhen.AgentID != "ci" || c.AllowWhenScoped != nil {
		t.Fatalf("unscoped tool changed: %+v", c)
	}
	if in.Settings.MCP.Tools.Constraints["deploy"].AllowWhen != real || real.AgentID != "" {
		t.Fatal("projectScoped modified its input")
	}
	if !reflect.DeepEqual(projectScoped(out), out) {
		t.Fatal("projection is not idempotent")
	}
}

// Served end to end: one body per ETag hides scoped rules from a lenient
// decode, and a new worker's pull restores them in order.
func TestServePolicy_ScopedRoundTrip(t *testing.T) {
	ps := newPolicyServer(overlayFixture(t), "", slog.New(slog.DiscardHandler), NewWorkerRegistry())
	if err := ps.addOverlay(wireOverlay{name: "scoped", apply: func(_ context.Context, w *policyWire) (string, error) {
		w.Allowlist = append(w.Allowlist[:1], append([]config.AllowlistEntry{scopedEntry("scoped.example.com", "eng")}, w.Allowlist[1:]...)...)
		w.Settings.MCP.Tools = &config.MCPToolsSettings{Allow: []string{"deploy"}, Constraints: map[string]config.MCPToolConstraints{
			"deploy": {AllowWhen: &config.MCPToolCondition{Groups: []string{"eng"}}},
		}}
		return "s", nil
	}}); err != nil {
		t.Fatal(err)
	}
	ps.Refresh()
	body, _ := servePolicyOnce(t, ps)

	for _, d := range allowDomains(t, body) {
		if d == "scoped.example.com" {
			t.Fatal("scoped host is in the plain allowlist")
		}
	}
	if !strings.Contains(string(body), config.ReservedScopedAgentID) {
		t.Fatal("body lacks the MCP sentinel")
	}
	// The watch (dashboard, audit, diff) keeps the real rules.
	if w, _, _, _ := ps.snapshot(); len(w.Allowlist) != 3 || w.Allowlist[1].Domain != "scoped.example.com" {
		t.Fatalf("snapshot allowlist = %+v", w.Allowlist)
	}

	ts := httptest.NewTLSServer(http.HandlerFunc(ps.ServePolicy))
	defer ts.Close()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	rp, err := config.NewRemoteProvider(ts.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := rp.SetCACert(caPath); err != nil {
		t.Fatal(err)
	}
	if err := rp.Pull(); err != nil {
		t.Fatalf("pull: %v", err)
	}
	pol, err := rp.GetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.Allowlist) != 3 || pol.Allowlist[1].Domain != "scoped.example.com" || len(pol.Allowlist[1].Groups) != 1 {
		t.Fatalf("worker allowlist = %+v", pol.Allowlist)
	}
	aw := rp.Settings().MCP.Tools.Constraints["deploy"].AllowWhen
	if aw == nil || aw.AgentID != "" || len(aw.Groups) != 1 {
		t.Fatalf("worker AllowWhen = %+v", aw)
	}
}

// A served policy with scoped allow entries and no identity block warns once
// at load (#617); an identity block silences it. The message carries no group
// names.
func TestLintScopedWithoutIdentity(t *testing.T) {
	scoped := policyWire{Allowlist: []config.AllowlistEntry{scopedEntry("scoped.example.com", "secret-group")}}
	var buf strings.Builder
	ps := newPolicyServer("", "", slog.New(slog.NewTextHandler(&buf, nil)), NewWorkerRegistry())

	ps.lintScopedWithoutIdentity(policyWire{Allowlist: []config.AllowlistEntry{{Domain: "plain.example.com"}}})
	if buf.Len() != 0 {
		t.Fatalf("warned without scoped entries: %s", buf.String())
	}
	withID := scoped
	withID.Settings = &config.SettingsWire{Identity: &config.IdentitySettings{Issuer: "https://idp.example.com"}}
	ps.lintScopedWithoutIdentity(withID)
	if buf.Len() != 0 {
		t.Fatalf("warned with an identity block: %s", buf.String())
	}
	ps.lintScopedWithoutIdentity(scoped)
	ps.lintScopedWithoutIdentity(scoped) // once
	if got := strings.Count(buf.String(), "no identity block"); got != 1 {
		t.Fatalf("warnings = %d, want 1\n%s", got, buf.String())
	}
	if strings.Contains(buf.String(), "secret-group") {
		t.Fatalf("warning leaks a group name: %s", buf.String())
	}
	// The projected form (scoped entries moved out of Allowlist) warns too.
	ps2 := newPolicyServer("", "", slog.New(slog.NewTextHandler(&buf, nil)), NewWorkerRegistry())
	buf.Reset()
	ps2.lintScopedWithoutIdentity(projectScoped(scoped))
	if !strings.Contains(buf.String(), "no identity block") {
		t.Fatalf("projected wire did not warn: %s", buf.String())
	}
	// Add the identity block, then remove it: the WARN comes back.
	buf.Reset()
	ps.lintScopedWithoutIdentity(withID)
	ps.lintScopedWithoutIdentity(scoped)
	if got := strings.Count(buf.String(), "no identity block"); got != 1 {
		t.Fatalf("re-warnings after add then remove = %d, want 1\n%s", got, buf.String())
	}
	// A changed scoped count warns again.
	buf.Reset()
	two := policyWire{Allowlist: []config.AllowlistEntry{scopedEntry("a.example.com", "g"), scopedEntry("b.example.com", "g")}}
	ps.lintScopedWithoutIdentity(two)
	if got := strings.Count(buf.String(), "no identity block"); got != 1 {
		t.Fatalf("warnings after the count changed = %d, want 1", got)
	}
}

func legacyDenyDomains(w policyWire) []string {
	n := len(w.Denylist) - w.LegacyDenyCount
	var out []string
	for _, d := range w.Denylist[n:] {
		out = append(out, d.Domain)
	}
	return out
}

// TestProjectScoped_LegacyDeny (#618): a host named only by scoped entries is
// denied explicitly on the wire an old worker reads; a host an unscoped entry
// also covers is not, and neither is anything when nothing is scoped.
func TestProjectScoped_LegacyDeny(t *testing.T) {
	in := policyWire{
		Allowlist: []config.AllowlistEntry{
			{Domain: "plain.example.com"},
			scopedEntry("only.example.com", "eng"),
			scopedEntry("mixed.example.com", "eng"),
			{Domain: "mixed.example.com"},
			{Domain: "port.example.com", Port: 8443, Paths: []string{"/a"}},
			{Domain: "port.example.com", Port: 9443, Users: []string{"bob@example.com"}, Methods: []string{"GET"}},
			scopedEntry("*.wild.example.com", "eng"),
			scopedEntry("*.cover.example.com", "eng"),
			{Domain: "api.cover.example.com"},
			scopedEntry("already.example.com", "eng"),
			scopedEntry("only.example.com", "ops"),
			scopedEntry("*.rx.example.com", "eng"),
		},
		Denylist: []config.DenylistEntry{{Domain: "bad.example.com"}, {Domain: "already.example.com"}, {Domain: `~^[^.]+\.rx\.example\.com$`}},
	}
	out := projectScoped(in)
	want := []string{"only.example.com", "port.example.com", "*.wild.example.com", "*.rx.example.com"}
	if got := legacyDenyDomains(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy deny = %v, want %v", got, want)
	}
	if out.Denylist[len(out.Denylist)-3].Port != 9443 {
		t.Errorf("port-scoped deny = %+v, want port 9443", out.Denylist[len(out.Denylist)-3])
	}
	if out.Denylist[0].Domain != "bad.example.com" || len(in.Denylist) != 3 {
		t.Errorf("operator denylist changed: out=%+v in=%+v", out.Denylist, in.Denylist)
	}
	// Idempotent: a projected wire projects to itself.
	again, _ := json.Marshal(projectScoped(out))
	first, _ := json.Marshal(out)
	if string(again) != string(first) {
		t.Errorf("projection is not idempotent:\n%s\n%s", first, again)
	}
}

// TestProjectScoped_NoLegacyDenyWithoutScoped: nothing scoped, nothing added.
func TestProjectScoped_NoLegacyDenyWithoutScoped(t *testing.T) {
	out := projectScoped(policyWire{Allowlist: []config.AllowlistEntry{{Domain: "a.example.com"}}})
	if len(out.Denylist) != 0 || out.LegacyDenyCount != 0 {
		t.Fatalf("denylist = %+v count %d", out.Denylist, out.LegacyDenyCount)
	}
}

// TestProjectScoped_LegacyDenyMarker: the served body marks exactly the
// appended entries so a worker with grouppolicy/v1 can strip them (see
// config.TestParseRemotePolicy_LegacyDeny).
func TestProjectScoped_LegacyDenyMarker(t *testing.T) {
	in := policyWire{
		Allowlist: []config.AllowlistEntry{{Domain: "a.example.com"}, scopedEntry("b.example.com", "eng")},
		Denylist:  []config.DenylistEntry{{Domain: "bad.example.com"}},
	}
	body, err := json.Marshal(projectScoped(in))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"legacyDenyCount":1`) || !strings.Contains(string(body), `"b.example.com"`) {
		t.Fatalf("body = %s", body)
	}
}

// TestProjectScoped_LegacyDenyNeverSkippedByRegex (#618): an operator regex deny
// is not proof of coverage for a wildcard or regex scoped pattern, so the legacy
// deny is still added (a duplicate is harmless; a gap hands a host to the judge).
func TestProjectScoped_LegacyDenyNeverSkippedByRegex(t *testing.T) {
	for name, tc := range map[string]struct {
		scoped string
		deny   string
		want   bool // legacy deny added
	}{
		"regex deny vs wildcard scoped":   {"*.x.example.com", `~^[^.]+\.x\.example\.com$`, true},
		"regex deny vs regex scoped":      {`~^a\.example\.com$`, `~^a.*$`, true},
		"regex deny vs exact scoped":      {"a.example.com", `~^a\.example\.com$`, true},
		"wildcard deny covers exact":      {"a.x.example.com", "*.x.example.com", false},
		"wildcard deny covers sub-wild":   {"*.a.x.example.com", "*.x.example.com", false},
		"wildcard deny not covering wild": {"*.example.com", "*.x.example.com", true},
		"identical regex":                 {`~^a\.example\.com$`, `~^a\.example\.com$`, false},
		"exact deny vs wildcard scoped":   {"*.x.example.com", "a.x.example.com", true},
	} {
		in := policyWire{
			Allowlist: []config.AllowlistEntry{scopedEntry(tc.scoped, "eng")},
			Denylist:  []config.DenylistEntry{{Domain: tc.deny}},
		}
		out := projectScoped(in)
		if got := out.LegacyDenyCount == 1; got != tc.want {
			t.Errorf("%s: legacy deny added = %v, want %v (denylist %+v)", name, got, tc.want, out.Denylist)
		}
	}
}

// TestBundlePolicy_CarriesLegacyDeny (#618): the signed payload is the
// projected wire, so the legacy denies and their count are inside the
// signature (config.TestParseRemotePolicy_LegacyDeny covers the strip).
func TestBundlePolicy_CarriesLegacyDeny(t *testing.T) {
	raw, _, err := bundlePolicy(policyWire{
		Allowlist: []config.AllowlistEntry{{Domain: "a.example.com"}, scopedEntry("b.example.com", "eng")},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Denylist        []config.DenylistEntry `json:"denylist"`
		LegacyDenyCount int                    `json:"legacyDenyCount"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.LegacyDenyCount != 1 || len(got.Denylist) != 1 || got.Denylist[0].Domain != "b.example.com" {
		t.Fatalf("bundle policy = %+v", got)
	}
}

// TestProjectScoped_LegacyDenyNonASCII: the projected deny is the ToLower of the
// scoped domain (what the worker's marker check compares against).
func TestProjectScoped_LegacyDenyNonASCII(t *testing.T) {
	dom := "\u0130.example.com"
	out := projectScoped(policyWire{Allowlist: []config.AllowlistEntry{scopedEntry(dom, "eng")}})
	if out.LegacyDenyCount != 1 || out.Denylist[0].Domain != strings.ToLower(dom) {
		t.Fatalf("denylist = %+v count %d", out.Denylist, out.LegacyDenyCount)
	}
}
