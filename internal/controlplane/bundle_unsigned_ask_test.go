package controlplane

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/clock/clocktest"
	"github.com/ethosagent/warden/internal/dashboard"
	"github.com/ethosagent/warden/internal/integration"
)

// pullPolicy is one GET /policy from worker id, asking for accept when set.
func pullPolicy(t *testing.T, s *Server, id, accept string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/policy", nil)
	req.Header.Set(analytics.ProxyIDHeader, id)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	s.policy.ServePolicy(rec, req)
	return rec.Code
}

func unsignedFlags(s *Server) map[string]bool {
	views := s.registry.Views()
	for i := range views {
		views[i].Online = true // the fake registry clock is real time here
	}
	FlagNoSignedBundles(views, s.policy.bundles != nil)
	got := map[string]bool{}
	for _, v := range views {
		got[v.ProxyID] = v.NoSignedBundles
	}
	return got
}

// An unsigned control plane raises exactly one Finding per worker that asked
// for a signed bundle and flags it; a worker that did not ask gets neither.
func TestUnsignedBundleAskFinding(t *testing.T) {
	clk := clocktest.NewFake(btStart)
	s := New(Config{PolicyPath: overlayFixture(t), Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	pub := &recFindings{}
	s.findings = pub
	s.registry.now = clk.Now
	s.policy.Refresh()

	for range 3 {
		pullPolicy(t, s, "w-signed-1", BundleMediaType)
		pullPolicy(t, s, "w-signed-2", "application/json, "+BundleMediaType)
		pullPolicy(t, s, "w-plain", "")
	}
	got := pub.byRule(findingBundleUnsignedRequested)
	if len(got) != 2 {
		t.Fatalf("findings = %d, want one per asking worker: %+v", len(got), got)
	}
	seen := map[string]bool{}
	for _, f := range got {
		seen[f.DedupKey] = true
		if f.Severity != integration.SevMedium || !strings.Contains(string(f.Evidence), "bundles_mode=off") {
			t.Errorf("finding = %+v, want medium with bundles_mode=off evidence", f)
		}
	}
	if !seen[findingBundleUnsignedRequested+":w-signed-1"] || !seen[findingBundleUnsignedRequested+":w-signed-2"] {
		t.Errorf("dedup keys = %v", seen)
	}
	flags := unsignedFlags(s)
	if !flags["w-signed-1"] || !flags["w-signed-2"] || flags["w-plain"] {
		t.Errorf("fleet flags = %v, want only the two asking workers", flags)
	}

	// Still asking a day later: one more Finding for each, so the stalled
	// worker stays visible after the stored alert auto-resolved.
	clk.Advance(unsignedBundleRefinding + time.Minute)
	pullPolicy(t, s, "w-signed-1", BundleMediaType)
	if n := len(pub.byRule(findingBundleUnsignedRequested)); n != 3 {
		t.Errorf("findings after the re-raise window = %d, want 3", n)
	}
}

// A control plane that serves signed bundles never raises the Finding and
// flags nothing, even for a worker that asked.
func TestSignedControlPlaneRaisesNoUnsignedBundleFinding(t *testing.T) {
	h := newBundleHarness(t, BundlesOffer, overlayFixture(t), nil, nil, nil, nil)
	pub := &recFindings{}
	h.s.findings = pub
	if code := pullPolicy(t, h.s, "w1", BundleMediaType); code != http.StatusOK {
		t.Fatalf("signed pull = %d", code)
	}
	if n := len(pub.byRule(findingBundleUnsignedRequested)); n != 0 {
		t.Errorf("findings on a signed control plane = %d, want 0", n)
	}
	for id, flagged := range unsignedFlags(h.s) {
		if flagged {
			t.Errorf("%s flagged on a signed control plane", id)
		}
	}
}

func TestFlagNoSignedBundles(t *testing.T) {
	views := []dashboard.WorkerView{
		{ProxyID: "asked", Online: true, SignedBundleAsked: true},
		{ProxyID: "asked-offline", SignedBundleAsked: true},
		{ProxyID: "plain", Online: true},
	}
	FlagNoSignedBundles(views, false)
	if !views[0].NoSignedBundles || views[1].NoSignedBundles || views[2].NoSignedBundles {
		t.Errorf("flags = %v %v %v, want true false false", views[0].NoSignedBundles, views[1].NoSignedBundles, views[2].NoSignedBundles)
	}
	FlagNoSignedBundles(views, true)
	if views[0].NoSignedBundles {
		t.Error("flagged although the control plane serves signed bundles")
	}
}
