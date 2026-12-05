package controlplane

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/clock/clocktest"
	"github.com/ethosagent/warden/internal/dashboard"
	"github.com/ethosagent/warden/internal/integration"
)

const unsignedTestToken = "s3cret"

// pullPolicy is one authenticated (legacy token) GET /policy from worker id,
// asking for accept when set.
func pullPolicy(t *testing.T, s *Server, id, accept string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/policy", nil)
	req.Header.Set(analytics.ProxyIDHeader, id)
	req.Header.Set("Authorization", "Bearer "+unsignedTestToken)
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
		views[i].Online = true // the registry clock is the fake one here
	}
	FlagNoSignedBundles(views, s.policy.bundles != nil)
	got := map[string]bool{}
	for _, v := range views {
		got[v.ProxyID] = v.NoSignedBundles
	}
	return got
}

// An unsigned control plane raises exactly one Finding per worker that asked
// for a signed bundle and flags it; a worker that did not ask gets neither. A
// worker that drops its pins is unflagged by its next plain pull.
func TestUnsignedBundleAskFinding(t *testing.T) {
	clk := clocktest.NewFake(btStart)
	s := New(Config{PolicyPath: overlayFixture(t), Token: unsignedTestToken, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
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

	// A worker that dropped its pins is cleared by its next plain pull.
	pullPolicy(t, s, "w-signed-1", "")
	if flags := unsignedFlags(s); flags["w-signed-1"] || !flags["w-signed-2"] {
		t.Errorf("fleet flags after w-signed-1 dropped its pins = %v", flags)
	}
	pullPolicy(t, s, "w-signed-1", BundleMediaType)

	// Still asking a day later: one more Finding, so the stalled worker stays
	// visible after the stored alert auto-resolved.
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
	h.s.cfg.Token = unsignedTestToken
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

// Cycling proxy ids with the signed-bundle Accept header (the id is an
// unchecked header on a legacy-token or open control plane) must not write one
// alert per request: malformed ids and open mode get one fleet Finding, and
// well-formed ids stop at the cap, then one aggregate.
func TestUnsignedBundleAskFindingsAreBounded(t *testing.T) {
	clk := clocktest.NewFake(btStart)
	s := New(Config{PolicyPath: overlayFixture(t), Token: unsignedTestToken, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	pub := &recFindings{}
	s.findings = pub
	s.registry.now = clk.Now
	s.policy.Refresh()
	for i := range 500 {
		pullPolicy(t, s, "w-"+strconv.Itoa(i), BundleMediaType)
	}
	for i := range 100 {
		pullPolicy(t, s, "bad id/"+strconv.Itoa(i), BundleMediaType)
	}
	got := pub.byRule(findingBundleUnsignedRequested)
	if len(got) != unsignedBundleFindingCap+1 {
		t.Fatalf("findings = %d, want the cap (%d) plus one fleet aggregate", len(got), unsignedBundleFindingCap)
	}
	if last := got[len(got)-1]; last.DedupKey != findingBundleUnsignedRequested+":fleet" {
		t.Errorf("last dedup key = %q, want the fleet aggregate", last.DedupKey)
	}

	// Open mode: nobody is authenticated, so one fleet Finding in all.
	open := New(Config{PolicyPath: overlayFixture(t), Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	pub2 := &recFindings{}
	open.findings = pub2
	open.policy.Refresh()
	for i := range 50 {
		req := httptest.NewRequest(http.MethodGet, "/policy", nil)
		req.Header.Set(analytics.ProxyIDHeader, "w-"+strconv.Itoa(i))
		req.Header.Set("Accept", BundleMediaType)
		open.policy.ServePolicy(httptest.NewRecorder(), req)
	}
	if got := pub2.byRule(findingBundleUnsignedRequested); len(got) != 1 || got[0].DedupKey != findingBundleUnsignedRequested+":fleet" {
		t.Errorf("open-mode findings = %+v, want exactly the fleet one", got)
	}
}

// The fleet view's workers JSON carries noSignedBundles through the real
// dash.SetWorkers closure, and clears it when the worker pulls without the
// signed-bundle Accept header.
func TestFleetViewFlagsUnsignedBundleAsk(t *testing.T) {
	s := New(Config{PolicyPath: overlayFixture(t), Logger: slog.New(slog.DiscardHandler)})
	s.findings = &recFindings{}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	pull := func(id, accept string) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/policy", nil)
		req.Header.Set(analytics.ProxyIDHeader, id)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	rows := func() map[string]bool {
		resp, err := http.Get(ts.URL + "/dashboard/api/workers")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var vs []struct {
			ProxyID         string `json:"proxyId"`
			NoSignedBundles bool   `json:"noSignedBundles"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&vs); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, v := range vs {
			out[v.ProxyID] = v.NoSignedBundles
		}
		return out
	}
	pull("pinned", BundleMediaType)
	pull("plain", "")
	if got := rows(); !got["pinned"] || got["plain"] {
		t.Fatalf("flags = %v, want only pinned", got)
	}
	pull("pinned", "")
	if got := rows(); got["pinned"] {
		t.Errorf("flag did not clear after the worker dropped its pins: %v", got)
	}
}
