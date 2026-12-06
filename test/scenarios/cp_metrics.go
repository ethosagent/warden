package scenarios

import (
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/test/harness"
)

// The control plane's own metrics (#830): a central ingest that the bounds
// clamp shows up as warden.analytics.ingest_clamped.total{kind=evidence} on the
// control plane's meter, and no control plane metric key carries a user, agent
// or proxy id. In-process only: the compose control plane exports no reader.

func cpMetricsOpts() []harness.Option {
	return []harness.Option{harness.WithCPMetrics()}
}

func cpMetricsIngestClamped(t *testing.T, h *harness.H) {
	const proxyID = "proxy-cpmetrics-secret-id"
	key := harness.MetricKey("warden.analytics.ingest_clamped.total", map[string]string{"kind": "evidence"})
	if got := h.CPMetrics()[key]; got != 0 {
		t.Fatalf("%s = %v before any ingest, want 0", key, got)
	}

	ev := analytics.Event{Domain: "cpmetrics.example.com", Port: 443, Protocol: "https", Method: "POST", Decision: "allow", AgentID: "agent-cpmetrics", UserSub: "user-cpmetrics"}
	for range analytics.MaxEvidenceSamples + 5 {
		ev.Evidence = append(ev.Evidence, "••••••••ab,c (len 20)")
	}
	if err := h.CP().IngestEvents(proxyID, []analytics.Event{ev}); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	m := h.CPMetrics()
	if got := m[key]; got != 5 {
		t.Errorf("%s = %v, want 5 (the items over the cap)", key, got)
	}
	for k := range m {
		for _, id := range []string{proxyID, "agent-cpmetrics", "user-cpmetrics", "cpmetrics.example.com"} {
			if strings.Contains(k, id) {
				t.Errorf("control plane metric key carries %q: %s", id, k)
			}
		}
	}
}
