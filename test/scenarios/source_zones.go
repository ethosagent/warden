package scenarios

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/test/harness"
)

// The source-IP zone scenarios (#379). The harness agent connects from
// 127.0.0.1 and AgentFrom("127.0.0.2") from a second loopback address, so one
// worker sees two source zones: 127.0.0.2 is the CI runners' host, the rest of
// 127.0.0.0/8 is the lab. In-process only: the second source address is a
// property of the socket the in-process harness dials with.

const zoneHost = "api.example.com"

func sourceZoneOpts(unmapped string, mappings ...config.SourceMapping) []harness.Option {
	return []harness.Option{
		harness.WithIdentity(config.IdentityModeOff), // signed receipts, no token verification
		harness.WithSourceZones(unmapped, mappings...),
	}
}

func sourceZoneAttributionOpts() []harness.Option {
	return sourceZoneOpts("",
		config.SourceMapping{CIDR: "127.0.0.0/8", Agent: "lab"},
		config.SourceMapping{CIDR: "127.0.0.2/32", Agent: "ci-runners"},
	)
}

func sourceZoneStrictOpts() []harness.Option {
	return sourceZoneOpts(config.UnmappedSourceDeny, config.SourceMapping{CIDR: "127.0.0.2/32", Agent: "ci-runners"})
}

func zoneGet(t *testing.T, c *http.Client, hdr map[string]string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://"+zoneHost+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET through the worker: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// zoneAllowEvents are the allow events by agent id.
func zoneAllowEvents(evs []analytics.Event) map[string]analytics.Event {
	out := map[string]analytics.Event{}
	for _, e := range eventsFor(evs, zoneHost, "allow") {
		out[e.AgentID] = e
	}
	return out
}

// sourceZoneAttribution: a connection from a mapped CIDR is attributed to the
// mapped agent in its event, its signed receipt and the metric; the longest
// prefix wins (127.0.0.2 is ci-runners, not lab); a forged X-Forwarded-For
// naming the trusted address changes nothing; no raw IP reaches a log.
func sourceZoneAttribution(t *testing.T, h *harness.H) {
	h.Upstream(zoneHost)

	if st := zoneGet(t, h.AgentFrom("127.0.0.2"), nil); st != http.StatusOK {
		t.Fatalf("GET from the ci-runners source = %d, want 200", st)
	}
	forged := map[string]string{
		"X-Forwarded-For": "127.0.0.2",
		"Forwarded":       "for=127.0.0.2",
	}
	if st := zoneGet(t, h.Agent(), forged); st != http.StatusOK {
		t.Fatalf("GET from the lab source = %d, want 200", st)
	}

	byAgent := zoneAllowEvents(h.Events())
	ci, ok := byAgent["ci-runners"]
	if !ok || ci.IdentitySource != "zone" || ci.SourceZone != "ci-runners" {
		t.Errorf("the 127.0.0.2 request is not attributed to ci-runners by zone: %+v", byAgent)
	}
	lab, ok := byAgent["lab"]
	if !ok || lab.IdentitySource != "zone" || lab.SourceZone != "lab" {
		t.Errorf("the 127.0.0.1 request (with a forged X-Forwarded-For) is not attributed to lab: %+v", byAgent)
	}
	if len(byAgent) != 2 {
		t.Errorf("allow events by agent = %+v, want exactly ci-runners and lab", byAgent)
	}

	// The same attribution is in the signed receipts.
	var sawReceipt bool
	for _, r := range h.Receipts() {
		if r.Domain == zoneHost && r.Decision == "allow" && r.AgentID == "ci-runners" && r.IdentitySource == "zone" {
			sawReceipt = true
		}
	}
	if !sawReceipt {
		t.Error("no signed receipt attributes the ci-runners request to its zone")
	}

	if h.MetricsAvailable() {
		m := h.Metrics()
		if got := m[harness.MetricKey("warden.identity.source.total", map[string]string{"result": "mapped"})]; got < 2 {
			t.Errorf("warden.identity.source.total{result=mapped} = %v, want at least 2", got)
		}
		for k := range m {
			if strings.Contains(k, "127.0.0") || strings.Contains(k, "ci-runners") {
				t.Errorf("a metric carries an address or an agent id: %s", k)
			}
		}
	}

	// No raw IP in the decision logs unless identity.logSourceIp is on.
	for _, line := range strings.Split(h.Logs(), "\n") {
		if strings.Contains(line, "egress decision") && (strings.Contains(line, "source_ip") || strings.Contains(line, "127.0.0.2")) {
			t.Errorf("a decision log line carries a raw source address: %s", line)
		}
	}
}

// sourceZoneStrictDeny: with unmappedSource deny a connection from outside
// every zone is refused before policy and any dial, with a source_unmapped
// deny event and no upstream request; a mapped source is served.
func sourceZoneStrictDeny(t *testing.T, h *harness.H) {
	u := h.Upstream(zoneHost)

	req, err := http.NewRequest(http.MethodGet, "https://"+zoneHost+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := h.Agent().Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("a request from an unmapped source got status %d, want the connection refused", resp.StatusCode)
	}
	if n := len(u.Requests()); n != 0 {
		t.Errorf("the upstream saw %d request(s) from an unmapped source, want 0", n)
	}

	if st := zoneGet(t, h.AgentFrom("127.0.0.2"), nil); st != http.StatusOK {
		t.Fatalf("GET from the mapped source = %d, want 200", st)
	}

	evs := h.Events()
	i := slices.IndexFunc(evs, func(e analytics.Event) bool { return e.Reason == string(denyreason.SourceUnmapped) })
	if i < 0 {
		t.Fatalf("no source_unmapped deny event among %d events", len(evs))
	}
	if d := evs[i]; d.Decision != "deny" || d.Domain != "" || d.IdentitySource != "anonymous" {
		t.Errorf("the deny event = %+v, want a domain-less anonymous source_unmapped deny", d)
	}
	if got := zoneAllowEvents(evs)["ci-runners"]; got.IdentitySource != "zone" {
		t.Errorf("the mapped request was not attributed by zone: %+v", got)
	}
	if h.MetricsAvailable() {
		if got := h.Metrics()[harness.MetricKey("warden.identity.source.total", map[string]string{"result": "denied"})]; got != 1 {
			t.Errorf("warden.identity.source.total{result=denied} = %v, want 1", got)
		}
	}
}
