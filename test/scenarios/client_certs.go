package scenarios

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/analytics"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/test/harness"
)

// The per-machine client-certificate scenarios (#378). Machines share one
// worker; each connects to the CONNECT listener over TLS with its own
// certificate from the operator's machine CA, and the worker attributes every
// connection to the agent the certificate maps to. In-process only: the
// proxy.clientCerts block is local worker config.

const certHost = "api.example.com"

func clientCertRequireOpts() []harness.Option {
	return []harness.Option{
		harness.WithIdentity(config.IdentityModeOff), // signed receipts, no token verification
		harness.WithClientCerts(config.ClientCertsRequire, "machine-a", "machine-b"),
	}
}

func clientCertAttributeOpts() []harness.Option {
	return []harness.Option{
		harness.WithIdentity(config.IdentityModeOff),
		harness.WithClientCerts(config.ClientCertsAttribute, "machine-a", "machine-b"),
		harness.RevokeMachineCertAtBoot("machine-b"),
	}
}

func clientCertDisabledOpts() []harness.Option {
	return []harness.Option{
		harness.WithIdentity(config.IdentityModeAttribute),
		harness.WithTokenService(),
		harness.WithClientCerts(config.ClientCertsRequire, "machine-a", "machine-b"),
	}
}

func certGetStatus(c *http.Client) (int, error) {
	resp, err := c.Get("https://" + certHost + "/v1/models")
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func certAllowByAgent(evs []analytics.Event) map[string]analytics.Event {
	out := map[string]analytics.Event{}
	for _, e := range eventsFor(evs, certHost, "allow") {
		out[e.AgentID] = e
	}
	return out
}

func hasDeny(evs []analytics.Event, r denyreason.Reason) bool {
	return slices.ContainsFunc(evs, func(e analytics.Event) bool { return e.Decision == "deny" && e.Reason == string(r) })
}

// clientCertRequire: two machines sharing one worker are attributed per
// connection; a connection with no certificate, a foreign-CA certificate or a
// valid certificate that maps to no agent is closed before policy and any dial,
// each with its own deny reason; the upstream only ever sees the two machines.
func clientCertRequire(t *testing.T, h *harness.H) {
	u := h.Upstream(certHost)

	for _, m := range []string{"machine-a", "machine-b"} {
		if st, err := certGetStatus(h.MachineClient(m)); err != nil || st != http.StatusOK {
			t.Fatalf("%s: status = %d, err = %v, want 200", m, st, err)
		}
	}
	for name, c := range map[string]*http.Client{
		"no certificate": h.NoCertClient(),
		"foreign CA":     h.ForeignCertClient(),
		"unmapped (SAN)": h.UnmappedCertClient(),
	} {
		if st, err := certGetStatus(c); err == nil {
			t.Fatalf("%s: got status %d, want the connection refused", name, st)
		}
	}
	if n := len(u.Requests()); n != 2 {
		t.Errorf("the upstream saw %d requests, want 2 (only the two identified machines)", n)
	}

	evs := h.Events()
	by := certAllowByAgent(evs)
	for _, m := range []string{"machine-a", "machine-b"} {
		if e, ok := by[m]; !ok || e.IdentitySource != "cert" {
			t.Errorf("no allow event attributed to %s by cert: %+v", m, by)
		}
	}
	for _, r := range []denyreason.Reason{denyreason.CertRequired, denyreason.CertUntrusted, denyreason.AgentUnregistered} {
		if !hasDeny(evs, r) {
			t.Errorf("no %s deny event among %d events", r, len(evs))
		}
	}
	var sawReceipt bool
	for _, r := range h.Receipts() {
		if r.Domain == certHost && r.Decision == "allow" && r.AgentID == "machine-a" && r.IdentitySource == "cert" {
			sawReceipt = true
		}
	}
	if !sawReceipt {
		t.Error("no signed receipt attributes the machine-a request to its certificate")
	}
	if h.MetricsAvailable() {
		m := h.Metrics()
		if got := m[harness.MetricKey("warden.identity.source.total", map[string]string{"result": "cert_mapped"})]; got != 2 {
			t.Errorf("identity.source{cert_mapped} = %v, want 2", got)
		}
		if got := m[harness.MetricKey("warden.identity.source.total", map[string]string{"result": "cert_denied"})]; got != 3 {
			t.Errorf("identity.source{cert_denied} = %v, want 3", got)
		}
	}
	for _, line := range strings.Split(h.Logs(), "\n") {
		if strings.Contains(line, "BEGIN CERTIFICATE") || strings.Contains(line, "fingerprint") {
			t.Errorf("a log line carries certificate material: %s", line)
		}
	}
}

// clientCertAttribute: attribute mode refuses nobody for a missing, foreign or
// unmapped certificate (they stay anonymous and keep the worker's agent); a
// certificate on the revoked list is not attributed either.
func clientCertAttribute(t *testing.T, h *harness.H) {
	h.Upstream(certHost)
	for name, c := range map[string]*http.Client{
		"machine-a":      h.MachineClient("machine-a"),
		"machine-b":      h.MachineClient("machine-b"), // revoked at boot
		"no certificate": h.NoCertClient(),
		"foreign CA":     h.ForeignCertClient(),
	} {
		if st, err := certGetStatus(c); err != nil || st != http.StatusOK {
			t.Fatalf("%s: status = %d, err = %v, want 200 in attribute mode", name, st, err)
		}
	}
	by := map[string]int{}
	for _, e := range eventsFor(h.Events(), certHost, "allow") {
		by[e.AgentID+"/"+e.IdentitySource]++
	}
	if by["machine-a/cert"] != 1 {
		t.Errorf("allow events = %v, want exactly one machine-a/cert", by)
	}
	if by["machine-b/cert"] != 0 {
		t.Errorf("the revoked certificate was attributed: %v", by)
	}
	anon := 0
	for k, n := range by {
		if strings.HasSuffix(k, "/anonymous") {
			anon += n
		}
	}
	if anon != 3 {
		t.Errorf("anonymous allow events = %d (%v), want 3", anon, by)
	}
}

// clientCertDisabledAgent: disabling a machine's agent in the registry refuses
// that machine's connections (agent_disabled) and only that machine's.
func clientCertDisabledAgent(t *testing.T, h *harness.H) {
	h.Upstream(certHost)
	h.RegisterTokenAgent("machine-a", []string{"warden-agents"}, nil)
	h.RegisterTokenAgent("machine-b", []string{"warden-agents"}, nil)
	for _, m := range []string{"machine-a", "machine-b"} {
		if st, err := certGetStatus(h.MachineClient(m)); err != nil || st != http.StatusOK {
			t.Fatalf("%s before the kill switch: status = %d, err = %v", m, st, err)
		}
	}
	h.DisableTokenAgent("machine-b")
	h.Eventually("the worker to refuse machine-b's certificate", func() bool {
		h.Clock().Advance(time.Second)
		_, err := certGetStatus(h.MachineClient("machine-b"))
		return err != nil
	})
	if st, err := certGetStatus(h.MachineClient("machine-a")); err != nil || st != http.StatusOK {
		t.Fatalf("machine-a after machine-b was disabled: status = %d, err = %v, want 200", st, err)
	}
	if !hasDeny(h.Events(), denyreason.AgentDisabled) {
		t.Error("no agent_disabled deny event for the disabled machine")
	}
}
