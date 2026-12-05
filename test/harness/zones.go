package harness

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/ethosagent/warden/internal/config"
)

// WithSourceZones distributes identity.sourceMappings (#379) to the workers:
// every connection whose socket peer address lies in a mapping's CIDR is
// attributed to its agent. unmapped is "" or "tag-anonymous" (attribute, never
// deny) or "deny" (refuse unmapped sources at accept). The control plane's
// config lists each mapped agent under agents: so its validation passes.
//
// The harness agent connects from 127.0.0.1; AgentFrom connects from another
// loopback address, so one test can speak from several zones. In-process only.
func WithSourceZones(unmapped string, mappings ...config.SourceMapping) Option {
	return func(h *H) {
		h.zoneMappings = append([]config.SourceMapping(nil), mappings...)
		h.zoneUnmapped = unmapped
	}
}

// zoneAgentsYAML lists the mapped agent ids under the control plane's agents:
// key (each must be a known agent for the mapping to validate).
func (h *H) zoneAgentsYAML() string {
	if len(h.zoneMappings) == 0 {
		return ""
	}
	seen := map[string]bool{}
	var b strings.Builder
	b.WriteString("\nagents:\n")
	for _, m := range h.zoneMappings {
		if !seen[m.Agent] {
			seen[m.Agent] = true
			fmt.Fprintf(&b, "  - id: %s\n", m.Agent)
		}
	}
	return b.String()
}

// AgentFrom is an HTTP client that reaches the worker's proxy from the given
// loopback source address (for example "127.0.0.2"; all of 127.0.0.0/8 is local
// on Linux), so the proxy sees that peer address. Like Agent it trusts the
// proxy CA. It is not cached: each call builds a fresh client with its own
// connections. In-process only, because the source address is a property of
// the socket the harness dials with.
func (h *H) AgentFrom(sourceIP string) *http.Client {
	h.tb.Helper()
	if h.agentClients != nil {
		h.tb.Fatalf("harness: AgentFrom needs the in-process worker proxy")
	}
	ip := net.ParseIP(sourceIP)
	if ip == nil {
		h.tb.Fatalf("harness: AgentFrom: %q is not an IP address", sourceIP)
	}
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}, Timeout: defaultAgentTimeout}
	base := &http.Transport{
		Proxy:       func(*http.Request) (*url.URL, error) { return url.Parse("http://" + h.ProxyAddr()) },
		DialContext: d.DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs:    h.proxyCA.pool(),
			MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives: true,
	}
	h.tb.Cleanup(base.CloseIdleConnections)
	return &http.Client{Timeout: defaultAgentTimeout, Transport: &recordingTransport{base: base, h: h}}
}
