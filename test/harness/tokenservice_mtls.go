package harness

import (
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/ethosagent/warden/internal/identity"
)

// tls_client_auth for headless issuance (#818): the control plane boots with
// tokenService.headlessMTLS.enabled, trusting the machine CA of WithClientCerts
// (the same CA the workers' proxy.clientCerts trusts). A machine presents its
// certificate in the TLS handshake with the token request, the way a headless
// client does.

// WithTokenHeadlessMTLS turns on tokenService.headlessMTLS with the machine CA
// of WithClientCerts as the caBundle. Pass it after WithClientCerts and
// WithTokenService. In-process only.
func WithTokenHeadlessMTLS() Option {
	return func(h *H) { h.wantTokenMTLS = true }
}

// headlessMTLSYAML renders the tokenService.headlessMTLS block (empty without
// the option).
func (h *H) headlessMTLSYAML() string {
	if !h.wantTokenMTLS {
		return ""
	}
	if h.certs == nil {
		h.tb.Fatal("harness: WithTokenHeadlessMTLS needs WithClientCerts (its machine CA is the caBundle)")
	}
	h.setupClientCerts()
	return "  headlessMTLS:\n    enabled: true\n    caBundle: " + h.certs.cfg.CABundle + "\n"
}

// HeadlessCertForm is a client_credentials body for tls_client_auth: the grant
// and client_id, no assertion.
func HeadlessCertForm(clientID string, extra url.Values) url.Values {
	f := url.Values{"grant_type": {grantTypeHeadless}, "client_id": {clientID}}
	for k, v := range extra {
		f[k] = v
	}
	return f
}

// MachineTLSCert is machine's certificate as a client credential.
func (h *H) MachineTLSCert(machine string) tls.Certificate {
	h.tb.Helper()
	h.setupClientCerts()
	l, ok := h.certs.leaves[machine]
	if !ok {
		h.tb.Fatalf("harness: no machine %q", machine)
	}
	return l.TLS()
}

// IssueMachineCert issues a certificate under the machine CA with spec (an
// expired window, no client-auth key usage, ...).
func (h *H) IssueMachineCert(spec LeafSpec) tls.Certificate {
	h.tb.Helper()
	h.setupClientCerts()
	return h.certs.machineCA.Leaf(spec).TLS()
}

// ForeignCert issues a certificate under a CA the control plane does not trust.
func (h *H) ForeignCert(name string) tls.Certificate {
	h.tb.Helper()
	return NewTestCA(h.tb, "foreign-ca").Leaf(LeafSpec{CommonName: name}).TLS()
}

// CertX5t is the cnf x5t#S256 text of cert's leaf.
func CertX5t(cert tls.Certificate) string {
	return identity.FormatX5tS256(sha256.Sum256(cert.Certificate[0]))
}

// TokenRequestWithCert POSTs form to the token endpoint over a TLS connection
// that presents cert as its client certificate (none when cert is nil), plus
// the extra headers.
func (c *CPClient) TokenRequestWithCert(cert *tls.Certificate, form url.Values, hdr http.Header) RawResponse {
	c.h.tb.Helper()
	tr := c.cl.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	if cert != nil {
		tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
	}
	cl := &http.Client{Transport: tr}
	defer cl.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodPost, c.TokenEndpointURL(), strings.NewReader(form.Encode()))
	if err != nil {
		c.h.tb.Fatalf("harness: build the token request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := cl.Do(req)
	if err != nil {
		c.h.tb.Fatalf("harness: POST %s: %v", TokenEndpointPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		c.h.tb.Fatalf("harness: read the token reply: %v", err)
	}
	return RawResponse{Status: resp.StatusCode, Header: resp.Header, Body: string(b)}
}
