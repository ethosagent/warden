package scenarios

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/internal/tokensvc"
	"github.com/ethosagent/warden/test/harness"
)

// tls_client_auth for headless issuance (#818): a machine presents its
// certificate in the TLS handshake with a client_credentials request, instead of
// a client assertion. The certificate must chain to the machine CA, be in date,
// and be a trusted, unrevoked thumbprint of an agent with headless issuance on
// in the registry (#378); that binding decides the agent and the service owner.

func tokenHeadlessMTLSOpts() []harness.Option {
	return append(clientCertRegistryOpts(config.ClientCertsAttribute), harness.WithTokenHeadlessMTLS())
}

// tokenHeadlessMTLSOffOpts is the same deployment with the feature off.
func tokenHeadlessMTLSOffOpts() []harness.Option {
	return tokenServiceOpts(
		harness.WithClientCerts(config.ClientCertsAttribute, "machine-a"),
		harness.RegistryMachineCertsOnly(),
	)
}

func postCert(h *harness.H, cert *tls.Certificate, form url.Values) harness.RawResponse {
	return h.CP().TokenRequestWithCert(cert, form, nil)
}

// tokenHeadlessMTLSIssues: a registered machine certificate issues a token for
// its agent's service owner, bound to the certificate (cnf x5t#S256), with the
// groups narrowed by serviceGroups; the row records the certificate thumbprint;
// revoking the certificate stops the next request; a certificate that does not
// chain, is expired, is unbound, or whose client_id names another agent, is
// refused; so is a non-headless agent and a forwarded header.
func tokenHeadlessMTLSIssues(t *testing.T, h *harness.H) {
	h.Upstream(certHost)
	waitTokenKeyPublished(h)
	h.RegisterHeadlessTokenAgentServiceGroups("machine-a", "svc:fleet", []string{"eng", "ops"}, []string{"ops"}, []string{"read"})
	h.RegisterTokenAgent("machine-b", []string{"eng"}, []string{"read"}) // headless off
	h.RegisterMachineCert("machine-a", "machine-a")
	h.RegisterMachineCert("machine-b", "machine-b")
	a, b := h.MachineTLSCert("machine-a"), h.MachineTLSCert("machine-b")

	tr := decodeToken(t, postCert(h, &a, harness.HeadlessCertForm("machine-a", nil)))
	_, c := verifyWardenToken(t, h, tr.AccessToken)
	if c.Sub != "svc:fleet" || c.Act.Sub != "machine-a" {
		t.Errorf("sub/act = %s/%s, want svc:fleet acting as machine-a", c.Sub, c.Act.Sub)
	}
	if got := harness.CertX5t(a); c.Cnf.X5tS256 != got || c.Cnf.JKT == "" {
		t.Errorf("cnf = %+v, want x5t#S256 %s next to a registered key thumbprint", c.Cnf, got)
	}
	if len(c.Groups) != 1 || c.Groups[0] != "ops" {
		t.Errorf("groups = %v, want only the service groups", c.Groups)
	}
	// An assertion of another agent beside machine-a's certificate is that other
	// agent's request: the certificate is not looked at, the token is unbound.
	other := h.RegisterHeadlessTokenAgent("assertion-1", "svc:assert", []string{"eng"}, []string{"read"})
	_, oc := verifyWardenToken(t, h, decodeToken(t, postCert(h, &a, other.HeadlessForm(nil))).AccessToken)
	if oc.Act.Sub != "assertion-1" || oc.Sub != "svc:assert" || oc.Cnf.X5tS256 != "" {
		t.Errorf("assertion beside a certificate: act/sub/cnf = %s/%s/%+v, want assertion-1's unbound token", oc.Act.Sub, oc.Sub, oc.Cnf)
	}

	// The worker leg: the token is bound to the certificate, so a clientCerts
	// worker serves it over a connection presenting that certificate and
	// refuses it (cert_binding_mismatch) over one without or with another.
	h.Eventually("the worker to serve the mTLS-issued token over the bound certificate", func() bool {
		h.Clock().Advance(time.Second)
		st, _, err := certBody(h.MachineClientWithToken("machine-a", tr.AccessToken))
		return err == nil && st == http.StatusOK
	})
	for name, c := range map[string]*http.Client{
		"another machine's certificate": h.MachineClientWithToken("machine-b", tr.AccessToken),
		"no certificate":                h.NoCertClientWithToken(tr.AccessToken),
	} {
		if st, _, err := certBody(c); err == nil {
			t.Errorf("the mTLS-issued token over %s got status %d, want it refused", name, st)
		}
	}
	h.Eventually("the refusals to be recorded as cert_binding_mismatch", func() bool {
		n := 0
		for _, e := range h.Events() {
			if e.Decision == "deny" && e.Reason == string(denyreason.CertBindingMismatch) {
				n++
			}
		}
		return n >= 2
	})

	var rows []harness.TokenEventRow
	for _, e := range h.TokenEvents() {
		if e.Outcome == tokensvc.OutcomeIssued && strings.HasPrefix(e.KeyJKT, tokensvc.CertKeyJKTPrefix) {
			rows = append(rows, e)
		}
	}
	if len(rows) != 1 || rows[0].KeyJKT != tokensvc.CertKeyJKTPrefix+harness.CertX5t(a) {
		t.Errorf("issued rows = %+v, want one whose key_jkt is the certificate thumbprint", rows)
	}

	const failed = "client_authentication_failed"
	foreign := h.ForeignCert("machine-a")
	expired := h.IssueMachineCert(harness.LeafSpec{CommonName: "machine-a", NotBefore: h.Clock().Now().Add(-48 * time.Hour), NotAfter: h.Clock().Now().Add(-time.Hour)})
	serverOnly := h.IssueMachineCert(harness.LeafSpec{CommonName: "machine-a", EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	unbound := h.IssueMachineCert(harness.LeafSpec{CommonName: "machine-a"})
	requireRefusal(t, "wrong CA", postCert(h, &foreign, harness.HeadlessCertForm("machine-a", nil)), 401, "invalid_client", failed)
	requireRefusal(t, "expired", postCert(h, &expired, harness.HeadlessCertForm("machine-a", nil)), 401, "invalid_client", failed)
	requireRefusal(t, "no client-auth key usage", postCert(h, &serverOnly, harness.HeadlessCertForm("machine-a", nil)), 401, "invalid_client", failed)
	requireRefusal(t, "valid chain, bound to no agent", postCert(h, &unbound, harness.HeadlessCertForm("machine-a", nil)), 401, "invalid_client", failed)
	requireRefusal(t, "client_id of another agent", postCert(h, &a, harness.HeadlessCertForm("machine-b", nil)), 401, "invalid_client", failed)
	requireRefusal(t, "no client_id", postCert(h, &a, url.Values{"grant_type": {"client_credentials"}}), 401, "invalid_client", failed)
	requireRefusal(t, "agent without headless issuance", postCert(h, &b, harness.HeadlessCertForm("machine-b", nil)), 400, "unauthorized_client", "headless_not_enabled")
	requireRefusal(t, "no certificate", postCert(h, nil, harness.HeadlessCertForm("machine-a", nil)), 401, "invalid_client", failed)
	requireRefusal(t, "forwarded header instead of a certificate", h.CP().TokenRequestWithCert(nil, harness.HeadlessCertForm("machine-a", nil),
		http.Header{"X-Forwarded-Client-Cert": {"Hash=" + harness.CertX5t(a)}, "X-Ssl-Client-Cert": {"x"}}), 401, "invalid_client", failed)

	h.RevokeMachineCert("machine-a", "machine-a")
	requireRefusal(t, "revoked", postCert(h, &a, harness.HeadlessCertForm("machine-a", nil)), 401, "invalid_client", failed)
}

// tokenHeadlessMTLSOff: with tokenService.headlessMTLS off a presented
// certificate changes nothing: without an assertion the request is the same 401
// as today, and an assertion still issues.
func tokenHeadlessMTLSOff(t *testing.T, h *harness.H) {
	waitTokenKeyPublished(h)
	agent := h.RegisterHeadlessTokenAgent("machine-a", "svc:fleet", []string{"eng"}, []string{"read"})
	h.RegisterMachineCert("machine-a", "machine-a")
	a := h.MachineTLSCert("machine-a")
	requireRefusal(t, "certificate only", postCert(h, &a, harness.HeadlessCertForm("machine-a", nil)), 401, "invalid_client", "client_authentication_failed")
	decodeToken(t, postCert(h, &a, agent.HeadlessForm(nil)))
	for _, e := range h.TokenEvents() {
		if e.KeyJKT != "" && e.KeyJKT == tokensvc.CertKeyJKTPrefix+harness.CertX5t(a) {
			t.Errorf("row %+v records the certificate although the feature is off", e)
		}
	}
}
