package controlplane

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/config"
)

// mtlsEnv is a token endpoint over a fake service with tokenService.headlessMTLS
// on or off.
func mtlsEnv(t *testing.T, on bool, fake *fakeExchanger) *tokenEnv {
	t.Helper()
	logger, logs := testLogger()
	cfg := detectionEditorConfig(t)
	cfg.Logger = logger
	cfg.Tokens, cfg.TokenIssuer = fake, testTokenIssuer
	cfg.TokenEdge.HeadlessMTLS = on
	srv := New(cfg)
	t.Cleanup(func() {
		if srv.integrationsStore != nil {
			_ = srv.integrationsStore.Close()
		}
	})
	return &tokenEnv{h: srv.Handler(), fake: fake, logs: logs}
}

// postWithCert POSTs body with leaf as the TLS peer certificate (nil for none).
func (e *tokenEnv) postWithCert(body string, leaf *x509.Certificate, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, tokenPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if leaf != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func certForm(clientID string) string {
	return url.Values{"grant_type": {grantTypeClientCredentials}, "client_id": {clientID}, "scope": {"read"}}.Encode()
}

func TestTokenEndpointMTLSPassesPeerCertificate(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("der-bytes")}
	fake := &fakeExchanger{issued: okIssued()}
	e := mtlsEnv(t, true, fake)
	rec := e.postWithCert(certForm("agent-1"), leaf, nil)
	if rec.Code != 200 {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body)
	}
	if len(fake.heads) != 1 || string(fake.heads[0].ClientCertDER) != "der-bytes" || fake.heads[0].ClientID != "agent-1" || fake.heads[0].ClientAssertion != "" {
		t.Fatalf("headless request = %+v, want the peer certificate and client_id only", fake.heads)
	}
}

// With the feature off, a presented certificate is ignored: no assertion is a
// 401 exactly as before, and an assertion still works.
func TestTokenEndpointMTLSOffIgnoresCertificate(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("der-bytes")}
	fake := &fakeExchanger{issued: okIssued()}
	e := mtlsEnv(t, false, fake)
	rec := e.postWithCert(certForm("agent-1"), leaf, nil)
	if rec.Code != 401 || decodeErr(t, rec).Desc != reqClientAuthFailed || len(fake.heads) != 0 {
		t.Fatalf("status = %d (%s), calls = %d; want the plain 401 and no service call", rec.Code, rec.Body, len(fake.heads))
	}
	rec = e.postWithCert(headlessForm().Encode(), leaf, nil)
	if rec.Code != 200 || len(fake.heads) != 1 || fake.heads[0].ClientCertDER != nil {
		t.Fatalf("assertion with a certificate while off: status %d, request %+v; want it served without the certificate", rec.Code, fake.heads)
	}
}

// Identity never comes from a header, and without a TLS peer certificate there
// is no client authentication.
func TestTokenEndpointMTLSIgnoresForwardedHeaders(t *testing.T) {
	fake := &fakeExchanger{issued: okIssued()}
	e := mtlsEnv(t, true, fake)
	rec := e.postWithCert(certForm("agent-1"), nil, map[string]string{
		"X-Forwarded-Client-Cert": `Hash=abc;Subject="CN=agent-1"`,
		"X-SSL-Client-Cert":       "-----BEGIN CERTIFICATE-----",
		"X-Forwarded-Proto":       "https",
	})
	if rec.Code != 401 || len(fake.heads) != 0 {
		t.Fatalf("status = %d, calls = %d; want 401 and no service call", rec.Code, len(fake.heads))
	}
}

// An assertion wins over a certificate, and the other grant never uses one.
func TestTokenEndpointMTLSAssertionAndOtherGrant(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("der-bytes")}
	fake := &fakeExchanger{issued: okIssued()}
	e := mtlsEnv(t, true, fake)
	if rec := e.postWithCert(headlessForm().Encode(), leaf, nil); rec.Code != 200 || fake.heads[0].ClientCertDER != nil {
		t.Fatalf("assertion beside a certificate: status %d, request %+v; want the assertion path", rec.Code, fake.heads)
	}
	f := validForm()
	f.Del("client_assertion")
	rec := e.postWithCert(f.Encode(), leaf, nil)
	if rec.Code != 401 || fake.count() != 0 {
		t.Fatalf("token exchange with only a certificate: status %d, exchanges %d; want 401", rec.Code, fake.count())
	}
}

func TestHeadlessMTLSStartupChecks(t *testing.T) {
	on := config.TokenServiceConfig{Enabled: true, HeadlessMTLS: config.TokenServiceHeadlessMTLS{Enabled: true, CABundle: "x"}}
	if err := checkHeadlessMTLSTLS(on, false); err == nil || !strings.Contains(err.Error(), "terminate TLS itself") {
		t.Errorf("without TLS: %v, want a refusal naming direct TLS termination", err)
	}
	if err := checkHeadlessMTLSTLS(on, true); err != nil {
		t.Errorf("with TLS: %v", err)
	}
	off := config.TokenServiceConfig{Enabled: true}
	if err := checkHeadlessMTLSTLS(off, false); err != nil {
		t.Errorf("feature off needs no TLS: %v", err)
	}

	dir := t.TempDir()
	if _, err := loadMachineCARoots(filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("a missing bundle loaded")
	}
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMachineCARoots(empty); err == nil || !strings.Contains(err.Error(), "no PEM certificate") {
		t.Errorf("a bundle without a certificate: %v", err)
	}
	certPath, _, _ := genTestCA(t)
	if _, err := loadMachineCARoots(certPath); err != nil {
		t.Errorf("a PEM CA certificate: %v", err)
	}
}

func TestTokenEndpointMTLSDiscovery(t *testing.T) {
	for _, on := range []bool{false, true} {
		e := mtlsEnv(t, on, &fakeExchanger{})
		req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		body := rec.Body.String()
		if has := strings.Contains(body, "tls_client_auth"); has != on {
			t.Errorf("headlessMTLS %v: discovery %s; tls_client_auth listed = %v", on, body, has)
		}
		if has := strings.Contains(body, "tls_client_certificate_bound_access_tokens"); has != on {
			t.Errorf("headlessMTLS %v: bound-token metadata listed = %v", on, has)
		}
	}
}
