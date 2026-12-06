package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
)

// Client certificates on the transparent listeners (#378). The workload's own
// TLS handshake is intercepted with the MITM leaf, so the one place a
// certificate can appear is that handshake: the :443 listener asks for one there
// and verifies it against the same CA bundle and mappings as the CONNECT
// listener. Plain HTTP on :80 cannot present one.

// transparentCertCfg writes a machine CA and a listener keypair and returns the
// proxy.clientCerts block, with setup issuing certificates before it is final.
func transparentCertCfg(t *testing.T, mode string, setup func(pki *certPKI, cc *config.ClientCertConfig)) (*certPKI, config.ClientCertConfig) {
	t.Helper()
	pki, srvPKI := newCertPKI(t, "Machine CA"), newCertPKI(t, "Listener CA")
	dir := t.TempDir()
	srv, _ := srvPKI.issue(t, leafOpts{server: true, dns: []string{"warden.test"}})
	keyDER, err := x509.MarshalPKCS8PrivateKey(srv.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "server.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate[0]}))
	writeFile(t, filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	writeFile(t, filepath.Join(dir, "ca.pem"), pki.pem)
	cc := config.ClientCertConfig{
		Mode: mode, ServerCert: filepath.Join(dir, "server.crt"), ServerKey: filepath.Join(dir, "server.key"),
		CABundle: filepath.Join(dir, "ca.pem"),
	}
	setup(pki, &cc)
	return pki, cc
}

// tlsWithCert is tlsDialSNI presenting cert (nil: none).
func (e *transparentEnv) tlsWithCert(sni string, cert *tls.Certificate) (*tls.Conn, error) {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(e.caPEM)
	conn, err := net.DialTimeout("tcp", e.tlsAddr(), 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	cfg := &tls.Config{ServerName: sni, RootCAs: pool, NextProtos: []string{"http/1.1"}}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	tc := tls.Client(conn, cfg)
	if err := tc.Handshake(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tc, nil
}

// statusWith is one GET /plain over a fresh intercepted connection presenting
// cert: the status, 0 when the proxy closed the connection after the handshake.
func (e *transparentEnv) statusWith(cert *tls.Certificate) int {
	e.t.Helper()
	tc, err := e.tlsWithCert(invHost, cert)
	if err != nil {
		e.t.Fatalf("intercepted handshake: %v", err)
	}
	defer func() { _ = tc.Close() }()
	req, _ := http.NewRequest(http.MethodGet, "https://"+invHost+"/plain", nil)
	if err := req.Write(tc); err != nil {
		return 0
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestTransparentClientCerts_AttributeMapsAndNeverRefuses(t *testing.T) {
	var a, foreign tls.Certificate
	_, cc := transparentCertCfg(t, config.ClientCertsAttribute, func(pki *certPKI, cc *config.ClientCertConfig) {
		var fa string
		a, fa = pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa)}
	})
	foreign, _ = newCertPKI(t, "Other CA").issue(t, leafOpts{})
	e := newTransparentEnv(t, transparentOpts{cfgEdit: func(c *Config) { c.ClientCerts = cc }})
	for name, cert := range map[string]*tls.Certificate{"mapped": &a, "none": nil, "foreign": &foreign} {
		if st := e.statusWith(cert); st != 200 {
			t.Fatalf("%s: status = %d, want 200 in attribute mode", name, st)
		}
	}
	got := map[string]int{}
	for _, ev := range waitEvents(t, e.store, 3) {
		got[ev.AgentID+"/"+ev.IdentitySource]++
	}
	if got["machine-a/cert"] != 1 || got["default/anonymous"] != 2 {
		t.Errorf("events = %v, want one machine-a/cert and two default/anonymous", got)
	}
}

func TestTransparentClientCerts_RequireRefusesAfterTheHandshake(t *testing.T) {
	var a, unmapped, foreign tls.Certificate
	_, cc := transparentCertCfg(t, config.ClientCertsRequire, func(pki *certPKI, cc *config.ClientCertConfig) {
		var fa string
		a, fa = pki.issue(t, leafOpts{})
		unmapped, _ = pki.issue(t, leafOpts{dns: []string{"nobody.example"}})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa)}
	})
	foreign, _ = newCertPKI(t, "Other CA").issue(t, leafOpts{})
	e := newTransparentEnv(t, transparentOpts{cfgEdit: func(c *Config) { c.ClientCerts = cc }})

	if st := e.statusWith(&a); st != 200 {
		t.Fatalf("mapped certificate = %d, want 200", st)
	}
	dialsBefore := e.tlsUpstreamDials()
	for name, cert := range map[string]*tls.Certificate{"none": nil, "foreign": &foreign, "unmapped": &unmapped} {
		if st := e.statusWith(cert); st != 0 {
			t.Fatalf("%s: status = %d, want the connection closed", name, st)
		}
	}
	if e.tlsUpstreamDials() != dialsBefore {
		t.Error("a refused transparent connection dialled upstream")
	}
	var reasons []string
	for _, ev := range waitEvents(t, e.store, 4) {
		if ev.Decision == "deny" {
			reasons = append(reasons, ev.Reason)
			if ev.Domain != invHost {
				t.Errorf("deny event domain = %q, want the SNI %q", ev.Domain, invHost)
			}
		}
	}
	want := map[string]bool{string(denyreason.CertRequired): true, string(denyreason.CertUntrusted): true, string(denyreason.AgentUnregistered): true}
	for _, r := range reasons {
		delete(want, r)
	}
	if len(want) != 0 {
		t.Errorf("deny reasons = %v, missing %v", reasons, want)
	}
}

// A revocation reaches a connection already open on the transparent listener,
// on its next request, like on the CONNECT listener.
func TestTransparentClientCerts_RevocationCutsOpenConnection(t *testing.T) {
	var a tls.Certificate
	var fa string
	_, cc := transparentCertCfg(t, config.ClientCertsRequire, func(pki *certPKI, cc *config.ClientCertConfig) {
		a, fa = pki.issue(t, leafOpts{})
		cc.Agents = []string{"machine-a"}
	})
	e := newTransparentEnv(t, transparentOpts{cfgEdit: func(c *Config) { c.ClientCerts = cc }})
	e.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "machine-a", Status: "active", Certs: []string{fa}}})

	tc, err := e.tlsWithCert(invHost, &a)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tc.Close() }()
	br := bufio.NewReader(tc)
	do := func() int {
		req, _ := http.NewRequest(http.MethodGet, "https://"+invHost+"/plain", nil)
		if err := req.Write(tc); err != nil {
			t.Fatalf("write: %v", err)
		}
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		_, _ = resp.Body.Read(make([]byte, 1))
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if st := do(); st != 200 {
		t.Fatalf("before the revocation = %d", st)
	}
	e.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "machine-a", Status: "active", RevokedCerts: []string{fa}}})
	if st := do(); st != http.StatusForbidden {
		t.Fatalf("open transparent connection after the revocation = %d, want 403", st)
	}
}

// Plain HTTP on :80 cannot present a certificate: require refuses it, attribute
// serves it as anonymous.
func TestTransparentClientCerts_PlainHTTP(t *testing.T) {
	_, req := transparentCertCfg(t, config.ClientCertsRequire, func(*certPKI, *config.ClientCertConfig) {})
	e := newTransparentEnv(t, transparentOpts{plainHTTP: true, cfgEdit: func(c *Config) { c.ClientCerts = req }})
	raw := "GET /plain HTTP/1.1\r\nHost: " + invHost + "\r\nConnection: close\r\n\r\n"
	if _, st, err := e.plainDo(invHost, raw); err == nil && st != 0 {
		t.Fatalf("plain HTTP in require mode = %d, want the connection closed", st)
	}
	ev := waitEvents(t, e.store, 1)[0]
	if ev.Decision != "deny" || ev.Reason != string(denyreason.CertRequired) {
		t.Errorf("event = %s/%s, want deny/cert_required", ev.Decision, ev.Reason)
	}

	_, attr := transparentCertCfg(t, config.ClientCertsAttribute, func(*certPKI, *config.ClientCertConfig) {})
	e2 := newTransparentEnv(t, transparentOpts{plainHTTP: true, cfgEdit: func(c *Config) { c.ClientCerts = attr }})
	body, st, err := e2.plainDo(invHost, raw)
	if err != nil || st != 200 {
		t.Fatalf("plain HTTP in attribute mode = %d %v %s, want 200", st, err, body)
	}
	if ev := waitEvents(t, e2.store, 1)[0]; !strings.Contains(ev.IdentitySource, "anonymous") {
		t.Errorf("identity_source = %q, want anonymous", ev.IdentitySource)
	}
}
