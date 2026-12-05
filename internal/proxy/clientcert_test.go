package proxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/internal/identity"
)

// These tests cover #378: the CONNECT listener speaks TLS, requests a client
// certificate, verifies it against an operator CA bundle and maps it to an
// agent; require mode closes anything else before policy or a dial; a token
// never beats a certificate of another agent; revocation and a disabled agent
// cut a connection on its next request.

var certSerial atomic.Int64

// certPKI is a throwaway CA that issues client and server certificates.
type certPKI struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCertPKI(t testing.TB, name string) *certPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(certSerial.Add(1)), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &certPKI{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

type leafOpts struct {
	dns       []string
	uris      []string
	notBefore time.Time
	notAfter  time.Time
	usage     x509.ExtKeyUsage
	server    bool
}

// issue returns a leaf certificate (with its key) and its fingerprint in hex.
func (k *certPKI) issue(t testing.TB, o leafOpts) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(24 * time.Hour)
	}
	usage := x509.ExtKeyUsageClientAuth
	if o.server {
		usage = x509.ExtKeyUsageServerAuth
	}
	if o.usage != 0 {
		usage = o.usage
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(certSerial.Add(1)), Subject: pkix.Name{CommonName: "machine"},
		NotBefore: o.notBefore, NotAfter: o.notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames: o.dns,
	}
	for _, u := range o.uris {
		pu, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = append(tmpl.URIs, pu)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, k.cert, &key.PublicKey, k.key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:])
}

// certEnv is an identity-env proxy whose CONNECT listener requires or accepts
// client certificates issued by pki.
type certEnv struct {
	*idEnv
	pki    *certPKI
	server *certPKI
	cfg    config.ClientCertConfig
}

func writeFile(t testing.TB, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// newCertEnv starts the proxy with client certificates in mode. setup runs
// before the proxy starts, with the pki ready, so a test can issue certificates
// and fill cc.Mappings / cc.Revoked from their fingerprints.
func newCertEnv(t *testing.T, mode string, edit func(*Config), setup func(ce *certEnv, cc *config.ClientCertConfig)) *certEnv {
	t.Helper()
	ce := &certEnv{pki: newCertPKI(t, "Machine CA"), server: newCertPKI(t, "Listener CA")}
	dir := t.TempDir()
	srvCert, _ := ce.server.issue(t, leafOpts{server: true, dns: []string{"warden.test"}})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvCert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(srvCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "server.crt"), certPEM)
	writeFile(t, filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	writeFile(t, filepath.Join(dir, "ca.pem"), ce.pki.pem)
	ce.cfg = config.ClientCertConfig{
		Mode: mode, ServerCert: filepath.Join(dir, "server.crt"), ServerKey: filepath.Join(dir, "server.key"),
		CABundle: filepath.Join(dir, "ca.pem"),
	}
	if setup != nil {
		setup(ce, &ce.cfg)
	}
	ce.idEnv = newIDEnvCfg(t, IdentityModeOff, func(cfg *Config) {
		cfg.ClientCerts = ce.cfg
		if edit != nil {
			edit(cfg)
		}
	})
	return ce
}

// dial opens a TLS connection to the listener presenting cert (nil: none).
func (ce *certEnv) dial(t testing.TB, cert *tls.Certificate) *tls.Conn {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(ce.server.cert)
	cfg := &tls.Config{ServerName: "warden.test", RootCAs: pool, MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ce.p.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("TLS handshake with the listener: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// connectOver sends CONNECT for host over an established listener conn and
// returns the status line ("" when the proxy closed first).
func (ce *certEnv) connectOver(conn *tls.Conn, host string) (*bufio.Reader, string) {
	_, _ = fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		return br, ""
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	return br, status
}

// session opens a CONNECT tunnel to idHost over a listener conn presenting cert
// and returns an HTTP/1.1 client over it, nil when the proxy closed first.
func (ce *certEnv) session(t *testing.T, cert *tls.Certificate) *idH1 {
	t.Helper()
	c := ce.dial(t, cert)
	br, status := ce.connectOver(c, idHost)
	if !strings.Contains(status, "200") {
		return nil
	}
	h := &idH1{t: t, tc: ce.tlsOver(c, br, "http/1.1")}
	h.br = bufio.NewReader(h.tc)
	return h
}

// get is one GET /x on a fresh session: its status, 0 when refused before the 200.
func (ce *certEnv) get(t *testing.T, cert *tls.Certificate) int {
	t.Helper()
	h := ce.session(t, cert)
	if h == nil {
		return 0
	}
	return h.get("")
}

func mapFP(agent, fp string) config.ClientCertMapping {
	return config.ClientCertMapping{Fingerprint: fp, Agent: agent}
}

// denyReasons are the reasons of the deny events stored so far (after at
// least n events arrived).
func (ce *certEnv) denyReasons(n int) []string {
	var out []string
	for _, ev := range waitEvents(ce.t, ce.store, n) {
		if ev.Decision == "deny" {
			out = append(out, ev.Reason)
		}
	}
	return out
}

func TestClientCert_AttributeMapsByFingerprint(t *testing.T) {
	var certA tls.Certificate
	var fpA string
	ce := newCertEnv(t, config.ClientCertsAttribute, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		certA, fpA = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fpA)}
	})
	if st := ce.get(t, &certA); st != 200 {
		t.Fatalf("status = %d, want 200", st)
	}
	ev := lastEvent(t, ce.store, 1)
	if ev.AgentID != "machine-a" || ev.IdentitySource != "cert" {
		t.Errorf("event agent/source = %q/%q, want machine-a/cert", ev.AgentID, ev.IdentitySource)
	}
	if n := ce.m.sourceCount("cert_mapped"); n != 1 {
		t.Errorf("identity.source{cert_mapped} = %d, want 1", n)
	}
	if !logHas(ce.idEnv, "identity_source=cert") {
		t.Errorf("decision log lacks identity_source=cert:\n%s", ce.logs.String())
	}
	if strings.Contains(ce.logs.String(), fpA) {
		t.Error("a certificate fingerprint reached the log")
	}
}

// An external PKI's SPIFFE URI SAN and a DNS SAN map without any Warden-issued
// credential, and two machines sharing the worker are told apart.
func TestClientCert_MapsBySANAndTellsMachinesApart(t *testing.T) {
	var spiffe, dnsOnly tls.Certificate
	ce := newCertEnv(t, config.ClientCertsAttribute, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		spiffe, _ = ce.pki.issue(t, leafOpts{uris: []string{"spiffe://corp.example/ns/ci/sa/runner"}})
		dnsOnly, _ = ce.pki.issue(t, leafOpts{dns: []string{"Build-7.Corp.Example"}})
		cc.Mappings = []config.ClientCertMapping{
			{URISAN: "spiffe://corp.example/ns/ci/sa/runner", Agent: "ci-runner"},
			{DNSSAN: "build-7.corp.example", Agent: "build-7"},
		}
	})
	if st := ce.get(t, &spiffe); st != 200 {
		t.Fatalf("spiffe status = %d", st)
	}
	if st := ce.get(t, &dnsOnly); st != 200 {
		t.Fatalf("dns status = %d", st)
	}
	got := map[string]bool{}
	for _, ev := range waitEvents(t, ce.store, 2) {
		got[ev.AgentID+"/"+ev.IdentitySource] = true
	}
	if !got["ci-runner/cert"] || !got["build-7/cert"] {
		t.Errorf("events = %v, want ci-runner/cert and build-7/cert", got)
	}
}

// Attribute mode never refuses for a missing, foreign or unmapped certificate:
// the event keeps the worker's agent and says anonymous.
func TestClientCert_AttributeNeverRefuses(t *testing.T) {
	var unmapped, foreign tls.Certificate
	ce := newCertEnv(t, config.ClientCertsAttribute, nil, func(ce *certEnv, _ *config.ClientCertConfig) {
		unmapped, _ = ce.pki.issue(t, leafOpts{dns: []string{"nobody.example"}})
		foreign, _ = newCertPKI(t, "Other CA").issue(t, leafOpts{})
	})
	for name, c := range map[string]*tls.Certificate{"none": nil, "unmapped": &unmapped, "foreign": &foreign} {
		if st := ce.get(t, c); st != 200 {
			t.Fatalf("%s: status = %d, want 200 in attribute mode", name, st)
		}
	}
	for _, ev := range waitEvents(t, ce.store, 3) {
		if ev.AgentID != "agent" || ev.IdentitySource != "anonymous" {
			t.Errorf("event agent/source = %q/%q, want agent/anonymous", ev.AgentID, ev.IdentitySource)
		}
	}
	if n := ce.m.sourceCount("cert_anonymous"); n != 3 {
		t.Errorf("identity.source{cert_anonymous} = %d, want 3", n)
	}
}

func TestClientCert_RequireRefusesBeforePolicyOrDial(t *testing.T) {
	var good, unmapped, foreign, expired, serverUse tls.Certificate
	var fpGood string
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		good, fpGood = ce.pki.issue(t, leafOpts{})
		unmapped, _ = ce.pki.issue(t, leafOpts{dns: []string{"nobody.example"}})
		foreign, _ = newCertPKI(t, "Other CA").issue(t, leafOpts{})
		expired, _ = ce.pki.issue(t, leafOpts{notBefore: time.Now().Add(-3 * time.Hour), notAfter: time.Now().Add(-time.Hour)})
		serverUse, _ = ce.pki.issue(t, leafOpts{server: true})
		cc.Mappings = []config.ClientCertMapping{
			mapFP("machine-a", fpGood),
			{DNSSAN: "any.example", Agent: "machine-b"},
		}
	})
	cases := []struct {
		name   string
		cert   *tls.Certificate
		reason denyreason.Reason
	}{
		{"no certificate", nil, denyreason.CertRequired},
		{"unknown CA", &foreign, denyreason.CertUntrusted},
		{"expired", &expired, denyreason.CertUntrusted},
		{"server-only usage", &serverUse, denyreason.CertUntrusted},
		{"valid but unmapped", &unmapped, denyreason.AgentUnregistered},
	}
	for i, c := range cases {
		if st := ce.get(t, c.cert); st != 0 {
			t.Fatalf("%s: status = %d, want the connection closed before a 200", c.name, st)
		}
		evs := waitEvents(t, ce.store, i+1)
		ev := evs[len(evs)-1]
		if ev.Reason != string(c.reason) || ev.Decision != "deny" {
			t.Errorf("%s: event = %q/%q, want deny %s", c.name, ev.Decision, ev.Reason, c.reason)
		}
	}
	if ce.dials.Load() != 0 {
		t.Errorf("dials = %d, want 0: a refused certificate must not reach policy or a dial", ce.dials.Load())
	}
	if n := ce.m.sourceCount("cert_denied"); n != len(cases) {
		t.Errorf("identity.source{cert_denied} = %d, want %d", n, len(cases))
	}
	for _, r := range []string{"cert_required", "cert_untrusted", "agent_unregistered"} {
		if ce.m.blockedCount(r) == 0 {
			t.Errorf("blocked{%s} = 0", r)
		}
	}
	// The valid, mapped certificate is admitted.
	if st := ce.get(t, &good); st != 200 {
		t.Fatalf("mapped certificate status = %d, want 200", st)
	}
	if strings.Contains(ce.logs.String(), fpGood) {
		t.Error("a certificate fingerprint reached the log")
	}
}

func TestClientCert_DisabledAgentIsRefusedInBothModes(t *testing.T) {
	for _, mode := range []string{config.ClientCertsAttribute, config.ClientCertsRequire} {
		t.Run(mode, func(t *testing.T) {
			var a, b tls.Certificate
			ce := newCertEnv(t, mode, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
				var fa, fb string
				a, fa = ce.pki.issue(t, leafOpts{})
				b, fb = ce.pki.issue(t, leafOpts{})
				cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa), mapFP("machine-b", fb)}
			})
			ce.p.SetZoneAgentsDisabled([]string{"machine-a"})
			if st := ce.get(t, &a); st != 0 {
				t.Fatalf("disabled agent's certificate status = %d, want closed", st)
			}
			ev := lastEvent(t, ce.store, 1)
			if ev.Reason != string(denyreason.AgentDisabled) || ev.AgentID != "machine-a" {
				t.Errorf("event = %q for %q, want agent_disabled for machine-a", ev.Reason, ev.AgentID)
			}
			// Only that machine: the other agent's certificate still works.
			if st := ce.get(t, &b); st != 200 {
				t.Fatalf("other machine status = %d, want 200", st)
			}
			if ce.dials.Load() != 1 {
				t.Errorf("dials = %d, want 1 (only machine-b)", ce.dials.Load())
			}
		})
	}
}

// Revocation applies to a new connection at its handshake and to an open one on
// its next request.
func TestClientCert_RevocationNewAndOpenConnections(t *testing.T) {
	var a, b tls.Certificate
	var fa string
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		var fb string
		a, fa = ce.pki.issue(t, leafOpts{})
		b, fb = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa), mapFP("machine-b", fb)}
	})
	open := ce.session(t, &a)
	if open == nil {
		t.Fatal("machine-a was refused before revocation")
	}
	if st := open.get(""); st != 200 {
		t.Fatalf("pre-revocation status = %d", st)
	}
	ce.p.SetClientCertRevoked([]string{fa})
	if st := open.get(""); st != http.StatusForbidden {
		t.Fatalf("open connection after revocation = %d, want 403", st)
	}
	if st := ce.get(t, &a); st != 0 {
		t.Fatalf("new connection with a revoked certificate = %d, want closed", st)
	}
	if st := ce.get(t, &b); st != 200 {
		t.Fatalf("an unrevoked machine = %d, want 200", st)
	}
	got := strings.Join(ce.denyReasons(4), ",")
	if strings.Count(got, string(denyreason.CertUntrusted)) != 2 {
		t.Errorf("deny reasons = %q, want two cert_untrusted", got)
	}
}

func TestClientCert_RevokedFromConfigAndAmbiguousSANs(t *testing.T) {
	var rev, amb tls.Certificate
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		var fr string
		rev, fr = ce.pki.issue(t, leafOpts{dns: []string{"rev.example"}})
		amb, _ = ce.pki.issue(t, leafOpts{dns: []string{"one.example"}, uris: []string{"spiffe://corp/two"}})
		cc.Revoked = []string{fr}
		cc.Mappings = []config.ClientCertMapping{
			{DNSSAN: "rev.example", Agent: "machine-a"},
			{DNSSAN: "one.example", Agent: "machine-a"},
			{URISAN: "spiffe://corp/two", Agent: "machine-b"},
		}
	})
	if st := ce.get(t, &rev); st != 0 {
		t.Fatalf("revoked-in-config status = %d, want closed", st)
	}
	if st := ce.get(t, &amb); st != 0 {
		t.Fatalf("ambiguous SAN status = %d, want closed (two SANs name different agents)", st)
	}
	r := ce.denyReasons(2)
	if len(r) != 2 || r[0] != string(denyreason.CertUntrusted) || r[1] != string(denyreason.AgentUnregistered) {
		t.Errorf("deny reasons = %v, want cert_untrusted then agent_unregistered", r)
	}
}

// A certificate never allows a destination: default-deny still runs after it.
func TestClientCert_MappedMachineStillDefaultDenied(t *testing.T) {
	var a tls.Certificate
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		var fa string
		a, fa = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa)}
	})
	c := ce.dial(t, &a)
	_, status := ce.connectOver(c, "blocked.example.test")
	if !strings.Contains(status, "403") {
		t.Fatalf("status = %q, want 403", status)
	}
	ev := lastEvent(t, ce.store, 1)
	if ev.Reason != string(denyreason.PolicyNoMatch) || ev.AgentID != "machine-a" || ev.IdentitySource != "cert" {
		t.Errorf("event = %+v, want policy_no_match attributed to machine-a via cert", ev)
	}
}

// A plaintext client on the TLS listener is dropped without a dial or panic.
func TestClientCert_PlaintextClientIsDropped(t *testing.T) {
	ce := newCertEnv(t, config.ClientCertsRequire, nil, nil)
	conn, err := net.Dial("tcp", ce.p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT "+idHost+":443 HTTP/1.1\r\n\r\n")
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("a plaintext client got bytes back from a TLS-only listener")
	}
	if ce.dials.Load() != 0 {
		t.Errorf("dials = %d, want 0", ce.dials.Load())
	}
	// In require mode the plaintext attempt is an audited cert_required deny.
	ev := lastEvent(t, ce.store, 1)
	if ev.Reason != string(denyreason.CertRequired) || ev.Decision != "deny" {
		t.Errorf("event = %q/%q, want a cert_required deny", ev.Decision, ev.Reason)
	}
	if !logHas(ce.idEnv, "plaintext") {
		t.Errorf("decision log lacks the plaintext detail:\n%s", ce.logs.String())
	}
}

// In attribute mode a plaintext CONNECT is served as an anonymous connection.
func TestClientCert_PlaintextClientIsAnonymousInAttributeMode(t *testing.T) {
	ce := newCertEnv(t, config.ClientCertsAttribute, nil, nil)
	conn, br, status, err := ce.dialConnect("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if !strings.Contains(status, "200") {
		t.Fatalf("plaintext CONNECT status = %q, want 200 in attribute mode", status)
	}
	h := &idH1{t: t, tc: ce.tlsOver(conn, br, "http/1.1")}
	h.br = bufio.NewReader(h.tc)
	if st := h.get(""); st != 200 {
		t.Fatalf("GET status = %d", st)
	}
	ev := lastEvent(t, ce.store, 1)
	if ev.AgentID != "agent" || ev.IdentitySource != "anonymous" {
		t.Errorf("event agent/source = %q/%q, want agent/anonymous", ev.AgentID, ev.IdentitySource)
	}
	if n := ce.m.sourceCount("cert_anonymous"); n != 1 {
		t.Errorf("identity.source{cert_anonymous} = %d, want 1", n)
	}
}

// A Warden token for the worker's agent in X-Warden-Identity over a certificate
// mapped to another agent is refused 403 identity_conflict in every identity
// mode, attribute included.
func TestClientCert_HeaderTokenConflictRefusedInAttributeMode(t *testing.T) {
	bv := &bindVerifier{claims: wardenClaims("agent", "T1")}
	var other tls.Certificate
	ce := newCertEnv(t, config.ClientCertsAttribute, func(cfg *Config) {
		cfg.Identity = IdentityConfig{Verifier: bv, Mode: IdentityModeAttribute}
	}, func(ce *certEnv, cc *config.ClientCertConfig) {
		var fo string
		other, fo = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-x", fo)}
	})
	bv.set(t, 1, map[string]identity.WardenAgent{"agent": {Active: true, JKT: jktSet("T1")}})
	h := ce.session(t, &other)
	if h == nil {
		t.Fatal("CONNECT refused")
	}
	if st := h.get(IdentityHeader + ": Bearer tok\r\n"); st != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 identity_conflict", st)
	}
	ev := lastEvent(t, ce.store, 1)
	if ev.Reason != string(denyreason.IdentityConflict) || ev.AgentID != "machine-x" {
		t.Errorf("event = %q for %q, want identity_conflict for machine-x", ev.Reason, ev.AgentID)
	}
}

// With the block off the listener is plain TCP and events carry no cert source.
func TestClientCert_OffIsByteIdentical(t *testing.T) {
	e := newIDEnv(t, IdentityModeOff)
	if e.p.ClientCertsOn() {
		t.Fatal("client certificates on by default")
	}
	if st := e.h1("").get(""); st != 200 {
		t.Fatalf("status = %d", st)
	}
	ev := lastEvent(t, e.store, 1)
	if ev.IdentitySource != "" || ev.AgentID != "agent" {
		t.Errorf("event = %+v, want no identity_source", ev)
	}
}

func TestClientCert_BadFilesFailClosedAtNew(t *testing.T) {
	good := config.ClientCertConfig{Mode: config.ClientCertsRequire}
	if _, err := NewClientCerts(good); err == nil {
		t.Fatal("NewClientCerts accepted a block with no files")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "ca.pem"), []byte("not pem"))
	ce := newCertPKI(t, "x")
	c, _ := ce.issue(t, leafOpts{server: true})
	keyDER, _ := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	writeFile(t, filepath.Join(dir, "s.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}))
	writeFile(t, filepath.Join(dir, "s.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	_, err := NewClientCerts(config.ClientCertConfig{
		Mode: config.ClientCertsRequire, ServerCert: filepath.Join(dir, "s.crt"), ServerKey: filepath.Join(dir, "s.key"),
		CABundle: filepath.Join(dir, "ca.pem"),
	})
	if err == nil || !strings.Contains(err.Error(), "no PEM certificate") {
		t.Fatalf("err = %v, want an empty-bundle error", err)
	}
	if cc, err := NewClientCerts(config.ClientCertConfig{Mode: config.ClientCertsOff}); cc != nil || err != nil {
		t.Errorf("off block = %v, %v; want nil, nil", cc, err)
	}
}

func TestClientCert_ParseFingerprint(t *testing.T) {
	want := strings.Repeat("ab", 32)
	if fp, ok := parseFingerprint(want); !ok || hex.EncodeToString(fp[:]) != want {
		t.Errorf("parseFingerprint(%q) = %x, %v", want, fp, ok)
	}
	for _, bad := range []string{"", "ab", strings.Repeat("zz", 32), strings.Repeat("a", 63)} {
		if _, ok := parseFingerprint(bad); ok {
			t.Errorf("parseFingerprint(%q) accepted", bad)
		}
	}
}

// A verified Warden token that names another agent than the certificate is an
// identity_conflict, refused before policy; one for the same agent is fine and
// the token wins the attribution; a user (IdP) token never conflicts.
func TestClientCert_TokenConflictAndPrecedence(t *testing.T) {
	const worker = "agent" // idEnv's AgentID
	bv := &bindVerifier{claims: wardenClaims(worker, "T1")}
	var other, same tls.Certificate
	ce := newCertEnv(t, config.ClientCertsRequire, func(cfg *Config) {
		cfg.Identity = IdentityConfig{Verifier: bv, Mode: IdentityModeAttribute}
	}, func(ce *certEnv, cc *config.ClientCertConfig) {
		var fo, fs string
		other, fo = ce.pki.issue(t, leafOpts{})
		same, fs = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-x", fo), mapFP(worker, fs)}
	})
	bv.set(t, 1, map[string]identity.WardenAgent{worker: {Active: true, JKT: jktSet("T1")}})

	do := func(cert *tls.Certificate) (string, *bufio.Reader) {
		c := ce.dial(t, cert)
		_, _ = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", idHost, idHost, connectBasic("tok"))
		br := bufio.NewReader(c)
		st, _ := br.ReadString('\n')
		return st, br
	}
	if st, _ := do(&other); !strings.Contains(st, "403") {
		t.Fatalf("token for %q over machine-x's certificate = %q, want 403", worker, st)
	}
	ev := lastEvent(t, ce.store, 1)
	if ev.Reason != string(denyreason.IdentityConflict) || ev.AgentID != "machine-x" {
		t.Errorf("event = %q for %q, want identity_conflict for machine-x", ev.Reason, ev.AgentID)
	}
	if ce.dials.Load() != 0 {
		t.Errorf("dials = %d, want 0", ce.dials.Load())
	}
	if st, _ := do(&same); !strings.Contains(st, "200") {
		t.Fatalf("token and certificate for the same agent = %q, want 200", st)
	}
}

func TestClientCert_IdPTokenNeverConflicts(t *testing.T) {
	var a tls.Certificate
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		var fa string
		a, fa = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa)}
	})
	ce.p.SetIdentity(ce.v, IdentityModeAttribute)
	c := ce.dial(t, &a)
	_, _ = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", idHost, idHost, basicAuth("tok-alice"))
	br := bufio.NewReader(c)
	if st, _ := br.ReadString('\n'); !strings.Contains(st, "200") {
		t.Fatalf("a user token over a machine certificate = %q, want 200", st)
	}
}

func TestClientCert_NeverSatisfiesIdentityRequire(t *testing.T) {
	var a tls.Certificate
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		var fa string
		a, fa = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa)}
	})
	ce.p.SetIdentity(ce.v, IdentityModeRequire)
	c := ce.dial(t, &a)
	_, status := ce.connectOver(c, idHost)
	if !strings.Contains(status, "407") {
		t.Fatalf("identity require with only a certificate = %q, want 407: a machine is not a user", status)
	}
}

func TestClientCertTokenConflictPredicate(t *testing.T) {
	tag := &certTag{agent: "a"}
	valid := identity.StatusValid
	for _, c := range []struct {
		name   string
		tag    *certTag
		claims identity.Claims
		st     identity.Status
		want   bool
	}{
		{"same agent", tag, identity.Claims{Act: "a"}, valid, false},
		{"other agent", tag, identity.Claims{Act: "b"}, valid, true},
		{"no act (IdP)", tag, identity.Claims{}, valid, false},
		{"invalid token", tag, identity.Claims{Act: "b"}, identity.StatusInvalid, false},
		{"anonymous cert", anonymousCert, identity.Claims{Act: "b"}, valid, false},
		{"no cert", nil, identity.Claims{Act: "b"}, valid, false},
	} {
		if got := certTokenConflict(c.tag, c.claims, c.st); got != c.want {
			t.Errorf("%s: conflict = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestClientCert_SourceOfPrecedence(t *testing.T) {
	z := &zoneTag{agent: "zone-agent"}
	c := &certTag{agent: "cert-agent"}
	tok := identity.Claims{Act: "tok-agent"}
	tokSame := identity.Claims{Act: "cert-agent"}
	for _, tc := range []struct {
		name     string
		ci       connIdentity
		src      string
		mismatch bool
	}{
		{"neither configured", connIdentity{}, "", false},
		{"token agreeing with the cert, over the zone", connIdentity{Status: identity.StatusValid, Claims: tokSame, zone: z, cert: c}, "token", true},
		{"token over the zone", connIdentity{Status: identity.StatusValid, Claims: tok, zone: z}, "token", true},
		{"a conflicting token loses to the cert", connIdentity{Status: identity.StatusValid, Claims: tok, cert: c}, "cert", false},
		{"cert over zone", connIdentity{zone: z, cert: c}, "cert", true},
		{"cert alone", connIdentity{cert: c}, "cert", false},
		{"zone when no cert presented", connIdentity{zone: z, cert: anonymousCert}, "zone", false},
		{"anonymous with certs on", connIdentity{cert: anonymousCert}, "anonymous", false},
	} {
		src, mm := tc.ci.sourceOf()
		if src != tc.src || mm != tc.mismatch {
			t.Errorf("%s: sourceOf = %q,%v want %q,%v", tc.name, src, mm, tc.src, tc.mismatch)
		}
	}
	p := &Proxy{}
	p.cfg.AgentID = "worker"
	for _, tc := range []struct {
		ci   connIdentity
		want string
	}{
		{connIdentity{Status: identity.StatusValid, Claims: tokSame, zone: z, cert: c}, "cert-agent"},
		{connIdentity{Status: identity.StatusValid, Claims: tok, zone: z}, "tok-agent"},
		{connIdentity{Status: identity.StatusValid, Claims: tok, zone: z, cert: c}, "cert-agent"},
		{connIdentity{zone: z, cert: c}, "cert-agent"},
		{connIdentity{zone: z, cert: anonymousCert}, "zone-agent"},
		{connIdentity{cert: anonymousCert}, "worker"},
	} {
		if got := p.agentIDFor(tc.ci); got != tc.want {
			t.Errorf("agentIDFor = %q, want %q", got, tc.want)
		}
	}
}

// The per-request cost of certificate identity is a pointer read and map
// probes: no allocation, no lock.
func TestClientCert_RequestPathDoesNotAllocate(t *testing.T) {
	p := &Proxy{}
	p.cfg.AgentID = "worker"
	p.SetClientCertRevoked([]string{strings.Repeat("ab", 32)})
	p.SetZoneAgentsDisabled([]string{"other"})
	ci := connIdentity{cert: &certTag{agent: "machine-a"}, zone: &zoneTag{agent: "z"}}
	if n := testing.AllocsPerRun(100, func() {
		if p.certRefused(ci) != "" || p.agentIDFor(ci) != "machine-a" {
			t.Fatal("unexpected refusal or attribution")
		}
		_, _ = ci.sourceOf()
	}); n != 0 {
		t.Errorf("allocs per request = %v, want 0", n)
	}
}
