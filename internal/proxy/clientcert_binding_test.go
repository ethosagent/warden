package proxy

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/internal/identity"
)

// Token binding to a machine certificate (cnf x5t#S256, #378) and the registry
// held certificates (SetClientCertRegistry): a token bound to a certificate is
// served only over a connection that presented it, and is then bound to the
// agent that certificate maps to; the registry's thumbprints map and revoke live,
// merged with the local mappings.

// boundClaims is a Warden token for act bound to the certificate whose SHA-256
// is fpHex.
func boundClaims(t testing.TB, act, jkt, fpHex string) identity.Claims {
	t.Helper()
	raw, err := hex.DecodeString(fpHex)
	if err != nil || len(raw) != sha256.Size {
		t.Fatalf("bad fingerprint %q", fpHex)
	}
	c := wardenClaims(act, jkt)
	copy(c.CnfX5tS256[:], raw)
	c.HasCnfX5tS256 = true
	return c
}

// connectToken sends CONNECT with a token over a listener conn presenting cert
// and returns the status line.
func (ce *certEnv) connectToken(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	c := ce.dial(t, cert)
	_, _ = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", idHost, idHost, connectBasic("tok"))
	st, _ := bufio.NewReader(c).ReadString('\n')
	return st
}

// sessionToken is session with the CONNECT carrying a token: an HTTP/1.1 client
// over the tunnel, nil when the CONNECT was refused.
func (ce *certEnv) sessionToken(t *testing.T, cert *tls.Certificate) *idH1 {
	t.Helper()
	c := ce.dial(t, cert)
	_, _ = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", idHost, idHost, connectBasic("tok"))
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		return nil
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	h := &idH1{t: t, tc: ce.tlsOver(c, br, "http/1.1")}
	h.br = bufio.NewReader(h.tc)
	return h
}

func TestClientCertBinding_MatchMismatchAndNoCertificate(t *testing.T) {
	for _, mode := range []IdentityMode{IdentityModeAttribute, IdentityModeChallenge, IdentityModeRequire} {
		t.Run(string(mode), func(t *testing.T) {
			bv := &bindVerifier{}
			var a, b tls.Certificate
			var fa string
			ce := newCertEnv(t, config.ClientCertsAttribute, func(cfg *Config) {
				cfg.Identity = IdentityConfig{Verifier: bv, Mode: mode}
			}, func(ce *certEnv, cc *config.ClientCertConfig) {
				var fb string
				a, fa = ce.pki.issue(t, leafOpts{})
				b, fb = ce.pki.issue(t, leafOpts{})
				cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa), mapFP("machine-b", fb)}
			})
			// The token is for machine-a and bound to machine-a's certificate; the
			// worker's own agent is "agent". Registry: both machines are known.
			bv.claims = boundClaims(t, "machine-a", "T1", fa)
			bv.set(t, 1, map[string]identity.WardenAgent{
				"machine-a": {Active: true, JKT: jktSet("T1")},
				"agent":     {Active: true, JKT: jktSet("T1")},
			})

			h := ce.sessionToken(t, &a)
			if h == nil {
				t.Fatal("a token bound to machine-a's certificate over that certificate was refused (the worker's agent is another)")
			}
			if st := h.get(""); st != 200 {
				t.Fatalf("request status = %d, want 200", st)
			}
			ev := lastEvent(t, ce.store, 1)
			if ev.AgentID != "machine-a" || ev.IdentitySource != "token" || ev.IdentityStatus != "valid" {
				t.Errorf("allow event agent/source/status = %q/%q/%q, want machine-a/token/valid", ev.AgentID, ev.IdentitySource, ev.IdentityStatus)
			}

			dialsBefore := ce.dials.Load()
			if st := ce.connectToken(t, &b); !strings.Contains(st, "403") {
				t.Fatalf("the same token over machine-b's certificate = %q, want 403", st)
			}
			if st := ce.connectToken(t, nil); !strings.Contains(st, "403") {
				t.Fatalf("a bound token over a connection with no certificate = %q, want 403", st)
			}
			if ce.dials.Load() != dialsBefore {
				t.Errorf("a refused bound token dialled upstream")
			}
			got := ce.denyReasons(3)
			if len(got) != 2 || got[0] != string(denyreason.CertBindingMismatch) || got[1] != string(denyreason.CertBindingMismatch) {
				t.Errorf("deny reasons = %v, want two cert_binding_mismatch", got)
			}
		})
	}
}

// A bound token on a worker that has client certificates off has no certificate
// to match: refused, never served as an unbound token.
func TestClientCertBinding_CertificatesOffRefusesBoundToken(t *testing.T) {
	bv := &bindVerifier{claims: boundClaims(t, "agent", "T1", strings.Repeat("ab", 32))}
	e := newIDEnvCfg(t, IdentityModeAttribute, func(cfg *Config) {
		cfg.Identity = IdentityConfig{Verifier: bv, Mode: IdentityModeAttribute}
	})
	bv.set(t, 1, map[string]identity.WardenAgent{"agent": {Active: true, JKT: jktSet("T1")}})
	conn, _, status := e.connect("Proxy-Authorization: " + connectBasic("tok") + "\r\n")
	_ = conn.Close()
	if !strings.Contains(status, "403") {
		t.Fatalf("a bound token on a worker without client certificates = %q, want 403", status)
	}
	if r := lastEvent(t, e.store, 1).Reason; r != string(denyreason.CertBindingMismatch) {
		t.Errorf("deny reason = %q, want cert_binding_mismatch", r)
	}
}

// The terminated-request header path: a bound token presented in
// X-Warden-Identity over another machine's connection is refused too.
func TestClientCertBinding_HeaderTokenOnTerminatedRequest(t *testing.T) {
	bv := &bindVerifier{}
	var a, b tls.Certificate
	var fa string
	ce := newCertEnv(t, config.ClientCertsAttribute, func(cfg *Config) {
		cfg.Identity = IdentityConfig{Verifier: bv, Mode: IdentityModeAttribute}
	}, func(ce *certEnv, cc *config.ClientCertConfig) {
		var fb string
		a, fa = ce.pki.issue(t, leafOpts{})
		b, fb = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa), mapFP("machine-b", fb)}
	})
	bv.claims = boundClaims(t, "machine-a", "T1", fa)
	bv.set(t, 1, map[string]identity.WardenAgent{"machine-a": {Active: true, JKT: jktSet("T1")}})

	hdr := "X-Warden-Identity: Bearer tok\r\n"
	if st := ce.session(t, &a).get(hdr); st != 200 {
		t.Fatalf("bound header token over its certificate = %d, want 200", st)
	}
	if st := ce.session(t, &b).get(hdr); st != 403 {
		t.Fatalf("bound header token over another machine's certificate = %d, want 403", st)
	}
	found := false
	for _, r := range ce.denyReasons(2) {
		found = found || r == string(denyreason.CertBindingMismatch)
	}
	if !found {
		t.Error("no cert_binding_mismatch deny event for the header token")
	}
}

// A token bound to a certificate is also bound to the agent that certificate
// maps to: act.sub naming an agent the certificate does not map to, or whose
// key was removed, fails the ordinary binding checks.
func TestClientCertBinding_StillBoundToTheCertificatesAgent(t *testing.T) {
	bv := &bindVerifier{}
	var a tls.Certificate
	var fa string
	ce := newCertEnv(t, config.ClientCertsAttribute, func(cfg *Config) {
		cfg.Identity = IdentityConfig{Verifier: bv, Mode: IdentityModeAttribute}
	}, func(ce *certEnv, cc *config.ClientCertConfig) {
		a, fa = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa)}
	})
	// Bound to machine-a's certificate but minted for machine-z: act.sub is not
	// the agent the certificate maps to.
	bv.claims = boundClaims(t, "machine-z", "T1", fa)
	bv.set(t, 1, map[string]identity.WardenAgent{
		"machine-a": {Active: true, JKT: jktSet("T1")},
		"machine-z": {Active: true, JKT: jktSet("T1")},
	})
	// In attribute mode an invalid token does not refuse; the event says so and
	// is attributed to the certificate, never to machine-z.
	h := ce.sessionToken(t, &a)
	if h == nil {
		t.Fatal("attribute mode refused the CONNECT; it only records an invalid token")
	}
	if st := h.get(""); st != 200 {
		t.Fatalf("status = %d, want 200 (attribute mode records the invalid token)", st)
	}
	ev := lastEvent(t, ce.store, 1)
	if ev.IdentityStatus != "invalid" || ev.IdentityReason != string(identity.ReasonAgentMismatch) || ev.AgentID != "machine-a" {
		t.Errorf("event status/reason/agent = %q/%q/%q, want invalid/agent_mismatch/machine-a", ev.IdentityStatus, ev.IdentityReason, ev.AgentID)
	}
}

func TestClientCertBinding_ParseX5tS256(t *testing.T) {
	sum := sha256.Sum256([]byte("leaf"))
	good := identity.FormatX5tS256(sum)
	for _, c := range []struct {
		name          string
		in            string
		wantHas, want bool
	}{
		{"absent", "", false, true},
		{"valid", good, true, true},
		{"hex is not the claim format", hex.EncodeToString(sum[:]), false, false},
		{"short", good[:42], false, false},
		{"padded", good + "=", false, false},
		{"not base64url", strings.Repeat("!", 43), false, false},
	} {
		got, has, ok := identity.ParseX5tS256(c.in)
		if has != c.wantHas || ok != c.want {
			t.Errorf("%s: has/ok = %v/%v, want %v/%v", c.name, has, ok, c.wantHas, c.want)
		}
		if c.wantHas && got != sum {
			t.Errorf("%s: decoded to another digest", c.name)
		}
	}
}

// The registry's thumbprints map a verified certificate to its agent, and a
// thumbprint the registry stops serving stops mapping, live.
func TestClientCertRegistry_MapsAndUnmapsLive(t *testing.T) {
	var a tls.Certificate
	var fa string
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		a, fa = ce.pki.issue(t, leafOpts{})
		cc.Agents = []string{"machine-a"}
	})
	if st := ce.get(t, &a); st != 0 {
		t.Fatalf("a certificate nobody maps = %d, want closed", st)
	}
	ce.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "machine-a", Status: "active", Certs: []string{strings.ToUpper(fa)}}})
	if st := ce.get(t, &a); st != 200 {
		t.Fatalf("a certificate in the registry = %d, want 200", st)
	}
	if ev := lastEvent(t, ce.store, 2); ev.AgentID != "machine-a" || ev.IdentitySource != "cert" {
		t.Errorf("event agent/source = %q/%q, want machine-a/cert", ev.AgentID, ev.IdentitySource)
	}
	// Dropping the thumbprint (not a revocation) stops new connections but does
	// not cut one that is open.
	open := ce.session(t, &a)
	ce.p.SetClientCertRegistry(nil)
	if st := open.get(""); st != 200 {
		t.Errorf("an open connection after the thumbprint was dropped = %d, want 200 (only a revocation cuts open connections)", st)
	}
	if st := ce.get(t, &a); st != 0 {
		t.Fatalf("a new connection after the thumbprint was dropped = %d, want closed", st)
	}
}

// A registry revocation cuts an open connection on its next request and refuses
// new ones, whichever source maps the certificate; local and registry
// revocations merge, and clearing one leaves the other.
func TestClientCertRegistry_RevocationMergesWithLocal(t *testing.T) {
	var a, b tls.Certificate
	var fa, fb string
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		a, fa = ce.pki.issue(t, leafOpts{})
		b, fb = ce.pki.issue(t, leafOpts{})
		cc.Mappings = []config.ClientCertMapping{mapFP("machine-a", fa), mapFP("machine-b", fb)}
	})
	openA, openB := ce.session(t, &a), ce.session(t, &b)
	if openA.get("") != 200 || openB.get("") != 200 {
		t.Fatal("machines were refused before any revocation")
	}
	reg := func(revoked ...string) []config.RegisteredAgent {
		return []config.RegisteredAgent{{ID: "machine-a", Status: "active", RevokedCerts: revoked}}
	}
	ce.p.SetClientCertRegistry(reg(fa))
	if st := openA.get(""); st != 403 {
		t.Fatalf("open connection after a registry revocation = %d, want 403", st)
	}
	if st := openB.get(""); st != 200 {
		t.Fatalf("the other machine after machine-a's revocation = %d, want 200", st)
	}
	if st := ce.get(t, &a); st != 0 {
		t.Fatalf("new connection with a registry-revoked certificate = %d, want closed", st)
	}
	// A local revocation on top: b goes too. Lifting the registry's leaves it.
	ce.p.SetClientCertRevoked([]string{fb})
	if st := openB.get(""); st != 403 {
		t.Fatalf("open connection after a local revocation = %d, want 403", st)
	}
	ce.p.SetClientCertRegistry(nil)
	if st := ce.get(t, &a); st != 200 {
		t.Fatalf("machine-a after the registry lifted its revocation = %d, want 200", st)
	}
	if st := ce.get(t, &b); st != 0 {
		t.Fatalf("machine-b is still revoked locally, got %d, want closed", st)
	}
	for _, r := range ce.denyReasons(6) {
		if r != string(denyreason.CertUntrusted) {
			t.Errorf("deny reason %q, want only cert_untrusted", r)
		}
	}
}

// The registry's thumbprint wins over a local fingerprint mapping for the same
// certificate; a SAN mapping (local only) still applies when no fingerprint
// matches.
func TestClientCertRegistry_PrecedenceOverLocalMappings(t *testing.T) {
	var a, s tls.Certificate
	var fa string
	ce := newCertEnv(t, config.ClientCertsAttribute, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		a, fa = ce.pki.issue(t, leafOpts{})
		s, _ = ce.pki.issue(t, leafOpts{dns: []string{"san.example"}})
		cc.Agents = []string{"registry-agent"}
		cc.Mappings = []config.ClientCertMapping{mapFP("local-agent", fa), {DNSSAN: "san.example", Agent: "san-agent"}}
	})
	ce.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "registry-agent", Status: "active", Certs: []string{fa}}})
	if st := ce.get(t, &a); st != 200 {
		t.Fatalf("status = %d", st)
	}
	if st := ce.get(t, &s); st != 200 {
		t.Fatalf("status = %d", st)
	}
	got := map[string]bool{}
	for _, ev := range waitEvents(t, ce.store, 2) {
		got[ev.AgentID] = true
	}
	if !got["registry-agent"] || !got["san-agent"] || got["local-agent"] {
		t.Errorf("attributed agents = %v, want registry-agent (registry beats the local fingerprint) and san-agent", got)
	}
}

// A certificate the registry maps to an agent the registry has disabled is
// refused (agent_disabled), as a locally mapped one is.
func TestClientCertRegistry_DisabledAgentIsRefused(t *testing.T) {
	var a tls.Certificate
	var fa string
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, cc *config.ClientCertConfig) {
		a, fa = ce.pki.issue(t, leafOpts{})
		cc.Agents = []string{"machine-a"}
	})
	ce.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "machine-a", Status: "disabled", Certs: []string{fa}}})
	ce.p.SetZoneAgentsDisabled([]string{"machine-a"})
	if st := ce.get(t, &a); st != 0 {
		t.Fatalf("a disabled agent's certificate = %d, want closed", st)
	}
	if r := ce.denyReasons(1); len(r) != 1 || r[0] != string(denyreason.AgentDisabled) {
		t.Errorf("deny reasons = %v, want agent_disabled", r)
	}
}

// SetClientCertRegistry ignores malformed thumbprints and entries without any.
func TestClientCertRegistry_IgnoresMalformed(t *testing.T) {
	p := &Proxy{}
	p.SetClientCertRegistry([]config.RegisteredAgent{
		{ID: "a", Certs: []string{"zz", strings.Repeat("0", 63)}, RevokedCerts: []string{"nope"}},
		{ID: "b"},
	})
	r := p.certRegP.Load()
	if r == nil || len(r.byFP) != 0 || len(r.revoked) != 0 {
		t.Fatalf("registry view = %+v, want empty maps", r)
	}
	p.SetClientCertRegistry(nil)
	if p.certRegP.Load() != nil {
		t.Error("a nil list did not clear the registry view")
	}
}

// A registry maps every agent's certificates on every worker, but a worker
// honours one only for an agent it is configured to serve: the worker's own
// policy, identity mode and limits apply to whatever it attributes.
func TestClientCertRegistry_UnservedAgentDoesNotMap(t *testing.T) {
	var a tls.Certificate
	var fa string
	ce := newCertEnv(t, config.ClientCertsRequire, nil, func(ce *certEnv, _ *config.ClientCertConfig) {
		a, fa = ce.pki.issue(t, leafOpts{})
	})
	ce.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "agent-b", Status: "active", Certs: []string{fa}}})
	if st := ce.get(t, &a); st != 0 {
		t.Fatalf("a certificate registered to an unserved agent = %d, want closed", st)
	}
	if r := ce.denyReasons(1); len(r) != 1 || r[0] != string(denyreason.AgentUnregistered) {
		t.Errorf("deny reasons = %v, want agent_unregistered", r)
	}
	// The worker's own agent is always served.
	ce.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "agent", Status: "active", Certs: []string{fa}}})
	if st := ce.get(t, &a); st != 200 {
		t.Fatalf("a certificate registered to the worker's own agent = %d, want 200", st)
	}
}

// A token bound to agent B's certificate does not pass on worker A unless A is
// configured to serve B.
func TestClientCertBinding_CrossAgentOnlyWhenServed(t *testing.T) {
	for _, served := range []bool{false, true} {
		bv := &bindVerifier{}
		var b tls.Certificate
		var fb string
		ce := newCertEnv(t, config.ClientCertsAttribute, func(cfg *Config) {
			cfg.Identity = IdentityConfig{Verifier: bv, Mode: IdentityModeAttribute}
		}, func(ce *certEnv, cc *config.ClientCertConfig) {
			b, fb = ce.pki.issue(t, leafOpts{})
			if served {
				cc.Agents = []string{"agent-b"}
			}
		})
		ce.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "agent-b", Status: "active", Certs: []string{fb}}})
		bv.claims = boundClaims(t, "agent-b", "T1", fb)
		bv.set(t, 1, map[string]identity.WardenAgent{
			"agent-b": {Active: true, JKT: jktSet("T1")},
			"agent":   {Active: true, JKT: jktSet("T1")},
		})
		h := ce.sessionToken(t, &b)
		if h == nil {
			t.Fatalf("served=%v: the CONNECT was refused", served)
		}
		h.get("")
		ev := lastEvent(t, ce.store, 1)
		switch {
		case served && (ev.IdentityStatus != "valid" || ev.AgentID != "agent-b"):
			t.Errorf("served: status/agent = %q/%q, want valid/agent-b", ev.IdentityStatus, ev.AgentID)
		case !served && (ev.IdentityStatus != "invalid" || ev.IdentityReason != string(identity.ReasonAgentMismatch)):
			t.Errorf("not served: status/reason = %q/%q, want invalid/agent_mismatch (never agent-b's identity)", ev.IdentityStatus, ev.IdentityReason)
		}
	}
}

// A certificate that verified but maps to no agent can still be revoked: its
// open connection is cut on the next request, and so is a token bound to it.
func TestClientCertRevocation_CutsUnmappedVerifiedCertificate(t *testing.T) {
	bv := &bindVerifier{}
	var a tls.Certificate
	var fa string
	ce := newCertEnv(t, config.ClientCertsAttribute, func(cfg *Config) {
		cfg.Identity = IdentityConfig{Verifier: bv, Mode: IdentityModeAttribute}
	}, func(ce *certEnv, _ *config.ClientCertConfig) { a, fa = ce.pki.issue(t, leafOpts{}) })
	bv.claims = boundClaims(t, "agent", "T1", fa)
	bv.set(t, 1, map[string]identity.WardenAgent{"agent": {Active: true, JKT: jktSet("T1")}})
	h := ce.sessionToken(t, &a)
	if h == nil || h.get("") != 200 {
		t.Fatal("the bound token over its certificate was not served")
	}
	ce.p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "other", Status: "active", RevokedCerts: []string{fa}}})
	if st := h.get(""); st != http.StatusForbidden {
		t.Fatalf("open connection of a revoked unmapped certificate = %d, want 403", st)
	}
}

func TestClientCertRefused_NoAllocations(t *testing.T) {
	p := &Proxy{}
	tag := &certTag{agent: "a", verified: true}
	un := &certTag{verified: true}
	p.SetClientCertRegistry([]config.RegisteredAgent{{ID: "a", Certs: []string{strings.Repeat("ab", 32)}}})
	if n := testing.AllocsPerRun(100, func() {
		_ = p.certRefused(connIdentity{cert: tag})
		_ = p.certRefused(connIdentity{cert: un})
		_ = p.certRefused(connIdentity{})
	}); n != 0 {
		t.Errorf("certRefused allocates %v per run, want 0", n)
	}
}
