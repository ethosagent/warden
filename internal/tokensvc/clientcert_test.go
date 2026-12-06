package tokensvc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/agentreg"
	"github.com/ethosagent/warden/internal/identity"
	"github.com/ethosagent/warden/internal/keys"
	"github.com/ethosagent/warden/internal/ratelimit"
	"github.com/ethosagent/warden/internal/tokensvc"
)

// testCA is a throwaway machine CA; the clock of these tests is t0.
type testCA struct {
	t    *testing.T
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: t0.Add(-48 * time.Hour), NotAfter: t0.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{t: t, cert: cert, key: key}
}

func (c *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

// leaf issues a client certificate valid from nb to na; eku nil means client auth.
func (c *testCA) leaf(serial int64, nb, na time.Time, eku []x509.ExtKeyUsage) []byte {
	c.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if eku == nil {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "machine"},
		NotBefore: nb, NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		c.t.Fatal(err)
	}
	return der
}

func (c *testCA) validLeaf(serial int64) []byte {
	return c.leaf(serial, t0.Add(-time.Hour), t0.Add(24*time.Hour), nil)
}

func fpHex(der []byte) string { s := sha256.Sum256(der); return hex.EncodeToString(s[:]) }

// certEnv is a service with mTLS client authentication on, trusting ca.
func certEnv(t *testing.T, ca *testCA, mod func(*tokensvc.Config)) *svcEnv {
	t.Helper()
	var e *svcEnv
	e = newSvcEnvWith(t, func(c *tokensvc.Config) {
		c.CertClients = &tokensvc.CertVerifier{Agents: c.Agents, Roots: ca.pool(), Now: func() time.Time { return e.now }}
		if mod != nil {
			mod(c)
		}
	})
	return e
}

func certReq(der []byte, clientID string) tokensvc.HeadlessRequest {
	return tokensvc.HeadlessRequest{ClientCertDER: der, ClientID: clientID}
}

func TestHeadlessMTLSIssuesBoundToCert(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	rec := &memRecorder{}
	e := certEnv(t, ca, func(c *tokensvc.Config) { c.Recorder = rec })
	der := ca.validLeaf(10)
	e.setAgent(func(a *agentreg.Agent) {
		a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
		a.CertThumbprints = []string{fpHex(der)}
	})
	got, err := e.svc.IssueHeadless(context.Background(), certReq(der, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	_, c := parseIssued(t, got.AccessToken, e.mint)
	if c["sub"] != svcOwner || c["idp_iss"] != tokensvc.ServicePrincipalIdPIss {
		t.Errorf("sub/idp_iss = %v/%v, want the service owner", c["sub"], c["idp_iss"])
	}
	if act, _ := c["act"].(map[string]any); act["sub"] != "agent-1" {
		t.Errorf("act = %v", c["act"])
	}
	sum := sha256.Sum256(der)
	cnf, _ := c["cnf"].(map[string]any)
	if cnf["x5t#S256"] != identity.FormatX5tS256(sum) {
		t.Errorf("cnf.x5t#S256 = %v, want the certificate's %s", cnf["x5t#S256"], identity.FormatX5tS256(sum))
	}
	if cnf["jkt"] == nil || cnf["jkt"] == "" {
		t.Errorf("cnf.jkt = %v: workers need a registered key thumbprint", cnf["jkt"])
	}
	evs := rec.all()
	if len(evs) != 1 || evs[0].Outcome != tokensvc.OutcomeIssued || evs[0].KeyJKT != tokensvc.CertKeyJKTPrefix+identity.FormatX5tS256(sum) {
		t.Errorf("events = %+v, want one issued row whose key_jkt is the certificate thumbprint", evs)
	}
}

func TestHeadlessMTLSRefusals(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	other := newTestCA(t, "other-ca")
	good := ca.validLeaf(10)
	cases := []struct {
		name   string
		der    []byte
		client string
		mod    func(a *agentreg.Agent)
		reason tokensvc.Reason
	}{
		{"wrong CA", other.validLeaf(11), "agent-1", func(a *agentreg.Agent) { a.CertThumbprints = []string{fpHex(other.validLeaf(11))} }, tokensvc.ReasonCertInvalid},
		{"expired", ca.leaf(12, t0.Add(-48*time.Hour), t0.Add(-time.Hour), nil), "agent-1", nil, tokensvc.ReasonCertInvalid},
		{"not yet valid", ca.leaf(13, t0.Add(time.Hour), t0.Add(2*time.Hour), nil), "agent-1", nil, tokensvc.ReasonCertInvalid},
		{"server auth only", ca.leaf(14, t0.Add(-time.Hour), t0.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}), "agent-1", nil, tokensvc.ReasonCertInvalid},
		{"valid chain, bound to no agent", good, "agent-1", func(a *agentreg.Agent) { a.CertThumbprints = nil }, tokensvc.ReasonCertNotRegistered},
		{"revoked", good, "agent-1", func(a *agentreg.Agent) { a.CertThumbprints = nil; a.RevokedCertThumbprints = []string{fpHex(good)} }, tokensvc.ReasonCertRevoked},
		{"client_id names another agent", good, "agent-2", nil, tokensvc.ReasonCertClientMismatch},
		{"client_id missing", good, "", nil, tokensvc.ReasonCertClientMismatch},
		{"agent disabled", good, "agent-1", func(a *agentreg.Agent) { a.Status = agentreg.StatusDisabled }, tokensvc.ReasonAgentDisabled},
		{"garbage", []byte("not a certificate"), "agent-1", nil, tokensvc.ReasonMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &memRecorder{}
			e := certEnv(t, ca, func(c *tokensvc.Config) { c.Recorder = rec })
			e.setAgent(func(a *agentreg.Agent) {
				a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
				a.CertThumbprints = []string{fpHex(good), fpHex(tc.der)}
				if tc.mod != nil {
					tc.mod(a)
				}
			})
			got, err := e.svc.IssueHeadless(context.Background(), certReq(tc.der, tc.client))
			if got != nil {
				t.Fatal("a token was issued")
			}
			wantErr(t, err, tokensvc.CodeInvalidClient, tc.reason)
			for _, ev := range rec.all() {
				if ev.Outcome == tokensvc.OutcomeIssued {
					t.Errorf("an issued row was recorded: %+v", ev)
				}
			}
		})
	}
}

func TestHeadlessMTLSNeedsHeadlessAgent(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	e := certEnv(t, ca, nil)
	der := ca.validLeaf(10)
	e.setAgent(func(a *agentreg.Agent) { a.CertThumbprints = []string{fpHex(der)} }) // headless off
	got, err := e.svc.IssueHeadless(context.Background(), certReq(der, "agent-1"))
	if got != nil {
		t.Fatal("a token was issued for an agent without headless issuance")
	}
	wantErr(t, err, tokensvc.CodeUnauthorizedClient, tokensvc.ReasonHeadlessNotEnabled)
}

// A thumbprint two agents list (a hand-edited store) binds to neither.
func TestHeadlessMTLSAmbiguousBindingDenied(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	e := certEnv(t, ca, nil)
	der := ca.validLeaf(10)
	e.setAgent(func(a *agentreg.Agent) {
		a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
		a.CertThumbprints = []string{fpHex(der)}
	})
	twin := e.agents.agents["agent-1"]
	twin.ID = "agent-2"
	e.agents.agents["agent-2"] = twin
	_, err := e.svc.IssueHeadless(context.Background(), certReq(der, "agent-1"))
	wantErr(t, err, tokensvc.CodeInvalidClient, tokensvc.ReasonCertNotRegistered)
}

// Without a verifier (the feature off) a request that carries a certificate is
// refused, and a request with both an assertion and a certificate is malformed.
func TestHeadlessMTLSOffAndBothMethods(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	der := ca.validLeaf(10)
	off := newSvcEnv(t)
	off.setAgent(func(a *agentreg.Agent) {
		a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
		a.CertThumbprints = []string{fpHex(der)}
	})
	_, err := off.svc.IssueHeadless(context.Background(), certReq(der, "agent-1"))
	wantErr(t, err, tokensvc.CodeTemporarilyUnavailable, tokensvc.ReasonVerifierMisconfigured)
	// The assertion path is untouched.
	if _, err := off.svc.IssueHeadless(context.Background(), off.headlessReq()); err != nil {
		t.Fatalf("assertion with the feature off: %v", err)
	}

	on := certEnv(t, ca, nil)
	on.setAgent(func(a *agentreg.Agent) {
		a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
		a.CertThumbprints = []string{fpHex(der)}
	})
	both := on.headlessReq()
	both.ClientCertDER = der
	_, err = on.svc.IssueHeadless(context.Background(), both)
	wantErr(t, err, tokensvc.CodeInvalidClient, tokensvc.ReasonMalformed)
}

// stubCertClients authenticates any certificate as a fixed client, so a test
// can exercise the service's own re-check of the binding.
type stubCertClients struct{ client *tokensvc.Client }

func (s stubCertClients) VerifyClientCert(context.Context, []byte, string) (tokensvc.Client, error) {
	return *s.client, nil
}

// A certificate revoked between the verifier's read and the service's re-read
// of the agent is refused by the service itself: the binding is checked again
// against the fresh record, whatever the authenticator said.
func TestHeadlessMTLSRevokedBetweenReads(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	der := ca.validLeaf(10)
	sum := sha256.Sum256(der)
	rec := &memRecorder{}
	stub := stubCertClients{client: &tokensvc.Client{}}
	e := newSvcEnvWith(t, func(c *tokensvc.Config) {
		c.Recorder = rec
		c.CertClients = stub
	})
	e.setAgent(func(a *agentreg.Agent) {
		a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
		a.RevokedCertThumbprints = []string{fpHex(der)} // revoked after the stub "verified" it
	})
	jkt := agentreg.Thumbprints(e.agents.agents["agent-1"])[0]
	*stub.client = tokensvc.Client{AgentID: "agent-1", JKT: jkt, CertX5t: identity.FormatX5tS256(sum)}
	got, err := e.svc.IssueHeadless(context.Background(), certReq(der, "agent-1"))
	if got != nil {
		t.Fatal("a token was issued for a certificate revoked after authentication")
	}
	wantErr(t, err, tokensvc.CodeInvalidClient, tokensvc.ReasonCertNotRegistered)
	for _, ev := range rec.all() {
		if ev.Outcome == tokensvc.OutcomeIssued {
			t.Errorf("an issued row was recorded: %+v", ev)
		}
	}
}

// A request that carries both an assertion for agent B and (at the TLS layer) a
// certificate of agent A is B's: the endpoint never passes the certificate on,
// and the service issues an unbound token for B.
func TestHeadlessAssertionIgnoresCertificateOfAnotherAgent(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	der := ca.validLeaf(10)
	e := certEnv(t, ca, nil)
	e.setAgent(func(a *agentreg.Agent) { // agent-1 signs the assertion
		a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
	})
	e.ownedAgent("agent-a", "svc:other", func(a *agentreg.Agent) { a.CertThumbprints = []string{fpHex(der)} })
	req := e.headlessReq() // assertion of agent-1, ClientCertDER nil as the endpoint sends it
	if req.ClientCertDER != nil {
		t.Fatal("the request carries a certificate")
	}
	got, err := e.svc.IssueHeadless(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	_, c := parseIssued(t, got.AccessToken, e.mint)
	if act, _ := c["act"].(map[string]any); act["sub"] != "agent-1" || c["sub"] != svcOwner {
		t.Errorf("act/sub = %v/%v, want agent-1 and its owner", c["act"], c["sub"])
	}
	if cnf, _ := c["cnf"].(map[string]any); cnf["x5t#S256"] != nil {
		t.Errorf("cnf = %v, want no x5t#S256 on an assertion-authenticated token", cnf)
	}
}

// The per-agent and per-owner budgets and serviceGroups apply to a
// certificate client exactly as to an assertion client.
func TestHeadlessMTLSBudgetsAndServiceGroups(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	der := ca.validLeaf(10)
	e := certEnv(t, ca, func(c *tokensvc.Config) {
		c.AgentLimiter = ratelimit.NewLimiter(100, time.Minute)
		c.OwnerLimiter = tokensvc.OwnerLimiterFrom(ratelimit.NewLimiter(2, time.Minute))
	})
	e.setAgent(func(a *agentreg.Agent) {
		a.HeadlessEnabled, a.ServiceOwner = true, svcOwner
		a.AllowedGroups, a.ServiceGroups = []string{"eng", "ops"}, []string{"ops"}
		a.CertThumbprints = []string{fpHex(der)}
	})
	ctx := context.Background()
	got, err := e.svc.IssueHeadless(ctx, certReq(der, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, c := parseIssued(t, got.AccessToken, e.mint); len(c["groups"].([]any)) != 1 || c["groups"].([]any)[0] != "ops" {
		t.Errorf("groups = %v, want only the service groups", c["groups"])
	}
	// The owner budget (2/minute) is spent by certificate clients too.
	if _, err := e.svc.IssueHeadless(ctx, certReq(der, "agent-1")); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.IssueHeadless(ctx, certReq(der, "agent-1"))
	wantErr(t, err, tokensvc.CodeRateLimited, tokensvc.ReasonRateLimited)
}

func TestCertVerifierMisconfiguredFailsClosed(t *testing.T) {
	der := newTestCA(t, "ca").validLeaf(1)
	for _, v := range map[string]*tokensvc.CertVerifier{
		"nil":      nil,
		"no roots": {Agents: &fakeAgents{}, Now: func() time.Time { return t0 }},
		"no store": {Roots: x509.NewCertPool(), Now: func() time.Time { return t0 }},
		"no clock": {Agents: &fakeAgents{}, Roots: x509.NewCertPool()},
	} {
		_, err := v.VerifyClientCert(context.Background(), der, "agent-1")
		wantErr(t, err, tokensvc.CodeTemporarilyUnavailable, tokensvc.ReasonVerifierMisconfigured)
	}
}

// With two registered keys the certificate client's cnf.jkt is the most
// recently registered one, so removing the older key in a rotation does not
// invalidate tokens issued meanwhile.
func TestCertVerifierPicksNewestKey(t *testing.T) {
	ca := newTestCA(t, "machine-ca")
	der := ca.validLeaf(10)
	e := certEnv(t, ca, nil)
	e.setAgent(func(a *agentreg.Agent) { a.CertThumbprints = []string{fpHex(der)} })
	second := fixedSigner(t, "second-key")
	jwk, err := keys.PublicJWK(second.Public(), keys.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(jwk)
	a := e.agents.agents["agent-1"]
	a2, err := agentreg.Validate(agentreg.Agent{ID: "agent-1", AllowedGroups: a.AllowedGroups, Keys: append(append([]agentreg.Key(nil), a.Keys...), agentreg.Key{JWK: doc})})
	if err != nil {
		t.Fatal(err)
	}
	a.Keys = a2.Keys
	e.agents.agents["agent-1"] = a
	v := &tokensvc.CertVerifier{Agents: e.agents, Roots: ca.pool(), Now: func() time.Time { return e.now }}
	c, err := v.VerifyClientCert(context.Background(), der, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if want := a.Keys[len(a.Keys)-1].JKT; c.JKT != want || len(a.Keys) != 2 {
		t.Errorf("cnf.jkt = %s over %d keys, want the last registered key %s", c.JKT, len(a.Keys), want)
	}
}
