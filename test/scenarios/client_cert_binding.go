package scenarios

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/test/harness"
)

// Registry-held machine certificates, live revocation and token binding (#378).
// The worker's proxy.clientCerts block carries no mappings: a certificate maps
// to its agent only through the thumbprints the control plane's registry serves
// in the signed bundle, and a revocation there reaches the worker on its next
// poll, with no restart.

func clientCertRegistryOpts(mode string) []harness.Option {
	return append(identityBootOpts(),
		harness.WithClientCerts(mode, "machine-a", "machine-b"),
		harness.RegistryMachineCertsOnly(),
	)
}

// certBody is one GET on c: the status, the body and the transport error, which
// is set when the worker closed the connection (a refused handshake or tunnel).
func certBody(c *http.Client) (int, string, error) {
	resp, err := c.Get("https://" + certHost + "/v1/models")
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

// clientCertMidflightRevocation: two machines share one worker, both identified
// only by the registry. Revoking one machine's certificate in the registry cuts
// its connection that is already open on its next request, refuses its new
// connections, and leaves the other machine untouched. Nothing restarts.
func clientCertMidflightRevocation(t *testing.T, h *harness.H) {
	h.Upstream(certHost)
	h.RegisterTokenAgent("machine-a", []string{"eng"}, nil)
	h.RegisterTokenAgent("machine-b", []string{"eng"}, nil)

	// Before the registry lists them, a valid certificate maps to nobody.
	if st, _, err := certBody(h.MachineClient("machine-a")); err == nil {
		t.Fatalf("an unregistered certificate got status %d, want the connection refused (agent_unregistered)", st)
	}
	h.RegisterMachineCert("machine-a", "machine-a")
	h.RegisterMachineCert("machine-b", "machine-b")
	openA, openB := h.MachineClientKeepAlive("machine-a"), h.MachineClientKeepAlive("machine-b")
	for _, m := range []struct {
		name string
		c    *http.Client
	}{{"machine-a", openA}, {"machine-b", openB}} {
		h.Eventually("the worker to accept "+m.name+"'s registered certificate", func() bool {
			h.Clock().Advance(time.Second)
			st, _, err := certBody(m.c)
			return err == nil && st == http.StatusOK
		})
	}
	by := certAllowByAgent(h.Events())
	for _, m := range []string{"machine-a", "machine-b"} {
		if e, ok := by[m]; !ok || e.IdentitySource != "cert" {
			t.Fatalf("no allow event attributed to %s by its registry certificate: %+v", m, by)
		}
	}

	// Revoke machine-b while both connections are open.
	h.RevokeMachineCert("machine-b", "machine-b")
	h.Eventually("machine-b's open connection to be refused on its next request", func() bool {
		h.Clock().Advance(time.Second)
		st, body, err := certBody(openB)
		return err == nil && st == http.StatusForbidden && strings.Contains(body, string(denyreason.CertUntrusted))
	})
	if st, _, err := certBody(openA); err != nil || st != http.StatusOK {
		t.Fatalf("machine-a on its open connection after machine-b was revoked: status %d, err %v, want 200", st, err)
	}
	if st, _, err := certBody(h.MachineClient("machine-b")); err == nil {
		t.Fatalf("a new connection with the revoked certificate got status %d, want it refused at the handshake", st)
	}
	if st, _, err := certBody(h.MachineClient("machine-a")); err != nil || st != http.StatusOK {
		t.Fatalf("a new machine-a connection: status %d, err %v, want 200", st, err)
	}

	var cut bool
	for _, e := range h.Events() {
		if e.Decision == "deny" && e.Reason == string(denyreason.CertUntrusted) {
			cut = true
			if e.AgentID != "machine-b" {
				t.Errorf("the revocation deny is attributed to %q, want machine-b", e.AgentID)
			}
		}
		if e.Decision == "deny" && e.AgentID == "machine-a" {
			t.Errorf("machine-a was refused: %+v", e)
		}
	}
	if !cut {
		t.Error("no cert_untrusted deny event for the revoked machine")
	}
	for _, line := range strings.Split(h.Logs(), "\n") {
		if strings.Contains(line, h.MachineCertThumbprint("machine-b")) || strings.Contains(line, "BEGIN CERTIFICATE") {
			t.Errorf("a log line carries certificate material: %s", line)
		}
	}
}

// clientCertTokenBinding: a Warden token bound to a machine certificate
// (cnf x5t#S256, issued only for a thumbprint the agent registered) is served
// over that machine's connection, for the machine's agent although the worker is
// bound to another; the same token over another machine's connection or over a
// connection with no certificate is refused (cert_binding_mismatch).
func clientCertTokenBinding(t *testing.T, h *harness.H) {
	h.Upstream(certHost)
	agentA := h.RegisterTokenAgent("machine-a", []string{"eng"}, nil)
	h.RegisterTokenAgent("machine-b", []string{"eng"}, nil)
	h.RegisterMachineCert("machine-a", "machine-a")
	h.RegisterMachineCert("machine-b", "machine-b")
	waitTokenKeyPublished(h)
	fpA, fpB := h.MachineCertThumbprint("machine-a"), h.MachineCertThumbprint("machine-b")

	// The token service binds only to a thumbprint the authenticated agent holds.
	bad := exchangeForm(h, agentA.Form(tokenUser(h, "user-1", "eng"), url.Values{"x5t_s256": {fpB}}))
	requireRefusal(t, "a thumbprint of another agent's certificate", bad, http.StatusBadRequest, "invalid_request", "cert_not_registered")

	bound := decodeToken(t, exchangeForm(h, agentA.Form(tokenUser(h, "user-1", "eng"), url.Values{"x5t_s256": {fpA}}))).AccessToken
	_, claims := verifyWardenToken(t, h, bound)
	if claims.Cnf.X5tS256 == "" || claims.Cnf.JKT == "" || claims.Act.Sub != "machine-a" {
		t.Fatalf("the bound token's act/cnf = %q/%+v, want machine-a with jkt and x5t#S256", claims.Act.Sub, claims.Cnf)
	}

	// The worker is bound to bootAgentID, not machine-a: the token and the
	// certificate of another agent coexist because the token is bound to it.
	h.Eventually("the worker to serve the token bound to machine-a's certificate", func() bool {
		h.Clock().Advance(time.Second)
		st, _, err := certBody(h.MachineClientWithToken("machine-a", bound))
		return err == nil && st == http.StatusOK
	})
	var served bool
	for _, e := range eventsFor(h.Events(), certHost, "allow") {
		if e.AgentID == "machine-a" && e.IdentitySource == "token" && e.IdentityStatus == "valid" && e.UserSub == "user-1" {
			served = true
		}
	}
	if !served {
		t.Fatalf("no allow event for user-1 as machine-a by token: %+v", h.Events())
	}

	for name, c := range map[string]*http.Client{
		"another machine's certificate": h.MachineClientWithToken("machine-b", bound),
		"no certificate":                h.NoCertClientWithToken(bound),
	} {
		if st, _, err := certBody(c); err == nil {
			t.Fatalf("the bound token over %s got status %d, want it refused", name, st)
		}
	}
	h.Eventually("both refusals to be recorded as cert_binding_mismatch", func() bool {
		n := 0
		for _, e := range h.Events() {
			if e.Decision == "deny" && e.Reason == string(denyreason.CertBindingMismatch) {
				n++
			}
		}
		return n >= 2
	})
	for _, line := range strings.Split(h.Logs(), "\n") {
		if strings.Contains(line, bound) || strings.Contains(line, fpA) {
			t.Errorf("a log line carries a token or a certificate thumbprint: %s", line)
		}
	}
}

func clientCertRegistryRequireOpts() []harness.Option {
	return clientCertRegistryOpts(config.ClientCertsRequire)
}

func clientCertRegistryAttributeOpts() []harness.Option {
	return clientCertRegistryOpts(config.ClientCertsAttribute)
}
