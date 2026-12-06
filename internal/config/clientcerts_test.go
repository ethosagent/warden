package config

import (
	"encoding/json"
	"strings"
	"testing"
)

const fp64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func ccBlock(body string) string {
	return baseAllow + "\nagents:\n  - id: machine-a\nproxy:\n  clientCerts:\n" + body
}

func parseCC(t *testing.T, body string) (Policy, error) {
	t.Helper()
	prov, err := parse([]byte(ccBlock(body)))
	if err != nil {
		return Policy{}, err
	}
	return prov.GetPolicy()
}

const ccFiles = "    serverCert: /etc/warden/server.crt\n    serverKey: /etc/warden/server.key\n    caBundle: /etc/warden/ca.pem\n"

func TestClientCerts_ParsesAValidBlock(t *testing.T) {
	pol, err := parseCC(t, "    mode: Require\n"+ccFiles+
		"    mappings:\n      - fingerprint: "+strings.ToUpper(fp64)+"\n        agent: machine-a\n"+
		"      - uriSan: spiffe://corp.example/ns/ci/sa/runner\n        agent: machine-a\n"+
		"      - dnsSan: Build-7.Corp.Example.\n        agent: machine-a\n"+
		"    revoked: ["+fp64+"]\n")
	if err != nil {
		t.Fatal(err)
	}
	c := pol.Proxy.ClientCerts
	if c.Mode != ClientCertsRequire || !c.Enabled() || len(c.Mappings) != 3 || len(c.Revoked) != 1 {
		t.Fatalf("parsed = %+v", c)
	}
	if c.Mappings[0].Fingerprint != fp64 || c.Mappings[2].DNSSAN != "build-7.corp.example" {
		t.Errorf("selectors not normalised: %+v", c.Mappings)
	}
}

func TestClientCerts_AbsentOrOffIsInert(t *testing.T) {
	prov, err := parse([]byte(baseAllow))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := prov.GetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if pol.Proxy.ClientCerts.Enabled() || pol.Proxy.ClientCerts.Mode != "" {
		t.Fatalf("absent block parsed to %+v", pol.Proxy.ClientCerts)
	}
	if _, err := parseCC(t, "    mode: off\n"); err != nil {
		t.Fatalf("mode off: %v", err)
	}
}

func TestClientCerts_Invalid(t *testing.T) {
	for _, tc := range []struct{ name, body, wantErr string }{
		{"bad mode", "    mode: always\n" + ccFiles, "mode"},
		{"keys with mode off", "    mode: off\n" + ccFiles, "mode is off"},
		{"no files", "    mode: attribute\n", "serverCert and serverKey"},
		{"no bundle", "    mode: attribute\n    serverCert: a\n    serverKey: b\n", "caBundle"},
		{"no selector", "    mode: require\n" + ccFiles + "    mappings:\n      - agent: machine-a\n", "exactly one"},
		{"two selectors", "    mode: require\n" + ccFiles + "    mappings:\n      - dnsSan: a.example\n        uriSan: spiffe://x/y\n        agent: machine-a\n", "exactly one"},
		{"short fingerprint", "    mode: require\n" + ccFiles + "    mappings:\n      - fingerprint: abcd\n        agent: machine-a\n", "64 hex"},
		{"wildcard dns", "    mode: require\n" + ccFiles + "    mappings:\n      - dnsSan: \"*.example\"\n        agent: machine-a\n", "no wildcards"},
		{"relative uri", "    mode: require\n" + ccFiles + "    mappings:\n      - uriSan: nope\n        agent: machine-a\n", "exact URI"},
		{"unknown agent", "    mode: require\n" + ccFiles + "    mappings:\n      - dnsSan: a.example\n        agent: ghost\n", "not listed under agents"},
		{"bad agent id", "    mode: require\n" + ccFiles + "    mappings:\n      - dnsSan: a.example\n        agent: \"a b\"\n", "valid agent id"},
		{"duplicate selector", "    mode: require\n" + ccFiles + "    mappings:\n      - dnsSan: a.example\n        agent: machine-a\n      - dnsSan: A.example\n        agent: machine-a\n", "repeats"},
		{"bad revoked", "    mode: require\n" + ccFiles + "    revoked: [nope]\n", "revoked[0]"},
		{"unknown key", "    mode: require\n" + ccFiles + "    mapping: []\n", "mapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseCC(t, tc.body)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), fp64) {
				t.Errorf("error echoes a fingerprint: %v", err)
			}
		})
	}
}

func TestClientCerts_NeedsAConnectListener(t *testing.T) {
	p := Policy{Agents: []AgentPolicy{{ID: "machine-a"}}}
	p.Proxy = ProxyConfig{Mode: ProxyModeTransparent, ClientCerts: ClientCertConfig{
		Mode: ClientCertsRequire, ServerCert: "a", ServerKey: "b", CABundle: "c",
	}}
	if err := ValidateClientCerts(p); err == nil || !strings.Contains(err.Error(), "CONNECT listener") {
		t.Fatalf("transparent-only: err = %v", err)
	}
	p.Proxy.Mode = ProxyModeBoth
	if err := ValidateClientCerts(p); err != nil {
		t.Fatalf("both: %v", err)
	}
}

func TestClientCerts_DisabledRegistryAgentRefused(t *testing.T) {
	p := Policy{Agents: []AgentPolicy{{ID: "machine-a"}}, RegisteredAgents: []RegisteredAgent{{ID: "machine-a", Status: RegisteredAgentDisabled}}}
	p.Proxy.ClientCerts = ClientCertConfig{
		Mode: ClientCertsRequire, ServerCert: "a", ServerKey: "b", CABundle: "c",
		Mappings: []ClientCertMapping{{DNSSAN: "a.example", Agent: "machine-a"}},
	}
	if err := ValidateClientCerts(p); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("err = %v, want a disabled-agent refusal", err)
	}
}

// The block names key files and trust roots, so it never rides the policy wire.
func TestClientCerts_NeverServedToWorkers(t *testing.T) {
	pol, err := parseCC(t, "    mode: require\n"+ccFiles+"    mappings:\n      - dnsSan: a.example\n        agent: machine-a\n")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"serverKey", "caBundle", "clientCerts", "a.example", "/etc/warden"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("the policy JSON carries %q", leak)
		}
	}
}

func TestClientCerts_ServedAgents(t *testing.T) {
	pol, err := parseCC(t, "    mode: attribute\n"+ccFiles+"    agents: [machine-a, \" build-7 \"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := pol.Proxy.ClientCerts.Agents; len(got) != 2 || got[0] != "machine-a" || got[1] != "build-7" {
		t.Errorf("agents = %v, want [machine-a build-7]", got)
	}
	if _, err := parseCC(t, "    mode: attribute\n"+ccFiles+"    agents: [\"bad id!\"]\n"); err == nil || !strings.Contains(err.Error(), "agents[0]") {
		t.Errorf("an invalid served agent id: err = %v", err)
	}
	if _, err := parseCC(t, "    mode: off\n    agents: [machine-a]\n"); err == nil {
		t.Error("agents with the mode off must be refused like the rest of the block")
	}
}
