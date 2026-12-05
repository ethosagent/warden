package config

import (
	"reflect"
	"strings"
	"testing"
)

func zonesBlock(extra string) string {
	return baseAllow + "\nagents:\n  - id: ci-runners\n  - id: data-pipeline\nidentity:\n" + extra
}

func TestValidateSourceMappings(t *testing.T) {
	m := func(cidr, agent string) string {
		return "  sourceMappings:\n    - cidr: \"" + cidr + "\"\n      agent: " + agent + "\n"
	}
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{"absent block is off", baseAllow, ""},
		{"ipv4 mapping", zonesBlock(m("10.0.4.0/24", "ci-runners")), ""},
		{"ipv6 mapping", zonesBlock(m("fd00:4::/64", "ci-runners")), ""},
		{"single host", zonesBlock(m("10.0.4.7/32", "ci-runners")), ""},
		{"overlap with different length is fine", zonesBlock(m("10.0.0.0/16", "ci-runners") + "    - cidr: 10.0.4.0/24\n      agent: data-pipeline\n"), ""},
		{"strict with a mapping", zonesBlock(m("10.0.4.0/24", "ci-runners") + "  unmappedSource: deny\n"), ""},
		{"explicit tag-anonymous", zonesBlock(m("10.0.4.0/24", "ci-runners") + "  unmappedSource: tag-anonymous\n"), ""},
		{"zero prefix rejected", zonesBlock(m("0.0.0.0/0", "ci-runners")), "too broad"},
		{"ipv6 zero prefix rejected", zonesBlock(m("::/0", "ci-runners")), "too broad"},
		{"two halves rejected", zonesBlock(m("0.0.0.0/1", "ci-runners") + "    - cidr: 128.0.0.0/1\n      agent: data-pipeline\n"), "too broad"},
		{"ipv6 halves rejected", zonesBlock(m("::/1", "ci-runners") + "    - cidr: \"8000::/1\"\n      agent: data-pipeline\n"), "too broad"},
		{"ipv4 /8 is the floor", zonesBlock(m("10.0.0.0/8", "ci-runners")), ""},
		{"ipv4 /7 rejected", zonesBlock(m("10.0.0.0/7", "ci-runners")), "too broad"},
		{"ipv6 /16 is the floor", zonesBlock(m("fd00::/16", "ci-runners")), ""},
		{"ipv6 /15 rejected", zonesBlock(m("fc00::/15", "ci-runners")), "too broad"},
		{"bad cidr", zonesBlock(m("10.0.4.0", "ci-runners")), "not a valid IPv4 or IPv6 CIDR"},
		{"host bits set", zonesBlock(m("10.0.4.5/24", "ci-runners")), "host bits set"},
		{"ipv4-mapped ipv6", zonesBlock(m("::ffff:10.0.4.0/120", "ci-runners")), "IPv4-mapped"},
		{"zoned address", zonesBlock(m("fe80::%eth0/64", "ci-runners")), "not a valid IPv4 or IPv6 CIDR"},
		{"equal prefix is a tie", zonesBlock(m("10.0.4.0/24", "ci-runners") + "    - cidr: 10.0.4.0/24\n      agent: data-pipeline\n"), "duplicates identity.sourceMappings[0]"},
		{"invalid agent id", zonesBlock(m("10.0.4.0/24", "bad agent")), "not a valid agent id"},
		{"empty agent id", zonesBlock("  sourceMappings:\n    - cidr: 10.0.4.0/24\n"), "not a valid agent id"},
		{"unknown agent", zonesBlock(m("10.0.4.0/24", "ghost")), "not listed under agents"},
		{"bad unmappedSource", zonesBlock(m("10.0.4.0/24", "ci-runners") + "  unmappedSource: block\n"), "unmappedSource"},
		{"deny without mappings", zonesBlock("  unmappedSource: deny\n"), "at least one"},
		{"logSourceIp without mappings", zonesBlock("  logSourceIp: true\n"), "logSourceIp"},
		{"logSourceIp with mappings", zonesBlock(m("10.0.4.0/24", "ci-runners") + "  logSourceIp: true\n"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse([]byte(tc.yaml))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestSourceMappingsAgainstRegistry(t *testing.T) {
	p := Policy{Identity: IdentitySettings{SourceMappings: []SourceMapping{{CIDR: "10.0.4.0/24", Agent: "ci"}}}}
	p.Agents = []AgentPolicy{{ID: "ci"}}
	p.RegisteredAgents = []RegisteredAgent{{ID: "ci", Status: RegisteredAgentActive}}
	if err := validateSourceMappingAgents(p); err != nil {
		t.Fatalf("active registered agent: %v", err)
	}
	p.RegisteredAgents[0].Status = RegisteredAgentDisabled
	if err := validateSourceMappingAgents(p); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled registered agent: err = %v", err)
	}
	p.Agents, p.RegisteredAgents = nil, nil
	if err := validateSourceMappingAgents(p); err == nil || !strings.Contains(err.Error(), "not listed under agents") {
		t.Fatalf("unknown agent: err = %v", err)
	}
}

func TestSourceZonesWireRoundTrip(t *testing.T) {
	prov, err := parse([]byte(zonesBlock("  sourceMappings:\n    - cidr: 10.0.4.0/24\n      agent: ci-runners\n  unmappedSource: deny\n  logSourceIp: true\n")))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := prov.GetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	w := SettingsWireFromPolicy(pol)
	if w == nil || w.Identity == nil {
		t.Fatal("the source mappings were not distributed")
	}
	back := IdentityFromSettings(w.DeepCopy().Identity)
	if !reflect.DeepEqual(back, pol.Identity) {
		t.Fatalf("round trip = %+v, want %+v", back, pol.Identity)
	}
	// The copy is deep: editing it must not touch the original.
	back.SourceMappings[0].Agent = "other"
	if pol.Identity.SourceMappings[0].Agent != "ci-runners" {
		t.Fatal("clone shares the mappings slice")
	}
}

func TestSourceZonesAbsentEmitsNothing(t *testing.T) {
	prov, err := parse([]byte(baseAllow))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := prov.GetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if w := SettingsWireFromPolicy(pol); w != nil && w.Identity != nil {
		t.Fatalf("absent block emitted identity: %+v", w.Identity)
	}
}
