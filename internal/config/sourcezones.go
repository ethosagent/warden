package config

import (
	"fmt"
	"net/netip"

	"github.com/ethosagent/warden/internal/agentid"
)

// Values of identity.unmappedSource (#379).
const (
	// UnmappedSourceTagAnonymous attributes a connection from an unmapped
	// source as anonymous and never denies it. It is the default.
	UnmappedSourceTagAnonymous = "tag-anonymous"
	// UnmappedSourceDeny refuses a connection from an unmapped source before
	// any policy decision or dial (deny reason source_unmapped).
	UnmappedSourceDeny = "deny"

	// MaxSourceMappings bounds identity.sourceMappings so the table a worker
	// builds on every settings change stays small.
	MaxSourceMappings = 1024
)

// SourceMapping is one identity.sourceMappings entry: every connection whose
// socket peer address lies in CIDR is attributed to Agent.
type SourceMapping struct {
	CIDR  string `json:"cidr" yaml:"cidr"`
	Agent string `json:"agent" yaml:"agent"`
}

// SourceZone is a validated SourceMapping.
type SourceZone struct {
	Prefix netip.Prefix
	Agent  string
}

// ParseSourceZones validates identity.sourceMappings and returns the zones in
// config order. A CIDR must be a canonical IPv4 or IPv6 prefix (no host bits,
// no zone, not an IPv4-mapped IPv6 prefix, not a /0), the agent must pass
// agentid.ValidID, and no two mappings may share a prefix: overlapping
// prefixes of different length are fine (the longest wins at lookup), equal
// ones are a tie and fail. Errors name an index and the problem, never more
// than the operator's own config text.
func ParseSourceZones(m []SourceMapping) ([]SourceZone, error) {
	if len(m) > MaxSourceMappings {
		return nil, fmt.Errorf("config: identity.sourceMappings: %d entries exceeds the limit of %d", len(m), MaxSourceMappings)
	}
	out := make([]SourceZone, 0, len(m))
	seen := make(map[netip.Prefix]int, len(m))
	for i, e := range m {
		key := fmt.Sprintf("identity.sourceMappings[%d]", i)
		pfx, err := netip.ParsePrefix(e.CIDR)
		if err != nil {
			return nil, fmt.Errorf("config: %s.cidr %q is not a valid IPv4 or IPv6 CIDR", key, e.CIDR)
		}
		switch {
		case pfx.Addr().Zone() != "":
			return nil, fmt.Errorf("config: %s.cidr %q must not carry an IPv6 zone", key, e.CIDR)
		case pfx.Addr().Is4In6():
			return nil, fmt.Errorf("config: %s.cidr %q is an IPv4-mapped IPv6 prefix; write the IPv4 CIDR instead", key, e.CIDR)
		case pfx.Bits() == 0:
			return nil, fmt.Errorf("config: %s.cidr %q matches every source; list the ranges you trust explicitly", key, e.CIDR)
		case pfx != pfx.Masked():
			return nil, fmt.Errorf("config: %s.cidr %q has host bits set; write it as %q", key, e.CIDR, pfx.Masked())
		}
		if err := agentid.ValidID(e.Agent); err != nil {
			return nil, fmt.Errorf("config: %s.agent is not a valid agent id: %w", key, err)
		}
		if j, dup := seen[pfx]; dup {
			return nil, fmt.Errorf("config: %s.cidr %q duplicates identity.sourceMappings[%d] (equal-length overlap is ambiguous)", key, e.CIDR, j)
		}
		seen[pfx] = i
		out = append(out, SourceZone{Prefix: pfx, Agent: e.Agent})
	}
	return out, nil
}

// ValidateSourceMappings checks the source-IP block of an identity config:
// the mappings (ParseSourceZones) and unmappedSource. A deny fence with no
// mapping would refuse every connection, so it is an error.
func ValidateSourceMappings(s IdentitySettings) error {
	switch s.UnmappedSource {
	case "", UnmappedSourceTagAnonymous:
	case UnmappedSourceDeny:
		if len(s.SourceMappings) == 0 {
			return fmt.Errorf("config: identity.unmappedSource %q needs at least one identity.sourceMappings entry (it would refuse every connection)", UnmappedSourceDeny)
		}
	default:
		return fmt.Errorf("config: identity.unmappedSource %q is invalid (want %q or %q)", s.UnmappedSource, UnmappedSourceTagAnonymous, UnmappedSourceDeny)
	}
	if _, err := ParseSourceZones(s.SourceMappings); err != nil {
		return err
	}
	if s.LogSourceIP && len(s.SourceMappings) == 0 {
		return fmt.Errorf("config: identity.logSourceIp needs identity.sourceMappings")
	}
	return nil
}

// validateSourceMappingAgents checks that every mapped agent exists: in the
// agents: list of the local config or in the control plane's registry, and is
// not disabled there. Run from validate, where both lists are known.
func validateSourceMappingAgents(p Policy) error {
	if len(p.Identity.SourceMappings) == 0 {
		return nil
	}
	known := make(map[string]struct{}, len(p.Agents)+len(p.RegisteredAgents))
	for _, a := range p.Agents {
		known[a.ID] = struct{}{}
	}
	for _, a := range p.RegisteredAgents {
		if a.Status == RegisteredAgentDisabled {
			for i, m := range p.Identity.SourceMappings {
				if m.Agent == a.ID {
					return fmt.Errorf("config: identity.sourceMappings[%d].agent %q is disabled in the agent registry", i, m.Agent)
				}
			}
			continue
		}
		known[a.ID] = struct{}{}
	}
	for i, m := range p.Identity.SourceMappings {
		if _, ok := known[m.Agent]; !ok {
			return fmt.Errorf("config: identity.sourceMappings[%d].agent %q is not a known agent (add it to agents: or register it)", i, m.Agent)
		}
	}
	return nil
}
