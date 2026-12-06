package controlplane

import (
	"strings"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/policy"
)

// projectScoped returns w in its served, fail-closed shape (W-P1-GPOL-06). A
// worker that predates group policy decodes the body leniently and would drop
// "groups"/"users", reading a scoped rule as a global one. So:
//
//   - allow entries with groups/users leave Allowlist for ScopedAllowlist (with
//     their original indexes in ScopedAllowPos), which an old worker ignores:
//     the host then matches nothing and is denied;
//   - an MCP tool whose allowWhen has groups/users is served with the
//     ReservedScopedAgentID sentinel in AllowWhen, which no agent satisfies, and
//     the real condition in AllowWhenScoped;
//   - every host that only scoped allow entries name is appended to Denylist
//     (the last LegacyDenyCount entries), see legacyScopedDeny (#618).
//
// A new worker merges both back (config.parseRemotePolicy). w is not modified;
// projecting an already projected wire changes nothing; a policy without scoped rules is returned unchanged, so its body and ETag stay
// byte-identical.
func projectScoped(w policyWire) policyWire {
	if plain, scoped, pos := splitScopedAllow(w.Allowlist); len(scoped) > 0 {
		deny := legacyScopedDeny(plain, scoped, w.Denylist)
		w.Allowlist, w.ScopedAllowlist, w.ScopedAllowPos = plain, scoped, pos
		if len(deny) > 0 {
			// Copy before appending: w.Denylist may share its backing array
			// with the watch's stored wire.
			w.Denylist = append(append([]config.DenylistEntry(nil), w.Denylist...), deny...)
			w.LegacyDenyCount = len(deny)
		}
	}
	w.Settings = projectScopedMCP(w.Settings)
	return w
}

func isScopedEntry(e config.AllowlistEntry) bool { return len(e.Groups) > 0 || len(e.Users) > 0 }

func splitScopedAllow(in []config.AllowlistEntry) (plain, scoped []config.AllowlistEntry, pos []int) {
	hasScoped := false
	for _, e := range in {
		if isScopedEntry(e) {
			hasScoped = true
			break
		}
	}
	if !hasScoped {
		return in, nil, nil
	}
	plain = make([]config.AllowlistEntry, 0, len(in))
	for i, e := range in {
		if isScopedEntry(e) {
			scoped = append(scoped, e)
			pos = append(pos, i)
			continue
		}
		plain = append(plain, e)
	}
	return plain, scoped, pos
}

// projectScopedMCP returns s with every scoped tool condition projected. s is
// copied before any change, so a shared settings value is never mutated.
func projectScopedMCP(s *config.SettingsWire) *config.SettingsWire {
	if s == nil || s.MCP == nil || s.MCP.Tools == nil {
		return s
	}
	scoped := false
	for _, tc := range s.MCP.Tools.Constraints {
		if tc.AllowWhen != nil && (len(tc.AllowWhen.Groups) > 0 || len(tc.AllowWhen.Users) > 0) {
			scoped = true
			break
		}
	}
	if !scoped {
		return s
	}
	out := s.DeepCopy()
	cons := out.MCP.Tools.Constraints
	for tool, tc := range cons {
		if tc.AllowWhen == nil || (len(tc.AllowWhen.Groups) == 0 && len(tc.AllowWhen.Users) == 0) {
			continue
		}
		tc.AllowWhenScoped = tc.AllowWhen
		tc.AllowWhen = &config.MCPToolCondition{AgentID: config.ReservedScopedAgentID}
		cons[tool] = tc
	}
	return out
}

// scopedEntryCount counts the identity-scoped rules in w: scoped allow entries
// (projected or not) plus MCP tools with a scoped allowWhen. It counts only, so
// callers can log it without leaking group names.
func scopedEntryCount(w policyWire) int {
	n := len(w.ScopedAllowlist)
	for _, e := range w.Allowlist {
		if isScopedEntry(e) {
			n++
		}
	}
	if w.Settings != nil && w.Settings.MCP != nil && w.Settings.MCP.Tools != nil {
		for _, tc := range w.Settings.MCP.Tools.Constraints {
			if tc.AllowWhenScoped != nil || (tc.AllowWhen != nil && (len(tc.AllowWhen.Groups) > 0 || len(tc.AllowWhen.Users) > 0)) {
				n++
			}
		}
	}
	return n
}

// legacyScopedDeny returns the explicit denylist entries a worker that predates
// group policy needs so the LLM judge never decides a scoped host (#618). Such
// a worker ignores scopedAllowlist, so a host named only by a scoped entry is
// "unlisted" to it and judge-eligible; a denylist entry is the one construct
// its wire honours that wins before the judge (policy_denylist). The served
// wire marks these entries (legacyDenyCount) so a current worker strips them
// and still applies the scoped allow.
//
// Precision: the deny repeats the scoped entry's own domain pattern and port.
// An entry is left out when
//   - the existing denylist already covers it, or
//   - an unscoped allow entry may overlap it (same pattern, one covering the
//     other, or a regex whose reach cannot be bounded). A deny wins over allow,
//     so denying there would break a host the old worker already reaches; the
//     judge-visible gap is documented in docs/group-policy.md.
//
// Path- and method-only scoped constraints do not matter: the old worker sees
// no entry for the host at all, so the whole host is denied.
func legacyScopedDeny(plain, scoped []config.AllowlistEntry, existing []config.DenylistEntry) []config.DenylistEntry {
	var out []config.DenylistEntry
	seen := make(map[string]bool)
	for _, s := range scoped {
		d := config.DenylistEntry{Domain: strings.ToLower(s.Domain), Port: s.Port}
		key := d.DiffKey()
		if seen[key] || denyCovers(existing, d) || allowOverlaps(plain, d) {
			continue
		}
		seen[key] = true
		out = append(out, d)
	}
	return out
}

// denyCovers reports whether the operator's denylist certainly covers every host
// d names, so the added deny would be a duplicate. It is only a dedupe, and a
// duplicate deny is harmless, so it answers true only when certain: the same
// pattern, or a non-regex operator entry that covers d's exact host or wildcard.
// A regex operator entry never counts (its reach over a wildcard or regex d is
// unknowable), and a regex d is only covered by an identical pattern.
func denyCovers(existing []config.DenylistEntry, d config.DenylistEntry) bool {
	for _, e := range existing {
		if e.Port != d.Port {
			continue
		}
		if strings.EqualFold(e.Domain, d.Domain) {
			return true
		}
		if isRegexPattern(e.Domain) || isRegexPattern(d.Domain) {
			continue
		}
		// e is "*.suffix" or exact; a wildcard d is covered when e's wildcard
		// matches d's suffix host and every host below it ("*.a.com" covers
		// "*.b.a.com" and "b.a.com", but not "*.a.com" itself unless equal).
		if strings.HasPrefix(d.Domain, "*.") {
			if strings.HasPrefix(e.Domain, "*.") && policy.MatchDomain(e.Domain, strings.TrimPrefix(d.Domain, "*.")) {
				return true
			}
			continue
		}
		if policy.MatchDomain(e.Domain, d.Domain) {
			return true
		}
	}
	return false
}

func allowOverlaps(plain []config.AllowlistEntry, d config.DenylistEntry) bool {
	for _, u := range plain {
		if portsOverlap(u.Port, d.Port) && patternsMayOverlap(strings.ToLower(u.Domain), d.Domain) {
			return true
		}
	}
	return false
}

// portsOverlap: 0 means the scheme default, so it may meet 80 or 443.
func portsOverlap(a, b int) bool {
	if a == b {
		return true
	}
	isDefault := func(p int) bool { return p == 80 || p == 443 }
	return (a == 0 && isDefault(b)) || (b == 0 && isDefault(a))
}

func isRegexPattern(p string) bool { return strings.HasPrefix(p, "~") }

// patternsMayOverlap is true unless the two destination patterns provably name
// disjoint hosts. Exact and wildcard patterns are compared with the evaluator's
// own matcher; a regex is only bounded against an exact host.
func patternsMayOverlap(a, b string) bool {
	if a == b {
		return true
	}
	ra, rb := isRegexPattern(a), isRegexPattern(b)
	switch {
	case !ra && !rb:
		return policy.MatchDomain(a, b) || policy.MatchDomain(b, a)
	case ra && !rb && !strings.HasPrefix(b, "*."):
		return policy.MatchDomain(a, b)
	case rb && !ra && !strings.HasPrefix(a, "*."):
		return policy.MatchDomain(b, a)
	}
	return true
}
