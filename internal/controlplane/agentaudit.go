package controlplane

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ethosagent/warden/internal/adminaudit"
	"github.com/ethosagent/warden/internal/agentreg"
)

// The one agent registry audit vocabulary (W-P2-AREG-02). The admin API
// handlers and the offline registry CLI both record through it, so a row means
// the same whichever door the change came through.

// AgentAuditTarget is the admin audit target (and state hasher name) of the
// agent registry.
const AgentAuditTarget = "agents"

// Admin audit actions of the registry routes. The first four are the audited
// writes; list and read are the authz table's action names for the reads.
const (
	AgentActionCreate  = "agent.create"
	AgentActionUpdate  = "agent.update"
	AgentActionDisable = "agent.disable"
	AgentActionEnable  = "agent.enable"
	AgentActionList    = "agent.list"
	AgentActionRead    = "agent.read"
)

// AgentAuditRef is the admin audit target_ref of an agent.
func AgentAuditRef(id string) string { return "agent:" + id }

// AgentAuditDetails builds the audit details of one registry write: before is
// the agent as it was (nil for a create) and after the stored result. The keys
// are the closed adminaudit.Detail* set and name fields, key ids, thumbprints
// and groups; no JWK coordinate or owner value is ever in them.
//
//   - op is create, update, disable or enable; statusTo is always set and
//     statusFrom only when there was a before; changed lists the edited fields
//     (displayName, keys, allowedGroups, allowedScopes, status).
//   - Keys are diffed by RFC 7638 thumbprint (jktsAdded/jktsRemoved), so
//     swapping the key material under the same kid is visible; the key ids are
//     diffed too (kidsAdded/kidsRemoved), and so are groups.
//   - Every element is percent-encoded (nothing outside A-Za-z0-9 and -._~:
//     survives, so a comma or a non-ASCII name stays distinct) and joined with
//     a comma. A list that would not fit one 256-byte value is cut at an
//     element; the full number is always in <key>Count, and a cut list also
//     sets truncated "true" and <key>Sha256, the lowercase hex sha256 of the full
//     list sorted by raw value before encoding, then encoded and comma-joined, so a padded list cannot hide an addition.
//   - Empty values are omitted. A create and an update always carry the six
//     counts; a status change carries no list.
func AgentAuditDetails(before *agentreg.Agent, after agentreg.Agent) map[string]string {
	d := map[string]string{
		adminaudit.DetailOp:       auditOp(before, after),
		adminaudit.DetailStatusTo: string(after.Status),
	}
	var prev agentreg.Agent
	if before != nil {
		prev = *before
		d[adminaudit.DetailStatusFrom] = string(prev.Status)
		if c := changedFields(prev, after); len(c) > 0 {
			d[adminaudit.DetailChanged] = strings.Join(c, ",")
		}
	}
	// Turning headless issuance on or off is the one change that lets a
	// machine mint tokens unattended, so it is named in the row, and a create
	// that starts headless says so.
	switch {
	case after.HeadlessEnabled && !prev.HeadlessEnabled:
		d[adminaudit.DetailHeadless] = "enabled"
	case !after.HeadlessEnabled && prev.HeadlessEnabled:
		d[adminaudit.DetailHeadless] = "disabled"
	}
	if d[adminaudit.DetailOp] == "disable" || d[adminaudit.DetailOp] == "enable" {
		return d
	}
	for _, l := range []struct {
		added, removed string
		before, after  []string
	}{
		{adminaudit.DetailKidsAdded, adminaudit.DetailKidsRemoved, agentKIDs(prev), agentKIDs(after)},
		{adminaudit.DetailJktsAdded, adminaudit.DetailJktsRemoved, agentreg.Thumbprints(prev), agentreg.Thumbprints(after)},
		{adminaudit.DetailGroupsAdded, adminaudit.DetailGroupsRemoved, prev.AllowedGroups, after.AllowedGroups},
	} {
		added, removed := setDiff(l.before, l.after)
		putList(d, l.added, added)
		putList(d, l.removed, removed)
	}
	putCertRefs(d, prev, after)
	return d
}

// certRefLen is how much of a certificate thumbprint an audit row keeps: enough
// to tell two apart, never the whole value.
const certRefLen = 12

// putCertRefs records which machine certificates (#378) an edit trusted,
// dropped and revoked, by thumbprint prefix. Empty lists are omitted, so a
// row about an agent without certificates carries nothing new.
func putCertRefs(d map[string]string, before, after agentreg.Agent) {
	added, removed := setDiff(before.CertThumbprints, after.CertThumbprints)
	revoked, _ := setDiff(before.RevokedCertThumbprints, after.RevokedCertThumbprints)
	// A thumbprint that moved from trusted to revoked is a revocation, not a removal.
	removed = slices.DeleteFunc(removed, func(t string) bool { return slices.Contains(after.RevokedCertThumbprints, t) })
	_, forgotten := setDiff(before.RevokedCertThumbprints, after.RevokedCertThumbprints)
	for _, l := range []struct {
		key  string
		list []string
	}{{adminaudit.DetailCertsAdded, added}, {adminaudit.DetailCertsRemoved, removed}, {adminaudit.DetailCertsRevoked, revoked}, {adminaudit.DetailCertsForgotten, forgotten}} {
		if len(l.list) == 0 {
			continue
		}
		refs := make([]string, len(l.list))
		for i, t := range l.list {
			refs[i] = t[:min(certRefLen, len(t))]
		}
		var b strings.Builder
		for i, r := range refs {
			if b.Len()+len(r)+1 > adminaudit.MaxDetailValueLen {
				d[adminaudit.DetailTruncated] = "true"
				break
			}
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(r)
		}
		d[l.key] = b.String()
	}
}

// AgentStatusAuditDetails builds the audit details of a disable or enable: op
// (disable or enable), the status the agent had and the one it was asked to
// have, and nothing else. Setting the status an agent already has is still
// this op, and no key or group list is emitted. before is the agent as the
// client saw it.
func AgentStatusAuditDetails(before agentreg.Agent, op string) map[string]string {
	to := agentreg.StatusActive
	if op == "disable" {
		to = agentreg.StatusDisabled
	}
	return map[string]string{
		adminaudit.DetailOp:         op,
		adminaudit.DetailStatusFrom: string(before.Status),
		adminaudit.DetailStatusTo:   string(to),
	}
}

// middlewareReservedKeys is what the audit middleware may add to a row's
// details (hash_error and reason), so a handler's own keys never push an entry
// past adminaudit.MaxDetails and get the row dropped.
const middlewareReservedKeys = 2

// agentAuditMaxKeys is the most keys AgentAuditDetails may emit.
const agentAuditMaxKeys = adminaudit.MaxDetails - middlewareReservedKeys

func auditOp(before *agentreg.Agent, after agentreg.Agent) string {
	switch {
	case before == nil:
		return "create"
	case before.Status != after.Status && after.Status == agentreg.StatusDisabled:
		return "disable"
	case before.Status != after.Status:
		return "enable"
	}
	return "update"
}

func agentKIDs(a agentreg.Agent) []string {
	out := make([]string, 0, len(a.Keys))
	for _, k := range a.Keys {
		out = append(out, k.KID)
	}
	return out
}

// setDiff returns the elements in after and not before (added) and in before
// and not after (removed), each sorted and without duplicates.
func setDiff(before, after []string) (added, removed []string) {
	in := func(set map[string]bool, v string) bool { return set[v] }
	b, a := make(map[string]bool, len(before)), make(map[string]bool, len(after))
	for _, v := range before {
		b[v] = true
	}
	for _, v := range after {
		a[v] = true
	}
	for v := range a {
		if !in(b, v) {
			added = append(added, v)
		}
	}
	for v := range b {
		if !in(a, v) {
			removed = append(removed, v)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// changedFields names, in the API's member names, the editable fields whose
// value differs between before and after.
func changedFields(before, after agentreg.Agent) []string {
	var out []string
	if before.DisplayName != after.DisplayName {
		out = append(out, "displayName")
	}
	kidA, kidR := setDiff(agentKIDs(before), agentKIDs(after))
	jktA, jktR := setDiff(agentreg.Thumbprints(before), agentreg.Thumbprints(after))
	if len(kidA)+len(kidR)+len(jktA)+len(jktR) > 0 {
		out = append(out, "keys")
	}
	if a, r := setDiff(before.AllowedGroups, after.AllowedGroups); len(a)+len(r) > 0 {
		out = append(out, "allowedGroups")
	}
	if a, r := setDiff(before.AllowedScopes, after.AllowedScopes); len(a)+len(r) > 0 {
		out = append(out, "allowedScopes")
	}
	ca, cr := setDiff(before.CertThumbprints, after.CertThumbprints)
	va, vr := setDiff(before.RevokedCertThumbprints, after.RevokedCertThumbprints)
	if len(ca)+len(cr)+len(va)+len(vr) > 0 {
		out = append(out, "machineCerts")
	}
	if before.Status != after.Status {
		out = append(out, "status")
	}
	if before.HeadlessEnabled != after.HeadlessEnabled {
		out = append(out, "headlessEnabled")
	}
	if before.ServiceOwner != after.ServiceOwner {
		out = append(out, "serviceOwner")
	}
	if g, r := setDiff(before.ServiceGroups, after.ServiceGroups); len(g)+len(r) > 0 {
		out = append(out, "serviceGroups")
	}
	return out
}

// putList sets key to the encoded elements that fit one detail value, with the
// count and, when it had to cut, the truncation marker and digest.
func putList(d map[string]string, key string, sorted []string) {
	d[key+adminaudit.DetailCountSuffix] = strconv.Itoa(len(sorted))
	if len(sorted) == 0 {
		return
	}
	enc := make([]string, len(sorted))
	for i, v := range sorted {
		enc[i] = auditEscape(v)
	}
	var b strings.Builder
	n := 0
	for _, e := range enc {
		add := len(e)
		if n > 0 {
			add++
		}
		if b.Len()+add > adminaudit.MaxDetailValueLen {
			break
		}
		if n > 0 {
			b.WriteByte(',')
		}
		b.WriteString(e)
		n++
	}
	if b.Len() > 0 {
		d[key] = b.String()
	}
	if n < len(enc) {
		sum := sha256.Sum256([]byte(strings.Join(enc, ",")))
		d[key+adminaudit.DetailSha256Suffix] = hex.EncodeToString(sum[:])
		d[adminaudit.DetailTruncated] = "true"
	}
}

// auditEscape percent-encodes every byte outside A-Za-z0-9 and -._~: , so the
// result is printable ASCII, contains no comma and decodes back to s.
func auditEscape(s string) string {
	const hexdigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~', c == ':':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexdigits[c>>4])
			b.WriteByte(hexdigits[c&15])
		}
	}
	return b.String()
}
