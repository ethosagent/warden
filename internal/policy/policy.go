// Package policy implements the default-deny allowlist evaluator. A
// destination is permitted only if it matches an allowlist entry; everything
// else is denied. This default-deny posture is a core security invariant and
// must never be weakened.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/denyreason"
	"github.com/ethosagent/warden/internal/identity"
)

// Scheme identifies the request scheme, used to infer the default port when an
// allowlist entry omits one.
type Scheme int

const (
	// SchemeHTTPS infers port 443 when a port is omitted.
	SchemeHTTPS Scheme = iota
	// SchemeHTTP infers port 80 when a port is omitted.
	SchemeHTTP
)

// Default ports inferred per scheme.
const (
	defaultHTTPSPort = 443
	defaultHTTPPort  = 80
)

// inferredPort returns the effective port for an allowlist entry: its explicit
// port, or the scheme default when omitted (zero).
func inferredPort(entryPort int, scheme Scheme) int {
	if entryPort != 0 {
		return entryPort
	}
	if scheme == SchemeHTTP {
		return defaultHTTPPort
	}
	return defaultHTTPSPort
}

// Decision is the outcome of evaluating a destination.
type Decision int

const (
	// Deny is an explicit deny — the destination matched a denylist entry.
	// It is the zero value so existing callers that treat "!= Allow" as deny
	// keep their default-deny posture unchanged.
	Deny Decision = iota
	// Allow means the destination matched an allowlist entry.
	Allow
	// NoMatch means the destination matched neither the denylist nor the
	// allowlist. It is distinct from Deny so the pipeline can route ambiguous
	// requests to the LLM judge when enabled. Callers that compare against
	// Allow still default-deny on NoMatch (NoMatch != Allow), so behaviour is
	// unchanged when the judge is disabled.
	NoMatch
	// Conditional means the destination is only reachable with a verified
	// identity and the request has none (or none that qualifies yet): a scoped
	// allow entry matched but its principals could not be checked. It is never
	// judge-eligible, and a caller that does not know it must treat it as Deny
	// (it is != Allow). Appended last so existing numeric values are unchanged.
	Conditional
)

// String renders a decision for logging.
func (d Decision) String() string {
	switch d {
	case Allow:
		return "allow"
	case NoMatch:
		return "no-match"
	case Conditional:
		return "conditional"
	default:
		return "deny"
	}
}

// RequestVerdict is the per-request outcome of EvaluateRequest: the decision
// plus, for every explicit Deny, the bounded reason behind it. Reasons are the
// ONE declared set in internal/denyreason (rule X6 in #349) — never free text.
// A NoMatch carries no reason: it is not a deny, and the caller that turns it
// into one names it (policy_no_match).
type RequestVerdict struct {
	Decision Decision
	Reason   denyreason.Reason
	// Scoped is true when at least one identity-scoped (groups/users) entry
	// matched the destination, so the decision depends on who is asking.
	Scoped bool
	// LimitRule names the per-user limit rule ChargeUserLimit or PeekUserLimit
	// applied (W-P3-PUL-03); empty when no rule applies and on every
	// EvaluateFor/PeekFor verdict.
	LimitRule string
	// RetryAfter is how long until the applied rule's rate window ends, set on
	// a user_rate_limited deny only.
	RetryAfter time.Duration
	// DailyCostUSD is the dailyCostUSD of the rule LimitRule names (0: no cost
	// cap), so the worker's cost cap (W-P3-PUL-04) needs no second match.
	DailyCostUSD float64
}

// RequestContext is everything the evaluator needs to decide one request for
// one subject. Method == "" is the CONNECT / destination-only form (constraints
// could-match, the rate limit is peeked); a non-empty Method is per-request
// enforcement (constraints enforced, the rate limit counted). Subject is nil
// when the caller has no verified identity.
type RequestContext struct {
	Domain  string
	Port    int
	Scheme  Scheme
	Method  string
	Path    string
	Subject *identity.Subject
}

// evalMode selects how evaluate treats #371 constraints and rate-limit
// accounting. The three callers need exactly three combinations:
//
//   - evalTunnel: the legacy destination-only Evaluate — constraints
//     could-match and the rate limit COUNTS (today's tunnel-level accounting,
//     pinned by existing tests and unchanged).
//   - evalConnect: the CONNECT gate — constraints could-match (admission only;
//     the per-request check is authoritative) and the rate limit PEEKS, so a
//     tunnel that turns out to violate a constraint does not consume budget.
//   - evalRequest: the per-request check — constraints are enforced and the
//     rate limit counts. Each request is counted exactly once.
type evalMode uint8

const (
	evalTunnel evalMode = iota
	evalConnect
	evalRequest
)

// Evaluator decides whether a destination is allowed under a policy. It is
// constructed once from a Policy and is safe for concurrent use.
type Evaluator struct {
	// swapMu guards the policy-derived state below so a control-plane poll can
	// atomically Replace it while requests are being evaluated. Evaluate takes a
	// read lock; Replace takes the write lock. This never weakens default-deny:
	// a swap only exchanges one validated allow/deny set for another.
	swapMu     sync.RWMutex
	allowlist  []config.AllowlistEntry
	denylist   []config.DenylistEntry
	regexCache map[string]*regexp.Regexp
	// blockedSubs and blockedEmails are the user block list (IdP sub exact,
	// email lowercase). They live under swapMu so Replace swaps them in the same
	// critical section as allow/deny.
	blockedSubs   map[string]struct{}
	blockedEmails map[string]struct{}
	blockedCount  int

	// Rate limiting (fixed-window).
	mu         sync.Mutex
	rateLimits map[int]RateLimit     // index into allowlist -> parsed limit
	counters   map[string]*rateState // key: "<bucket id>|pattern:port" (one bucket per allowlist entry) -> state
	// bucketIDs is the stable bucket id of each rate-limited allowlist entry
	// (index -> id): a fingerprint of everything that decides which requests
	// the entry admits and its budget, plus an occurrence ordinal so identical
	// entries stay distinct. Unlike the index it survives edits elsewhere in
	// the list, so counters carry across Replace (#820).
	bucketIDs map[int]string

	// Time-window rules.
	timeWindows map[int]parsedTimeWindow // index into allowlist -> parsed window

	// Identity scoping: one compiled Principals per scoped entry (nil for an
	// unscoped entry, which admits everyone), and whether any entry is scoped.
	principals []*identity.Principals
	hasScoped  bool

	// Per-user limits (W-P3-PUL-03): the compiled rules and the cost block
	// set are policy-derived and swapped under swapMu like the allowlist (nil
	// when the policy has none). ub, the rate buckets, is created once and
	// never re-made by load, so a Replace keeps every window whose rule did
	// not change.
	userLimits  *userLimitSet
	costBlocked map[costBlockKey]struct{}
	ub          *userBuckets

	// For testability.
	now func() time.Time
}

// RateLimit is a parsed "N/second|minute|hour" rate: at most Limit events per
// Window. Policy allow entries and the token service's rate limits share it.
type RateLimit struct {
	Limit  int
	Window time.Duration
}

type rateState struct {
	count       int
	windowStart time.Time
	windowEnd   time.Time
}

type parsedTimeWindow struct {
	startHour int
	endHour   int
}

// admits reports whether hour (0-23, server local time) is inside the window.
// A start after the end wraps midnight (22-6 is 22:00-06:00); an equal start
// and end admits no hour.
func (tw parsedTimeWindow) admits(hour int) bool {
	if tw.startHour <= tw.endHour {
		return hour >= tw.startHour && hour < tw.endHour
	}
	return hour >= tw.startHour || hour < tw.endHour
}

// NewEvaluator builds an Evaluator from a policy.
func NewEvaluator(p config.Policy) *Evaluator {
	e := &Evaluator{now: time.Now, ub: newUserBuckets(maxUserLimitBuckets)}
	e.load(p)
	return e
}

// Replace atomically swaps the evaluator's allow/deny policy with p, so a
// control-plane poll can apply updated policy without restarting the proxy.
// In-flight Evaluate calls either see the old policy fully or the new policy
// fully — never a mix. This preserves the default-deny invariant: p is a
// validated policy and a swap only exchanges one allow/deny set for another.
// Allowlist rate-limit counters are carried across the swap for every entry
// whose rate-relevant identity is unchanged (#820): a publish that edits or
// reorders other entries never refills a window. An entry whose matcher, scope
// or rate changed gets a fresh bucket. Per-user limit buckets are kept, except those of rules that
// were removed or whose definition changed (W-P3-PUL-03), so a block-list or
// cost-block change never resets a user's window.
func (e *Evaluator) Replace(p config.Policy) {
	e.swapMu.Lock()
	old := e.userLimits
	e.load(p)
	changed := changedUserLimits(old, e.userLimits)
	e.swapMu.Unlock()
	if changed != nil {
		e.dropUserBuckets(changed)
	}
}

// CurrentPolicy returns a snapshot of the evaluator's live allow/deny lists.
// It reflects the most recent Replace (control-plane hot-reload), so callers
// such as the dashboard can display the policy actually being enforced rather
// than a startup snapshot. Only allow/deny are returned — the evaluator never
// holds secrets. Entries are copied including their #371 constraint slices.
func (e *Evaluator) CurrentPolicy() config.Policy {
	e.swapMu.RLock()
	defer e.swapMu.RUnlock()
	return config.Policy{
		Allowlist: cloneAllowlist(e.allowlist),
		Denylist:  append([]config.DenylistEntry(nil), e.denylist...),
	}
}

// cloneAllowlist copies entries AND their constraint slices, so a snapshot can
// never alias the live policy's Methods/Paths backing arrays.
func cloneAllowlist(entries []config.AllowlistEntry) []config.AllowlistEntry {
	out := append([]config.AllowlistEntry(nil), entries...)
	for i := range out {
		out[i].Methods = append([]string(nil), entries[i].Methods...)
		out[i].Paths = append([]string(nil), entries[i].Paths...)
		out[i].Groups = append([]string(nil), entries[i].Groups...)
		out[i].Users = append([]string(nil), entries[i].Users...)
	}
	return out
}

// load (re)builds the policy-derived state from p. NewEvaluator calls it before
// the evaluator is shared (no lock needed); Replace calls it under swapMu.
func (e *Evaluator) load(p config.Policy) {
	allowlist := cloneAllowlist(p.Allowlist)
	denylist := append([]config.DenylistEntry(nil), p.Denylist...)
	regexCache := make(map[string]*regexp.Regexp)
	rateLimits := make(map[int]RateLimit)
	timeWindows := make(map[int]parsedTimeWindow)
	var principals []*identity.Principals
	hasScoped := false

	// Pre-compile regexes from allowlist and denylist. The cache is keyed by the
	// RAW pattern: in a "~regex" a trailing '.' is a regex metacharacter, not a
	// DNS trailing dot, so normalising it would collapse two entries that differ
	// only by that dot onto one key and let the later compile win (#397).
	for _, entry := range allowlist {
		if strings.HasPrefix(entry.Domain, "~") {
			if re, err := regexp.Compile(entry.Domain[1:]); err == nil {
				regexCache[entry.Domain] = re
			}
		}
	}
	for _, entry := range denylist {
		if strings.HasPrefix(entry.Domain, "~") {
			if re, err := regexp.Compile(entry.Domain[1:]); err == nil {
				regexCache[entry.Domain] = re
			}
		}
	}

	// Parse rate limits and time windows (indexed into allowlist).
	bucketIDs := make(map[int]string)
	seen := make(map[string]int)
	for i, entry := range allowlist {
		if len(entry.Groups) > 0 || len(entry.Users) > 0 {
			if principals == nil {
				principals = make([]*identity.Principals, len(allowlist))
			}
			pr := identity.CompilePrincipals(entry.Groups, entry.Users)
			principals[i] = &pr
			hasScoped = true
		}
		if entry.RateLimit != "" {
			if rl, err := ParseRateLimit(entry.RateLimit); err == nil {
				rateLimits[i] = rl
				fp := entryFingerprint(entry, rl)
				ord := seen[fp]
				seen[fp] = ord + 1
				bucketIDs[i] = fmt.Sprintf("%s.%d", fp, ord)
			}
		}
		if entry.TimeWindow != "" {
			if tw, err := parseTimeWindow(entry.TimeWindow); err == nil {
				timeWindows[i] = tw
			}
		}
	}

	blockedSubs := make(map[string]struct{}, len(p.BlockedUsers))
	blockedEmails := make(map[string]struct{}, len(p.BlockedUsers))
	blockedCount := 0
	for _, u := range p.BlockedUsers {
		sub := strings.TrimSpace(u.Sub)
		email := strings.ToLower(strings.TrimSpace(u.Email))
		if sub != "" || email != "" {
			blockedCount++
		}
		if sub != "" {
			blockedSubs[sub] = struct{}{}
		}
		if email != "" {
			blockedEmails[email] = struct{}{}
		}
	}

	e.allowlist = allowlist
	e.denylist = denylist
	e.blockedSubs = blockedSubs
	e.blockedEmails = blockedEmails
	e.blockedCount = blockedCount
	e.regexCache = regexCache
	e.rateLimits = rateLimits
	e.timeWindows = timeWindows
	e.principals = principals
	e.hasScoped = hasScoped
	e.userLimits = compileUserLimits(p)
	e.costBlocked = compileCostBlocked(p.CostBlockedUsers)
	// Carry rate-limit counters (#820). Checks hold swapMu.RLock (or run before
	// the evaluator is shared); e.mu orders the counter map itself.
	e.mu.Lock()
	e.counters = carryCounters(e.counters, allowlist, bucketIDs, rateLimits, e.now())
	e.bucketIDs = bucketIDs
	e.mu.Unlock()
}

// IsBlocked reports whether a user's claims match the admin block list: sub is
// an exact match, email must already be lowercase (the proxy lowercases it once
// when identity is resolved). It takes one read lock and does at most two map
// lookups, allocating nothing. It reads the same snapshot Replace swaps, so a
// block or unblock lands atomically with the allow/deny set. Empty claims never
// match. A Replace keeps the rate-limit windows of unchanged allowlist entries
// (#820) and the per-user limit windows, so a block change refills neither.
func (e *Evaluator) IsBlocked(sub, email string) bool {
	e.swapMu.RLock()
	defer e.swapMu.RUnlock()
	if sub != "" {
		if _, ok := e.blockedSubs[sub]; ok {
			return true
		}
	}
	if email != "" {
		if _, ok := e.blockedEmails[email]; ok {
			return true
		}
	}
	return false
}

// BlockedCount is the number of users on the block list (entries with a sub or
// an email), read from the same snapshot as IsBlocked. It feeds the
// warden.blocklist.entries gauge.
func (e *Evaluator) BlockedCount() int {
	e.swapMu.RLock()
	defer e.swapMu.RUnlock()
	return e.blockedCount
}

// Evaluate returns Allow if (domain, port) matches an allowlist entry under the
// given scheme and passes rate-limit / time-window checks; Deny if it matches a
// denylist entry; and NoMatch if it matches neither. The denylist is checked
// first — deny wins on conflict. Callers that compare against Allow still
// default-deny on NoMatch, preserving the default-deny invariant; NoMatch
// exists only so the pipeline can optionally consult the LLM judge.
//
// Destination-only: method/path constraints (#371) could-match (any entry for
// the destination admits it) and the rate limit counts per tunnel, exactly as
// before #371. Per-request enforcement is EvaluateRequest's job.
func (e *Evaluator) Evaluate(domain string, port int, scheme Scheme) Decision {
	v := e.evaluate(RequestContext{Domain: domain, Port: port, Scheme: scheme}, evalTunnel, false)
	if v.Decision == Conditional {
		return Deny
	}
	return v.Decision
}

// EvaluateRequest evaluates ONE request against the policy (#371) with no
// subject: EvaluateFor with a nil Subject, where a Conditional result (a
// scoped destination) collapses to Deny/identity_required, so every caller
// that does not know about identity stays default-deny for scoped
// destinations. method/path must be exactly what goes upstream: the method as
// sent (case-sensitive; entries were uppercased at config load) and the RAW
// percent-encoded path — URL.EscapedPath() on HTTP/1.1, the :path
// pseudo-header on HTTP/2 — with no decoding on either side.
//
//   - method != "" (request mode): entries with `methods`/`paths` enforce them;
//     a destination match that violates them is an explicit Deny (never
//     NoMatch, so it cannot reach the LLM judge), and the rate limit counts
//     only requests that matched the rule's own constraints.
//   - method == "" (destination-only — the CONNECT gate): constraints
//     could-match and the rate limit is peeked, not consumed; the per-request
//     evaluation is authoritative and counts exactly once.
//
// Constraint order inside an entry is principal → time window → method → path
// → rate limit, so a constraint-violating request never consumes rate-limit
// budget.
func (e *Evaluator) EvaluateRequest(domain string, port int, scheme Scheme, method, path string) RequestVerdict {
	v := e.EvaluateFor(RequestContext{Domain: domain, Port: port, Scheme: scheme, Method: method, Path: path})
	if v.Decision == Conditional {
		return RequestVerdict{Decision: Deny, Reason: denyreason.IdentityRequired}
	}
	return v
}

// EvaluateFor decides one request for rc.Subject (W-P1-GPOL-02). Per entry the
// order is port and domain, principal, time window, method, path, rate limit:
// a non-member never consumes a scoped entry's rate budget, and a method/path
// constraint is only judged for a principal the entry admits. Unscoped entries
// admit everyone, including a nil subject.
//
// Outcome: Allow if any entry admits the request. Otherwise Conditional with
// identity_required when a scoped entry was skipped because the subject is nil
// (identity could still satisfy it, so this outranks other rejections).
// Otherwise the existing guard reason of a principal-admitted entry that was
// rejected. Otherwise, for scoped entries only, Deny with
// identity_groups_truncated when a truncated group list may explain the miss,
// else group_not_allowed. A destination that matched an entry by domain and
// port never returns NoMatch, so it can never reach the judge.
func (e *Evaluator) EvaluateFor(rc RequestContext) RequestVerdict {
	mode := evalRequest
	if rc.Method == "" {
		mode = evalConnect
	}
	return e.evaluate(rc, mode, false)
}

// PeekFor runs EvaluateFor's walk but never charges a rate-limit counter, in
// any mode — for explain tooling and callers that decide before charging.
func (e *Evaluator) PeekFor(rc RequestContext) RequestVerdict {
	mode := evalRequest
	if rc.Method == "" {
		mode = evalConnect
	}
	return e.evaluate(rc, mode, true)
}

// evaluate is the single core behind Evaluate, EvaluateRequest, EvaluateFor
// and PeekFor. peek forces the rate limit to be peeked in every mode.
func (e *Evaluator) evaluate(rc RequestContext, mode evalMode, peek bool) RequestVerdict {
	domain, port, scheme, method, path := rc.Domain, rc.Port, rc.Scheme, rc.Method, rc.Path
	// Read-lock the policy-derived state so a concurrent Replace can't swap it
	// mid-evaluation. This is a read lock: concurrent Evaluate calls do not
	// contend with each other, only with a (rare) Replace.
	e.swapMu.RLock()
	defer e.swapMu.RUnlock()

	enforce := mode == evalRequest
	count := mode != evalConnect && !peek

	// ONE host normalisation for the whole evaluation (#397): everything below
	// — deny, the canonical-path pre-pass, allow, rate-limit keys — sees this
	// same normalised form. A host that is only dots (or empty) normalises to
	// nothing the policy can name: deny fail-closed instead of matching it
	// against anything (an allow-everything regex would otherwise admit it),
	// and as an explicit Deny it can never reach the judge.
	domain = NormalizeHost(domain)
	if domain == "" {
		return RequestVerdict{Decision: Deny}
	}

	// Denylist checked first — deny wins on conflict.
	for _, entry := range e.denylist {
		if inferredPort(entry.Port, scheme) == port && e.domainMatches(entry.Domain, domain) {
			return RequestVerdict{Decision: Deny, Reason: denyreason.PolicyDenylist}
		}
	}

	// #371 canonical-path pre-pass. If ANY paths-constrained entry covers this
	// destination, a non-canonical raw path is denied before pattern matching:
	// any-match-wins must not let a sibling entry carry a path whose bytes we
	// match but whose resource the origin normalizes to something else.
	if enforce && !isCanonicalPath(path) {
		for _, entry := range e.allowlist {
			if len(entry.Paths) > 0 &&
				inferredPort(entry.Port, scheme) == port &&
				e.domainMatches(entry.Domain, domain) {
				return RequestVerdict{Decision: Deny, Reason: denyreason.PathNotCanonical}
			}
		}
	}

	// Then check allowlist. matchedEntry tracks whether the destination matched
	// an allowlist entry by domain+port even if a constraint / rate-limit /
	// time-window guard later rejected it: such a request is an explicit Deny
	// (the destination IS allowlisted, just not like this), never NoMatch — it
	// must not reach the judge.
	matchedEntry := false
	var methodViolated, pathViolated, timeWindowExcluded, rateLimited bool
	var scoped, identitySkipped, notMember, truncatedMiss bool
	for i, entry := range e.allowlist {
		if inferredPort(entry.Port, scheme) != port {
			continue
		}
		if !e.domainMatches(entry.Domain, domain) {
			continue
		}
		matchedEntry = true

		// Principal check: a scoped entry admits only a subject it names.
		// Unscoped entries (nil principals) admit everyone, nil subject too.
		if e.hasScoped {
			if pr := e.principals[i]; pr != nil {
				scoped = true
				switch pr.Match(rc.Subject) {
				case identity.NoIdentity:
					identitySkipped = true
					continue
				case identity.NotMember:
					notMember = true
					continue
				case identity.TruncatedMiss:
					truncatedMiss = true
					continue
				}
			}
		}

		// Time window check (hours in server local time).
		// If this entry fails, try next entry.
		if tw, ok := e.timeWindows[i]; ok {
			if !tw.admits(e.now().Hour()) {
				timeWindowExcluded = true
				continue
			}
		}

		// #371 method constraint — case-sensitive against the method as sent
		// (config load uppercased the entry side).
		if enforce && len(entry.Methods) > 0 {
			if !containsMethod(entry.Methods, method) {
				methodViolated = true
				continue
			}
		}

		// #371 path constraint — raw, percent-encoded byte matching.
		if enforce && len(entry.Paths) > 0 {
			if !pathMatchesAny(entry.Paths, path) {
				pathViolated = true
				continue
			}
		}

		// Rate limit check — reached only when this entry's constraints (if
		// any) passed, so a denied request never consumes budget. If this entry
		// is exhausted, try next entry. Every rate-limited entry (scoped or
		// not) owns a bucket of its own with its own window and limit, and is
		// charged only when it is the entry that allows the request (#648).
		if rl, ok := e.rateLimits[i]; ok {
			key := fmt.Sprintf("%s|%s", e.bucketIDs[i], rateBucketKey(entry.Domain, inferredPort(entry.Port, scheme)))
			if count {
				if !e.checkRateLimit(key, rl) {
					rateLimited = true
					continue
				}
			} else if !e.peekRateLimit(key, rl) {
				rateLimited = true
				continue
			}
		}

		return RequestVerdict{Decision: Allow, Scoped: scoped}
	}
	if matchedEntry {
		if identitySkipped {
			return RequestVerdict{Decision: Conditional, Reason: denyreason.IdentityRequired, Scoped: true}
		}
		// Destination is allowlisted but every matching entry rejected it: an
		// explicit Deny — not judge-eligible. A constraint violation names
		// itself; a guard rejection names its guard (#409). Order mirrors the
		// per-entry check order: path, method, then the guards.
		switch {
		case pathViolated:
			return RequestVerdict{Decision: Deny, Reason: denyreason.PathNotAllowed, Scoped: scoped}
		case methodViolated:
			return RequestVerdict{Decision: Deny, Reason: denyreason.MethodNotAllowed, Scoped: scoped}
		case timeWindowExcluded:
			return RequestVerdict{Decision: Deny, Reason: denyreason.TimeWindow, Scoped: scoped}
		case rateLimited:
			return RequestVerdict{Decision: Deny, Reason: denyreason.RateLimited, Scoped: scoped}
		case truncatedMiss:
			return RequestVerdict{Decision: Deny, Reason: denyreason.IdentityGroupsTruncated, Scoped: true}
		case notMember:
			return RequestVerdict{Decision: Deny, Reason: denyreason.GroupNotAllowed, Scoped: true}
		}
		return RequestVerdict{Decision: Deny, Scoped: scoped}
	}
	return RequestVerdict{Decision: NoMatch}
}

// containsMethod reports whether method is in the entry's allowed set. Entries
// are uppercased at config load and the request side arrives exactly as sent,
// so this comparison is intentionally case-sensitive.
func containsMethod(methods []string, method string) bool {
	for _, m := range methods {
		if m == method {
			return true
		}
	}
	return false
}

// pathMatchesAny reports whether the raw path matches at least one pattern —
// any-match-wins within an entry, same as every other constraint list.
func pathMatchesAny(patterns []string, path string) bool {
	for _, pat := range patterns {
		if matchPath(pat, path) {
			return true
		}
	}
	return false
}

// NormalizeHost returns the canonical form of a destination host used for
// EVERY host comparison in policy evaluation: lower-case, with ALL trailing
// dots removed. "Example.COM." and "example.com..." both normalise to
// "example.com", so a rule matches regardless of how many trailing dots the
// request carried (#397: the previous one-dot trims let "bad.corp.test..."
// miss its deny rule and fall through to the judge). A host that is only dots
// — or empty — normalises to "": callers must deny it outright (fail closed),
// never match it against a rule.
//
// NormalizeHost is for HOSTS, never for "~regex" PATTERNS: in a regex a
// trailing '.' is a metacharacter, not a DNS trailing dot, and stripping it
// changes (or breaks) the expression. Regex patterns are matched verbatim
// against the normalised host.
func NormalizeHost(host string) string {
	return strings.ToLower(strings.TrimRight(host, "."))
}

// rateBucketKey is the destination part of an entry's rate bucket key; the
// evaluator prefixes it with the entry's bucket id (entryFingerprint plus an
// occurrence ordinal) so no two entries share a bucket.
func rateBucketKey(pattern string, port int) string {
	return fmt.Sprintf("%s:%d", rateLimitPattern(pattern), port)
}

// rateLimitPattern returns the pattern that names an allowlist entry's
// rate-limit bucket: non-regex patterns are normalised so the name does not
// depend on case or trailing dots (#397), while a "~regex" pattern is used raw
// — normalising it would give two regexes that differ only by a trailing '.'
// metacharacter the same name. It only names the bucket: every entry has its
// own bucket (#648).
func rateLimitPattern(pattern string) string {
	if strings.HasPrefix(pattern, "~") {
		return pattern
	}
	return NormalizeHost(pattern)
}

// domainMatches reports whether host matches pattern. Supports:
//   - "~<regex>" — regex match (served from the evaluator's precompiled cache)
//   - "*.example.com" — wildcard subdomain match
//   - exact match (case-insensitive)
//
// host arrives already normalised by evaluate — the one place the host side is
// normalised (#397). The regex path looks the pattern up by its RAW source (the
// key load() stored) and matches it against the normalised host — a trailing
// '.' in a regex is a metacharacter, never a DNS dot. The wildcard/exact path
// delegates to MatchDomain, which normalises the pattern itself, so the two
// callers share ONE dialect.
func (e *Evaluator) domainMatches(pattern, host string) bool {
	if strings.HasPrefix(pattern, "~") {
		if re, ok := e.regexCache[pattern]; ok {
			return re.MatchString(host)
		}
		return false
	}
	return MatchDomain(pattern, host)
}

// MatchDomain reports whether host matches pattern using the SAME destination
// dialect the allow/deny evaluator uses: "~regex", "*.suffix" wildcard, or exact
// (case-insensitive). The HOST side goes through NormalizeHost, so the match
// never depends on trailing dots or case (#397) and an empty or dots-only host —
// the normalised form of nothing — matches nothing. The PATTERN side is
// normalised only for the non-regex dialects: a "~regex" pattern is compiled
// and matched verbatim, because its trailing '.' is a metacharacter, not a DNS
// dot (#397). It is exported so the DLP rule evaluator reuses this ONE matcher
// instead of forking a second dialect. Regex patterns are compiled on each call
// (DLP rule sets are small and destination-regex is rare); a malformed regex
// never matches. The hot allow/deny path keeps its precompiled cache via
// domainMatches.
func MatchDomain(pattern, host string) bool {
	host = NormalizeHost(host)
	if host == "" {
		return false
	}
	if rx, ok := strings.CutPrefix(pattern, "~"); ok {
		re, err := regexp.Compile(rx)
		if err != nil {
			return false
		}
		return re.MatchString(host)
	}
	pattern = NormalizeHost(pattern)
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		return host != suffix && strings.HasSuffix(host, "."+suffix)
	}
	return pattern == host
}

func (e *Evaluator) checkRateLimit(key string, rl RateLimit) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now()
	state, ok := e.counters[key]
	if !ok || now.After(state.windowEnd) {
		e.counters[key] = &rateState{
			count:       1,
			windowStart: now,
			windowEnd:   now.Add(rl.Window),
		}
		return true
	}
	// Check before charging: a request this entry cannot admit consumes
	// nothing, so one that falls through to the next entry is charged only by
	// the entry that allows it.
	if state.count >= rl.Limit {
		return false
	}
	state.count++
	return true
}

// peekRateLimit reports whether the rate limit HAS room without consuming a
// slot. It backs the CONNECT gate (evalConnect): tunnel admission must not
// count a request — the per-request evaluation counts exactly once.
func (e *Evaluator) peekRateLimit(key string, rl RateLimit) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now()
	state, ok := e.counters[key]
	if !ok || now.After(state.windowEnd) {
		return true // a fresh window would start — room exists
	}
	return state.count < rl.Limit
}

// ParseRateLimit parses "N/second", "N/minute" or "N/hour" with N > 0. It is
// the one grammar of every rate limit setting; config.validateTokenServiceRate
// repeats it because config cannot import policy, and a test pins the two.
func ParseRateLimit(s string) (RateLimit, error) {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return RateLimit{}, fmt.Errorf("invalid rate limit format: %q", s)
	}
	n, err := strconv.Atoi(parts[0])
	if err != nil || n <= 0 {
		return RateLimit{}, fmt.Errorf("invalid rate limit count: %q", parts[0])
	}
	var d time.Duration
	switch parts[1] {
	case "second":
		d = time.Second
	case "minute":
		d = time.Minute
	case "hour":
		d = time.Hour
	default:
		return RateLimit{}, fmt.Errorf("invalid rate limit period: %q", parts[1])
	}
	return RateLimit{Limit: n, Window: d}, nil
}

// parseTimeWindow parses "HH-HH" format. Hours are in server local time.
func parseTimeWindow(s string) (parsedTimeWindow, error) {
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return parsedTimeWindow{}, fmt.Errorf("invalid time window format: %q", s)
	}
	start, err := strconv.Atoi(parts[0])
	if err != nil || start < 0 || start > 23 {
		return parsedTimeWindow{}, fmt.Errorf("invalid start hour: %q", parts[0])
	}
	end, err := strconv.Atoi(parts[1])
	if err != nil || end < 0 || end > 23 {
		return parsedTimeWindow{}, fmt.Errorf("invalid end hour: %q", parts[1])
	}
	return parsedTimeWindow{startHour: start, endHour: end}, nil
}

// HostMatcher matches a destination host against a fixed pattern set using the
// SAME dialect as the allow/deny evaluator ("~regex", "*.suffix", exact). Regexes
// are compiled once at construction so per-request matching (e.g. secret scoping)
// does not recompile; wildcard/exact delegate to MatchDomain, the one shared
// dialect. A nil *HostMatcher matches nothing.
type HostMatcher struct {
	patterns []string
	regexes  map[string]*regexp.Regexp
}

// NewHostMatcher compiles patterns; a malformed "~regex" is an error. Regexes
// compile from their RAW source, keyed by it — a trailing '.' is a regex
// metacharacter, never a DNS trailing dot (#397); Matches normalises the host,
// never the pattern.
func NewHostMatcher(patterns []string) (*HostMatcher, error) {
	m := &HostMatcher{patterns: append([]string(nil), patterns...), regexes: map[string]*regexp.Regexp{}}
	for _, raw := range patterns {
		if rx, ok := strings.CutPrefix(raw, "~"); ok {
			re, err := regexp.Compile(rx)
			if err != nil {
				return nil, fmt.Errorf("policy: invalid host regex %q: %w", raw, err)
			}
			m.regexes[raw] = re
		}
	}
	return m, nil
}

// Matches reports whether host matches any pattern. host goes through
// NormalizeHost (#397), so the match never depends on trailing dots or case;
// a host that is only dots — or empty — matches nothing.
func (m *HostMatcher) Matches(host string) bool {
	if m == nil {
		return false
	}
	host = NormalizeHost(host)
	if host == "" {
		return false
	}
	for _, raw := range m.patterns {
		if re, ok := m.regexes[raw]; ok {
			if re.MatchString(host) {
				return true
			}
			continue
		}
		if MatchDomain(raw, host) {
			return true
		}
	}
	return false
}

// carryCounters builds the new counter map from old for a reload (#820).
//
// An entry whose bucket id (fingerprint plus occurrence ordinal) also existed
// before keeps its state as is. Any other rated entry (its rate, methods,
// paths, scope or time window changed) takes ONE merged COPY of the old
// buckets on the same destination key whose window is still running (count =
// the highest, windowStart = the latest), so a single-approver edit of an entry
// (tightening, narrowing, a respelling) never refills its budget. Expired
// buckets are ignored: they carry nothing, and a stale start would end the new
// window in the past. The carried count is judged against the NEW limit, and
// the window ends at the merged start plus the NEW window length. An entry
// with no live old bucket on its destination starts fresh (a new destination
// is a widening that needs a second approver). A new rated entry on a host
// that already had a spent bucket may therefore start spent, for at most one
// window (fail closed). Buckets of removed entries are dropped.
func carryCounters(old map[string]*rateState, allowlist []config.AllowlistEntry, ids map[int]string, limits map[int]RateLimit, now time.Time) map[string]*rateState {
	kept := make(map[string]*rateState, len(old))
	if len(old) == 0 {
		return kept
	}
	exact := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		exact[id] = struct{}{}
	}
	oldIDs := make(map[string]struct{})
	for k, st := range old {
		id, _, ok := strings.Cut(k, "|")
		if !ok {
			continue
		}
		oldIDs[id] = struct{}{}
		if _, ok := exact[id]; ok {
			kept[k] = st
		}
	}
	for i, id := range ids {
		if _, ok := oldIDs[id]; ok {
			continue // exact carry above
		}
		en := allowlist[i]
		for _, dest := range RateBucketKeys(en.Domain, en.Port) {
			// Merge the buckets on this destination whose window is still
			// running, conservatively: the highest count and the latest start.
			// An expired bucket carries nothing (it would refill anyway, and
			// its stale start would end the new window in the past).
			var c *rateState
			for k, st := range old {
				if _, d, ok := strings.Cut(k, "|"); !ok || d != dest || now.After(st.windowEnd) {
					continue
				}
				if c == nil {
					cp := *st
					c = &cp
					continue
				}
				c.count = max(c.count, st.count)
				if st.windowStart.After(c.windowStart) {
					c.windowStart = st.windowStart
				}
			}
			if c == nil {
				continue
			}
			c.windowEnd = c.windowStart.Add(limits[i].Window)
			kept[id+"|"+dest] = c
		}
	}
	return kept
}

// entryFingerprint is a stable digest of every allowlist field that decides
// which requests an entry admits or what budget it has: pattern (normalised as
// the bucket name is), port, methods, paths, groups, users, time window and the
// parsed rate limit. Fields are canonical: lists are sorted and deduplicated,
// and the rate and time window are hashed as parsed values, so a respelling
// that changes nothing ("01/hour", a repeated method) keeps the bucket. Fields
// are length-prefixed so none can bleed into the next. An entry that differs in
// any of them gets a different id; carryCounters decides what it inherits
// (#820).
func entryFingerprint(en config.AllowlistEntry, rl RateLimit) string {
	h := sha256.New()
	w := func(s string) { fmt.Fprintf(h, "%d:%s;", len(s), s) }
	ws := func(l []string) {
		c := slices.Clone(l)
		slices.Sort(c)
		c = slices.Compact(c)
		fmt.Fprintf(h, "[%d", len(c))
		for _, s := range c {
			w(s)
		}
		h.Write([]byte("]"))
	}
	w(rateLimitPattern(en.Domain))
	w(strconv.Itoa(en.Port))
	ws(en.Methods)
	ws(en.Paths)
	ws(en.Groups)
	ws(en.Users)
	if tw, err := parseTimeWindow(en.TimeWindow); err == nil {
		w(fmt.Sprintf("%d-%d", tw.startHour, tw.endHour))
	} else {
		w(en.TimeWindow)
	}
	w(fmt.Sprintf("%d/%d", rl.Limit, int64(rl.Window)))
	return hex.EncodeToString(h.Sum(nil)[:12])
}
