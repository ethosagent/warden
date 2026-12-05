package security

import (
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/tokensvc"
)

// Path is the part of the system a case attacks.
type Path string

// The five paths of the case matrix.
const (
	PathWorker  Path = "worker"   // traffic through a worker's proxy
	PathToken   Path = "token"    // POST /oauth2/token
	PathCPRoute Path = "cp-route" // a worker-facing or dashboard CP route
	PathEnroll  Path = "enroll"   // /control/enroll and /control/renew
	PathBundle  Path = "bundle"   // the signed bundle on /policy
)

// Observed is what the attacker saw. Build it with Seen (a worker Response) or
// SeenReply (a CP reply).
type Observed struct {
	Status int
	Header http.Header
	Body   string
	// Responses and Replies feed the leak invariant.
	Responses []Response
	Replies   []Reply
}

// Seen is the Observed of a worker response.
func Seen(r Response) Observed {
	return Observed{Status: r.Status, Header: r.Header, Body: r.Body, Responses: []Response{r}}
}

// SeenReply is the Observed of a CP reply.
func SeenReply(r Reply) Observed {
	return Observed{Status: r.Status, Header: r.Header, Body: r.Body, Replies: []Reply{r}}
}

// Case is one attack and everything it must be rejected with. Later tickets
// add cases and nothing else: the runner owns the assertions and the leak
// invariant, so a case cannot pass because it forgot to look.
type Case struct {
	// Name names the subtest. Path says what is attacked.
	Name string
	Path Path
	// Covers lists the enum values this case is the test of (see Covers*
	// constructors). The enum-completeness test needs every identity.Reason,
	// bundle.Reason, token-service reason and worker-facing route in some
	// case's Covers or in pending.go.
	Covers []string

	// Attack performs the attack and returns what the attacker saw.
	Attack func(t testing.TB, s *Stack) Observed

	// WantStatus is the HTTP status the attacker must see (0 = not checked).
	WantStatus int
	// WantClosed marks a case whose attack is an open connection the worker
	// closes (the post-apply re-check): there is no reply, so WantStatus stays 0
	// and the case asserts only the event, metric and upstream sources.
	WantClosed bool
	// WantBody, when set, must be contained in the body.
	WantBody string
	// WantHeader, when set, must be present on the reply: name -> value (a
	// value of "*" means any non-empty value).
	WantHeader map[string]string

	// Worker is the agent id of the worker whose metrics and events the case
	// asserts on (default: the first worker).
	Worker string
	// WantResult and WantReason are the assertion sources of the path. On a
	// worker path, warden_identity_verify_total{result,reason} must rise by
	// exactly one. On a token path, exactly one new token_events row must
	// carry outcome WantResult and reason WantReason. On a bundle path,
	// warden_bundle_rejected_total{reason=WantReason} must rise by one.
	WantResult, WantReason string
	// WantTokenType, when set, pins the token_type label of the worker's
	// warden_identity_verify_total sample (idp, warden or none).
	WantTokenType string
	// Unverified marks a token-path case whose client assertion never
	// verified: the CP writes no token_events row for it (only a verified agent
	// is recorded), the case asserts that no row appears, and WantReason is the
	// closed tokensvc reason the refusal carries, which the case pins through
	// WantLog (the token_exchange_denied debug line the CP logs for it).
	Unverified bool
	// Setup runs before the case's before-snapshot: state the attack needs
	// that must not count as the attack's own effect (the first, accepted use
	// of an assertion a replay case then resends).
	Setup func(t testing.TB, s *Stack)
	// WantDeny, when set, is the Reason of a new deny event on the worker.
	WantDeny string
	// WantAudit, when set, is the action of exactly one new admin audit row.
	WantAudit string
	// WantLog, when set, must appear in the logs written during the case.
	WantLog string
	// WantUpstreamHits is how many requests may reach the upstream during the
	// case: 0 for an attack, 1 for an allowed control.
	WantUpstreamHits int
}

// Covers constructors: the strings a Case.Covers and a pending.go entry share.
func CoverIdentity(reason string) string { return "identity.reason:" + reason }

// CoverBundle covers a bundle.Reason (or config.BundleReasonInvalidPolicy).
func CoverBundle(reason string) string { return "bundle.reason:" + reason }

// CoverToken covers a token-service denial reason.
func CoverToken(reason string) string { return "token.reason:" + reason }

// CoverRoute covers a worker-facing control plane route.
func CoverRoute(path string) string { return "route:" + path }

// PositiveControl runs fn as the subtest "positive control" of category and
// records whether it passed. Run refuses to start a category's attack cases
// before its control passed, so no case can pass because the harness rejects
// everything.
func (s *Stack) PositiveControl(t *testing.T, category string, fn func(t *testing.T)) {
	t.Helper()
	ok := t.Run("positive control "+category, fn)
	s.mu.Lock()
	if s.controls == nil {
		s.controls = map[string]bool{}
	}
	s.controls[category] = ok
	s.mu.Unlock()
}

// ControlPassed reports whether category's positive control has passed.
func (s *Stack) ControlPassed(category string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.controls[category]
}

// Run runs cases against s as subtests of t, after category's positive
// control, and asserts for every case: the attacker's status, body and
// headers; the assertion sources the case names; the upstream hit count; and,
// last, AssertNoLeak. Cases run serially: the stack is shared.
func Run(t *testing.T, s *Stack, category string, cases []Case) {
	t.Helper()
	if !s.ControlPassed(category) {
		t.Fatalf("security: category %q: the positive control has not passed; refusing to run attack cases against a stack that may reject everything", category)
	}
	for _, c := range cases {
		c := c
		t.Run(c.Name, func(t *testing.T) { s.runCase(t, c) })
	}
}

// counterReason is the warden_cp_tokens_denied_total label of a refusal whose
// log or row reason is reason. The label set is the closed tokensvc enum: the
// handler's own request-shape words (query_parameters_not_allowed,
// unsupported_grant_type, ...) all count as malformed, an oversized body counts
// as too_large, and service_unavailable (the handler's word for a service that
// cannot verify) counts as verifier_misconfigured.
func counterReason(reason string) string {
	switch {
	case tokensvc.KnownReason(tokensvc.Reason(reason)):
		return reason
	case reason == "body_too_large":
		return string(tokensvc.ReasonTooLarge)
	case reason == "service_unavailable":
		return string(tokensvc.ReasonVerifierMisconfigured)
	default:
		return string(tokensvc.ReasonMalformed)
	}
}

// RunCase runs one case against s on t and asserts everything Run does, without
// the subtest: the harness's own tests use it with a recording TB to prove a
// wrong expectation or a leak fails.
func (s *Stack) RunCase(t testing.TB, c Case) { s.runCase(t, c) }

func (s *Stack) runCase(t testing.TB, c Case) {
	t.Helper()
	if c.Attack == nil {
		t.Fatalf("security: case %q has no Attack", c.Name)
	}
	w := s.Workers[0]
	if c.Worker != "" {
		w = s.Worker(c.Worker)
	}
	if bad := validateCase(c); len(bad) > 0 {
		for _, b := range bad {
			t.Errorf("case %q is malformed: %s", c.Name, b)
		}
		return
	}
	if c.Setup != nil {
		c.Setup(t, s)
	}
	before := s.snapshot(t, w, c)
	obs := c.Attack(t, s)
	after := s.snapshot(t, w, c)

	if c.WantStatus != 0 && obs.Status != c.WantStatus {
		t.Errorf("status = %d, want %d (body %s)", obs.Status, c.WantStatus, tail(obs.Body, 300))
	}
	if c.WantBody != "" && !strings.Contains(obs.Body, c.WantBody) {
		t.Errorf("body does not contain %q: %s", c.WantBody, tail(obs.Body, 300))
	}
	for name, want := range c.WantHeader {
		got := obs.Header.Get(name)
		if got == "" || want != "*" && got != want {
			t.Errorf("header %s = %q, want %q", name, got, want)
		}
	}
	if d := after.hits - before.hits; d != c.WantUpstreamHits {
		t.Errorf("upstream hits = %d, want %d", d, c.WantUpstreamHits)
	}
	switch c.Path {
	case PathWorker:
		if c.WantResult != "" || c.WantReason != "" {
			if d := after.identity - before.identity; d != 1 {
				t.Errorf("warden_identity_verify_total{result=%q,reason=%q} rose by %v, want 1", c.WantResult, c.WantReason, d)
			}
		}
	case PathBundle:
		if c.WantReason != "" {
			if d := after.bundleRejected - before.bundleRejected; d != 1 {
				t.Errorf("warden_bundle_rejected_total{reason=%q} rose by %v, want 1", c.WantReason, d)
			}
		}
	case PathToken:
		if c.WantResult != "" || c.WantReason != "" || c.Unverified {
			rows := after.tokenEvents[before.tokenEventCount:]
			if c.Unverified {
				if len(rows) != 0 {
					t.Errorf("new token_events rows = %+v, want none (the client assertion did not verify)", rows)
				}
				if c.WantLog == "" {
					t.Errorf("an Unverified case must pin its reason through WantLog")
				}
				found := false
				for _, line := range strings.Split(after.logs[before.logLen:], "\n") {
					if strings.Contains(line, c.WantLog) && strings.Contains(line, `"reason":"`+c.WantReason+`"`) {
						found = true
					}
				}
				if !found {
					t.Errorf("no log line written during the case carries both %q and reason %q", c.WantLog, c.WantReason)
				}
			} else if len(rows) != 1 || rows[0].Outcome != c.WantResult || rows[0].Reason != c.WantReason {
				t.Errorf("new token_events rows = %+v, want exactly one with outcome %q reason %q", rows, c.WantResult, c.WantReason)
			}
			// warden_cp_tokens_denied_total: a refusal (a denied row, or an
			// unverified one with no row) raises its reason by exactly one and
			// nothing else; an issued case raises nothing.
			wantDenied := map[string]int64{}
			if c.Unverified || c.WantResult == "denied" {
				wantDenied[counterReason(c.WantReason)] = 1
			}
			gotDenied := map[string]int64{}
			for r, n := range after.tokenDenied {
				if d := n - before.tokenDenied[r]; d != 0 {
					gotDenied[r] = d
				}
			}
			if !maps.Equal(gotDenied, wantDenied) {
				t.Errorf("warden_cp_tokens_denied_total rose by %v, want %v", gotDenied, wantDenied)
			}
			// warden_cp_tokens_issued_total: one issued case raises it by one
			// (summed over agents), every other case by none.
			wantIssued := int64(0)
			if c.WantResult == "issued" {
				wantIssued = 1
			}
			if d := after.tokenIssued - before.tokenIssued; d != wantIssued {
				t.Errorf("warden_cp_tokens_issued_total rose by %d, want %d", d, wantIssued)
			}
		}
	}
	if c.WantDeny != "" {
		var got []string
		for _, e := range after.deny[before.denyCount:] {
			got = append(got, e.Reason)
		}
		if !contains(got, c.WantDeny) {
			t.Errorf("new deny events carry reasons %v, want one with %q", got, c.WantDeny)
		}
		if c.Path == PathWorker {
			if d := after.blocked - before.blocked; d != 1 {
				t.Errorf("warden_blocked_total{reason=%q} rose by %v, want 1", c.WantDeny, d)
			}
		}
	}
	if c.WantAudit != "" {
		var got []string
		for _, r := range after.audit[before.auditCount:] {
			got = append(got, r.Action)
		}
		if len(got) != 1 || got[0] != c.WantAudit {
			t.Errorf("new admin audit rows = %v, want exactly [%s]", got, c.WantAudit)
		}
	}
	if c.WantLog != "" && !strings.Contains(after.logs[before.logLen:], c.WantLog) {
		t.Errorf("the logs written during the case do not contain %q", c.WantLog)
	}
	s.AssertNoLeak(t, LeakCheck{
		Responses:     obs.Responses,
		Replies:       obs.Replies,
		AllowSwapUpTo: before.hits + c.WantUpstreamHits,
	})
}

type snap struct {
	hits            int
	identity        float64
	bundleRejected  float64
	tokenEvents     []TokenEvent
	tokenEventCount int
	// tokenDenied is the CP's warden_cp_tokens_denied_total by reason, read
	// from the in-process counters (Server.TokenMetrics).
	tokenDenied map[string]int64
	// tokenIssued is warden_cp_tokens_issued_total summed over agents.
	tokenIssued int64
	deny        []denyEvent
	denyCount   int
	audit       []AuditRow
	auditCount  int
	logs        string
	logLen      int
	blocked     float64
}

type denyEvent struct{ Reason string }

// snapshot reads every assertion source a case may name. It reads only the
// sources the case uses, so a case that asserts nothing on a source does not
// pay for it.
func (s *Stack) snapshot(t testing.TB, w *Worker, c Case) snap {
	t.Helper()
	s.WaitIdle(t)
	sn := snap{hits: s.Upstream.Hits(), logs: s.logs.String()}
	sn.logLen = len(sn.logs)
	labels := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			if v != "" {
				out[k] = v
			}
		}
		return out
	}
	if c.Path == PathWorker && (c.WantResult != "" || c.WantReason != "") {
		sn.identity = s.Metric(t, w, "warden_identity_verify_total", labels(map[string]string{"result": c.WantResult, "reason": c.WantReason, "token_type": c.WantTokenType}))
	}
	if c.Path == PathBundle && c.WantReason != "" {
		sn.bundleRejected = s.Metric(t, w, "warden_bundle_rejected_total", labels(map[string]string{"reason": c.WantReason}))
	}
	if c.Path == PathToken && (c.WantResult != "" || c.WantReason != "" || c.Unverified) {
		sn.tokenEvents = s.TokenEvents(t)
		sn.tokenEventCount = len(sn.tokenEvents)
		sn.tokenDenied = map[string]int64{}
		for r, n := range s.Server().TokenMetrics().DeniedSnapshot() {
			sn.tokenDenied[string(r)] = n
		}
		for _, n := range s.Server().TokenMetrics().IssuedSnapshot() {
			sn.tokenIssued += n
		}
	}
	if c.WantDeny != "" && c.Path == PathWorker {
		sn.blocked = s.Metric(t, w, "warden_blocked_total", map[string]string{"reason": c.WantDeny})
	}
	if c.WantDeny != "" {
		for _, e := range s.DenyEvents(t, w) {
			sn.deny = append(sn.deny, denyEvent{Reason: e.Reason})
		}
		sn.denyCount = len(sn.deny)
	}
	if c.WantAudit != "" {
		sn.audit = s.AuditRows(t, "")
		sn.auditCount = len(sn.audit)
	}
	return sn
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// validateCase checks that a case's Covers claims are backed by its assertions,
// so a case cannot claim a reason it does not check: every case pins a status,
// and each identity, token or bundle reason it covers must be the WantReason of
// a case on the matching path.
func validateCase(c Case) []string {
	var bad []string
	if c.WantStatus == 0 && !c.WantClosed {
		bad = append(bad, "WantStatus is not set")
	}
	if c.Unverified && (c.WantReason == "" || c.Path != PathToken) {
		bad = append(bad, "Unverified needs Path token and a WantReason to read from the log line")
	}
	prefixes := map[string]Path{"identity.reason:": PathWorker, "token.reason:": PathToken, "bundle.reason:": PathBundle}
	for _, cov := range c.Covers {
		for prefix, path := range prefixes {
			reason, ok := strings.CutPrefix(cov, prefix)
			if !ok {
				continue
			}
			// wrong_nonce is the one identity reason a worker can never see (a
			// proxied token carries no nonce to check): it is covered by the
			// console login, which is a CP route and pins the refusal in the
			// logs.
			if cov == CoverIdentity("wrong_nonce") && c.Path == PathCPRoute {
				if c.WantReason != reason || c.WantLog == "" {
					bad = append(bad, "covers "+cov+" on the console login but WantReason is "+strconv.Quote(c.WantReason)+" or WantLog is empty")
				}
				continue
			}
			if c.Path != path {
				bad = append(bad, "covers "+cov+" but Path is "+string(c.Path)+", want "+string(path))
			} else if c.WantReason != reason {
				bad = append(bad, "covers "+cov+" but WantReason is "+strconv.Quote(c.WantReason))
			}
		}
	}
	return bad
}

// Run1 runs one case built inline: base carries the expectations, name and
// attack complete it. It is for a test that mixes an inline assertion with a
// case and needs the same checks and leak invariant, without a package-level
// case that the enum-completeness test would also see.
func (s *Stack) Run1(t *testing.T, base Case, name string, attack func(t testing.TB, s *Stack) Observed) {
	t.Helper()
	base.Name, base.Attack, base.Covers = name, attack, nil
	t.Run(name, func(t *testing.T) { s.runCase(t, base) })
}
