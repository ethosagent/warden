package policy_test

import (
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/approvals"
	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/policy"
)

// These tests run base and draft through the real evaluator and require the
// approvals classifier to agree: whenever the draft admits more traffic than
// the base, Classify must say Widening. Every rated entry owns its bucket
// (#648), so a class of request can be admitted at most the sum of the limits
// of the entries that admit it, whatever their order.

const (
	agreeSteps   = 70
	agreeStepDur = 2 * time.Minute
	agreeCap     = 15
)

func rated(domain string, port int, method, rl string) config.AllowlistEntry {
	e := config.AllowlistEntry{Domain: domain, Port: port, RateLimit: rl}
	if method != "" {
		e.Methods = []string{method}
	}
	return e
}

// throughput counts the requests of method target the evaluator admits over
// agreeSteps steps of agreeStepDur, after an optional opener request each step
// (the opener competes for entries' budgets, so only the opener-free run
// measures a class's own maximum).
func throughput(entries []config.AllowlistEntry, startHour int, opener, target string) int {
	now := time.Date(2024, 1, 1, startHour, 0, 0, 0, time.Local)
	start := now
	e := policy.NewEvaluator(config.Policy{Allowlist: entries})
	e.SetNowForTest(func() time.Time { return now })
	req := func(m string) policy.RequestVerdict {
		return e.EvaluateFor(policy.RequestContext{Domain: "d.com", Port: 443, Scheme: policy.SchemeHTTPS, Method: m, Path: "/a"})
	}
	total := 0
	for s := 0; s < agreeSteps; s++ {
		now = start.Add(time.Duration(s) * agreeStepDur)
		if opener != "" {
			req(opener)
		}
		for k := 0; k < agreeCap; k++ {
			if req(target).Decision != policy.Allow {
				break
			}
			total++
		}
	}
	return total
}

func evaluatorWidens(base, draft []config.AllowlistEntry) bool {
	for _, hour := range []int{10, 23} { // inside and outside a 22-6 window
		for _, opener := range []string{""} {
			for _, target := range []string{"GET", "POST"} {
				if throughput(draft, hour, opener, target) > throughput(base, hour, opener, target) {
					return true
				}
			}
		}
	}
	return false
}

func TestClassifyAgreesWithEvaluatorOnSharedBuckets(t *testing.T) {
	// Name kept from the shared-bucket era: since #648 every rated entry owns
	// its bucket, and these are the changes that really admit more.
	tests := []struct {
		name        string
		base, draft []config.AllowlistEntry
	}{
		{"POST rate relaxed beside GET",
			[]config.AllowlistEntry{rated("d.com", 443, "POST", "1/minute"), rated("d.com", 443, "GET", "60/hour")},
			[]config.AllowlistEntry{rated("d.com", 443, "POST", "60/hour"), rated("d.com", 443, "GET", "60/hour")}},
		{"rated entry duplicated adds a bucket",
			[]config.AllowlistEntry{rated("d.com", 443, "", "1/minute")},
			[]config.AllowlistEntry{rated("d.com", 443, "", "1/minute"), rated("d.com", 443, "", "1/minute")}},
		{"new rated entry beside an existing one",
			[]config.AllowlistEntry{rated("d.com", 443, "", "3/hour")},
			[]config.AllowlistEntry{rated("d.com", 443, "", "3/hour"), rated("d.com", 443, "GET", "2/minute")}},
		{"rated entry split by method",
			[]config.AllowlistEntry{rated("d.com", 443, "", "1/minute")},
			[]config.AllowlistEntry{rated("d.com", 443, "GET", "1/minute"), rated("d.com", 443, "", "1/minute")}},
		{"one of two rated entries relaxed",
			[]config.AllowlistEntry{rated("d.com", 0, "", "1/minute"), rated("d.com", 443, "", "3/minute")},
			[]config.AllowlistEntry{rated("d.com", 0, "", "1/minute"), rated("d.com", 443, "", "10/minute")}},
		{"rate removed from one entry",
			[]config.AllowlistEntry{rated("D.com", 443, "", "1/minute"), rated("d.com", 443, "GET", "3/minute")},
			[]config.AllowlistEntry{rated("D.com", 443, "", ""), rated("d.com", 443, "GET", "3/minute")}},
		{"time window widened on a rated entry",
			[]config.AllowlistEntry{timed(rated("d.com", 443, "", "3/hour"), "22-6")},
			[]config.AllowlistEntry{rated("d.com", 443, "", "3/hour")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !evaluatorWidens(tc.base, tc.draft) {
				t.Fatal("test premise: the draft must admit more traffic in the evaluator")
			}
			got := approvals.Classify(approvals.Doc{Allowlist: tc.base}, approvals.Doc{Allowlist: tc.draft})
			if !got.Widening {
				t.Fatalf("evaluator admits more but Classify says narrowing: %+v", got)
			}
		})
	}
}

// Changes that cannot raise what any class of request is admitted (#648):
// entries are independent, so order does not matter and a removed second
// bucket only lowers throughput. The evaluator must agree. Classify may be
// STRICTER than the evaluator, never looser: for a change in a group of two or
// more rated unscoped entries on one host (strictOnOldWorkers) it deliberately
// still says widening, because workers older than #648 share one bucket there
// and the control plane is upgraded first. Every other case must be narrowing.
func TestClassifyAgreesWithEvaluatorOnPerEntryNarrowing(t *testing.T) {
	tests := []struct {
		name               string
		base, draft        []config.AllowlistEntry
		strictOnOldWorkers bool
	}{
		{"reorder",
			[]config.AllowlistEntry{rated("d.com", 443, "", "1/minute"), rated("d.com", 443, "GET", "3/minute")},
			[]config.AllowlistEntry{rated("d.com", 443, "GET", "3/minute"), rated("d.com", 443, "", "1/minute")}, true},
		{"reorder with port 0 and a time window",
			[]config.AllowlistEntry{timed(rated("d.com", 0, "", "3/hour"), "22-6"), rated("d.com", 0, "POST", "2/minute")},
			[]config.AllowlistEntry{rated("d.com", 0, "POST", "2/minute"), timed(rated("d.com", 0, "", "3/hour"), "22-6")}, true},
		{"second bucket removed",
			[]config.AllowlistEntry{rated("d.com", 443, "", "1/minute"), rated("d.com", 443, "", "3/minute")},
			[]config.AllowlistEntry{rated("d.com", 443, "", "3/minute")}, true},
		{"one of two limits tightened",
			[]config.AllowlistEntry{rated("d.com", 443, "POST", "60/hour"), rated("d.com", 443, "GET", "60/hour")},
			[]config.AllowlistEntry{rated("d.com", 443, "POST", "30/hour"), rated("d.com", 443, "GET", "60/hour")}, true},
		{"single rated entry tightened",
			[]config.AllowlistEntry{rated("d.com", 443, "", "10/minute")},
			[]config.AllowlistEntry{rated("d.com", 443, "", "5/minute")}, false},
		{"reorder across hosts",
			[]config.AllowlistEntry{rated("d.com", 443, "POST", "2/minute"), rated("e.com", 443, "", "5/hour")},
			[]config.AllowlistEntry{rated("e.com", 443, "", "5/hour"), rated("d.com", 443, "POST", "2/minute")}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if evaluatorWidens(tc.base, tc.draft) {
				t.Fatal("test premise: the draft must not admit more traffic")
			}
			got := approvals.Classify(approvals.Doc{Allowlist: tc.base}, approvals.Doc{Allowlist: tc.draft})
			if got.Widening != tc.strictOnOldWorkers {
				t.Fatalf("Classify widening = %v, want %v: %+v", got.Widening, tc.strictOnOldWorkers, got)
			}
		})
	}
}

func timed(e config.AllowlistEntry, tw string) config.AllowlistEntry { e.TimeWindow = tw; return e }

// A reorder with no rated-entry group on one host changes nothing the
// evaluator can see: the classifier must not flag it. (A reorder inside such a
// group stays flagged for old workers, #648 version skew.)
func TestClassifyReorderWithoutSharedBucketIsNarrowing(t *testing.T) {
	a := []config.AllowlistEntry{rated("d.com", 443, "GET", ""), rated("d.com", 443, "POST", "2/minute"), rated("e.com", 443, "", "5/hour")}
	b := []config.AllowlistEntry{rated("e.com", 443, "", "5/hour"), rated("d.com", 443, "POST", "2/minute"), rated("d.com", 443, "GET", "")}
	if got := approvals.Classify(approvals.Doc{Allowlist: a}, approvals.Doc{Allowlist: b}); got.Widening {
		t.Fatalf("reorder without a shared bucket flagged: %+v", got)
	}
}

func TestClassifyAgreesWithEvaluatorOnSimpleTightening(t *testing.T) {
	base := []config.AllowlistEntry{rated("d.com", 443, "", "10/minute")}
	draft := []config.AllowlistEntry{rated("d.com", 443, "", "5/minute")}
	if evaluatorWidens(base, draft) {
		t.Fatal("test premise: tightening must not admit more")
	}
	if got := approvals.Classify(approvals.Doc{Allowlist: base}, approvals.Doc{Allowlist: draft}); got.Widening {
		t.Fatalf("tightening flagged: %+v", got)
	}
}
