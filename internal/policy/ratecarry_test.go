package policy

import (
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
)

// #820: rate-limit counters survive Replace for entries whose rate-relevant
// identity is unchanged, and never for an entry whose matcher or rate changed.

func carryEntry(domain string, methods []string, rl string) config.AllowlistEntry {
	return config.AllowlistEntry{Domain: domain, Methods: methods, RateLimit: rl}
}

func carryReq(e *Evaluator, host, method string) Decision {
	return e.EvaluateRequest(host, 443, SchemeHTTPS, method, "/a").Decision
}

func newCarryEval(c *rateClock, entries ...config.AllowlistEntry) *Evaluator {
	return newRateEval(c, entries...)
}

func TestRateCarry_NarrowingEditMidWindowDoesNotRefill(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	rated := carryEntry("d.com", nil, "2/hour")
	e := newCarryEval(c, rated, carryEntry("other.com", nil, ""))
	for i := 0; i < 2; i++ {
		if carryReq(e, "d.com", "GET") != Allow {
			t.Fatalf("request %d denied", i)
		}
	}
	// Narrow the policy elsewhere: drop the other entry, add a deny.
	e.Replace(config.Policy{
		Allowlist: []config.AllowlistEntry{rated},
		Denylist:  []config.DenylistEntry{{Domain: "bad.com"}},
	})
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("budget refilled by a publish that narrowed the policy")
	}
	c.t = c.t.Add(61 * time.Minute)
	if carryReq(e, "d.com", "GET") != Allow {
		t.Fatal("window did not expire normally after the publish")
	}
}

func TestRateCarry_UnrelatedEntryBeforeDoesNotReset(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	rated := carryEntry("d.com", nil, "1/hour")
	e := newCarryEval(c, rated)
	if carryReq(e, "d.com", "GET") != Allow {
		t.Fatal("first request denied")
	}
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{carryEntry("new.com", nil, "5/hour"), rated}})
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("inserting an entry before the rated one reset its window (index-keyed bucket)")
	}
	if carryReq(e, "new.com", "GET") != Allow {
		t.Fatal("new entry has no bucket of its own")
	}
}

// spend sends n requests and fails unless every one is admitted.
func spend(t *testing.T, e *Evaluator, host string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if carryReq(e, host, "GET") != Allow {
			t.Fatalf("request %d of %d denied", i+1, n)
		}
	}
}

// Every single-approver edit of a rated entry (tighten, narrow, scope, respell)
// must keep the spent count: it never refills.
func TestRateCarry_EditsOfTheEntryNeverRefill(t *testing.T) {
	cases := []struct {
		name string
		from config.AllowlistEntry
		to   config.AllowlistEntry
	}{
		{"tighten rate", carryEntry("d.com", nil, "3/hour"), carryEntry("d.com", nil, "2/hour")},
		{"narrow methods", carryEntry("d.com", []string{"GET", "POST"}, "3/hour"), carryEntry("d.com", []string{"GET"}, "3/hour")},
		{"add scope", carryEntry("d.com", nil, "3/hour"), config.AllowlistEntry{Domain: "d.com", RateLimit: "3/hour", Groups: []string{"eng"}}},
		{"add path", carryEntry("d.com", nil, "3/hour"), config.AllowlistEntry{Domain: "d.com", RateLimit: "3/hour", Paths: []string{"/a"}}},
		{"respell rate", carryEntry("d.com", nil, "3/hour"), carryEntry("d.com", nil, "03/hour")},
		{"duplicate method", carryEntry("d.com", []string{"GET"}, "3/hour"), carryEntry("d.com", []string{"GET", "GET"}, "3/hour")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
			e := newCarryEval(c, tc.from)
			// Probe as a member of group eng, so a scoped entry admits the
			// request and only the carried count can deny it.
			eng := func() Decision { return e.EvaluateFor(ctx("d.com", "GET", subj("eng"))).Decision }
			for i := 0; i < 3; i++ {
				if eng() != Allow {
					t.Fatalf("request %d denied before the edit", i+1)
				}
			}
			e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{tc.to}})
			if eng() == Allow {
				t.Fatal("budget refilled by an edit of the entry itself")
			}
			// Repeating the edit must not refill either.
			e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{tc.to, carryEntry("x.com", nil, "")}})
			if eng() == Allow {
				t.Fatal("budget refilled on a second publish")
			}
		})
	}
}

func TestRateCarry_WideningKeepsCountAppliesNewLimit(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	e := newCarryEval(c, carryEntry("d.com", nil, "1/hour"))
	spend(t, e, "d.com", 1)
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{carryEntry("d.com", nil, "3/hour")}})
	spend(t, e, "d.com", 2) // 1 already used of the new 3
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("carried count was not applied to the new limit")
	}
}

func TestRateCarry_LongerWindowExtends(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	e := newCarryEval(c, carryEntry("d.com", nil, "1/minute"))
	spend(t, e, "d.com", 1)
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{carryEntry("d.com", nil, "1/hour")}})
	c.t = c.t.Add(2 * time.Minute) // the old minute is over, the new hour is not
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("window did not extend to the new length")
	}
	c.t = c.t.Add(time.Hour)
	if carryReq(e, "d.com", "GET") != Allow {
		t.Fatal("window did not end at windowStart plus the new length")
	}
}

func TestRateCarry_NewDestinationStartsFresh(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	e := newCarryEval(c, carryEntry("d.com", nil, "1/hour"))
	spend(t, e, "d.com", 1)
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{carryEntry("n.com", nil, "1/hour")}})
	spend(t, e, "n.com", 1)
}

func TestRateCarry_CarriedStateIsACopy(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	// One spent entry is edited into two entries that match no old id: each
	// gets its own copy of the old count, never the same pointer.
	e := newCarryEval(c, carryEntry("d.com", []string{"GET"}, "5/hour"))
	spend(t, e, "d.com", 2)
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{carryEntry("d.com", []string{"GET"}, "4/hour"), carryEntry("d.com", []string{"GET"}, "6/hour")}})
	e.mu.Lock()
	defer e.mu.Unlock()
	var states []*rateState
	for _, st := range e.counters {
		states = append(states, st)
	}
	if len(states) != 2 || states[0] == states[1] {
		t.Fatalf("carried buckets share state: %d states", len(states))
	}
	for _, st := range states {
		if st.count != 2 {
			t.Fatalf("carried count = %d, want 2", st.count)
		}
	}
}

// A stale high-count bucket of another entry must not win the merge: it
// expired, so it carries nothing, and its old start would end the tightened
// entry's window in the past (a full refill).
func TestRateCarry_ExpiredBucketDoesNotRefillTightenedEntry(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 9, 0, 0, 0, time.UTC)}
	short := carryEntry("d.com", []string{"POST"}, "100/minute")
	hourly := carryEntry("d.com", []string{"GET"}, "10/hour")
	e := newCarryEval(c, short, hourly)
	for i := 0; i < 50; i++ {
		if e.EvaluateRequest("d.com", 443, SchemeHTTPS, "POST", "/a").Decision != Allow {
			t.Fatalf("POST %d denied", i)
		}
	}
	c.t = time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC) // the minute window is long over
	spend(t, e, "d.com", 10)
	c.t = c.t.Add(30 * time.Minute)
	tight := carryEntry("d.com", []string{"GET"}, "9/hour")
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{short, tight}})
	if carryReq(e, "d.com", "GET") == Allow {
		t.Fatal("tightening the hourly entry refilled it via a stale bucket")
	}
	// Widening instead: the carried count is the live bucket's 10, not the
	// expired bucket's 50, so 10 of the new 20 remain.
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{short, carryEntry("d.com", []string{"GET"}, "20/hour")}})
	if carryReq(e, "d.com", "GET") != Allow {
		t.Fatal("an expired bucket's count was carried into the widened entry")
	}
}

func TestRateCarry_DuplicateEntriesKeepSeparateBuckets(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	dup := carryEntry("d.com", nil, "1/hour")
	e := newCarryEval(c, dup, dup)
	// Two identical entries: each admits one (capacity adds up, #648).
	for i := 0; i < 2; i++ {
		if carryReq(e, "d.com", "GET") != Allow {
			t.Fatalf("request %d denied: identical entries share one bucket", i)
		}
	}
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("third request admitted")
	}
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{dup, dup}})
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("duplicates refilled across Replace")
	}
	// Removing one duplicate keeps one spent bucket, never refills.
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{dup}})
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("removing a duplicate refilled the survivor")
	}
}

// Duplicates holding different counts: removing one keeps the first's count.
func TestRateCarry_DuplicatesWithDifferentCountsThenRemoveOne(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	dup := carryEntry("d.com", nil, "3/hour")
	e := newCarryEval(c, dup, dup)
	spend(t, e, "d.com", 4) // first entry takes 3, second takes 1
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{dup}})
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("survivor lost its count")
	}
}

func TestRateCarry_RemovedEntryCountersDropped(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	a, b := carryEntry("a.com", nil, "1/hour"), carryEntry("b.com", nil, "1/hour")
	e := newCarryEval(c, a, b)
	carryReq(e, "a.com", "GET")
	carryReq(e, "b.com", "GET")
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{b}})
	e.mu.Lock()
	n := len(e.counters)
	e.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d counters after removing an entry, want 1", n)
	}
}
