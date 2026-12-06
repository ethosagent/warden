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

func TestRateCarry_ChangedRateGetsFreshBucket(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	e := newCarryEval(c, carryEntry("d.com", nil, "1/hour"))
	if carryReq(e, "d.com", "GET") != Allow {
		t.Fatal("first request denied")
	}
	// A larger limit must not inherit the old count (and so is a new bucket).
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{carryEntry("d.com", nil, "3/hour")}})
	for i := 0; i < 3; i++ {
		if carryReq(e, "d.com", "GET") != Allow {
			t.Fatalf("fresh bucket request %d denied", i)
		}
	}
	if carryReq(e, "d.com", "GET") != Deny {
		t.Fatal("fresh 3/hour bucket admitted a 4th request")
	}
	// A changed matcher is a new bucket too.
	e.Replace(config.Policy{Allowlist: []config.AllowlistEntry{carryEntry("d.com", []string{"GET"}, "3/hour")}})
	if carryReq(e, "d.com", "GET") != Allow {
		t.Fatal("changed matcher kept the old bucket")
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
