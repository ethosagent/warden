package policy

import (
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
)

// #648: every rate-limited allow entry owns its own bucket (own window, own
// limit) and a request is charged only by the entry that allows it.

func ratedEntry(methods []string, rl string) config.AllowlistEntry {
	return config.AllowlistEntry{Domain: "d.com", Methods: methods, RateLimit: rl}
}

type rateClock struct{ t time.Time }

func newRateEval(c *rateClock, entries ...config.AllowlistEntry) *Evaluator {
	e := NewEvaluator(config.Policy{Allowlist: entries})
	e.now = func() time.Time { return c.t }
	return e
}

func rateReq(e *Evaluator, method string) Decision {
	return e.EvaluateRequest("d.com", 443, SchemeHTTPS, method, "/a").Decision
}

// {POST,1/minute} next to {GET,60/hour}: a POST must not open a 1-minute
// window for GET.
func TestRateBuckets_MethodEntriesAreIndependent(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	e := newRateEval(c, ratedEntry([]string{"POST"}, "1/minute"), ratedEntry([]string{"GET"}, "60/hour"))
	if rateReq(e, "POST") != Allow {
		t.Fatal("first POST denied")
	}
	if rateReq(e, "POST") != Deny {
		t.Fatal("second POST inside the minute allowed")
	}
	allowed := 0
	for i := 0; i < 100; i++ {
		if rateReq(e, "GET") == Allow {
			allowed++
		}
	}
	if allowed != 60 {
		t.Fatalf("GET allowed %d in the first minute, want 60", allowed)
	}
	// The GET window is an hour: a minute later it is still exhausted.
	c.t = c.t.Add(2 * time.Minute)
	if rateReq(e, "GET") != Deny {
		t.Fatal("GET allowed after 2 minutes: its window must be the hour, not the POST minute")
	}
	if rateReq(e, "POST") != Allow {
		t.Fatal("POST window did not reset after a minute")
	}
	c.t = c.t.Add(time.Hour)
	if rateReq(e, "GET") != Allow {
		t.Fatal("GET window did not reset after an hour")
	}
}

// {3/hour} next to {GET,2/minute}: the catch-all must not set GET's window.
func TestRateBuckets_CatchAllDoesNotSetOtherWindow(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	e := newRateEval(c, ratedEntry(nil, "3/hour"), ratedEntry([]string{"GET"}, "2/minute"))
	// The catch-all is first, so it allows the first 3 requests of any method.
	for i := 0; i < 3; i++ {
		if rateReq(e, "GET") != Allow {
			t.Fatalf("GET %d denied", i)
		}
	}
	// Then GET falls through to its own entry: 2 more, in its own minute.
	for i := 0; i < 2; i++ {
		if rateReq(e, "GET") != Allow {
			t.Fatalf("GET %d via second entry denied", i)
		}
	}
	if rateReq(e, "GET") != Deny {
		t.Fatal("GET beyond 3/hour + 2/minute allowed")
	}
	c.t = c.t.Add(2 * time.Minute)
	if rateReq(e, "GET") != Allow {
		t.Fatal("GET entry window did not reset after a minute")
	}
	if rateReq(e, "POST") != Deny {
		t.Fatal("POST allowed: the catch-all window is an hour and still exhausted")
	}
}

// {1/minute} and {3/minute}: throughput is 4 per minute in either order, and a
// request that falls through is charged only by the entry that allows it.
func TestRateBuckets_OrderIndependentAndNoFallThroughCharge(t *testing.T) {
	for _, order := range [][]string{{"1/minute", "3/minute"}, {"3/minute", "1/minute"}} {
		c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
		e := newRateEval(c, ratedEntry(nil, order[0]), ratedEntry(nil, order[1]))
		allowed := 0
		for i := 0; i < 20; i++ {
			if rateReq(e, "GET") == Allow {
				allowed++
			}
		}
		if allowed != 4 {
			t.Fatalf("order %v: %d allowed per minute, want 4", order, allowed)
		}
		c.t = c.t.Add(61 * time.Second)
		allowed = 0
		for i := 0; i < 20; i++ {
			if rateReq(e, "GET") == Allow {
				allowed++
			}
		}
		if allowed != 4 {
			t.Fatalf("order %v: %d allowed in the next minute, want 4", order, allowed)
		}
	}
}

// A request denied by entry A's rate limit and allowed by entry B charges only
// B; A's counter does not grow while it is exhausted.
func TestRateBuckets_DeniedEntryIsNotCharged(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	e := newRateEval(c, ratedEntry(nil, "1/minute"), ratedEntry(nil, "5/minute"))
	for i := 0; i < 6; i++ {
		if rateReq(e, "GET") != Allow {
			t.Fatalf("request %d denied", i)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if got := e.counters[e.bucketIDs[0]+"|d.com:443"].count; got != 1 {
		t.Fatalf("entry 0 count = %d, want 1 (it allowed one request)", got)
	}
	if got := e.counters[e.bucketIDs[1]+"|d.com:443"].count; got != 5 {
		t.Fatalf("entry 1 count = %d, want 5", got)
	}
}

// An entry whose method/path does not match never charges, and when no entry
// allows, the request is denied (fail closed) without charging anything.
func TestRateBuckets_NonMatchingAndExhaustedFailClosed(t *testing.T) {
	c := &rateClock{time.Date(2024, 1, 1, 10, 0, 0, 0, time.UTC)}
	e := newRateEval(c, ratedEntry([]string{"POST"}, "1/minute"), ratedEntry([]string{"PUT"}, "1/minute"))
	for i := 0; i < 5; i++ {
		if rateReq(e, "GET") != Deny {
			t.Fatal("GET matches no entry and must be denied")
		}
	}
	if rateReq(e, "POST") != Allow {
		t.Fatal("POST denied")
	}
	if rateReq(e, "POST") != Deny {
		t.Fatal("exhausted POST entry with no other match must deny")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.counters[e.bucketIDs[1]+"|d.com:443"]; ok {
		t.Fatal("PUT entry was charged by requests it does not match")
	}
}
