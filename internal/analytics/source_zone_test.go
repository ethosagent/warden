package analytics

import (
	"testing"
	"time"
)

// IdentitySource and SourceZone (#379) round-trip through both stores on every
// write and read path, and a neighbouring event without them keeps empty
// defaults.
func TestSourceZoneColumns(t *testing.T) {
	now := time.Now()
	with := Event{Timestamp: now, Domain: "zoned.example", Decision: "allow",
		AgentID: "ci-runners", IdentitySource: "zone", SourceZone: "ci-runners"}
	plain := Event{Timestamp: now.Add(time.Second), Domain: "plain.example", Decision: "allow"}
	check := func(name string, evs []Event) {
		t.Helper()
		if len(evs) != 2 {
			t.Fatalf("%s: %d events, want 2", name, len(evs))
		}
		for _, e := range evs {
			switch e.Domain {
			case "zoned.example":
				if e.IdentitySource != "zone" || e.SourceZone != "ci-runners" {
					t.Errorf("%s: lost the zone fields: %+v", name, e)
				}
			case "plain.example":
				if e.IdentitySource != "" || e.SourceZone != "" {
					t.Errorf("%s: plain event picked up zone fields: %+v", name, e)
				}
			}
		}
	}

	t.Run("sqlite", func(t *testing.T) {
		s := newTestStore(t, 0)
		if err := s.StoreEvent(with); err != nil {
			t.Fatal(err)
		}
		if err := s.StoreEventsBatch([]Event{plain}); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetEvents(EventFilter{})
		if err != nil {
			t.Fatal(err)
		}
		check("GetEvents", got)
		_, oldest, err := s.GetOldestEventIDs(10)
		if err != nil {
			t.Fatal(err)
		}
		check("GetOldestEventIDs", oldest)
	})

	t.Run("fleet", func(t *testing.T) {
		s := newFleetStore(t, 0, 0)
		for _, e := range []Event{with, plain} {
			if err := s.StoreAggregatedEvent(AggregatedEvent{Event: e, ProxyID: "p1", AgentID: "a1"}); err != nil {
				t.Fatal(err)
			}
		}
		got, err := s.GetEvents(EventFilter{})
		if err != nil {
			t.Fatal(err)
		}
		check("fleet GetEvents", got)
		agg, err := s.GetAggregatedEvents(AggregatedFilter{})
		if err != nil {
			t.Fatal(err)
		}
		check("fleet GetAggregatedEvents", []Event{agg[0].Event, agg[1].Event})
	})
}
