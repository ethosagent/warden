package analytics

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

var fleetEventColumnNames = []string{"data_classes", "dlp_action", "dlp_rule", "dlp_partial",
	"dlp_encoded", "latency_ms", "swapped_refs", "evidence", "addr_class"}

func fullDLPEvent(now time.Time) Event {
	return Event{
		Timestamp: now, Domain: "api.example.com", Port: 443, Protocol: "https", Method: "POST",
		Decision: "deny", Reason: "ssrf_private",
		DataClasses: []string{"credentials", "pii.contact"}, DLPAction: "block", DLPRule: "rule[1]",
		DLPPartial: true, DLPEncoded: true, LatencyMs: 42,
		SwappedRefs: []string{"{{OPENAI_API_KEY}}", "{{GH_TOKEN}}"},
		Evidence:    []string{"••••••••abcd (len 40)", "•••••• (len 6)"},
		AddrClass:   "private",
	}
}

func checkFleetEventFields(t *testing.T, name string, got Event, want Event) {
	t.Helper()
	if !reflect.DeepEqual(got.DataClasses, want.DataClasses) || got.DLPAction != want.DLPAction ||
		got.DLPRule != want.DLPRule || got.DLPPartial != want.DLPPartial || got.DLPEncoded != want.DLPEncoded ||
		got.LatencyMs != want.LatencyMs || !reflect.DeepEqual(got.SwappedRefs, want.SwappedRefs) ||
		!reflect.DeepEqual(got.Evidence, want.Evidence) || got.AddrClass != want.AddrClass {
		t.Errorf("%s: fields lost:\n got %+v\nwant %+v", name, got, want)
	}
}

// The DLP, latency, swapped-ref, evidence and address-class fields round-trip
// through StoreAggregatedEvent, GetEvents and GetAggregatedEvents; a plain
// neighbour keeps empty defaults (#499).
func TestFleetEventColumnsRoundTrip(t *testing.T) {
	s := newFleetStore(t, 0, 0)
	full := fullDLPEvent(time.Now())
	plain := Event{Timestamp: time.Now().Add(time.Second), Domain: "plain.example", Decision: "allow"}
	for _, e := range []Event{full, plain} {
		if err := s.StoreAggregatedEvent(AggregatedEvent{Event: e, ProxyID: "p1", AgentID: "a1"}); err != nil {
			t.Fatal(err)
		}
	}
	evs, err := s.GetEvents(EventFilter{})
	if err != nil || len(evs) != 2 {
		t.Fatalf("GetEvents: %v %d", err, len(evs))
	}
	agg, err := s.GetAggregatedEvents(AggregatedFilter{})
	if err != nil || len(agg) != 2 {
		t.Fatalf("GetAggregatedEvents: %v %d", err, len(agg))
	}
	// Newest first: plain, then full.
	checkFleetEventFields(t, "GetEvents plain", evs[0], Event{})
	checkFleetEventFields(t, "GetEvents full", evs[1], full)
	checkFleetEventFields(t, "GetAggregatedEvents plain", agg[0].Event, Event{})
	checkFleetEventFields(t, "GetAggregatedEvents full", agg[1].Event, full)
}

// A fleet database created before these columns gains them, keeps its rows with
// empty defaults, and a second open is a no-op.
func TestFleetEventColumnsMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet.db")
	createLegacyFleetDB(t, path)
	s, err := NewFleetSQLiteStore(path, 0, 0)
	if err != nil {
		t.Fatalf("open legacy: %v", err)
	}
	for _, c := range fleetEventColumnNames {
		if ok, err := s.columnPresent(c); err != nil || !ok {
			t.Errorf("column %s not added (err %v)", c, err)
		}
	}
	got, err := s.GetEvents(EventFilter{})
	if err != nil || len(got) != 1 || got[0].Domain != "legacy.example" {
		t.Fatalf("legacy row lost: %+v %v", got, err)
	}
	checkFleetEventFields(t, "legacy row", got[0], Event{})
	if err := s.StoreAggregatedEvent(AggregatedEvent{Event: fullDLPEvent(time.Now()), ProxyID: "p1"}); err != nil {
		t.Fatalf("store on migrated db: %v", err)
	}
	_ = s.Close()
	s2, err := NewFleetSQLiteStore(path, 0, 0)
	if err != nil {
		t.Fatalf("second open must be a no-op: %v", err)
	}
	defer func() { _ = s2.Close() }()
	if got, err := s2.GetEvents(EventFilter{}); err != nil || len(got) != 2 {
		t.Fatalf("rows after reopen: %v %d", err, len(got))
	}
}

// SyncWorker -> HTTP ingest -> fleet store carries every field end to end.
func TestFleetEventColumnsEndToEnd(t *testing.T) {
	fleet := newFleetStore(t, 0, 0)
	srv := newIngestServer(t, NewIngestHandler(fleet, StaticTokenAuthorizer("")))
	rs, err := NewHTTPRemoteStore(srv.URL, "", "proxy-1", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	local := newTestStore(t, 0)
	full := fullDLPEvent(time.Now())
	if err := local.StoreEvent(full); err != nil {
		t.Fatal(err)
	}
	if err := NewSyncWorker(local, rs, "proxy-1", 5, 100, time.Hour).SyncOnce(); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	got, err := fleet.GetEvents(EventFilter{})
	if err != nil || len(got) != 1 {
		t.Fatalf("fleet events: %v %d", err, len(got))
	}
	checkFleetEventFields(t, "ingest", got[0], full)
	agg, err := fleet.GetAggregatedEvents(AggregatedFilter{})
	if err != nil || len(agg) != 1 {
		t.Fatalf("fleet agg: %v %d", err, len(agg))
	}
	checkFleetEventFields(t, "ingest agg", agg[0].Event, full)
}
