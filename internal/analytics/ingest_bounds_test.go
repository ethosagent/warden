package analytics

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// masked samples exactly as scan.maskMatch renders them (short and long forms).
var goodSamples = []string{
	"• (len 1)",
	"•••• (len 4)",
	"•••••••• (len 8)",
	"••••••••abcd (len 9)",
	"••••••••a,b) (len 40)",
	"••••••••日本語! (len 123)",
}

func TestValidMaskedSample(t *testing.T) {
	for _, s := range goodSamples {
		if !validMaskedSample(s) {
			t.Errorf("valid sample %q rejected", s)
		}
	}
	bad := []string{
		"", "plain-looking-token-value", "not a masked sample",
		"•••• (len 5)",               // length disagrees with bullets (short form)
		"••••••••abcd (len 8)",       // long form needs n > 8
		"••••••••abc (len 9)",        // tail too short
		"••••••••abcde (len 9)",      // tail too long (leaks a fifth char)
		"••••••••abcd (len 09)",      // leading zero
		"••••••••abcd (len 9) extra", // trailing text
		"••••••••ab\ncd (len 9)",     // control char in tail
		"•••••••••• (len 10)",        // 10 bullets, short form capped at 8
		strings.Repeat("•", 8) + "abcd (len " + strings.Repeat("9", 50) + ")",
	}
	for _, s := range bad {
		if validMaskedSample(s) {
			t.Errorf("malformed sample %q accepted", s)
		}
	}
}

func TestClampEvent_BoundsAndDrops(t *testing.T) {
	var ev Event
	for range 20 {
		ev.Evidence = append(ev.Evidence, "••••••••abcd (len 9)")
	}
	ev.Evidence = append([]string{"RAWSECRETVALUE-unmasked"}, ev.Evidence...)
	ev.DataClasses = []string{"credentials", "pii.contact", "custom.my-class", "Bad Class", strings.Repeat("a", 200), "x,y"}
	for range 40 {
		ev.SwappedRefs = append(ev.SwappedRefs, "{{OPENAI_API_KEY}}")
	}
	ev.SwappedRefs = append(ev.SwappedRefs, strings.Repeat("n", 500), "bad\nname")

	d := clampEvent(&ev)
	if len(ev.Evidence) != MaxEvidenceSamples {
		t.Errorf("evidence len = %d, want %d", len(ev.Evidence), MaxEvidenceSamples)
	}
	for _, s := range ev.Evidence {
		if strings.Contains(s, "RAWSECRET") {
			t.Errorf("unmasked evidence survived: %q", s)
		}
	}
	if want := []string{"credentials", "pii.contact", "custom.my-class"}; !reflect.DeepEqual(ev.DataClasses, want) {
		t.Errorf("DataClasses = %v, want %v", ev.DataClasses, want)
	}
	if len(ev.SwappedRefs) != maxSwappedRefs {
		t.Errorf("SwappedRefs len = %d, want %d", len(ev.SwappedRefs), maxSwappedRefs)
	}
	if d == 0 {
		t.Error("dropped count = 0")
	}
}

func TestClampEvent_CleanEventUntouched(t *testing.T) {
	ev := Event{Evidence: goodSamples, DataClasses: []string{"credentials"}, SwappedRefs: []string{"{{A}}"}}
	if d := clampEvent(&ev); d != 0 {
		t.Fatalf("dropped %d from a clean event", d)
	}
	if !reflect.DeepEqual(ev.Evidence, goodSamples) {
		t.Fatalf("evidence changed: %v", ev.Evidence)
	}
}

func TestIngest_ClampsOversizeAndMalformedEvidence(t *testing.T) {
	fleet := newFleetStore(t, 0, 0)
	h := NewIngestHandler(fleet, StaticTokenAuthorizer(""))

	ev := Event{Domain: "a.example", Port: 443, Protocol: "https", Method: "POST", Decision: "allow"}
	ev.Evidence = []string{"RAWSECRETVALUE-unmasked"}
	for range 30 {
		ev.Evidence = append(ev.Evidence, "••••••••ab,c (len 20)")
	}
	body, _ := json.Marshal(ingestEnvelope{Events: []Event{ev}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/central/ingest", bytes.NewReader(body)))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status %d", rec.Code)
	}
	got, err := fleet.GetEvents(EventFilter{})
	if err != nil || len(got) != 1 {
		t.Fatalf("events %v err %v", got, err)
	}
	if len(got[0].Evidence) != MaxEvidenceSamples {
		t.Fatalf("stored %d evidence items, want %d", len(got[0].Evidence), MaxEvidenceSamples)
	}
	for _, s := range got[0].Evidence {
		if s != "••••••••ab,c (len 20)" {
			t.Fatalf("stored sample %q (comma sample must survive intact)", s)
		}
	}
	if events, items := h.IngestClampStats(); events != 1 || items != 23 {
		t.Fatalf("clamp stats = %d events, %d items; want 1, 23", events, items)
	}
}

func TestEvidenceEncoding_CommaRoundTrip(t *testing.T) {
	in := []string{"••••••••a,b, (len 12)", "•••• (len 4)"}
	if got := decodeEvidence(encodeEvidence(in)); !reflect.DeepEqual(got, in) {
		t.Fatalf("round-trip = %v, want %v", got, in)
	}
	refs := []string{"{{A,B}}", "{{C}}"}
	if got := decodeSwappedRefs(encodeSwappedRefs(refs)); !reflect.DeepEqual(got, refs) {
		t.Fatalf("refs round-trip = %v, want %v", got, refs)
	}
	if encodeEvidence(nil) != "" || decodeEvidence("") != nil {
		t.Fatal("empty must round-trip to empty")
	}
}

func TestEvidenceDecode_LegacyCommaJoined(t *testing.T) {
	if got, want := decodeEvidence("•••• (len 4),••••••••abcd (len 9)"), []string{"•••• (len 4)", "••••••••abcd (len 9)"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy evidence = %v, want %v", got, want)
	}
	if got, want := decodeSwappedRefs("{{A}},{{B}}"), []string{"{{A}}", "{{B}}"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy refs = %v, want %v", got, want)
	}
}

func TestSQLiteStore_EvidenceCommaSurvives(t *testing.T) {
	store, err := NewSQLiteStore(":memory:", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	in := []string{"••••••••,,,, (len 30)"}
	if err := store.StoreEvent(Event{Domain: "d.example", Port: 443, Protocol: "https", Method: "GET", Decision: "allow", Evidence: in}); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetEvents(EventFilter{})
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0].Evidence, in) {
		t.Fatalf("got %+v err %v", got, err)
	}
}
