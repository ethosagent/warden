package analytics

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/scan"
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
	ev.DataClasses = []string{"credentials", "pii.contact", "custom.My Class", "custom.a,b", "custom.名前", "", strings.Repeat("a", 200), "bad\nclass"}
	for range 40 {
		ev.SwappedRefs = append(ev.SwappedRefs, "{{OPENAI_API_KEY}}")
	}
	ev.SwappedRefs = append(ev.SwappedRefs, strings.Repeat("n", 500), "bad\nname")

	d := clampEvent(&ev).total()
	if len(ev.Evidence) != MaxEvidenceSamples {
		t.Errorf("evidence len = %d, want %d", len(ev.Evidence), MaxEvidenceSamples)
	}
	for _, s := range ev.Evidence {
		if strings.Contains(s, "RAWSECRET") {
			t.Errorf("unmasked evidence survived: %q", s)
		}
	}
	if want := []string{"credentials", "pii.contact", "custom.My Class", "custom.a,b", "custom.名前"}; !reflect.DeepEqual(ev.DataClasses, want) {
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
	if d := clampEvent(&ev).total(); d != 0 {
		t.Fatalf("dropped %d from a clean event", d)
	}
	if !reflect.DeepEqual(ev.Evidence, goodSamples) {
		t.Fatalf("evidence changed: %v", ev.Evidence)
	}
}

func TestIngest_ClampsOversizeAndMalformedEvidence(t *testing.T) {
	fleet := newFleetStore(t, 0, 0)
	h := NewIngestHandler(fleet, StaticTokenAuthorizer(""))
	clamped := map[string]int{}
	h.SetOnClamp(func(kind string, n int) { clamped[kind] += n })

	ev := Event{Domain: "a.example", Port: 443, Protocol: "https", Method: "POST", Decision: "allow"}
	ev.DataClasses = []string{"custom.My Class", "custom.a,b", "credentials"}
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
	if want := []string{"custom.My Class", "custom.a,b", "credentials"}; !reflect.DeepEqual(got[0].DataClasses, want) {
		t.Fatalf("stored DataClasses = %v, want %v", got[0].DataClasses, want)
	}
	if !reflect.DeepEqual(clamped, map[string]int{ClampKindEvidence: 23}) {
		t.Fatalf("clamp counts = %v, want evidence 23 only", clamped)
	}
}

func TestEvidenceEncoding_CommaRoundTrip(t *testing.T) {
	in := []string{"••••••••a,b, (len 12)", "•••• (len 4)"}
	if got := decodeEvidence(encodeEvidence(in)); !reflect.DeepEqual(got, in) {
		t.Fatalf("round-trip = %v, want %v", got, in)
	}
	classes := []string{"custom.a,b", "credentials"}
	if got := decodeDataClasses(encodeDataClasses(classes)); !reflect.DeepEqual(got, classes) {
		t.Fatalf("classes round-trip = %v, want %v", got, classes)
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
	if got, want := decodeDataClasses("credentials,pii.contact"), []string{"credentials", "pii.contact"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy classes = %v, want %v", got, want)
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
	classes := []string{"custom.My Class", "custom.a,b"}
	if err := store.StoreEvent(Event{Domain: "d.example", Port: 443, Protocol: "https", Method: "GET", Decision: "allow", Evidence: in, DataClasses: classes}); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetEvents(EventFilter{})
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0].Evidence, in) || !reflect.DeepEqual(got[0].DataClasses, classes) {
		t.Fatalf("got %+v err %v", got, err)
	}
}

func TestClampWarn_RateLimited(t *testing.T) {
	var w clampWarn
	t0 := time.Unix(1_000_000, 0)
	if !w.due(t0) || w.due(t0.Add(time.Second)) || !w.due(t0.Add(warnEvery)) {
		t.Fatal("warning must fire once, then be suppressed for warnEvery")
	}
}

// The validator must accept everything the real producer (scan, built with
// evidence) emits, for secrets of every shape maskMatch handles.
func TestValidMaskedSample_AcceptsScanProducer(t *testing.T) {
	secrets := []string{
		"a", "ab", "abcd", "abcdefg", "abcdefgh", // 1..8 runes (short form)
		"abcdefghi", "abcdefghijklmnopqrstuvwxyz0123456789", strings.Repeat("Z", 500), // > 8 runes
		"日本語日本語日本語日本語", "ñandú-ñandú-ñandú", "日本語日本", // multi-byte
		"abc,defgh,ij,kl", "12345678,", "secret-with-trailing-comma,,", // commas, incl. in last 4
		"abc def ghi jkl", "tail(len 9)ab",
	}
	for _, sec := range secrets {
		sc := scan.NewScanner(scan.WithEvidence(true), scan.WithCustomClasses([]scan.CustomClass{{Name: "probe", Regex: `(?s).+`}}))
		var checked int
		for _, d := range sc.ScanResponse([]byte(sec)) {
			if d.Evidence == "" {
				continue
			}
			checked++
			if !validMaskedSample(d.Evidence) {
				t.Errorf("secret of %d runes: scan produced %q, validator rejects it", len([]rune(sec)), d.Evidence)
			}
		}
		if checked == 0 {
			t.Errorf("scan produced no evidence for %q: the probe is not exercising the producer", sec)
		}
	}
}

// assertMaskedProperty checks the safety property of an ACCEPTED sample: after the
// 8 leading bullets at most 4 runes precede " (len ", and a short form is only
// bullets. (A Fuzz target needs an entry in the protected scripts/fuzz-targets.txt,
// so the property runs here over a deterministic randomised corpus instead.)
func assertMaskedProperty(t *testing.T, s string) {
	t.Helper()
	if !validMaskedSample(s) {
		return
	}
	if len(s) > maxEvidenceBytes {
		t.Fatalf("accepted %d-byte sample", len(s))
	}
	rest, long := strings.CutPrefix(s, strings.Repeat("•", 8))
	if !long {
		head, _, ok := strings.Cut(s, " (len ")
		if !ok || strings.Trim(head, "•") != "" {
			t.Fatalf("accepted short form with non-bullet head: %q", s)
		}
		return
	}
	head, _, ok := strings.Cut(rest, " (len ")
	if !ok {
		t.Fatalf("accepted sample without length marker: %q", s)
	}
	if n := len([]rune(head)); n > 4 {
		t.Fatalf("accepted sample exposing %d runes after the bullets: %q", n, s)
	}
}

func TestValidMaskedSample_ExposureProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(806))
	alphabet := []rune("•ab,( )len0123456789\n日é[]")
	for _, s := range goodSamples {
		assertMaskedProperty(t, s)
	}
	for range 200000 {
		base := []rune(goodSamples[rng.Intn(len(goodSamples))])
		for k := rng.Intn(4); k >= 0; k-- { // mutate: replace, insert or delete runes
			if len(base) == 0 {
				break
			}
			i := rng.Intn(len(base))
			switch rng.Intn(3) {
			case 0:
				base[i] = alphabet[rng.Intn(len(alphabet))]
			case 1:
				base = append(base[:i], append([]rune{alphabet[rng.Intn(len(alphabet))]}, base[i:]...)...)
			default:
				base = append(base[:i], base[i+1:]...)
			}
		}
		assertMaskedProperty(t, string(base))
	}
}

func TestStringListRoundTrip_Random(t *testing.T) {
	rng := rand.New(rand.NewSource(807))
	alphabet := []rune("ab,[]\"{} 日\n")
	word := func() string {
		r := make([]rune, rng.Intn(6))
		for i := range r {
			r[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(r)
	}
	for range 20000 {
		in := []string{word(), word()}
		if got := decodeStringList(encodeStringList(in)); !reflect.DeepEqual(got, in) {
			t.Fatalf("round-trip %q -> %q", in, got)
		}
	}
}
