package analytics

import (
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// Ingest bounds. The control plane never trusts a worker's list fields: a
// compromised or buggy worker could otherwise store arbitrarily many or arbitrarily
// long values (bounded only by the 16 MiB body cap), or push an unmasked
// secret-looking string into the Evidence column.
const (
	// MaxEvidenceSamples caps the masked evidence samples one event carries. The
	// worker (internal/proxy) uses this same constant for its own cap, so the two
	// sides cannot drift.
	MaxEvidenceSamples = 8
	// maxEvidenceBytes bounds one sample. The longest valid masked sample is 8
	// bullets (24 bytes) + 4 runes (16) + " (len N)" (about 20) = about 60.
	maxEvidenceBytes = 64

	maxDataClasses    = 16
	maxDataClassBytes = 64
	maxSwappedRefs    = 32
	maxSwappedBytes   = 128
)

// dataClassRe is the shape of a class name: a built-in ("credentials",
// "pii.contact", "source_code") or an operator-declared "custom.<name>".
var dataClassRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[A-Za-z0-9_-]+)?$`)

// validMaskedSample reports whether s has exactly the shape scan.maskMatch emits:
//
//	n <= 8 runes:  n bullets + " (len n)"
//	n >  8 runes:  8 bullets + the last 4 runes + " (len n)", n > 8
//
// Anything else (a raw token, a longer tail, a bad length) is not a masked sample
// and must never be stored.
func validMaskedSample(s string) bool {
	if len(s) == 0 || len(s) > maxEvidenceBytes || !utf8.ValidString(s) {
		return false
	}
	// Short form: k bullets then " (len k)".
	k := 0
	for _, r := range s {
		if r != '•' {
			break
		}
		k++
	}
	if k >= 1 && k <= 8 && s[k*len("•"):] == " (len "+strconv.Itoa(k)+")" {
		return true
	}
	// Long form: exactly 8 bullets, 4 printable runes, " (len N)" with N > 8.
	if k < 8 {
		return false
	}
	rest := s[8*len("•"):]
	tail := 0
	for tail < 4 {
		r, size := utf8.DecodeRuneInString(rest)
		if size == 0 || !unicode.IsPrint(r) {
			return false
		}
		rest = rest[size:]
		tail++
	}
	num, ok := strings.CutPrefix(rest, " (len ")
	if !ok {
		return false
	}
	num, ok = strings.CutSuffix(num, ")")
	if !ok || num == "" || num[0] == '0' || len(num) > 9 {
		return false
	}
	n, err := strconv.Atoi(num)
	return err == nil && n > 8
}

// clampList keeps at most limit entries that satisfy keep, in order, returning the
// result (nil when empty) and how many entries were dropped or clamped away. It
// never allocates beyond limit entries.
func clampList(in []string, limit int, keep func(string) bool) ([]string, int) {
	if len(in) == 0 {
		return nil, 0
	}
	var out []string
	dropped := 0
	for _, s := range in {
		if len(out) >= limit || !keep(s) {
			dropped++
			continue
		}
		out = append(out, s)
	}
	return out, dropped
}

// clampEvent bounds the worker-sent list fields of e in place and returns how many
// items were dropped. It never logs or returns the values themselves.
func clampEvent(e *Event) int {
	var d, n int
	e.Evidence, n = clampList(e.Evidence, MaxEvidenceSamples, validMaskedSample)
	d += n
	e.DataClasses, n = clampList(e.DataClasses, maxDataClasses, func(s string) bool {
		return len(s) <= maxDataClassBytes && dataClassRe.MatchString(s)
	})
	d += n
	e.SwappedRefs, n = clampList(e.SwappedRefs, maxSwappedRefs, func(s string) bool {
		return s != "" && len(s) <= maxSwappedBytes && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
	})
	d += n
	return d
}

// ingestClamp counts what ingest bounds removed, for the operator (values are
// never recorded).
type ingestClamp struct {
	events  atomic.Int64 // events that had at least one item dropped
	dropped atomic.Int64 // total items dropped
}

// IngestClampStats returns how many ingested events had list items dropped by the
// ingest bounds and the total items dropped since the handler was created.
func (i *IngestHandler) IngestClampStats() (events, items int64) {
	return i.clamp.events.Load(), i.clamp.dropped.Load()
}
