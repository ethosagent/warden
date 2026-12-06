package analytics

import (
	"strconv"
	"strings"
	"sync/atomic"
	"time"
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

// Ingest clamp kinds: the closed label set of the ingest-clamp counter.
const (
	ClampKindEvidence    = "evidence"
	ClampKindDataClasses = "data_classes"
	ClampKindSwappedRefs = "swapped_refs"
)

// cleanName reports whether s is a plausible identifier-like list entry: non-empty,
// at most limit bytes, valid UTF-8, no control characters. Class names and
// placeholder names are operator-defined (custom.<Name> may hold spaces, dots,
// commas or non-ASCII), so the check is deliberately shape-light.
func cleanName(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// clampCounts is how many items clampEvent dropped from each list.
type clampCounts struct{ evidence, dataClasses, swappedRefs int }

func (c clampCounts) total() int { return c.evidence + c.dataClasses + c.swappedRefs }

// clampEvent bounds the worker-sent list fields of e in place and reports how many
// items were dropped from each. It never logs or returns the values themselves.
func clampEvent(e *Event) clampCounts {
	var c clampCounts
	e.Evidence, c.evidence = clampList(e.Evidence, MaxEvidenceSamples, validMaskedSample)
	e.DataClasses, c.dataClasses = clampList(e.DataClasses, maxDataClasses, func(s string) bool { return cleanName(s, maxDataClassBytes) })
	e.SwappedRefs, c.swappedRefs = clampList(e.SwappedRefs, maxSwappedRefs, func(s string) bool { return cleanName(s, maxSwappedBytes) })
	return c
}

// warnEvery spaces the ingest-clamp warning so a hostile sender cannot flood logs.
const warnEvery = time.Minute

// clampWarn rate-limits the ingest-clamp warning to one per warnEvery.
type clampWarn struct{ last atomic.Int64 } // unix nanos of the last warning

func (w *clampWarn) due(now time.Time) bool {
	n := now.UnixNano()
	prev := w.last.Load()
	return (prev == 0 || n-prev >= int64(warnEvery)) && w.last.CompareAndSwap(prev, n)
}
