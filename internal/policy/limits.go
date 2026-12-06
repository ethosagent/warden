package policy

// ParseRateLimit (policy.go) is the one rate-limit grammar: the approvals
// widening classifier (W-P2-APPR-02) compares limits with it, so it cannot
// disagree with enforcement about what a value means.

// TimeWindowHours parses an allow entry's timeWindow ("HH-HH") with the
// evaluator's rules and returns the set of hours of day it admits as a bitmask
// (bit h set = hour h admitted). A start after the end wraps midnight; an equal
// start and end admits no hour, exactly as the evaluator does.
func TimeWindowHours(s string) (uint32, error) {
	tw, err := parseTimeWindow(s)
	if err != nil {
		return 0, err
	}
	var mask uint32
	for h := 0; h < 24; h++ {
		if tw.admits(h) {
			mask |= 1 << uint(h)
		}
	}
	return mask, nil
}

// RateBucketKeys returns the destination part(s) of the bucket key a
// rate-limited allow entry draws on, normalised as the evaluator does (case and
// trailing dots on non-regex patterns; the scheme default port when the entry
// has none, which is both 443 and 80). Current workers give every rated entry
// its own bucket (a stable entry-fingerprint id, "|", then this key; #820), and
// carry a changed entry's spent count over by this key. Workers older than #648
// share one bucket among unscoped entries with equal keys. The approvals
// classifier uses it to stay fail-closed for those workers until they are
// unsupported.
func RateBucketKeys(domain string, port int) []string {
	if port != 0 {
		return []string{rateBucketKey(domain, port)}
	}
	return []string{
		rateBucketKey(domain, inferredPort(0, SchemeHTTPS)),
		rateBucketKey(domain, inferredPort(0, SchemeHTTP)),
	}
}
