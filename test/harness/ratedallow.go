package harness

// WithRatedAllow adds one rate-limited allow entry ({domain, methods,
// rateLimit}) to the control plane's served policy at boot. Call it once per
// entry: entries are evaluated in call order, and each owns its own rate
// bucket (#648). methods may be empty (any method). Boot YAML, like
// WithScopedAllow.
func WithRatedAllow(domain, rateLimit string, methods ...string) Option {
	return func(h *H) {
		h.ratedAllow = append(h.ratedAllow, ratedAllowSpec{domain: domain, rateLimit: rateLimit, methods: methods})
	}
}

type ratedAllowSpec struct {
	domain    string
	rateLimit string
	methods   []string
}
