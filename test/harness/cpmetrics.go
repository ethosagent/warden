package harness

import (
	"context"

	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// WithCPMetrics turns on the control plane's own OTel metrics: its config gets
// an observability block, and an in-process reader (controlplane.Params.
// MetricsReader) collects them for h.CPMetrics. Off by default, like the real
// control plane. The block is also served to the workers, so it turns
// observability on for the harness workers too. In-process only: a compose
// control plane has no such reader.
func WithCPMetrics() Option {
	return func(h *H) { h.wantCPMetrics = true }
}

// cpMetricsYAML renders the observability block of the control plane's config.
// No --metrics-listen is set in the harness, so nothing is served; the reader
// is the oracle.
func (h *H) cpMetricsYAML() string {
	if !h.wantCPMetrics {
		return ""
	}
	return "\nobservability:\n  enabled: true\n  serviceName: warden-harness-cp\n"
}

// CPMetrics returns the control plane's own OTel view flattened the way
// Metrics flattens the workers' (name{label=value} -> value); build keys with
// MetricKey. It needs WithCPMetrics.
func (h *H) CPMetrics() map[string]float64 {
	h.tb.Helper()
	if h.cpMetricsReader == nil {
		h.tb.Fatal("harness: CPMetrics needs the WithCPMetrics option (in-process target)")
	}
	var rm metricdata.ResourceMetrics
	if err := h.cpMetricsReader.Collect(context.Background(), &rm); err != nil {
		h.tb.Fatalf("harness: collect control plane metrics: %v", err)
	}
	out := make(map[string]float64)
	collectMetrics(rm, out)
	return out
}
