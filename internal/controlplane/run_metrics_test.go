package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const (
	metricsTestToken = "cp-metrics-test-token"
	obsOnYAML        = "\nobservability:\n  enabled: true\n  metrics:\n    enabled: true\n"
)

type metricsRun struct {
	srv  *Server
	addr string // the worker-facing listener
	logs *syncBuf
}

// runCPMetrics boots a real control plane from a config with obsYAML appended, applies
// tweak to the Params, and stops it (Run must return nil) at cleanup.
func runCPMetrics(t *testing.T, obsYAML string, tweak func(*Params)) *metricsRun {
	t.Helper()
	path := writePolicyFile(t, "api.openai.com")
	if err := os.WriteFile(path, []byte(readFile(t, path)+obsYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WARDEN_CP_METRICS_TEST_TOKEN", metricsTestToken)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &metricsRun{logs: &syncBuf{}}
	ready := make(chan string, 1)
	p := Params{
		ConfigPath:        path,
		StateDir:          filepath.Join(t.TempDir(), "state"),
		AnalyticsProvider: "memory",
		LegacyTokenEnv:    "WARDEN_CP_METRICS_TEST_TOKEN",
		Listener:          ln,
		OnServer:          func(s *Server) { r.srv = s },
		OnReady:           func(addr string) { ready <- addr },
	}
	if tweak != nil {
		tweak(&p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- Run(ctx, r.logs, p) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("Run after cancel = %v, want nil", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
	select {
	case r.addr = <-ready:
	case err := <-errCh:
		t.Fatalf("Run returned before OnReady: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for OnReady")
	}
	return r
}

// withMetricsListener gives the run a loopback metrics listener on port 0 and
// returns the /metrics URL builder.
func withMetricsListener(t *testing.T) (func(*Params), string) {
	t.Helper()
	mln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return func(p *Params) { p.MetricsListener = mln }, "http://" + mln.Addr().String()
}

func getURL(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestRunAssemblySetsMetricsFields: with observability on, the control plane
// assembly hands the one *observability.Metrics to both Config fields.
func TestRunAssemblySetsMetricsFields(t *testing.T) {
	tweak, _ := withMetricsListener(t)
	r := runCPMetrics(t, obsOnYAML, tweak)
	if r.srv.cfg.UserTokenMetrics == nil {
		t.Error("Config.UserTokenMetrics is nil with observability on")
	}
	if r.srv.cfg.IngestMetrics == nil {
		t.Error("Config.IngestMetrics is nil with observability on")
	}
}

// TestRunMetricsOffByDefault: with no observability block both fields stay nil,
// the injected metrics listener is closed, and the startup log never claims a
// metrics endpoint.
func TestRunMetricsOffByDefault(t *testing.T) {
	tweak, base := withMetricsListener(t)
	r := runCPMetrics(t, "", tweak)
	if r.srv.cfg.UserTokenMetrics != nil || r.srv.cfg.IngestMetrics != nil {
		t.Errorf("metrics fields set with observability off: %v %v", r.srv.cfg.UserTokenMetrics, r.srv.cfg.IngestMetrics)
	}
	if resp, err := http.Get(base + "/metrics"); err == nil {
		_ = resp.Body.Close()
		t.Error("metrics listener accepted a connection with observability off")
	}
	if strings.Contains(r.logs.String(), "metrics endpoint enabled") {
		t.Errorf("startup log announces a metrics endpoint with observability off:\n%s", r.logs.String())
	}
}

// TestRunMetricsEndpointShowsIngestClampAndUserToken: the CP's own /metrics
// shows warden_analytics_ingest_clamped_total after a central ingest that the
// bounds clamp, and the user-token counter after a refresh outcome is recorded
// through Config.UserTokenMetrics (the engine, not yet routed, records through
// exactly that field). The public listener does not serve /metrics, and the
// metrics listener answers 404 for any other path.
func TestRunMetricsEndpointShowsIngestClampAndUserToken(t *testing.T) {
	tweak, base := withMetricsListener(t)
	r := runCPMetrics(t, obsOnYAML, tweak)

	ev := map[string]any{"domain": "a.example", "port": 443, "protocol": "https", "method": "POST", "decision": "allow"}
	samples := make([]string, 0, 30)
	for range 30 {
		samples = append(samples, "••••••••ab,c (len 20)")
	}
	ev["evidence"] = samples
	body, _ := json.Marshal(map[string]any{"events": []any{ev}})
	req, _ := http.NewRequest(http.MethodPost, "http://"+r.addr+"/central/ingest", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+metricsTestToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ingest = %d %s", resp.StatusCode, b)
	}

	r.srv.cfg.UserTokenMetrics.RecordCPUserTokenRefresh("google", "refreshed")

	code, out := getURL(t, base+"/metrics")
	if code != http.StatusOK {
		t.Fatalf("GET /metrics = %d", code)
	}
	for _, want := range []string{
		`warden_analytics_ingest_clamped_total{`, `kind="evidence"`,
		`warden_cp_user_token_refresh_total{`, `outcome="refreshed"`, `provider="google"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("scrape lacks %q\n%s", want, out)
		}
	}
	if code, _ := getURL(t, base+"/dashboard/"); code != http.StatusNotFound {
		t.Errorf("metrics listener GET /dashboard/ = %d, want 404", code)
	}
	if code, _ := getURL(t, "http://"+r.addr+"/metrics"); code == http.StatusOK {
		t.Error("/metrics is served on the public control plane listener")
	}
}

// TestRunMetricsBindFailureIsNonFatal: a --metrics-listen that cannot bind
// logs an error and the control plane keeps serving.
func TestRunMetricsBindFailureIsNonFatal(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	r := runCPMetrics(t, obsOnYAML, func(p *Params) { p.MetricsListen = busy.Addr().String() })
	if code, _ := getURL(t, "http://"+r.addr+"/healthz"); code != http.StatusOK {
		t.Errorf("GET /healthz = %d, want 200 with the metrics port taken", code)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, "metrics listener failed") {
		t.Errorf("no bind failure log:\n%s", logs)
	}
	if strings.Contains(logs, "metrics endpoint enabled") {
		t.Errorf("log claims an endpoint that never bound:\n%s", logs)
	}
	if r.srv.cfg.IngestMetrics == nil {
		t.Error("metrics are still built when only the listener failed")
	}
}

// TestRunMetricsEmptyListenServesNothing: an empty --metrics-listen warns and
// serves nothing, while the meter provider is still built (an OTLP push or an
// extra reader sees the instruments).
func TestRunMetricsEmptyListenServesNothing(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	r := runCPMetrics(t, obsOnYAML, func(p *Params) { p.MetricsListen = ""; p.MetricsReader = reader })
	logs := r.logs.String()
	if !strings.Contains(logs, "--metrics-listen is empty") {
		t.Errorf("no empty-listen warning:\n%s", logs)
	}
	if strings.Contains(logs, "metrics endpoint enabled") {
		t.Errorf("log claims an endpoint:\n%s", logs)
	}
	r.srv.cfg.IngestMetrics.RecordIngestClamped("evidence", 3)
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "warden.analytics.ingest_clamped.total" {
				found = true
			}
		}
	}
	if !found {
		t.Error("the extra reader never saw warden.analytics.ingest_clamped.total: the meter provider was not built")
	}
}

// TestRunMetricsNonLoopbackWarns: a metrics address that is not loopback logs a
// warning that /metrics carries no credential.
func TestRunMetricsNonLoopbackWarns(t *testing.T) {
	mln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Skipf("cannot bind a wildcard address: %v", err)
	}
	r := runCPMetrics(t, obsOnYAML, func(p *Params) { p.MetricsListener = mln })
	if !strings.Contains(r.logs.String(), "non-loopback") {
		t.Errorf("no non-loopback warning:\n%s", r.logs.String())
	}
}
