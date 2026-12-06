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
)

const metricsTestToken = "cp-metrics-test-token"

// runWithMetrics boots a real control plane from a config whose observability
// block is obsYAML, with a loopback metrics listener, and returns the
// built Server, the CP address and the metrics URL. The run is stopped, and
// must return nil, at test cleanup.
func runWithMetrics(t *testing.T, obsYAML string) (*Server, string, string) {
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
	mln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	var srv *Server
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, &bytes.Buffer{}, Params{
			ConfigPath:        path,
			StateDir:          filepath.Join(t.TempDir(), "state"),
			AnalyticsProvider: "memory",
			LegacyTokenEnv:    "WARDEN_CP_METRICS_TEST_TOKEN",
			Listener:          ln,
			MetricsListener:   mln,
			OnServer:          func(s *Server) { srv = s },
			OnReady:           func(addr string) { ready <- addr },
		})
	}()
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
	var addr string
	select {
	case addr = <-ready:
	case err := <-errCh:
		t.Fatalf("Run returned before OnReady: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for OnReady")
	}
	return srv, addr, "http://" + mln.Addr().String() + "/metrics"
}

func scrapeURL(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const obsOnYAML = "\nobservability:\n  enabled: true\n  metrics:\n    enabled: true\n"

// TestRunAssemblySetsMetricsFields: with observability on, the control plane
// assembly hands the one *observability.Metrics to both Config fields.
func TestRunAssemblySetsMetricsFields(t *testing.T) {
	srv, _, _ := runWithMetrics(t, obsOnYAML)
	if srv.cfg.UserTokenMetrics == nil {
		t.Error("Config.UserTokenMetrics is nil with observability on")
	}
	if srv.cfg.IngestMetrics == nil {
		t.Error("Config.IngestMetrics is nil with observability on")
	}
}

// TestRunMetricsOffByDefault: with no observability block both fields stay nil
// and nothing is served on the metrics listener.
func TestRunMetricsOffByDefault(t *testing.T) {
	srv, _, url := runWithMetrics(t, "")
	if srv.cfg.UserTokenMetrics != nil || srv.cfg.IngestMetrics != nil {
		t.Errorf("metrics fields set with observability off: %v %v", srv.cfg.UserTokenMetrics, srv.cfg.IngestMetrics)
	}
	if resp, err := http.Get(url); err == nil {
		_ = resp.Body.Close()
		t.Error("metrics listener accepted a connection with observability off")
	}
}

// TestRunMetricsEndpointShowsIngestClampAndUserToken: the CP's own /metrics
// shows warden_analytics_ingest_clamped_total after a central ingest that the
// bounds clamp, and the user-token counter after a refresh outcome is recorded
// through Config.UserTokenMetrics (the engine, not yet routed, records through
// exactly that field). The public listener does not serve /metrics.
func TestRunMetricsEndpointShowsIngestClampAndUserToken(t *testing.T) {
	srv, addr, url := runWithMetrics(t, obsOnYAML)

	ev := map[string]any{"domain": "a.example", "port": 443, "protocol": "https", "method": "POST", "decision": "allow"}
	samples := make([]string, 0, 30)
	for range 30 {
		samples = append(samples, "••••••••ab (len 20)")
	}
	ev["evidence"] = samples
	body, _ := json.Marshal(map[string]any{"events": []any{ev}})
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/central/ingest", bytes.NewReader(body))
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

	srv.cfg.UserTokenMetrics.RecordCPUserTokenRefresh("google", "refreshed")

	code, out := scrapeURL(t, url)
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

	// Not on the public listener, which workers and browsers reach.
	if code, _ := scrapeURL(t, "http://"+addr+"/metrics"); code == http.StatusOK {
		t.Error("/metrics is served on the public control plane listener")
	}
}
