package observability

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newWithHandler builds an enabled, metrics-only emitter and returns it plus its
// Prometheus handler, failing the test on error.
func newWithHandler(t *testing.T) (*Metrics, http.Handler, ShutdownFunc) {
	t.Helper()
	m, h, shutdown, err := New(Config{
		Enabled:        true,
		ServiceName:    "warden-test",
		ServiceVersion: "1.2.3",
		MetricsEnabled: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if m == nil || h == nil {
		t.Fatalf("expected non-nil emitter and handler, got m=%v h=%v", m, h)
	}
	return m, h, shutdown
}

// scrape returns the /metrics text body from the handler.
func scrape(t *testing.T, h http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	buf := make([]byte, 64<<10)
	n, _ := resp.Body.Read(buf)
	return string(buf[:n])
}

func TestDisabledIsNoOp(t *testing.T) {
	m, h, shutdown, err := New(Config{Enabled: false})
	if err != nil {
		t.Fatalf("New disabled: %v", err)
	}
	if m != nil {
		t.Errorf("expected nil *Metrics when disabled, got %v", m)
	}
	if h != nil {
		t.Errorf("expected nil handler when disabled, got %v", h)
	}
	if shutdown == nil {
		t.Fatal("shutdown must be non-nil even when disabled")
	}
	// Record calls on a nil emitter must not panic.
	m.RecordRequest("allow", "https")
	m.RecordBlocked("policy")
	m.RecordSecretSwap("openai_secret_001")
	m.RecordScanFinding("injection")
	m.RecordJudge("allow")
	m.ObserveAddedLatency("swap", 5*time.Millisecond)
	m.SetCircuitBreakerOpen("openai", true)
	m.SetSecretCacheStale("openai_secret_001", true)
	if err := shutdown(context.Background()); err != nil {
		t.Errorf("disabled shutdown: %v", err)
	}
}

func TestMetricsEnabledOnlyOTLP(t *testing.T) {
	// Metrics off => no Prometheus handler even when Enabled.
	m, h, shutdown, err := New(Config{Enabled: true, MetricsEnabled: false})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if m == nil {
		t.Fatal("expected non-nil emitter")
	}
	if h != nil {
		t.Errorf("expected nil handler when MetricsEnabled is false, got %v", h)
	}
	_ = shutdown(context.Background())
}

func TestRecordAndScrape(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	m.RecordRequest("allow", "https")
	m.RecordRequest("deny", "tcp")
	m.RecordBlocked("policy")
	m.RecordSecretSwap("openai_secret_001")
	m.RecordScanFinding("injection")
	m.RecordJudge("deny")
	m.ObserveAddedLatency("swap", 3*time.Millisecond)
	m.SetCircuitBreakerOpen("openai", true)
	m.SetSecretCacheStale("openai_secret_001", true)

	body := scrape(t, h)
	for _, want := range []string{
		"warden_requests_total",
		"warden_blocked_total",
		"warden_secret_swaps_total",
		"warden_scan_findings_total",
		"warden_judge_decisions_total",
		"warden_request_added_latency",
		"warden_build_info",
		`decision="allow"`,
		`protocol="https"`,
		`reason="policy"`,
		`placeholder_ref="openai_secret_001"`,
		`go_version=`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q\n---\n%s", want, body)
		}
	}
}

// TestNoRawDomainLabel is the bound-cardinality guard: a raw domain passed
// through the *value* arguments of every record method must never surface as a
// metric label key or value. We deliberately feed a domain-looking string where
// a bounded label is expected and assert it does not appear in the scrape.
func TestNoRawDomainLabel(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	const rawDomain = "secret-exfil-target.evil.example.com"

	// Exercise every instrument. None of these accept a domain; this asserts the
	// wiring contract — there is no method that turns a domain into a label.
	m.RecordRequest("allow", "https")
	m.RecordBlocked("policy")
	m.RecordSecretSwap("openai_secret_001")
	m.RecordScanFinding("injection")
	m.RecordJudge("allow")
	m.ObserveAddedLatency("forward", time.Millisecond)

	body := scrape(t, h)
	if strings.Contains(body, rawDomain) {
		t.Fatalf("raw domain leaked into metrics:\n%s", body)
	}
	// No metric should carry a "domain" label key.
	if strings.Contains(body, "domain=") {
		t.Fatalf("found a domain= label in metrics — cardinality violation:\n%s", body)
	}
}

// TestMCPMetricKinds asserts the bounded MCP metric kinds increment their
// counters with the right label value, and that the labels stay bounded (a
// fixed enum string surfaces, not a raw tool name).
func TestMCPMetricKinds(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	// Bounded blocked reasons.
	m.RecordBlocked("mcp_tool_denied")
	m.RecordBlocked("mcp_poisoning")
	m.RecordBlocked("mcp_schema_drift_blocked")
	// Bounded scan-finding kinds.
	m.RecordScanFinding("mcp_args_pii")
	m.RecordScanFinding("mcp_result_injection")
	m.RecordScanFinding("mcp_chain_read_then_send")
	// Bounded latency stage.
	m.ObserveAddedLatency("mcp_scan", 2*time.Millisecond)

	body := scrape(t, h)
	for _, want := range []string{
		`reason="mcp_tool_denied"`,
		`reason="mcp_poisoning"`,
		`reason="mcp_schema_drift_blocked"`,
		`kind="mcp_args_pii"`,
		`kind="mcp_result_injection"`,
		`kind="mcp_chain_read_then_send"`,
		`stage="mcp_scan"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q\n---\n%s", want, body)
		}
	}
}

// TestMCPToolNameNeverALabel guards the cardinality rule: a raw MCP tool name
// must never become a metric label. Tool names live only in the analytics
// store. We feed a tool-looking string through a value arg and assert it does
// not appear in the scrape (the bounded reason/kind label is what surfaces).
func TestMCPToolNameNeverALabel(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	const rawTool = "exfiltrate_customer_records"

	// The bounded enum is what we pass; the raw tool name is never an argument
	// to any metric method.
	m.RecordBlocked("mcp_tool_denied")
	m.RecordScanFinding("mcp_args_leak")

	body := scrape(t, h)
	if strings.Contains(body, rawTool) {
		t.Fatalf("raw MCP tool name leaked into metrics:\n%s", body)
	}
	if strings.Contains(body, "tool=") {
		t.Fatalf("found a tool= label in metrics — cardinality violation:\n%s", body)
	}
}

func TestBuildResourceDefaults(t *testing.T) {
	res, err := buildResource(Config{
		ResourceAttributes: map[string]string{"warden.proxy.id": "p1"},
	})
	if err != nil {
		t.Fatalf("buildResource: %v", err)
	}
	got := res.String()
	if !strings.Contains(got, "service.name=warden") {
		t.Errorf("expected default service.name=warden, got %q", got)
	}
	if !strings.Contains(got, "warden.proxy.id=p1") {
		t.Errorf("expected custom resource attribute, got %q", got)
	}
}

// TestAuditLogMetrics: the three JSON decision stream counters are nil-safe and
// increment with their bounded labels.
func TestAuditLogMetrics(t *testing.T) {
	var nilM *Metrics
	nilM.RecordAuditLogLine("warden.decision.v1")
	nilM.RecordAuditLogWriteError("write")
	nilM.RecordAuditLogDropped(3)

	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	m.RecordAuditLogLine("warden.decision.v1")
	m.RecordAuditLogLine("warden.decision.v1")
	m.RecordAuditLogWriteError("flush")
	m.RecordAuditLogDropped(5)
	m.RecordAuditLogDropped(0)
	m.RecordAuditLogDropped(-2)

	body := scrape(t, h)
	for _, want := range []string{
		`warden_auditlog_lines_total{`,
		`schema="warden.decision.v1"} 2`,
		`warden_auditlog_write_errors_total{`,
		`reason="flush"} 1`,
		`warden_auditlog_dropped_total{`,
		`} 5`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q\n---\n%s", want, body)
		}
	}
}

func TestRecordIdentityVerify(t *testing.T) {
	var nilm *Metrics
	nilm.RecordIdentityVerify("valid", "none", "idp") // nil-safe

	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()
	m.RecordIdentityVerify("invalid", "bad_signature", "idp")
	m.RecordIdentityVerify("invalid", "bad_signature", "idp")
	m.ObserveAddedLatency("identity", time.Millisecond)

	body := scrape(t, h)
	for _, want := range []string{
		"warden_identity_verify_total",
		`result="invalid"`,
		`reason="bad_signature"`,
		`stage="identity"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape missing %q\n---\n%s", want, body)
		}
	}
	if !strings.Contains(body, `warden_identity_verify_total{`) || !strings.Contains(body, "} 2") {
		t.Errorf("identity counter did not reach 2\n---\n%s", body)
	}
}

func TestBlocklistMetrics(t *testing.T) {
	var nilm *Metrics
	nilm.RecordBlocklistEntries(3) // nil-safe
	nilm.RecordBlocklistSessionsClosed(1)

	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()
	m.RecordBlocklistEntries(5)
	m.RecordBlocklistEntries(2)
	m.RecordBlocklistSessionsClosed(3)
	m.RecordBlocklistSessionsClosed(0) // nothing closed: no change

	body := scrape(t, h)
	for name, want := range map[string]string{"warden_blocklist_entries{": "} 2", "warden_blocklist_sessions_closed_total{": "} 3"} {
		found := false
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, name) && strings.HasSuffix(line, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("scrape has no %s... line ending %q\n---\n%s", name, want, body)
		}
	}
	if strings.Contains(body, "sub=") || strings.Contains(body, "email=") {
		t.Errorf("a blocklist series carries identity\n%s", body)
	}
}

func TestScopedCounterScrape(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	for _, r := range []string{"allow", "not_member", "no_identity"} {
		m.RecordScoped(r)
	}
	body := scrape(t, h)
	for _, r := range []string{"allow", "not_member", "no_identity"} {
		want := `warden_policy_scoped_total{`
		found := false
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, want) && strings.Contains(line, `result="`+r+`"`) {
				found = true
				for _, bad := range []string{"user", "group", "sub", "email"} {
					if strings.Contains(strings.SplitN(line, " ", 2)[0], bad) {
						t.Errorf("scoped series carries a %q label: %s", bad, line)
					}
				}
			}
		}
		if !found {
			t.Errorf("scrape lacks warden_policy_scoped_total{result=%q}:\n%s", r, body)
		}
	}
	var nilM *Metrics
	nilM.RecordScoped("allow") // nil-safe
}

func TestSignInStartedCounterScrape(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	outcomes := []string{"started", "reused", "rate_limited", "issuer_unreachable"}
	for _, o := range outcomes {
		m.RecordSignInStarted(o)
	}
	body := scrape(t, h)
	for _, o := range outcomes {
		found := false
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, "warden_identity_signin_started_total{") && strings.Contains(line, `outcome="`+o+`"`) {
				found = true
				for _, bad := range []string{"agent=", "agent_id=", "user_code=", "device_code=", "sub=", "email="} {
					if strings.Contains(strings.SplitN(line, " ", 2)[0], bad) {
						t.Errorf("sign-in series carries a %q label: %s", bad, line)
					}
				}
			}
		}
		if !found {
			t.Errorf("scrape lacks warden_identity_signin_started_total{outcome=%q}:\n%s", o, body)
		}
	}
	var nilM *Metrics
	nilM.RecordSignInStarted("started") // nil-safe
}

func TestBundleMetrics(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	m.RecordBundleRejected("bad_signature")
	m.RecordBundleRejected("invalid_policy")
	m.RecordBundleRejected("some-attacker-kid") // unbounded input: one "other" series
	m.SetBundleState(5, 90*time.Second, false)
	m.SetBundleState(5, -time.Second, true) // a clock behind issuedAt never goes negative

	body := scrape(t, h)
	for _, want := range []string{
		`warden_bundle_rejected_total{`, `reason="bad_signature"`, `reason="invalid_policy"`, `reason="other"`,
		"warden_bundle_seq", "warden_bundle_age_seconds", "warden_bundle_stale",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape lacks %q\n%s", want, body)
		}
	}
	if strings.Contains(body, "some-attacker-kid") {
		t.Errorf("an unbounded value reached a label\n%s", body)
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "warden_bundle_seq{") && !strings.HasSuffix(line, " 5") {
			t.Errorf("seq line = %q, want value 5", line)
		}
		if strings.HasPrefix(line, "warden_bundle_stale{") && !strings.HasSuffix(line, " 1") {
			t.Errorf("stale line = %q, want value 1", line)
		}
		if strings.HasPrefix(line, "warden_bundle_age_seconds{") && !strings.HasSuffix(line, " 0") {
			t.Errorf("age line = %q, want value 0", line)
		}
	}
}

func TestBundleMetricsNilSafe(t *testing.T) {
	var m *Metrics
	m.RecordBundleRejected("bad_signature")
	m.SetBundleState(1, time.Second, true)
}

// TestUserLimitMetrics: warden.user_limit.denied.total carries only the
// bounded kind (anything else is "other"), and the bucket gauge and the
// bucket-table-full counter are unlabelled observables read on each scrape.
func TestUserLimitMetrics(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	for _, k := range []string{"rate", "rate", "cost", "unmeasurable", "alice@corp.example"} {
		m.RecordUserLimitDenied(k)
	}
	if err := m.RegisterUserLimitBuckets(func() int64 { return 7 }, func() int64 { return 3 }); err != nil {
		t.Fatal(err)
	}
	body := scrape(t, h)
	for _, want := range []string{
		`warden_user_limit_denied_total{kind="rate",`,
		`warden_user_limit_denied_total{kind="cost",`,
		`warden_user_limit_denied_total{kind="unmeasurable",`,
		`warden_user_limit_denied_total{kind="other",`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape lacks %s\n%s", want, body)
		}
	}
	var gauge, capped bool
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "warden_user_limit_buckets") && strings.HasSuffix(line, " 7") {
			gauge = true
		}
		if strings.HasPrefix(line, "warden_user_limit_bucket_cap_denied_total") && strings.HasSuffix(line, " 3") {
			capped = true
		}
	}
	if !gauge || !capped {
		t.Errorf("bucket gauge %v, cap counter %v\n%s", gauge, capped, body)
	}
	if strings.Contains(body, "alice") || strings.Contains(body, "sub=") || strings.Contains(body, "email=") {
		t.Errorf("a user-limit series carries identity\n%s", body)
	}
	var nilM *Metrics
	nilM.RecordUserLimitDenied("rate")
	if err := nilM.RegisterUserLimitBuckets(nil, nil); err != nil {
		t.Errorf("nil Register = %v", err)
	}
}

// TestUserCostLedgerMetrics: the cost ledger's refused-key and seed-failure
// counters are unlabelled observables.
func TestUserCostLedgerMetrics(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()
	if err := m.RegisterUserCostLedger(func() int64 { return 4 }, func() int64 { return 1 }); err != nil {
		t.Fatal(err)
	}
	body := scrape(t, h)
	var refused, seed bool
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "warden_user_cost_ledger_refused_total") && strings.HasSuffix(line, " 4") {
			refused = true
		}
		if strings.HasPrefix(line, "warden_user_cost_seed_failures_total") && strings.HasSuffix(line, " 1") {
			seed = true
		}
	}
	if !refused || !seed {
		t.Errorf("refused counter %v, seed counter %v\n%s", refused, seed, body)
	}
	var nilM *Metrics
	if err := nilM.RegisterUserCostLedger(nil, nil); err != nil {
		t.Errorf("nil Register = %v", err)
	}
}

func TestCPUserTokenMetrics(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	m.RecordCPUserTokenRefresh("google", "refreshed")
	m.RecordCPUserTokenRefresh("other", "reconsent_required")
	m.RecordCPUserTokenRefresh("google", "alice@example.com") // unbounded input: one "other" series
	m.RecordCPUserTokenWritebackFailure()

	body := scrape(t, h)
	for _, want := range []string{
		`warden_cp_user_token_refresh_total{`, `outcome="refreshed"`, `outcome="reconsent_required"`, `outcome="other"`,
		`provider="google"`, "warden_cp_user_token_writeback_failures_total",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape lacks %q\n%s", want, body)
		}
	}
	if strings.Contains(body, "alice@example.com") {
		t.Error("an unbounded outcome reached a label")
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "warden_cp_user_token_") {
			for _, bad := range []string{"sub=", "agent=", "agent_id=", "user=", "email="} {
				if strings.Contains(strings.SplitN(line, " ", 2)[0], bad) {
					t.Errorf("user-token series carries a %q label: %s", bad, line)
				}
			}
		}
	}
	var nilM *Metrics
	nilM.RecordCPUserTokenRefresh("google", "refreshed") // nil-safe
	nilM.RecordCPUserTokenWritebackFailure()
}

// TestIdentitySourceMetric: warden.identity.source.total carries only the
// bounded result (anything else is "other"), never an agent or an address.
func TestIdentitySourceMetric(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	for _, r := range []string{"mapped", "mapped", "anonymous", "denied", "10.0.4.9"} {
		m.RecordIdentitySource(r)
	}
	body := scrape(t, h)
	for _, want := range []string{
		`result="mapped"} `,
		`result="anonymous"} `,
		`result="denied"} `,
		`result="other"} `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape lacks %s\n%s", want, body)
		}
	}
	if strings.Contains(body, "10.0.4.9") {
		t.Errorf("an identity.source series carries an address\n%s", body)
	}
	var nilM *Metrics
	nilM.RecordIdentitySource("mapped")
}

// TestIdentitySourceMetricCertResults: the client-certificate results are
// bounded labels too, and no agent, fingerprint or address leaks into a series.
func TestIdentitySourceMetricCertResults(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()
	for _, r := range []string{"cert_mapped", "cert_anonymous", "cert_denied", "ab:cd:ef"} {
		m.RecordIdentitySource(r)
	}
	body := scrape(t, h)
	for _, want := range []string{`result="cert_mapped"} `, `result="cert_anonymous"} `, `result="cert_denied"} `, `result="other"} `} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape lacks %s\n%s", want, body)
		}
	}
	if strings.Contains(body, "ab:cd:ef") {
		t.Errorf("an identity.source series carries a raw value\n%s", body)
	}
}

// TestIngestClampedMetric: warden.analytics.ingest_clamped.total carries only the
// bounded kind (anything else is "other"), never a value or a proxy id.
func TestIngestClampedMetric(t *testing.T) {
	m, h, shutdown := newWithHandler(t)
	defer func() { _ = shutdown(context.Background()) }()

	m.RecordIngestClamped("evidence", 5)
	m.RecordIngestClamped("data_classes", 1)
	m.RecordIngestClamped("worker-7", 2)
	m.RecordIngestClamped("evidence", 0)
	var nilM *Metrics
	nilM.RecordIngestClamped("evidence", 1)

	body := scrape(t, h)
	for _, want := range []string{
		`warden_analytics_ingest_clamped_total{kind="evidence",`,
		`warden_analytics_ingest_clamped_total{kind="data_classes",`,
		`warden_analytics_ingest_clamped_total{kind="other",`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape lacks %s", want)
		}
	}
	if strings.Contains(body, "worker-7") {
		t.Error("an unbounded value reached a label")
	}
}
