package scenarios

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/dashboard"
	"github.com/ethosagent/warden/test/fakes"
	"github.com/ethosagent/warden/test/harness"
)

// A worker whose own config says identity challenge, under a control plane that
// distributes no identity block, keeps challenging after a policy change
// arrives (#617). Before the fix the changed long-poll applied a zero identity
// block, turning identity off for every worker after any dashboard policy save,
// so an anonymous CONNECT was admitted.

const lateHost = "late.example.com"

func identityLocalKeptOpts() []harness.Option {
	return []harness.Option{harness.WithLocalIdentity(config.IdentityModeChallenge)}
}

func identityLocalKept(t *testing.T, h *harness.H) {
	h.Upstream(lateHost)
	tok := h.MintUserToken(fakes.Valid("alice", "alice@example.com", "eng"))
	lateTarget := lateHost + ":443"

	if st, _ := h.ConnectReplyAt(0, challengeTarget, ""); st != http.StatusProxyAuthRequired {
		t.Fatalf("anonymous CONNECT before the policy change = %d, want 407", st)
	}
	if st, _ := h.ConnectReplyAt(0, lateTarget, basicAuth("session", tok)); st == http.StatusOK {
		t.Fatalf("CONNECT to %s before it is allowed = 200", lateHost)
	}

	// The policy change: a dashboard save that allows one more host and sets a
	// cache TTL, so the control plane serves a settings document (a pure
	// allow/deny policy serves none). It still carries no identity block.
	h.EditControlPlaneConfig(func(cur string) string {
		next := strings.Replace(cur, "  allowlist:\n", "  allowlist:\n    - domain: "+lateHost+"\n", 1)
		return next + "\ncache:\n  ttl: 120\n"
	})
	h.Eventually("the worker applies the changed policy", func() bool {
		st, _ := h.ConnectReplyAt(0, lateTarget, basicAuth("session", tok))
		return st == http.StatusOK
	})

	if st, _ := h.ConnectReplyAt(0, challengeTarget, ""); st != http.StatusProxyAuthRequired {
		t.Fatalf("anonymous CONNECT after the policy change = %d, want 407: the changed poll turned the local identity off", st)
	}
}

const requireOnlyAgent = "require-only-agent"

func identityCPRequireOnlyOpts() []harness.Option {
	return []harness.Option{harness.WithControlPlaneAdminToken(), harness.WithWorkerAgent(requireOnlyAgent)}
}

// identityCPRequireOnly: neither the worker nor the control plane has an
// identity block. A dashboard settings save then distributes only a per-agent
// identity mode (require needs no issuer). The worker must apply it, not fall
// back to its local config (identity off), which would admit token-less CONNECTs.
func identityCPRequireOnly(t *testing.T, h *harness.H) {
	h.Upstream(identityHost)
	if st, _ := h.ConnectReplyAt(0, challengeTarget, ""); st != http.StatusOK {
		t.Fatalf("anonymous CONNECT with identity off = %d, want 200", st)
	}
	admin := h.ControlPlaneAdminToken()
	got, err := h.CP().SendBearer(admin, http.MethodGet, "/dashboard/api/settings", nil, nil)
	if err != nil || got.Status != http.StatusOK {
		t.Fatalf("read the distributed settings: %d %s %v", got.Status, got.Body, err)
	}
	body, err := json.Marshal(config.SettingsWire{Agents: []config.AgentSettings{{ID: requireOnlyAgent, Identity: config.IdentityModeRequire}}})
	if err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{}
	if v := got.Header.Get(dashboard.PolicyVersionHeader); v != "" {
		hdr.Set("If-Match", `"v`+v+`"`)
	}
	resp, err := h.CP().SendBearer(admin, http.MethodPost, "/dashboard/api/settings", hdr, body)
	if err != nil || resp.Status != http.StatusOK {
		t.Fatalf("save the settings: %d %s %v", resp.Status, resp.Body, err)
	}
	h.Eventually("the worker to apply the control plane's require mode", func() bool {
		st, _ := h.ConnectReplyAt(0, challengeTarget, "")
		return st == http.StatusProxyAuthRequired
	})
}

func identityCPOtherAgentOpts() []harness.Option {
	return []harness.Option{harness.WithLocalIdentity(config.IdentityModeChallenge), harness.WithControlPlaneAdminToken(), harness.WithWorkerAgent(requireOnlyAgent)}
}

// identityCPOtherAgent: the control plane sets a per-agent identity mode for a
// DIFFERENT agent. This worker's local challenge mode must stand.
func identityCPOtherAgent(t *testing.T, h *harness.H) {
	if st, _ := h.ConnectReplyAt(0, challengeTarget, ""); st != http.StatusProxyAuthRequired {
		t.Fatalf("anonymous CONNECT before the save = %d, want 407", st)
	}
	admin := h.ControlPlaneAdminToken()
	got, err := h.CP().SendBearer(admin, http.MethodGet, "/dashboard/api/settings", nil, nil)
	if err != nil || got.Status != http.StatusOK {
		t.Fatalf("read the distributed settings: %d %s %v", got.Status, got.Body, err)
	}
	// One save: another agent's mode plus an observability block, whose
	// "pending restart" log proves the worker applied this changed poll.
	body, err := json.Marshal(config.SettingsWire{
		Agents:        []config.AgentSettings{{ID: "payments", Identity: config.IdentityModeRequire}},
		Observability: &config.ObservabilitySettings{Enabled: true, ServiceName: "kept"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{}
	if v := got.Header.Get(dashboard.PolicyVersionHeader); v != "" {
		hdr.Set("If-Match", `"v`+v+`"`)
	}
	if resp, err := h.CP().SendBearer(admin, http.MethodPost, "/dashboard/api/settings", hdr, body); err != nil || resp.Status != http.StatusOK {
		t.Fatalf("save the settings: %d %s %v", resp.Status, resp.Body, err)
	}
	h.Eventually("the worker applies the changed settings", func() bool {
		return strings.Contains(h.Logs(), "observability change pending restart")
	})
	if st, _ := h.ConnectReplyAt(0, challengeTarget, ""); st != http.StatusProxyAuthRequired {
		t.Fatalf("anonymous CONNECT after another agent's mode was set = %d, want 407", st)
	}
}
