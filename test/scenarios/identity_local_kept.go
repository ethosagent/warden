package scenarios

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/config"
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
