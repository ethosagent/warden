package scenarios

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/test/harness"
)

// mcpChainPatternsOpts boots an enforce-mode MCP gateway whose chain analysis
// runs only permission_probing (mcp.chain.patterns), with read_file and
// send_email allowed so a read-then-send sequence passes policy.
func mcpChainPatternsOpts() []harness.Option {
	return []harness.Option{harness.WithMCPConfig(config.MCPConfig{
		Mode:  "enforce",
		Tools: config.MCPToolsConfig{Allow: []string{"read_file", "send_email"}},
		Chain: config.MCPChainConfig{
			Enabled:    true,
			WindowSize: 50,
			Patterns:   []string{"permission_probing"},
		},
	})}
}

// mcpChainPatternsSubset (#814): with mcp.chain.patterns narrowed to
// permission_probing, a read_file then send_email sequence (read_then_send on
// the default list) raises no chain finding, while three distinct denied tools
// raise mcp_chain_permission_probing exactly once. The finding counter proves
// both that the selected pattern runs and that the excluded one does not.
func mcpChainPatternsSubset(t *testing.T, h *harness.H) {
	h.FakeMCP()
	host := h.Host("mcp")
	call := func(tool string) {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
		req, err := http.NewRequest(http.MethodPost, "https://"+host+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", "chain-patterns")
		resp, err := h.Agent().Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", host, err)
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
	}

	call("read_file")
	call("send_email")
	key := func(kind string) string {
		return harness.MetricKey("warden.scan.findings.total", map[string]string{"kind": kind})
	}
	if got := h.Metrics()[key("mcp_chain_read_then_send")]; got != 0 {
		t.Fatalf("read_then_send is not selected but fired %v times", got)
	}

	for _, tool := range []string{"exec_a", "exec_b", "exec_c"} {
		call(tool)
	}
	m := h.Metrics()
	if got := m[key("mcp_chain_permission_probing")]; got != 1 {
		t.Errorf("permission_probing findings = %v, want 1", got)
	}
	if got := m[key("mcp_chain_read_then_send")]; got != 0 {
		t.Errorf("read_then_send findings = %v, want 0", got)
	}
}
