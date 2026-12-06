package config

import (
	"slices"
	"testing"

	"github.com/ethosagent/warden/internal/mcp"
)

// TestChainPatternSetsAgree pins the operator-selectable chain patterns
// (mcp.chain.patterns) to the built-in set the analyzer defines, so a pattern
// added to internal/mcp cannot be unselectable, and a name config accepts
// cannot be one the analyzer lacks.
func TestChainPatternSetsAgree(t *testing.T) {
	want := mcp.ChainPatternNames()
	got := slices.Clone(mcpChainPatterns)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("config chain patterns %v != mcp.ChainPatternNames %v", got, want)
	}
	for _, n := range want {
		m := MCPConfig{Enabled: true, Mode: "enforce", Chain: MCPChainConfig{WindowSize: 1, Patterns: []string{n}}}
		if err := validateMCP(m); err != nil {
			t.Errorf("validateMCP rejects built-in pattern %q: %v", n, err)
		}
	}
	bad := MCPConfig{Enabled: true, Mode: "enforce", Chain: MCPChainConfig{WindowSize: 1, Patterns: []string{"nope"}}}
	if validateMCP(bad) == nil {
		t.Error("validateMCP accepted an unknown chain pattern")
	}
}
