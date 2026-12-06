package mcp

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// CallRecord represents a single tool call in the chain.
type CallRecord struct {
	ToolName  string
	Timestamp time.Time
	ArgsHash  string
	Allowed   bool
}

// ChainDetection represents a suspicious pattern detected in the call chain.
type ChainDetection struct {
	Pattern string
	Detail  string
	Tools   []string
}

// ChainPattern defines a named detection function for call chain analysis.
type ChainPattern struct {
	Name   string
	Detect func(window []CallRecord) []ChainDetection
}

// Chain pattern names. Each becomes the suffix of the "mcp_chain_<name>"
// deny reason and audit finding kind, so every name must match
// [a-z0-9_]+ (the reason pattern in docs/schemas/warden.decision.v1.json).
// The names are built in: operators cannot define new patterns, only select
// among these (mcp.chain.patterns; internal/config keeps the allowed set and
// TestChainPatternSetsAgree pins it to ChainPatternNames).
const (
	PatternRapidRepeat       = "rapid_repeat"
	PatternPermissionProbing = "permission_probing"
	PatternReadThenSend      = "read_then_send"
)

// FindingChainPatternUnknown is the scan-finding metric kind counted when a
// distributed mcp.chain.patterns names a pattern this build lacks. It is a
// config fault, not a detection, so it deliberately stays outside the
// mcp_chain_<pattern> family and is never a decision reason.
const FindingChainPatternUnknown = "mcp_config_chain_pattern_unknown"

// builtinChainPatterns is the single list the analyzer runs. A new pattern
// must be added here (and only here) so ChainPatternNames cannot miss it.
func builtinChainPatterns() []ChainPattern {
	return []ChainPattern{
		{Name: PatternRapidRepeat, Detect: detectRapidRepeat},
		{Name: PatternPermissionProbing, Detect: detectPermissionProbing},
		{Name: PatternReadThenSend, Detect: detectReadThenSend},
	}
}

// BuiltinChainPatterns returns every built-in pattern, the default selection.
func BuiltinChainPatterns() []ChainPattern { return builtinChainPatterns() }

// ChainPatternNames returns the name of every built-in chain pattern.
func ChainPatternNames() []string {
	ps := builtinChainPatterns()
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = p.Name
	}
	return names
}

// CallChainAnalyzer maintains a sliding window of tool calls and detects
// suspicious patterns.
type CallChainAnalyzer struct {
	mu         sync.Mutex
	windowSize int
	window     []CallRecord
	patterns   []ChainPattern
}

// NewCallChainAnalyzer creates a CallChainAnalyzer with the given window size
// that runs every built-in pattern.
func NewCallChainAnalyzer(windowSize int) *CallChainAnalyzer {
	return &CallChainAnalyzer{
		windowSize: windowSize,
		patterns:   builtinChainPatterns(),
	}
}

// SelectChainPatterns resolves pattern names (mcp.chain.patterns) to the
// built-in patterns, in the order named, without duplicates. An empty list
// selects every built-in pattern, the documented default. An unknown name is an
// error: a typo must never silently disable a detector.
func SelectChainPatterns(names []string) ([]ChainPattern, error) {
	all := builtinChainPatterns()
	if len(names) == 0 {
		return all, nil
	}
	byName := make(map[string]ChainPattern, len(all))
	for _, p := range all {
		byName[p.Name] = p
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]ChainPattern, 0, len(names))
	for _, n := range names {
		p, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("mcp: unknown chain pattern %q; must be one of: %s", n, strings.Join(ChainPatternNames(), ", "))
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

// NewCallChainAnalyzerWithPatterns is NewCallChainAnalyzer running only the
// given patterns, as resolved by SelectChainPatterns.
func NewCallChainAnalyzerWithPatterns(windowSize int, patterns []ChainPattern) *CallChainAnalyzer {
	return &CallChainAnalyzer{windowSize: windowSize, patterns: patterns}
}

// Record adds a tool call to the sliding window and returns any detections.
func (a *CallChainAnalyzer) Record(call CallRecord) []ChainDetection {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.window = append(a.window, call)
	if len(a.window) > a.windowSize {
		a.window = a.window[len(a.window)-a.windowSize:]
	}

	var detections []ChainDetection
	for _, p := range a.patterns {
		detections = append(detections, p.Detect(a.window)...)
	}
	return detections
}

// detectRapidRepeat detects same tool called >10 times within 10 seconds.
func detectRapidRepeat(window []CallRecord) []ChainDetection {
	if len(window) == 0 {
		return nil
	}

	latest := window[len(window)-1]
	counts := make(map[string]int)
	for _, r := range window {
		if latest.Timestamp.Sub(r.Timestamp) <= 10*time.Second {
			counts[r.ToolName]++
		}
	}

	var detections []ChainDetection
	for tool, count := range counts {
		if count > 10 {
			detections = append(detections, ChainDetection{
				Pattern: PatternRapidRepeat,
				Detail:  fmt.Sprintf("tool %q called %d times in 10s", tool, count),
				Tools:   []string{tool},
			})
		}
	}
	return detections
}

// detectPermissionProbing detects 3+ distinct denied tool calls within window.
func detectPermissionProbing(window []CallRecord) []ChainDetection {
	denied := make(map[string]struct{})
	for _, r := range window {
		if !r.Allowed {
			denied[r.ToolName] = struct{}{}
		}
	}
	if len(denied) >= 3 {
		tools := make([]string, 0, len(denied))
		for t := range denied {
			tools = append(tools, t)
		}
		return []ChainDetection{{
			Pattern: PatternPermissionProbing,
			Detail:  fmt.Sprintf("%d distinct denied tools in window", len(denied)),
			Tools:   tools,
		}}
	}
	return nil
}

// detectReadThenSend detects a read-type tool followed by a send-type tool.
func detectReadThenSend(window []CallRecord) []ChainDetection {
	isRead := func(name string) bool {
		return name == "read_file" || strings.HasPrefix(name, "get_") || strings.HasPrefix(name, "fetch_") || strings.HasPrefix(name, "list_")
	}
	isSend := func(name string) bool {
		return strings.HasPrefix(name, "send_") || strings.HasPrefix(name, "post_") || strings.HasPrefix(name, "write_") || strings.HasPrefix(name, "upload_")
	}

	for i := 0; i < len(window)-1; i++ {
		if isRead(window[i].ToolName) {
			for j := i + 1; j < len(window); j++ {
				if isSend(window[j].ToolName) {
					return []ChainDetection{{
						Pattern: PatternReadThenSend,
						Detail:  fmt.Sprintf("read tool %q followed by send tool %q", window[i].ToolName, window[j].ToolName),
						Tools:   []string{window[i].ToolName, window[j].ToolName},
					}}
				}
			}
		}
	}
	return nil
}
