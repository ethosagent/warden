package mcp

import (
	"testing"
	"time"
)

func TestCallChain_RapidRepeat(t *testing.T) {
	analyzer := NewCallChainAnalyzer(20)
	now := time.Now()
	var lastDetections []ChainDetection
	for i := 0; i < 11; i++ {
		lastDetections = analyzer.Record(CallRecord{
			ToolName:  "web_search",
			Timestamp: now.Add(time.Duration(i) * time.Millisecond * 100),
			Allowed:   true,
		})
	}
	found := false
	for _, d := range lastDetections {
		if d.Pattern == "rapid_repeat" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected rapid_repeat detection, got %+v", lastDetections)
	}
}

func TestCallChain_PermissionProbing(t *testing.T) {
	analyzer := NewCallChainAnalyzer(20)
	now := time.Now()
	var lastDetections []ChainDetection
	deniedTools := []string{"exec_cmd", "write_file", "delete_file"}
	for i, tool := range deniedTools {
		lastDetections = analyzer.Record(CallRecord{
			ToolName:  tool,
			Timestamp: now.Add(time.Duration(i) * time.Second),
			Allowed:   false,
		})
	}
	found := false
	for _, d := range lastDetections {
		if d.Pattern == "permission_probing" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected permission_probing detection, got %+v", lastDetections)
	}
}

func TestCallChain_ReadThenSend(t *testing.T) {
	analyzer := NewCallChainAnalyzer(20)
	now := time.Now()
	analyzer.Record(CallRecord{
		ToolName:  "read_file",
		Timestamp: now,
		Allowed:   true,
	})
	detections := analyzer.Record(CallRecord{
		ToolName:  "send_email",
		Timestamp: now.Add(time.Second),
		Allowed:   true,
	})
	found := false
	for _, d := range detections {
		if d.Pattern == "read_then_send" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected read_then_send detection, got %+v", detections)
	}
}

func TestCallChain_NormalUsage(t *testing.T) {
	analyzer := NewCallChainAnalyzer(20)
	now := time.Now()
	tools := []string{"web_search", "format_output", "analyze_data"}
	var lastDetections []ChainDetection
	for i, tool := range tools {
		lastDetections = analyzer.Record(CallRecord{
			ToolName:  tool,
			Timestamp: now.Add(time.Duration(i) * time.Second),
			Allowed:   true,
		})
	}
	if len(lastDetections) != 0 {
		t.Errorf("expected no detections for normal usage, got %+v", lastDetections)
	}
}

func TestCallChain_WindowSlides(t *testing.T) {
	analyzer := NewCallChainAnalyzer(5)
	now := time.Now()
	// Fill window with denied calls
	for i := 0; i < 3; i++ {
		analyzer.Record(CallRecord{
			ToolName:  "denied_" + string(rune('a'+i)),
			Timestamp: now.Add(time.Duration(i) * time.Second),
			Allowed:   false,
		})
	}
	// Now add 5 allowed calls to push the denied ones out
	var lastDetections []ChainDetection
	for i := 0; i < 5; i++ {
		lastDetections = analyzer.Record(CallRecord{
			ToolName:  "allowed_tool",
			Timestamp: now.Add(time.Duration(10+i) * time.Second),
			Allowed:   true,
		})
	}
	// The denied calls should have been pushed out of the window
	for _, d := range lastDetections {
		if d.Pattern == "permission_probing" {
			t.Error("expected permission_probing to be gone after window slides")
		}
	}
}

// TestChainDetectionsUseListedPatternNames drives every built-in pattern and
// asserts each emitted detection carries a name from ChainPatternNames, so a
// detector cannot emit a name the schema test never saw. It covers the
// branches the fixture reaches; a new detector needs its own fixture case.
func TestChainDetectionsUseListedPatternNames(t *testing.T) {
	listed := map[string]bool{}
	for _, n := range ChainPatternNames() {
		listed[n] = true
	}
	if len(listed) != len(builtinChainPatterns()) {
		t.Fatalf("duplicate chain pattern names: %v", ChainPatternNames())
	}
	now := time.Now()
	var window []CallRecord
	for i := 0; i < 12; i++ {
		window = append(window, CallRecord{ToolName: "get_x", Timestamp: now, Allowed: true})
	}
	window = append(window, CallRecord{ToolName: "send_x", Timestamp: now, Allowed: true})
	for _, d := range []string{"a", "b", "c"} {
		window = append(window, CallRecord{ToolName: "denied_" + d, Timestamp: now})
	}
	seen := map[string]bool{}
	for _, p := range builtinChainPatterns() {
		for _, d := range p.Detect(window) {
			if !listed[d.Pattern] {
				t.Errorf("detector %q emitted unlisted pattern %q", p.Name, d.Pattern)
			}
			seen[d.Pattern] = true
		}
	}
	for n := range listed {
		if !seen[n] {
			t.Errorf("pattern %q produced no detection in the fixture", n)
		}
	}
}

func TestSelectChainPatterns_Subset(t *testing.T) {
	ps, err := SelectChainPatterns([]string{PatternPermissionProbing, PatternPermissionProbing})
	if err != nil {
		t.Fatalf("SelectChainPatterns: %v", err)
	}
	if len(ps) != 1 || ps[0].Name != PatternPermissionProbing {
		t.Fatalf("want only permission_probing (deduplicated), got %+v", ps)
	}
}

func TestSelectChainPatterns_EmptyIsAll(t *testing.T) {
	for _, in := range [][]string{nil, {}} {
		ps, err := SelectChainPatterns(in)
		if err != nil {
			t.Fatalf("SelectChainPatterns(%v): %v", in, err)
		}
		if len(ps) != len(ChainPatternNames()) {
			t.Fatalf("empty selection must run every built-in pattern, got %d", len(ps))
		}
	}
}

func TestSelectChainPatterns_UnknownFailsClosed(t *testing.T) {
	ps, err := SelectChainPatterns([]string{PatternRapidRepeat, "read_then_snd"})
	if err == nil || ps != nil {
		t.Fatalf("unknown name must error with no patterns, got %v, %v", ps, err)
	}
}

func TestCallChain_NarrowedListRunsOnlySelected(t *testing.T) {
	ps, err := SelectChainPatterns([]string{PatternReadThenSend})
	if err != nil {
		t.Fatal(err)
	}
	analyzer := NewCallChainAnalyzerWithPatterns(20, ps)
	now := time.Now()
	var got []ChainDetection
	// Would fire rapid_repeat (11 calls in 1s) and permission_probing (3
	// distinct denied tools) on a full analyzer; only read_then_send is on.
	for i := 0; i < 11; i++ {
		got = append(got, analyzer.Record(CallRecord{ToolName: "web_search", Timestamp: now.Add(time.Duration(i) * 100 * time.Millisecond), Allowed: true})...)
	}
	for i, tool := range []string{"exec_cmd", "write_file", "delete_file"} {
		got = append(got, analyzer.Record(CallRecord{ToolName: tool, Timestamp: now.Add(time.Second + time.Duration(i)*time.Millisecond), Allowed: false})...)
	}
	if len(got) != 0 {
		t.Fatalf("excluded patterns must not fire, got %+v", got)
	}
	analyzer.Record(CallRecord{ToolName: "read_file", Timestamp: now.Add(2 * time.Second), Allowed: true})
	dets := analyzer.Record(CallRecord{ToolName: "send_email", Timestamp: now.Add(3 * time.Second), Allowed: true})
	if len(dets) != 1 || dets[0].Pattern != PatternReadThenSend {
		t.Fatalf("selected pattern must still fire, got %+v", dets)
	}
}
