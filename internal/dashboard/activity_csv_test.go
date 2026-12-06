package dashboard

import (
	"encoding/csv"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// runActivityCSV extracts the CSV helpers from index.html and runs them under
// node against evs, returning the parsed records. The export is client-side
// JS, so this is the only way to exercise the real code.
func runActivityCSV(t *testing.T, evs []map[string]any) [][]string {
	recs, _ := runActivityCSVRaw(t, evs)
	return recs
}

// runActivityCSVRaw also returns node's raw stdout.
func runActivityCSVRaw(t *testing.T, evs []map[string]any) ([][]string, string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to test the dashboard CSV export: %v", err)
	}
	index := string(indexHTML)
	start := strings.Index(index, "function csvCell(")
	end := strings.Index(index, "function exportActivityCSV(")
	if start < 0 || end < start {
		t.Fatal("csvCell/activityCSV not found in index.html")
	}
	evJSON, err := json.Marshal(evs)
	if err != nil {
		t.Fatal(err)
	}
	script := "function eventDecision(e){return e.Decision||'allow';}\n" +
		index[start:end] +
		"\nprocess.stdout.write(activityCSV(" + string(evJSON) + "));"
	cmd := exec.Command(node, "-e", script)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	recs, err := csv.NewReader(strings.NewReader(string(out))).ReadAll()
	if err != nil {
		t.Fatalf("output is not valid CSV: %v\n%s", err, out)
	}
	return recs, string(out)
}

func TestActivityCSVUserColumns(t *testing.T) {
	recs := runActivityCSV(t, []map[string]any{
		{"Timestamp": "t1", "Domain": "a.test", "Decision": "allow", "user_sub": "sub-1", "user_email": "a@corp"},
		{"Timestamp": "t2", "Domain": "b.test", "Decision": "allow"}, // no user
	})
	h := recs[0]
	col := map[string]int{}
	for i, n := range h {
		col[n] = i
	}
	if n := len(h); h[n-2] != "user_sub" || h[n-1] != "user_email" || h[1] != "ProxyID" || h[2] != "Method" {
		t.Fatalf("header = %v, want user_sub,user_email appended last", h)
	}
	if recs[1][col["user_sub"]] != "sub-1" || recs[1][col["user_email"]] != "a@corp" {
		t.Errorf("user cols = %q,%q", recs[1][col["user_sub"]], recs[1][col["user_email"]])
	}
	if recs[2][col["user_sub"]] != "" || recs[2][col["user_email"]] != "" {
		t.Errorf("event with no user: cols = %q,%q, want empty", recs[2][col["user_sub"]], recs[2][col["user_email"]])
	}
	for _, r := range recs {
		if len(r) != len(h) {
			t.Errorf("row has %d fields, header %d: %v", len(r), len(h), r)
		}
	}
}

func TestActivityCSVFormulaInjection(t *testing.T) {
	payloads := []string{"=1+1", " =1+1", "\t =1", "+cmd|' /C calc'!A0", "-2+3", "@SUM(A1)", "\t=1", "\r=1"}
	for _, p := range payloads {
		recs := runActivityCSV(t, []map[string]any{{
			"Timestamp": "t", "Decision": "deny", "ProxyID": p, "user_sub": p, "user_email": p,
			"Method": p, "Domain": p, "Protocol": p, "Reason": p,
			"DataClasses": []string{p}, "CostUSD": -1.5, "LatencyMs": 3,
		}})
		for i, v := range recs[1] {
			name := recs[0][i]
			switch name {
			case "CostUSD":
				if v != "-1.5" {
					t.Errorf("numeric CostUSD mangled: %q", v)
				}
			case "LatencyMs", "SwappedRefs", "Decision", "Timestamp":
			default:
				if v != "'"+p {
					t.Errorf("payload %q col %s = %q, want leading quote", p, name, v)
				}
			}
		}
	}
}

func TestActivityCSVEscaping(t *testing.T) {
	tricky := "a,b \"q\"\nline2\r\nx"
	recs := runActivityCSV(t, []map[string]any{{
		"Timestamp": "t", "Decision": "allow", "user_email": tricky, "user_sub": "s,1", "Domain": "ok.test",
	}})
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2 (newlines must stay inside quoted cell)", len(recs))
	}
	// encoding/csv folds \r\n inside quoted fields to \n when reading.
	if recs[1][len(recs[0])-1] != strings.ReplaceAll(tricky, "\r\n", "\n") || recs[1][len(recs[0])-2] != "s,1" {
		t.Errorf("round trip failed: %q %q", recs[1][len(recs[0])-2], recs[1][len(recs[0])-1])
	}
}

// A bare CR in a non-leading position must be quoted in the raw output;
// encoding/csv reads a lone CR back either way, so assert on the raw text.
func TestActivityCSVBareCRQuoted(t *testing.T) {
	_, raw := runActivityCSVRaw(t, []map[string]any{{
		"Timestamp": "t", "Decision": "allow", "Domain": "ok.test", "user_email": "a\rb",
	}})
	if !strings.Contains(raw, "\"a\rb\"") {
		t.Errorf("bare-CR cell not quoted in raw output: %q", raw)
	}
}
